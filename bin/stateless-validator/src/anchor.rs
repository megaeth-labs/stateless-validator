//! Startup anchor resolution and anchor-floored reorg resolution.
use alloy_primitives::BlockHash;
use alloy_rpc_types_eth::BlockId;
use eyre::{Result, eyre};
use stateless_common::RpcClient;
use stateless_core::{
    ChainStore, DivergenceLookups,
    db::BlockMeta,
    find_divergence_point,
    pipeline::{BlockFetcher, DivergenceError, ReorgResolution, ReorgResolver},
};
use stateless_db::ValidatedChain;
use tracing::{info, warn};

use crate::validator_db::ValidatorDB;
fn startup_anchor(
    stored: &ValidatedChain,
    start_block: Option<BlockHash>,
    force_anchor: bool,
) -> Result<Option<BlockHash>> {
    match (&stored.anchor, start_block, force_anchor) {
        (_, None, true) => Err(eyre!("--force-anchor requires --start-block")),
        (None, None, false) => Err(eyre!(
            "No trusted starting point found. Specify a trusted block with --start-block <blockhash>"
        )),
        (Some(_), None, false) => Ok(None),
        (Some(a), Some(_), false) => Err(eyre!(
            "the data dir already holds a validated chain (anchor {} {}, validated {}); omit \
             --start-block to resume it, or pass --force-anchor with --start-block to replace it",
            a.block_number,
            a.block_hash,
            stored
                .validated
                .as_ref()
                .map_or_else(|| "none".into(), |v| format!("{} {}", v.block_number, v.block_hash)),
        )),
        (None, Some(h), _) | (Some(_), Some(h), true) => Ok(Some(h)),
    }
}
pub(crate) async fn apply_startup_request(
    client: &RpcClient,
    db: &ValidatorDB,
    start_block: Option<BlockHash>,
    force_anchor: bool,
) -> Result<()> {
    let stored = db.validated_chain()?;
    let Some(hash) = startup_anchor(&stored, start_block, force_anchor)? else {
        info!(
            anchor = ?stored.anchor.as_ref().map(|a| (a.block_number, a.block_hash)),
            validated = ?stored.validated.as_ref().map(|v| v.block_number),
            "Resuming the stored validated chain"
        );
        return Ok(());
    };
    info!(start_block = %hash, "Checking --start-block against the canonical chain");
    let anchor = resolve_canonical_anchor(client, hash).await?;
    db.reset_to_anchor(&anchor)?;
    match stored.anchor {
        None => {
            info!(block_number = anchor.block_number, block_hash = %anchor.block_hash, "Anchored at --start-block; validation starts above it")
        }
        Some(prev) => warn!(
            block_number = anchor.block_number,
            block_hash = %anchor.block_hash,
            previous_anchor = prev.block_number,
            previous_validated = ?stored.validated.as_ref().map(|v| v.block_number),
            "--force-anchor: replaced the validated chain; its validated progress is cleared"
        ),
    }
    Ok(())
}
async fn resolve_canonical_anchor(client: &RpcClient, hash: BlockHash) -> Result<BlockMeta> {
    let hdr = client.find_header(BlockId::Hash(hash.into()), true).await;
    let canon = match &hdr {
        Some(h) => {
            client.find_header(BlockId::Number(h.number.into()), false).await.map(|h| h.hash)
        }
        None => None,
    };
    let reason = match (&hdr, canon) {
        (Some(h), Some(c)) if c == hash => {
            return BlockMeta::try_from_header(h).ok_or_else(|| {
                eyre!("--start-block {hash} (block {}) has no withdrawals root", h.number)
            });
        }
        (None, _) => "the endpoints do not know the block".into(),
        (Some(h), Some(c)) => {
            format!("it is block {}, but the canonical block at that height is {c}", h.number)
        }
        (Some(h), None) => format!("it is block {}, above the canonical chain head", h.number),
    };
    let head = client.get_header(BlockId::latest(), false).await;
    Err(eyre!(
        "--start-block {hash} is not on the canonical chain of --rpc-endpoint: {reason}; the chain head, the highest usable anchor, is block {} {}",
        head.number,
        head.hash
    ))
}
pub(crate) struct ValidatorReorgResolver;
impl<F: BlockFetcher, S: ChainStore + DivergenceLookups> ReorgResolver<F, S>
    for ValidatorReorgResolver
{
    async fn resolve(&self, fetcher: &F, store: &S, tip: u64) -> Result<ReorgResolution> {
        let (earliest, local_h, remote_h) = match find_divergence_point(fetcher, store, tip).await {
            Ok(floor) => return Ok(ReorgResolution::Floor(floor)),
            Err(DivergenceError::CatastrophicReorg { block_number, local_hash, remote_hash }) => {
                (block_number, local_hash, remote_hash)
            }
            Err(e) => return Ok(e.into()),
        };
        let anchor = match store.get_anchor() {
            Ok(Some(a)) => a,
            Ok(None) => {
                return Ok(ReorgResolution::Fatal(format!(
                    "reorg below block {earliest}, and the validated chain has no anchor"
                )))
            }
            Err(e) => return Ok(ReorgResolution::Retry(e.to_string())),
        };
        let remote_anchor = if anchor.block_number == earliest {
            remote_h
        } else {
            match fetcher.block_hash(anchor.block_number).await {
                Ok(h) => h,
                Err(e) => return Ok(ReorgResolution::Retry(e.to_string())),
            }
        };
        if remote_anchor == anchor.block_hash {
            warn!(
                earliest_retained = earliest,
                earliest_local_hash = %local_h,
                earliest_remote_hash = %remote_h,
                anchor = anchor.block_number,
                revalidating = tip.saturating_sub(anchor.block_number),
                "Reorg below retained canonical chain but above anchor: revalidating from anchor"
            );
            return Ok(ReorgResolution::Floor(anchor.block_number));
        }
        let head = match fetcher.latest_block_meta().await {
            Ok(h) => format!("block {} {}", h.block_number, h.block_hash),
            Err(e) => format!("unknown ({e})"),
        };
        Ok(ReorgResolution::Fatal(format!(
            "reorg below the anchor: anchor block {} {} is no longer on the canonical chain \
             (canonical hash: {remote_anchor}). Restart with --start-block <hash> --force-anchor; \
             head is {head}",
            anchor.block_number, anchor.block_hash,
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use alloy_primitives::B256;
    use alloy_rpc_types_eth::Header;
    use jsonrpsee::types::ErrorObjectOwned;
    use stateless_test_utils::mock_rpc::{consistent_header, parse_hex_u64, serve};

    use super::*;
    use crate::test_support::{make_block_meta, temp_store, temp_store_retaining};
    fn header(number: u64, fork: u8) -> Header {
        let mut h = consistent_header(number);
        h.inner.withdrawals_root = Some(B256::repeat_byte(0xaa));
        h.inner.extra_data = vec![fork].into();
        h.hash = h.inner.hash_slow();
        h
    }
    async fn remote(
        canon: Vec<Header>,
        side: Vec<Header>,
    ) -> (jsonrpsee::server::ServerHandle, RpcClient) {
        let head = canon.iter().max_by_key(|h| h.number).cloned().unwrap();
        let st = (
            canon.iter().map(|h| (h.number, h.clone())).collect::<HashMap<_, _>>(),
            canon.iter().chain(&side).map(|h| (h.hash, h.clone())).collect::<HashMap<_, _>>(),
            head,
        );
        let (handle, url) = serve(st, |m| {
            m.register_method("eth_getHeaderByHash", |p, (_, by_h, _), _| {
                let (h,): (BlockHash,) = p.parse().unwrap();
                Ok::<_, ErrorObjectOwned>(by_h.get(&h).cloned())
            })
            .unwrap();
            m.register_method("eth_getHeaderByNumber", |p, (by_n, _, head), _| {
                let (t,): (String,) = p.parse().unwrap();
                Ok::<_, ErrorObjectOwned>(if t == "latest" {
                    Some(head.clone())
                } else {
                    by_n.get(&parse_hex_u64(&t)).cloned()
                })
            })
            .unwrap();
        })
        .await;
        (handle, RpcClient::new(&[&url], &[&url]).unwrap())
    }
    #[test]
    fn startup_anchor_rules() {
        let mk = |a: Option<u64>, v: Option<u64>| ValidatedChain {
            anchor: a.map(make_block_meta),
            validated: v.map(make_block_meta),
        };
        let (fresh, anchored, validated, h1) =
            (mk(None, None), mk(Some(5), None), mk(Some(5), Some(9)), BlockHash::repeat_byte(1));
        for c in [&fresh, &anchored, &validated] {
            assert!(
                startup_anchor(c, None, true)
                    .unwrap_err()
                    .to_string()
                    .contains("--force-anchor requires --start-block")
            );
        }
        assert!(
            startup_anchor(&fresh, None, false).unwrap_err().to_string().contains("--start-block")
        );
        for f in [false, true] {
            assert_eq!(startup_anchor(&fresh, Some(h1), f).unwrap(), Some(h1));
        }
        for c in [&anchored, &validated] {
            assert_eq!(startup_anchor(c, None, false).unwrap(), None);
            let e = startup_anchor(c, Some(h1), false).unwrap_err().to_string();
            assert!(e.contains("--force-anchor") && e.contains("resume"));
            assert_eq!(startup_anchor(c, Some(h1), true).unwrap(), Some(h1));
        }
        let e = startup_anchor(&validated, Some(h1), false).unwrap_err().to_string();
        assert!(e.contains("anchor 5") && e.contains("validated 9"));
    }
    #[tokio::test]
    async fn canonical_anchor_resolution_and_forced_reset() {
        let chain: Vec<Header> = (1..=4).map(|n| header(n, 0)).collect();
        let (sib, above) = (header(3, 1), header(6, 1));
        let (handle, client) = remote(chain.clone(), vec![sib.clone(), above.clone()]).await;
        let head = format!("block 4 {}", chain[3].hash);
        assert_eq!(
            resolve_canonical_anchor(&client, chain[1].hash).await.unwrap(),
            BlockMeta::try_from_header(&chain[1]).unwrap()
        );
        let e1 = resolve_canonical_anchor(&client, sib.hash).await.unwrap_err().to_string();
        assert!(
            e1.contains(&head) &&
                e1.contains(&format!("canonical block at that height is {}", chain[2].hash))
        );
        let e2 = resolve_canonical_anchor(&client, above.hash).await.unwrap_err().to_string();
        assert!(e2.contains(&head) && e2.contains("above the canonical chain head"));
        let e3 = resolve_canonical_anchor(&client, BlockHash::repeat_byte(0xee))
            .await
            .unwrap_err()
            .to_string();
        assert!(e3.contains(&head) && e3.contains("do not know the block"));
        let (_dir, db) = temp_store();
        apply_startup_request(&client, &db, Some(chain[0].hash), false).await.unwrap();
        db.advance_chain(&[make_block_meta(2), make_block_meta(3)]).unwrap();
        let before = db.validated_chain().unwrap();
        assert!(apply_startup_request(&client, &db, Some(chain[1].hash), false).await.is_err());
        assert_eq!(db.validated_chain().unwrap(), before);
        apply_startup_request(&client, &db, None, false).await.unwrap();
        assert_eq!(db.validated_chain().unwrap(), before);
        apply_startup_request(&client, &db, Some(chain[1].hash), true).await.unwrap();
        assert_eq!(
            db.validated_chain().unwrap(),
            ValidatedChain { anchor: BlockMeta::try_from_header(&chain[1]), validated: None }
        );
        handle.stop().unwrap();
    }
    struct Remote(HashMap<u64, BlockHash>);
    impl BlockFetcher for Remote {
        type Output = ();
        async fn fetch(&self, _: u64) -> Result<()> {
            unimplemented!()
        }
        async fn latest_block_number(&self) -> Result<u64> {
            Ok(*self.0.keys().max().unwrap())
        }
        async fn block_hash(&self, n: u64) -> Result<BlockHash> {
            self.0.get(&n).copied().ok_or_else(|| eyre!("block {n} not found"))
        }
        async fn latest_block_meta(&self) -> Result<BlockMeta> {
            let n = self.latest_block_number().await?;
            Ok(BlockMeta { block_hash: self.0[&n], ..make_block_meta(n) })
        }
    }
    #[tokio::test]
    async fn reorg_resolver_retained_anchor_and_below_anchor_cases() {
        let mk = |anchor: u64, tip: u64, retain: u64, fork: u64| {
            let (dir, db) = temp_store_retaining(retain);
            db.reset_to_anchor(&make_block_meta(anchor)).unwrap();
            db.advance_chain(&((anchor + 1)..=tip).map(make_block_meta).collect::<Vec<_>>())
                .unwrap();
            let r = (0..=tip + 2)
                .map(|n| {
                    (
                        n,
                        if n <= fork {
                            make_block_meta(n).block_hash
                        } else {
                            BlockHash::repeat_byte(0xf0)
                        },
                    )
                })
                .collect();
            (dir, db, Remote(r))
        };
        for fork in [10, 14] {
            let (_d, db, r) = mk(10, 20, 100, fork);
            assert!(
                matches!(ValidatorReorgResolver.resolve(&r, &db, 20).await.unwrap(), ReorgResolution::Floor(f) if f == fork)
            );
        }
        let (_d, db, r) = mk(10, 30, 5, 15);
        assert_eq!(DivergenceLookups::get_earliest(&db).unwrap().unwrap().0, 26);
        assert!(matches!(
            ValidatorReorgResolver.resolve(&r, &db, 30).await.unwrap(),
            ReorgResolution::Floor(10)
        ));
        db.rollback_chain(10).unwrap();
        assert_eq!(
            db.validated_chain().unwrap(),
            ValidatedChain { anchor: Some(make_block_meta(10)), validated: None }
        );
        for retain in [100, 5] {
            let (_d, db, r) = mk(10, 30, retain, 7);
            let ReorgResolution::Fatal(msg) =
                ValidatorReorgResolver.resolve(&r, &db, 30).await.unwrap()
            else {
                panic!("expected Fatal");
            };
            assert!(
                msg.contains("--force-anchor") &&
                    msg.contains(&format!("block 32 {}", BlockHash::repeat_byte(0xf0)))
            );
            assert_eq!(db.get_anchor().unwrap(), Some(make_block_meta(10)));
        }
    }
}
