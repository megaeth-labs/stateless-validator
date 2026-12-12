//! Integration tests for stateless-validator: CLI parsing, R2 fallback, pipeline, reporting, and
//! `--block-list`.
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use alloy_primitives::{B256, BlockHash};
use alloy_rpc_types_eth::Block;
use clap::CommandFactory;
use jsonrpsee::server::ServerConfigBuilder;
use jsonrpsee_types::error::{
    CALL_EXECUTION_FAILED_CODE, ErrorObject, ErrorObjectOwned, INVALID_PARAMS_CODE,
};
use stateless_common::{
    BackoffPolicy, BlockRef, R2WitnessTransport, RpcClient, RpcClientConfig,
    SetValidatedChainResponse, WitnessRequestKeys, block_list::parse_block_list,
    encode_witness_payload, encode_witness_response,
};
use stateless_core::{
    BisectResolver, ChainStore, ContractStore, PipelineConfig,
    db::BlockMeta,
    pipeline::{BlockFetcher, run_pipeline},
    withdrawals::MptWitness,
};
use stateless_db::ContractCache;
use stateless_test_utils::{
    env::{env_lock, with_env_var, with_env_vars},
    fixtures::TestFixtures,
    logging::init_test_logging,
    mock_r2::mock_r2,
    mock_rpc::{parse_hex_u64, serve_with_config},
};
use stateless_validator::{
    CommandLineArgs, R2WitnessClient, VALIDATOR_DB_FILENAME, ValidatorDB, ValidatorFetcher,
    ValidatorHooks, ValidatorProcessor, load_or_create_chain_spec,
    replay::{self, BlockOutcome, ReplayConfig, Status},
    run_with_signals,
};
use tokio_util::sync::CancellationToken;
const BASE: &[&str] = &[
    "stateless-validator",
    "--data-dir",
    "/tmp/x",
    "--rpc-endpoint",
    "http://rpc",
    "--witness-endpoint",
    "http://w",
];
const TRUSTED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
fn parse(extra: &[&str]) -> Result<CommandLineArgs, clap::Error> {
    CommandLineArgs::try_parse_checked_from(BASE.iter().chain(extra))
}
fn fail(msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObject::owned(CALL_EXECUTION_FAILED_CODE, msg.into(), None::<()>)
}
#[test]
fn cli_flags_env_vars_r2_and_secret_redaction() {
    let g = env_lock();
    for (flag, env, base, get) in [
        (
            "--witness-endpoint",
            "STATELESS_VALIDATOR_WITNESS_ENDPOINT",
            &["stateless-validator", "--data-dir", "/tmp/x", "--rpc-endpoint", "http://rpc"][..],
            (|a: CommandLineArgs| a.witness_endpoint) as fn(_) -> _,
        ),
        (
            "--rpc-endpoint",
            "STATELESS_VALIDATOR_RPC_ENDPOINT",
            &["stateless-validator", "--data-dir", "/tmp/x", "--witness-endpoint", "http://w"][..],
            |a| a.rpc_endpoint,
        ),
    ] {
        let p = |e: &[&str]| {
            get(CommandLineArgs::try_parse_checked_from(base.iter().chain(e)).unwrap())
        };
        assert_eq!(p(&[flag, "http://a,http://b"]), ["http://a", "http://b"]);
        assert_eq!(
            p(&[flag, "http://a,http://b", flag, "http://c"]),
            ["http://a", "http://b", "http://c"]
        );
        assert_eq!(with_env_var(&g, env, "http://a,http://b", || p(&[])), ["http://a", "http://b"]);
    }
    for (flag, env, get) in [
        (
            "--data-max-concurrent-requests",
            "STATELESS_VALIDATOR_DATA_MAX_CONCURRENT_REQUESTS",
            (|a: CommandLineArgs| a.data_max_concurrent_requests.map(|v| v as u64)) as fn(_) -> _,
        ),
        (
            "--witness-max-concurrent-requests",
            "STATELESS_VALIDATOR_WITNESS_MAX_CONCURRENT_REQUESTS",
            |a| a.witness_max_concurrent_requests.map(|v| v as u64),
        ),
        ("--r2-max-concurrent-requests", "STATELESS_VALIDATOR_R2_MAX_CONCURRENT_REQUESTS", |a| {
            a.r2_max_concurrent_requests.map(|v| v as u64)
        }),
        ("--tip-buffer", "STATELESS_VALIDATOR_TIP_BUFFER", |a| a.tip_buffer),
        ("--end-block", "STATELESS_VALIDATOR_END_BLOCK", |a| a.end_block),
    ] {
        assert_eq!((get(parse(&[]).unwrap()), get(parse(&[flag, "7"]).unwrap())), (None, Some(7)));
        assert_eq!(with_env_var(&g, env, "12", || get(parse(&[]).unwrap())), Some(12));
    }
    const DOM: &str = "https://witness.example.com";
    assert_eq!(
        parse(&["--r2-custom-domain", DOM, "--r2-connections", "8"])
            .unwrap()
            .r2_connections
            .as_deref(),
        Some("8")
    );
    for s in [
        &["--r2-custom-domain", DOM, "--r2-endpoint", "https://acc.r2.cloudflarestorage.com"][..],
        &["--r2-custom-domain", DOM, "--r2-access-client-id", "tok"],
        &["--r2-access-client-id", "tok", "--r2-access-client-secret", "sk"],
        &["--r2-custom-domain", DOM, "--r2-connections", "0"],
        &["--r2-bucket", ""],
        &["--r2-custom-domain", ""],
        &["--r2-connections", ""],
        &["--r2-access-client-id", ""],
    ] {
        assert!(parse(s).is_ok());
    }
    let secrets = [
        ("STATELESS_VALIDATOR_R2_ACCESS_CLIENT_ID", "leaked-client-id"),
        ("STATELESS_VALIDATOR_R2_ACCESS_CLIENT_SECRET", "leaked-client-secret"),
        ("STATELESS_VALIDATOR_R2_SECRET_ACCESS_KEY", "leaked-secret-access-key"),
    ];
    let help =
        with_env_vars(&g, &secrets, || CommandLineArgs::command().render_long_help().to_string());
    assert!(secrets.iter().all(|(k, v)| help.contains(k) && !help.contains(v)));
    assert_eq!(
        (
            parse(&[]).unwrap().canonical_chain_max_length,
            parse(&["--canonical-chain-max-length", "1"]).unwrap().canonical_chain_max_length
        ),
        (None, Some(1))
    );
    assert!(parse(&["--canonical-chain-max-length", "0"]).is_err());
    assert!(
        with_env_var(&g, "STATELESS_VALIDATOR_CANONICAL_CHAIN_MAX_LENGTH", "0", || parse(&[]))
            .is_err()
    );
    let a = parse(&["--start-block", TRUSTED, "--force-anchor"]).unwrap();
    assert_eq!((a.start_block, a.force_anchor), (Some(TRUSTED.parse().unwrap()), true));
    assert!(parse(&["--start-block", "0x01"]).is_err() && parse(&["--force-anchor"]).is_err());
    let fe = with_env_vars(
        &g,
        &[
            ("STATELESS_VALIDATOR_START_BLOCK", TRUSTED),
            ("STATELESS_VALIDATOR_FORCE_ANCHOR", "true"),
        ],
        || parse(&[]).unwrap(),
    );
    assert_eq!((fe.start_block, fe.force_anchor), (Some(TRUSTED.parse().unwrap()), true));
}
#[test]
fn block_list_flag_combinations() {
    let g = env_lock();
    let list = ["--block-list", "/tmp/pool.txt", "--genesis-file", "/tmp/genesis.json"];
    assert_eq!(parse(&list).unwrap().block_list_timeout_secs, 300);
    let tuned = parse(
        &[
            &list[..],
            &[
                "--block-list-timeout-secs",
                "9",
                "--block-list-concurrency",
                "3",
                "--block-list-output-dir",
                "/tmp/out",
            ],
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!((tuned.block_list_timeout_secs, tuned.block_list_concurrency), (9, Some(3)));
    assert!(parse(&["--block-list", "/tmp/pool.txt"]).is_err());
    for bad in [
        &["--start-block", TRUSTED][..],
        &["--force-anchor"],
        &["--end-block", "10"],
        &["--report-validation-endpoint", "http://r"],
        &["--block-list-timeout-secs", "0"],
        &["--block-list-concurrency", "0"],
    ] {
        assert!(parse(&[&list[..], bad].concat()).is_err());
    }
    assert!(
        !with_env_var(&g, "STATELESS_VALIDATOR_FORCE_ANCHOR", "false", || parse(&list).unwrap())
            .force_anchor
    );
    assert!(with_env_var(&g, "STATELESS_VALIDATOR_FORCE_ANCHOR", "true", || parse(&list)).is_err());
    for orphan in [
        &["--block-list-timeout-secs", "9"][..],
        &["--block-list-concurrency", "3"],
        &["--block-list-output-dir", "/tmp/out"],
    ] {
        assert!(parse(orphan).is_err());
    }
}
struct MockState {
    fx: &'static TestFixtures,
    mpt: HashMap<BlockHash, MptWitness>,
    reports: Arc<Mutex<Vec<(u64, u64)>>>,
    reject: Arc<AtomicUsize>,
    refuse: Arc<AtomicUsize>,
    wit_reqs: Arc<AtomicUsize>,
    aliases: HashMap<u64, u64>,
}
impl MockState {
    fn new(fx: &'static TestFixtures) -> Self {
        let mpt = fx.mpt_witness_bytes.keys().map(|h| (*h, fx.mpt_witness(h))).collect();
        Self {
            fx,
            mpt,
            reports: Arc::default(),
            reject: Arc::default(),
            refuse: Arc::default(),
            wit_reqs: Arc::default(),
            aliases: HashMap::new(),
        }
    }
    fn by_num(
        &self,
        hex: &str,
    ) -> Result<&Block<op_alloy_rpc_types::Transaction>, ErrorObject<'static>> {
        let req = parse_hex_u64(hex);
        let n = self.aliases.get(&req).copied().unwrap_or(req);
        self.fx
            .block_numbers
            .get(&n)
            .and_then(|h| self.fx.blocks.get(h))
            .ok_or_else(|| fail(format!("Block {n} not found")))
    }
    fn by_hash(
        &self,
        h: B256,
    ) -> Result<&Block<op_alloy_rpc_types::Transaction>, ErrorObject<'static>> {
        self.fx
            .blocks
            .get(&BlockHash::from(h.0))
            .ok_or_else(|| fail(format!("Block {h} not found")))
    }
}
fn shape_block(
    b: &Block<op_alloy_rpc_types::Transaction>,
    full: bool,
) -> Block<op_alloy_rpc_types::Transaction> {
    let mut out = b.clone();
    if !full {
        out.transactions = out.transactions.into_hashes();
    }
    out
}
fn reg_m<R, F>(m: &mut jsonrpsee::RpcModule<MockState>, name: &'static str, f: F)
where
    Result<R, ErrorObject<'static>>: jsonrpsee::IntoResponse + 'static,
    F: Fn(jsonrpsee::types::Params<'_>, &MockState) -> Result<R, ErrorObject<'static>>
        + Send
        + Sync
        + Copy
        + 'static,
{
    m.register_method(name, move |p, c, _| f(p, c)).unwrap();
}
async fn serve_mock(state: MockState) -> (jsonrpsee::server::ServerHandle, String) {
    let cfg = ServerConfigBuilder::default().max_response_body_size(100 * 1024 * 1024).build();
    serve_with_config(cfg, state, |m| {
        reg_m(m, "eth_getBlockByNumber", |p, c| {
            let (h, f): (String, bool) = p.parse()?;
            Ok(shape_block(c.by_num(&h)?, f))
        });
        reg_m(m, "eth_getBlockByHash", |p, c| {
            let (h, f): (B256, bool) = p.parse()?;
            Ok(shape_block(c.by_hash(h)?, f))
        });
        reg_m(m, "eth_blockNumber", |_, c| {
            Ok(format!("0x{:x}", c.fx.block_numbers.last_key_value().unwrap().0))
        });
        reg_m(m, "eth_getHeaderByNumber", |p, c| {
            let (h,): (String,) = p.parse()?;
            Ok(c.by_num(&h)?.header.clone())
        });
        reg_m(m, "eth_getHeaderByHash", |p, c| {
            let (h,): (B256,) = p.parse()?;
            Ok(c.by_hash(h)?.header.clone())
        });
        reg_m(m, "eth_getCodeByHash", |p, c| {
            let (h,): (B256,) = p.parse()?;
            Ok(c.fx.contracts.get(&h).cloned().unwrap_or_default().original_bytes())
        });
        reg_m(m, "mega_getBlockWitness", |p, c| {
            c.wit_reqs.fetch_add(1, Ordering::SeqCst);
            let (k,): (WitnessRequestKeys,) = p.parse()?;
            let bh = BlockHash::from(k.block_hash.0);
            let (sw, mw) = (
                c.fx.salt_witnesses.get(&bh).ok_or_else(|| fail("no sw"))?,
                c.mpt.get(&bh).ok_or_else(|| fail("no mw"))?,
            );
            encode_witness_response(sw, mw).map_err(|e| fail(e.to_string()))
        });
        reg_m(m, "mega_setValidatedChain", |p, c| {
            let (a, v): (BlockRef, BlockRef) = p.parse()?;
            let take = |x: &AtomicUsize| {
                x.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok()
            };
            if take(&c.reject) {
                return Err(fail("scripted"));
            }
            if a.block_number >= v.block_number {
                return Err(ErrorObject::owned(
                    INVALID_PARAMS_CODE,
                    "anchor >= validated",
                    None::<()>,
                ));
            }
            let canon =
                |b: &BlockRef| c.fx.block_numbers.get(&b.block_number.to()) == Some(&b.block_hash);
            if take(&c.refuse) || !canon(&a) || !canon(&v) {
                return Ok(SetValidatedChainResponse {
                    accepted: false,
                    anchor: None,
                    validated: None,
                });
            }
            c.reports.lock().unwrap().push((a.block_number.to(), v.block_number.to()));
            Ok(SetValidatedChainResponse { accepted: true, anchor: Some(a), validated: Some(v) })
        });
    })
    .await
}
fn setup_parts(
    fx: &TestFixtures,
    dir: &std::path::Path,
    url: &str,
    report: Option<&str>,
) -> (
    Arc<ValidatorDB>,
    Arc<ContractCache>,
    Arc<stateless_core::chain_spec::ChainSpec>,
    Arc<RpcClient>,
) {
    let db = Arc::new(ValidatorDB::new(dir.join(VALIDATOR_DB_FILENAME)).unwrap());
    let (_, h) = fx.min_block();
    db.reset_to_anchor(&BlockMeta::try_from_header(&fx.blocks[&h].header).unwrap()).unwrap();
    let cache = Arc::new(ContractCache::new(Arc::clone(&db) as Arc<dyn ContractStore>));
    let genesis = fx.data_dir.join("genesis.json");
    let spec = Arc::new(load_or_create_chain_spec(&db, Some(genesis.to_str().unwrap())).unwrap());
    let client = Arc::new(
        RpcClient::new_with_config(&[url], &[url], RpcClientConfig::validator(), report).unwrap(),
    );
    (db, cache, spec, client)
}
#[tokio::test]
async fn r2_hit_and_miss_fallback_to_rpc() {
    let fx = TestFixtures::synthetic_shared();
    let number = fx.paired_blocks()[0].0;
    let (sw, mw): (_, MptWitness) = fx.first_paired_witness();
    let payload = encode_witness_payload(&sw, &mw).unwrap().1;
    for (resp, exp_r2, exp_rpc) in
        [((200, payload), 1, 0), ((404, b"<Code>NoSuchKey</Code>".to_vec()), 1, 1)]
    {
        let ((r2_ep, r2_hits), state) = (mock_r2(vec![resp]).await, MockState::new(fx));
        let (rpc_reqs, (handle, url)) = (Arc::clone(&state.wit_reqs), serve_mock(state).await);
        let to = stateless_r2::fetch::FetchTimeouts {
            per_attempt: Duration::from_secs(5),
            connect: stateless_r2::fetch::DEFAULT_CONNECT_TIMEOUT,
        };
        let tr = R2WitnessTransport::new(
            &r2_ep,
            "witness-test".into(),
            "ak".into(),
            "sk".into(),
            to,
            BackoffPolicy::new(Duration::from_millis(1), Duration::from_millis(5)),
            None,
        )
        .unwrap();
        let fetcher = ValidatorFetcher::new(
            Arc::new(RpcClient::new(&[&url], &[&url]).unwrap()),
            Some(Arc::new(R2WitnessClient::new(tr, Duration::from_secs(5)))),
        );
        let task = fetcher.fetch(number).await.unwrap();
        assert_eq!(
            (
                task.block.header.number,
                r2_hits.load(Ordering::SeqCst),
                rpc_reqs.load(Ordering::SeqCst)
            ),
            (number, exp_r2, exp_rpc)
        );
        handle.stop().unwrap();
    }
}
#[tokio::test]
async fn pipeline_and_end_block_reporting_end_to_end() {
    let _log = init_test_logging("stateless_validator");
    let fx = TestFixtures::synthetic_shared();
    let max_n = fx.max_block().0;
    let dir = tempfile::tempdir().unwrap();
    let (handle, url) = serve_mock(MockState::new(fx)).await;
    let (db, cache, spec, client) = setup_parts(fx, dir.path(), &url, None);
    let mut cfg = PipelineConfig::default();
    (cfg.concurrent_workers, cfg.sync_target) = (1, Some(max_n));
    run_pipeline(
        Arc::new(ValidatorFetcher::new(client.clone(), None)),
        Arc::clone(&db),
        Arc::new(ValidatorProcessor {
            chain_spec: spec,
            contract_cache: cache,
            rpc_client: client,
        }),
        Arc::new(ValidatorHooks),
        Arc::new(cfg.clone()),
        CancellationToken::new(),
        BisectResolver,
    )
    .await
    .unwrap();
    assert_eq!(db.get_canonical_tip().unwrap().unwrap().block_number, max_n);
    handle.stop().unwrap();
    for (reject, refuse, ok) in
        [(0, 0, true), (1, 0, true), (0, 1, true), (usize::MAX, 0, false), (0, usize::MAX, false)]
    {
        let dir = tempfile::tempdir().unwrap();
        let state = MockState::new(fx);
        state.reject.store(reject, Ordering::SeqCst);
        state.refuse.store(refuse, Ordering::SeqCst);
        let reports = Arc::clone(&state.reports);
        let (handle, url) = serve_mock(state).await;
        let (db, cache, spec, client) = setup_parts(fx, dir.path(), &url, Some(&url));
        let res = run_with_signals(client, None, db, cache, spec, cfg.clone()).await;
        handle.stop().unwrap();
        let reps = reports.lock().unwrap().clone();
        if ok {
            res.unwrap();
            assert_eq!(reps.last().copied(), Some((fx.min_block().0, max_n)));
        } else {
            assert!(
                res.unwrap_err().to_string().contains("final validation report failed") &&
                    reps.is_empty()
            );
        }
    }
}
fn mk_fp(
    fx: &TestFixtures,
    dir: &std::path::Path,
    url: &str,
) -> (Arc<ValidatorFetcher>, Arc<ValidatorProcessor>) {
    let (_, cache, spec, client) = setup_parts(fx, dir, url, None);
    (
        Arc::new(ValidatorFetcher::new(client.clone(), None)),
        Arc::new(ValidatorProcessor {
            chain_spec: spec,
            contract_cache: cache,
            rpc_client: client,
        }),
    )
}
async fn replay_mock(
    blocks: Vec<u64>,
    timeout: Duration,
    conc: usize,
    aliases: HashMap<u64, u64>,
) -> (Vec<BlockOutcome>, replay::ReplaySummary) {
    let (dir, fx) = (tempfile::tempdir().unwrap(), TestFixtures::synthetic_shared());
    let mut state = MockState::new(fx);
    state.aliases = aliases;
    let (handle, url) = serve_mock(state).await;
    let (f, p) = mk_fp(fx, dir.path(), &url);
    let mut out = Vec::new();
    let cfg = ReplayConfig { concurrency: conc, validate_concurrency: 1, block_timeout: timeout };
    let sum = replay::replay_block_list(f, p, blocks, &cfg, |o| {
        out.push(o.clone());
        Ok(())
    })
    .await
    .unwrap();
    handle.stop().unwrap();
    (out, sum)
}
#[tokio::test]
async fn block_list_subset_timeout_wrong_height_and_unreachable_head() {
    let fx = TestFixtures::synthetic_shared();
    let paired: Vec<u64> = fx.paired_blocks().into_iter().map(|(n, _)| n).collect();
    let subset: Vec<u64> = paired.iter().copied().step_by(2).collect();
    let (out, sum) = replay_mock(subset.clone(), Duration::from_secs(60), 4, HashMap::new()).await;
    let mut seen: Vec<u64> = out.iter().map(|o| o.number).collect();
    seen.sort_unstable();
    assert_eq!((seen, sum.validated(), sum.failed.len()), (subset, out.len(), 0));
    assert!(
        out.iter()
            .all(|o| o.status == Status::Validated && o.hash == Some(fx.block_numbers[&o.number]))
    );
    let (first, last, missing) = (paired[0], *paired.last().unwrap(), fx.max_block().0 + 1_000);
    let (out, sum) =
        replay_mock(vec![missing, first, last], Duration::from_secs(2), 1, HashMap::new()).await;
    let st = |n: u64| out.iter().find(|o| o.number == n).unwrap().status;
    assert_eq!(
        (st(first), st(last), st(missing)),
        (Status::Validated, Status::Validated, Status::FetchTimeout)
    );
    assert!(out.iter().all(|o| o.retryable == (o.number == missing)));
    assert_eq!(parse_block_list(&sum.failed_list()).unwrap(), vec![missing]);
    let (out, sum) =
        replay_mock(vec![first], Duration::from_secs(2), 1, HashMap::from([(first, last)])).await;
    assert_eq!((out[0].status, out[0].hash, sum.failed.len()), (Status::FetchTimeout, None, 1));
    let dir = tempfile::tempdir().unwrap();
    let (f, p) = mk_fp(fx, dir.path(), "http://127.0.0.1:1");
    let (list, results, failed) = (
        dir.path().join("list.txt"),
        dir.path().join(replay::RESULTS_FILE),
        dir.path().join(replay::RETRY_FILE),
    );
    std::fs::write(&list, "1\n2\n").unwrap();
    std::fs::write(&results, "{\"block\":5}\n").unwrap();
    std::fs::write(&failed, "5\n9\n").unwrap();
    let cfg = ReplayConfig {
        concurrency: 2,
        validate_concurrency: 1,
        block_timeout: Duration::from_secs(1),
    };
    let err =
        tokio::time::timeout(Duration::from_secs(30), replay::run(&list, dir.path(), f, p, &cfg))
            .await
            .unwrap()
            .unwrap_err();
    assert!(
        format!("{err:#}").contains("chain head") &&
            std::fs::read_to_string(&results).unwrap().is_empty() &&
            parse_block_list(&std::fs::read_to_string(&failed).unwrap()).unwrap().is_empty()
    );
}
