//! SIMD-scanned zero-copy JSON-RPC extractor, single-pass parallel flat `Block<Transaction>`
//! parser, and zero-alloc fused parallel `verify_block_integrity` (`libsecp256k1` + `asm-keccak`).
use std::{
    borrow::Cow,
    sync::atomic::{AtomicUsize, Ordering},
};

use alloy_consensus::{
    Sealed, Signed, TxEip1559, TxEip2930, TxLegacy,
    transaction::{Recovered, SignerRecoverable},
};
use alloy_eips::{
    eip2718::Encodable2718,
    eip2930::{AccessList, AccessListItem},
};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, hex, keccak256};
use alloy_rpc_types_eth::{Block, BlockTransactions};
use alloy_trie::root::ordered_trie_root_with_encoder;
use eyre::{Context, Result, bail, ensure, eyre};
use memchr::{memchr2, memchr3};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
use op_alloy_network::TransactionResponse;
use op_alloy_rpc_types::Transaction;
use rayon::prelude::*;
const HEX_LUT: [u8; 256] = {
    let (mut t, mut i) = ([0xFFu8; 256], 0u8);
    while i < 16 {
        t[(if i < 10 { b'0' + i } else { b'a' + i - 10 }) as usize] = i;
        if i >= 10 {
            t[(b'A' + i - 10) as usize] = i;
        }
        i += 1;
    }
    t
};
#[inline]
fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}
#[inline]
fn scan_string(b: &[u8], i: usize) -> Option<(&[u8], usize, bool)> {
    if *b.get(i)? != b'"' {
        return None;
    }
    let (mut p, mut esc) = (i + 1, false);
    while let Some(off) = memchr2(b'"', b'\\', &b[p..]) {
        p += off;
        if b[p] == b'"' {
            return Some((&b[i + 1..p], p + 1, esc));
        }
        (esc, p) = (true, p + 2);
        if p > b.len() {
            return None;
        }
    }
    None
}
#[inline]
fn str_val(v: &[u8]) -> Option<&[u8]> {
    let (inner, end, esc) = scan_string(v, 0)?;
    (!esc && end == v.len()).then_some(inner)
}
fn scan_value(b: &[u8], i: usize) -> Option<(&[u8], usize)> {
    match *b.get(i)? {
        b'"' => scan_string(b, i).map(|(_, n, _)| (&b[i..n], n)),
        open @ (b'{' | b'[') => {
            let (close, mut p, mut d) = (if open == b'{' { b'}' } else { b']' }, i + 1, 1usize);
            while d > 0 {
                p += memchr3(b'"', open, close, &b[p..])?;
                match b[p] {
                    b'"' => p = scan_string(b, p)?.1,
                    c if c == open => (d, p) = (d + 1, p + 1),
                    _ => (d, p) = (d - 1, p + 1),
                }
            }
            Some((&b[i..p], p))
        }
        _ => {
            let mut p = i + 1;
            while p < b.len() && !matches!(b[p], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                p += 1;
            }
            Some((&b[i..p], p))
        }
    }
}
#[inline(always)]
fn walk_obj_opt<'a>(
    raw: &'a [u8],
    mut visit: impl FnMut(&'a [u8], &'a [u8]) -> Option<bool>,
) -> Option<()> {
    let mut p = skip_ws(raw, 0);
    if raw.get(p) != Some(&b'{') {
        return None;
    }
    p += 1;
    loop {
        p = skip_ws(raw, p);
        if raw.get(p) == Some(&b'}') {
            return Some(());
        }
        let (k, next, esc) = scan_string(raw, p)?;
        if esc {
            return None;
        }
        p = skip_ws(raw, next);
        if raw.get(p) != Some(&b':') {
            return None;
        }
        let (v, next) = scan_value(raw, skip_ws(raw, p + 1))?;
        if !visit(k, v)? {
            return Some(());
        }
        p = skip_ws(raw, next);
        match raw.get(p) {
            Some(&b',') => p += 1,
            Some(&b'}') => return Some(()),
            _ => return None,
        }
    }
}
#[inline(always)]
fn walk_array_opt<'a>(raw: &'a [u8], mut visit: impl FnMut(&'a [u8]) -> Option<()>) -> Option<()> {
    let mut p = skip_ws(raw, 0);
    if *raw.get(p)? != b'[' {
        return None;
    }
    p = skip_ws(raw, p + 1);
    if *raw.get(p)? == b']' {
        return (skip_ws(raw, p + 1) == raw.len()).then_some(());
    }
    loop {
        let (item, next) = scan_value(raw, skip_ws(raw, p))?;
        visit(item)?;
        p = skip_ws(raw, next);
        match raw.get(p) {
            Some(&b',') => p += 1,
            Some(&b']') => return (skip_ws(raw, p + 1) == raw.len()).then_some(()),
            _ => return None,
        }
    }
}
pub(crate) fn extract_rpc_result(raw: &[u8]) -> Result<Option<&[u8]>> {
    let (mut result, mut error) = (None, None);
    walk_obj_opt(raw, |k, v| {
        if k == b"result" {
            result = Some(v);
        } else if k == b"error" && v != b"null" {
            error = Some(v);
        }
        Some(true)
    })
    .ok_or_else(|| eyre!("malformed JSON-RPC response"))?;
    if let Some(err) = error {
        bail!("JSON-RPC error: {}", String::from_utf8_lossy(err));
    }
    match result {
        None => bail!("JSON-RPC response missing 'result' field"),
        Some(b"null") => Ok(None),
        Some(v) => Ok(Some(v)),
    }
}
pub(crate) fn extract_rpc_result_str(raw: &[u8]) -> Result<Cow<'_, str>> {
    let v = extract_rpc_result(raw)?.ok_or_else(|| eyre!("JSON-RPC result was null"))?;
    let (inner, end, esc) =
        scan_string(v, 0).ok_or_else(|| eyre!("JSON-RPC result is not a string"))?;
    ensure!(end == v.len(), "trailing bytes in string result");
    if !esc {
        Ok(Cow::Borrowed(std::str::from_utf8(inner).context("non-UTF8 JSON string")?))
    } else {
        Ok(Cow::Owned(serde_json::from_slice::<String>(v)?))
    }
}
pub(crate) fn extract_header_number_and_hash(raw: &[u8]) -> Result<Option<(u64, B256)>> {
    let Some(obj) = extract_rpc_result(raw)? else { return Ok(None) };
    let (mut num, mut hash) = (None, None);
    walk_obj_opt(obj, |k, v| {
        if k == b"number" {
            num = Some(hex_u64(v)?);
        } else if k == b"hash" {
            hash = Some(B256::new(hex_fix(v)?));
        }
        Some(num.is_none() || hash.is_none())
    })
    .ok_or_else(|| eyre!("invalid header JSON"))?;
    num.zip(hash).ok_or_else(|| eyre!("header JSON missing 'number' or 'hash'")).map(Some)
}
#[inline]
fn strip_0x(s: &[u8]) -> Option<&[u8]> {
    (s.len() >= 2 && s[0] == b'0' && matches!(s[1], b'x' | b'X')).then_some(&s[2..])
}
#[inline]
fn hex_u128_raw(h: &[u8]) -> Option<u128> {
    let mut acc = 0u128;
    for &c in h {
        let n = HEX_LUT[c as usize];
        if n == 0xFF {
            return None;
        }
        acc = (acc << 4) | (n as u128);
    }
    Some(acc)
}
#[inline]
fn hex_u64(v: &[u8]) -> Option<u64> {
    let h = strip_0x(str_val(v)?)?;
    (!h.is_empty() && h.len() <= 16).then(|| hex_u128_raw(h).map(|x| x as u64)).flatten()
}
#[inline]
fn hex_u128_sat(v: &[u8]) -> Option<u128> {
    let h = strip_0x(str_val(v)?)?;
    if h.is_empty() {
        None
    } else if h.len() <= 32 {
        hex_u128_raw(h)
    } else {
        hex_u256(v).map(|x| x.saturating_to::<u128>())
    }
}
#[inline]
fn hex_u256(v: &[u8]) -> Option<U256> {
    let h = strip_0x(str_val(v)?)?;
    if h.is_empty() || h.len() > 64 {
        return None;
    }
    let (mut buf, off) = ([0u8; 32], 32 - h.len().div_ceil(2));
    if h.len() & 1 == 1 {
        let lo = HEX_LUT[h[0] as usize];
        if lo == 0xFF {
            return None;
        }
        buf[off] = lo;
        hex::decode_to_slice(&h[1..], &mut buf[off + 1..]).ok()?;
    } else {
        hex::decode_to_slice(h, &mut buf[off..]).ok()?;
    }
    Some(U256::from_be_bytes(buf))
}
#[inline]
fn hex_fix<const N: usize>(v: &[u8]) -> Option<[u8; N]> {
    let h = strip_0x(str_val(v)?)?;
    if h.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(h, &mut out).ok()?;
    Some(out)
}
#[inline]
fn hex_bytes(v: &[u8]) -> Option<Bytes> {
    let h = strip_0x(str_val(v)?)?;
    if !h.len().is_multiple_of(2) {
        return None;
    }
    if h.is_empty() {
        return Some(Bytes::new());
    }
    let mut out = vec![0u8; h.len() / 2];
    hex::decode_to_slice(h, &mut out).ok()?;
    Some(Bytes::from(out))
}
fn parse_access_list(raw: &[u8]) -> Option<AccessList> {
    let mut items = Vec::new();
    walk_array_opt(raw, |obj| {
        let (mut addr, mut keys) = (None, Vec::new());
        walk_obj_opt(obj, |k, v| {
            match k {
                b"address" => addr = Some(Address::new(hex_fix(v)?)),
                b"storageKeys" => walk_array_opt(v, |iv| {
                    keys.push(B256::new(hex_fix(iv)?));
                    Some(())
                })?,
                _ => {}
            }
            Some(true)
        })?;
        items.push(AccessListItem { address: addr?, storage_keys: keys });
        Some(())
    })?;
    Some(AccessList(items))
}
fn parse_tx_fast(raw: &[u8]) -> Option<Transaction> {
    let (mut ty, mut hash, mut from, mut to, mut nonce) = (None, None, None, None, None);
    let (mut value, mut gas, mut gp, mut max_fee, mut max_prio) = (None, None, None, None, None);
    let (mut cid, mut input, mut al, mut has_data) = (None, None, AccessList::default(), false);
    let (mut r, mut s, mut v, mut yp) = (None, None, None, None);
    let (mut bh, mut bn, mut txi, mut bts) = (None, None, None, None);
    let (mut sh, mut mint, mut sys, mut drv) = (None, None, false, None);
    walk_obj_opt(raw, |k, val| {
        if val != b"null" {
            match k {
                b"type" => ty = Some(hex_u64(val)?),
                b"hash" => hash = Some(B256::new(hex_fix(val)?)),
                b"from" => from = Some(Address::new(hex_fix(val)?)),
                b"to" => to = Some(Address::new(hex_fix(val)?)),
                b"nonce" => nonce = Some(hex_u64(val)?),
                b"value" => value = Some(hex_u256(val)?),
                b"gas" => gas = Some(hex_u64(val)?),
                b"gasPrice" => gp = Some(hex_u128_sat(val)?),
                b"maxFeePerGas" => max_fee = Some(hex_u128_sat(val)?),
                b"maxPriorityFeePerGas" => max_prio = Some(hex_u128_sat(val)?),
                b"chainId" => cid = Some(hex_u64(val)?),
                b"input" if !has_data => input = Some(hex_bytes(val)?),
                b"data" if input.is_none() => (has_data, input) = (true, Some(hex_bytes(val)?)),
                b"input" | b"data" => return None,
                b"r" => r = Some(hex_u256(val)?),
                b"s" => s = Some(hex_u256(val)?),
                b"v" => v = Some(hex_u128_sat(val)?),
                b"yParity" => yp = Some(hex_u64(val)?),
                b"blockHash" => bh = Some(B256::new(hex_fix(val)?)),
                b"blockNumber" => bn = Some(hex_u64(val)?),
                b"transactionIndex" => txi = Some(hex_u64(val)?),
                b"blockTimestamp" => bts = Some(hex_u64(val)?),
                b"sourceHash" => sh = Some(B256::new(hex_fix(val)?)),
                b"mint" => mint = Some(hex_u128_sat(val)?),
                b"isSystemTx" => {
                    sys = match val {
                        b"true" => true,
                        b"false" => false,
                        _ => return None,
                    }
                }
                b"depositReceiptVersion" => drv = Some(hex_u64(val)?),
                b"accessList" => al = parse_access_list(val)?,
                b"authorizationList" | b"blobVersionedHashes" | b"maxFeePerBlobGas" => return None,
                _ => {}
            }
        }
        Some(true)
    })?;
    let (hash, from, gas_limit, to) = (hash?, from?, gas?, to.map_or(TxKind::Create, TxKind::Call));
    let (input, value) = (input.unwrap_or_default(), value.unwrap_or(U256::ZERO));
    let typed_sig = || -> Option<Signature> {
        let p = match yp.or_else(|| v.and_then(|x| u64::try_from(x).ok()))? {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Signature::new(r?, s?, p))
    };
    let (env, deposit_nonce, effective_gas_price) = match ty.unwrap_or(0) {
        2 => (
            OpTxEnvelope::Eip1559(Signed::new_unchecked(
                TxEip1559 {
                    chain_id: cid?,
                    nonce: nonce?,
                    gas_limit,
                    max_fee_per_gas: max_fee?,
                    max_priority_fee_per_gas: max_prio?,
                    to,
                    value,
                    access_list: al,
                    input,
                },
                typed_sig()?,
                hash,
            )),
            None,
            gp,
        ),
        0 => {
            let (rv, sv, vv, gas_price) = (r?, s?, v?, gp?);
            let (sig, rcid) = if rv.is_zero() && sv.is_zero() && vv == 0 {
                (Signature::new(U256::ZERO, U256::ZERO, false), cid)
            } else {
                let (p, c) = match vv {
                    27 => (false, None),
                    28 => (true, None),
                    x if x >= 35 => (((x - 35) & 1) == 1, Some(u64::try_from((x - 35) / 2).ok()?)),
                    _ => return None,
                };
                if cid.zip(c).is_some_and(|(a, b)| a != b) {
                    return None;
                }
                (Signature::new(rv, sv, p), c)
            };
            (
                OpTxEnvelope::Legacy(Signed::new_unchecked(
                    TxLegacy {
                        chain_id: rcid,
                        nonce: nonce?,
                        gas_price,
                        gas_limit,
                        to,
                        value,
                        input,
                    },
                    sig,
                    hash,
                )),
                None,
                Some(gas_price),
            )
        }
        1 => {
            let gas_price = gp?;
            (
                OpTxEnvelope::Eip2930(Signed::new_unchecked(
                    TxEip2930 {
                        chain_id: cid?,
                        nonce: nonce?,
                        gas_price,
                        gas_limit,
                        to,
                        value,
                        access_list: al,
                        input,
                    },
                    typed_sig()?,
                    hash,
                )),
                None,
                Some(gas_price),
            )
        }
        0x7e => (
            OpTxEnvelope::Deposit(Sealed::new_unchecked(
                TxDeposit {
                    source_hash: sh?,
                    from,
                    to,
                    mint: mint.unwrap_or(0),
                    value,
                    gas_limit,
                    is_system_transaction: sys,
                    input,
                },
                hash,
            )),
            nonce,
            gp,
        ),
        _ => return None,
    };
    Some(Transaction {
        inner: alloy_rpc_types_eth::Transaction {
            inner: Recovered::new_unchecked(env, from),
            block_hash: bh,
            block_number: bn,
            transaction_index: txi,
            effective_gas_price,
            block_timestamp: bts,
        },
        deposit_nonce,
        deposit_receipt_version: drv,
    })
}
#[inline]
fn parse_tx(slice: &[u8]) -> Result<Transaction> {
    parse_tx_fast(slice)
        .map(Ok)
        .unwrap_or_else(|| serde_json::from_slice(slice).context("failed to deserialize RPC tx"))
}
fn scan_array_items_at(raw: &[u8], start: usize) -> Result<Vec<(usize, usize)>> {
    let mut p = skip_ws(raw, start);
    ensure!(raw.get(p) == Some(&b'['), "expected '[' for transactions array");
    p = skip_ws(raw, p + 1);
    if raw.get(p) == Some(&b']') {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((raw.len() - p) / 512 + 4);
    loop {
        p = skip_ws(raw, p);
        let (_, next) = scan_value(raw, p).ok_or_else(|| eyre!("invalid transaction item"))?;
        out.push((p, next));
        p = skip_ws(raw, next);
        match raw.get(p) {
            Some(&b',') => p += 1,
            Some(&b']') => return Ok(out),
            _ => bail!("malformed transactions array"),
        }
    }
}
type Span = (usize, usize);
type EncChunk = (Vec<u8>, Vec<usize>);
fn split_block_header_and_txs(
    raw: &[u8],
    collect_txs: bool,
) -> Result<(Vec<u8>, Option<Vec<Span>>)> {
    let (mut hdr, mut first, mut ranges, mut err) = (Vec::with_capacity(2048), true, None, None);
    hdr.push(b'{');
    let base = raw.as_ptr() as usize;
    let ok = walk_obj_opt(raw, |k, v| {
        if k == b"transactions" {
            if collect_txs {
                match scan_array_items_at(raw, v.as_ptr() as usize - base) {
                    Ok(r) => ranges = Some(r),
                    Err(e) => {
                        err = Some(e);
                        return None;
                    }
                }
            }
        } else {
            if !first {
                hdr.push(b',');
            }
            first = false;
            hdr.push(b'"');
            hdr.extend_from_slice(k);
            hdr.extend_from_slice(b"\":");
            hdr.extend_from_slice(v);
        }
        Some(true)
    });
    if let Some(e) = err {
        return Err(e);
    }
    ensure!(ok.is_some(), "malformed block JSON");
    hdr.push(b'}');
    Ok((hdr, ranges))
}
pub fn parse_block_header_only(raw: &[u8]) -> Result<alloy_rpc_types_eth::Header> {
    let (hdr, _) = split_block_header_and_txs(raw, false)?;
    let b: Block<Transaction> =
        serde_json::from_slice(&hdr).context("failed to deserialize block header")?;
    Ok(b.header)
}
pub fn parse_block_json(raw: &[u8], verify: bool) -> Result<Block<Transaction>> {
    parse_block_json_inner(raw, verify, true)
}
pub fn parse_block_json_serial(raw: &[u8]) -> Result<Block<Transaction>> {
    parse_block_json_inner(raw, false, false)
}
fn check_tx_root(chunks: &[(Vec<u8>, Vec<usize>)], total: usize, expected: B256) -> Result<()> {
    let mut refs: Vec<&[u8]> = Vec::with_capacity(total);
    for (buf, ends) in chunks {
        let mut prev = 0;
        for &end in ends {
            refs.push(&buf[prev..end]);
            prev = end;
        }
    }
    let got = ordered_trie_root_with_encoder(&refs, |b, out| out.extend_from_slice(b));
    ensure!(got == expected, "Transactions root mismatch: expected {expected:?}, computed {got:?}");
    Ok(())
}
fn parse_block_json_inner(raw: &[u8], verify: bool, parallel: bool) -> Result<Block<Transaction>> {
    let (hdr, tx_ranges) = split_block_header_and_txs(raw, true)?;
    let mut block: Block<Transaction> =
        serde_json::from_slice(&hdr).context("failed to deserialize block header")?;
    if verify {
        let got = block.header.hash_slow();
        ensure!(
            got == block.header.hash,
            "Block hash mismatch: expected {:?}, computed {got:?}",
            block.header.hash
        );
    }
    let Some(ranges) = tx_ranges else { return Ok(block) };
    if ranges.is_empty() {
        block.transactions = BlockTransactions::Full(Vec::new());
        if verify {
            check_tx_root(&[], 0, block.header.transactions_root)?;
        }
        return Ok(block);
    }
    if raw[ranges[0].0] == b'"' {
        let hs = ranges
            .iter()
            .map(|&(s, e)| {
                Ok(B256::new(hex_fix::<32>(&raw[s..e]).ok_or_else(|| eyre!("bad tx hash"))?))
            })
            .collect::<Result<Vec<_>>>()?;
        block.transactions = BlockTransactions::Hashes(hs);
        return Ok(block);
    }
    let run = |c: &[Span]| -> Result<(Vec<Transaction>, EncChunk)> {
        let mut txs = Vec::with_capacity(c.len());
        let (mut enc, mut sig, mut ends) = if verify {
            (
                Vec::with_capacity(c.len() * 256),
                Vec::with_capacity(256),
                Vec::with_capacity(c.len()),
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        for &(s, e) in c {
            let tx = parse_tx(&raw[s..e])?;
            if verify {
                verify_single_tx(&tx, &mut enc, &mut sig)?;
                ends.push(enc.len());
            }
            txs.push(tx);
        }
        Ok((txs, (enc, ends)))
    };
    static ACTIVE_PARSES: AtomicUsize = AtomicUsize::new(0);
    struct ParseGuard;
    impl Drop for ParseGuard {
        fn drop(&mut self) {
            ACTIVE_PARSES.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let active = ACTIVE_PARSES.fetch_add(1, Ordering::Relaxed) + 1;
    let _g = ParseGuard;
    let use_par =
        (verify || parallel) && (ranges.len() >= 1024 || (ranges.len() >= 128 && active <= 4));
    let res: Vec<_> = if use_par {
        ranges.par_chunks(256).map(run).collect::<Result<_>>()?
    } else {
        vec![run(&ranges)?]
    };
    let (tx_chunks, enc_chunks): (Vec<_>, Vec<_>) = res.into_iter().unzip();
    if verify {
        check_tx_root(&enc_chunks, ranges.len(), block.header.transactions_root)?;
    }
    let mut all = Vec::with_capacity(ranges.len());
    for mut c in tx_chunks {
        all.append(&mut c);
    }
    block.transactions = BlockTransactions::Full(all);
    Ok(block)
}
#[inline]
fn verify_single_tx(tx: &Transaction, enc: &mut Vec<u8>, sig: &mut Vec<u8>) -> Result<()> {
    let (start, env) = (enc.len(), tx.inner.inner.inner());
    env.encode_2718(enc);
    let got = keccak256(&enc[start..]);
    ensure!(
        got == *env.hash(),
        "Transaction hash mismatch: expected {:?}, computed {got:?}",
        env.hash()
    );
    let rec = env.recover_with_buf(sig).map_err(|e| eyre!("Failed to recover signer: {e}"))?;
    ensure!(rec == tx.from(), "Transaction signer mismatch: expected {:?}, got {rec:?}", tx.from());
    Ok(())
}

#[cfg(test)]
pub(crate) fn verify_block_integrity(block: &Block<Transaction>) -> Result<()> {
    let got = block.header.hash_slow();
    ensure!(
        got == block.header.hash,
        "Block hash mismatch: expected {:?}, computed {got:?}",
        block.header.hash
    );
    if let BlockTransactions::Full(ref txs) = block.transactions {
        let (mut enc, mut sig, mut ends) = (
            Vec::with_capacity(txs.len() * 160),
            Vec::with_capacity(256),
            Vec::with_capacity(txs.len()),
        );
        for tx in txs {
            verify_single_tx(tx, &mut enc, &mut sig)?;
            ends.push(enc.len());
        }
        check_tx_root(&[(enc, ends)], txs.len(), block.header.transactions_root)?;
    }
    Ok(())
}
