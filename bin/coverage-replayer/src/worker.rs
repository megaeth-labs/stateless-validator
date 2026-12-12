//! Resident coverage worker subprocess (`internal-worker`): replays one block per JSONL request
//! with per-block counter isolation, evaluating covered items in-process from live LLVM counters.
use std::{
    fs::File,
    io::{BufRead, Write as _},
    path::{Path, PathBuf},
    time::Instant,
};

use alloy_primitives::{B256, map::HashMap};
use alloy_rpc_types_eth::Block;
use clap::Args;
use eyre::{Context, Result};
use mega_evm::{MegaPrecompiles, MegaSpecId};
use op_alloy_rpc_types::Transaction as OpTransaction;
use revm::{context_interface::cfg::GasParams, primitives::hardfork::SpecId, state::Bytecode};
use serde::{Deserialize, Serialize};
use stateless_core::{
    LightWitness, LightWitnessExecutor, ValidationError, WitnessDatabase, WitnessExternalEnv,
    chain_spec::ChainSpec, executor::BlockExecutionOutput, replay_block,
};
use tracing::info;

use crate::{
    covmap::CovMap,
    llvm::{Llvm, LlvmArgs},
    spool::{DataDir, SpoolEntry},
};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub block: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_pattern: Option<u64>,
    #[serde(default)]
    pub compact_repeat: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub block: u64,
    pub block_hash: B256,
    pub error: Option<String>,
    pub divergence: Option<String>,
    pub counters: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters_ref: Option<u64>,
    pub replay_ms: u64,
    pub elapsed_ms: u64,
    pub tx_count: u64,
    pub gas_used: u64,
    #[serde(default)]
    pub profile_on_disk: bool,
}
#[derive(Args, Debug, Clone)]
pub struct WorkerArgs {
    #[clap(long)]
    pub genesis_file: String,
    #[clap(long)]
    pub data_dir: PathBuf,
    #[clap(flatten)]
    pub llvm: LlvmArgs,
}
pub fn load_chain_spec(genesis_file: &str) -> Result<ChainSpec> {
    let raw = std::fs::read_to_string(genesis_file)
        .wrap_err_with(|| format!("read genesis {genesis_file}"))?;
    let g: alloy_genesis::Genesis =
        serde_json::from_str(&raw).wrap_err_with(|| format!("parse genesis {genesis_file}"))?;
    Ok(ChainSpec::from_genesis(g))
}
pub fn run(args: WorkerArgs) -> Result<()> {
    let (mut protocol, spec, dirs, llvm, exe) = (
        protocol_channel()?,
        load_chain_spec(&args.genesis_file)?,
        DataDir::new(&args.data_dir),
        args.llvm.resolve()?,
        crate::profile_rt::own_executable()?,
    );
    warm_up();
    let mut covmap = match CovMap::load(&exe, &llvm.source_dirs) {
        Ok(cm) => cm,
        Err(e) => {
            info!(error = %e, "in-process covmap unavailable; falling back to llvm-cov export");
            None
        }
    };
    let mut contracts: HashMap<B256, Bytecode> = HashMap::default();
    let mut seen: rustc_hash::FxHashMap<u64, Vec<u64>> = Default::default();
    let mut last_block: Option<u64> = None;
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let req: WorkerRequest = serde_json::from_str(&line)
            .map_err(|e| eyre::eyre!("bad worker request {line:?}: {e}"))?;
        let resp = if req.archive_pattern.is_some() {
            dump_live_profraw(&dirs, req.block, last_block)
                .unwrap_or_else(|e| err_resp(req.block, format!("{e:#}")))
        } else {
            last_block = None;
            let mut r =
                process_block(&dirs, &llvm, &exe, &spec, covmap.as_mut(), &mut contracts, &req)
                    .unwrap_or_else(|e| err_resp(req.block, format!("{e:#}")));
            if r.error.is_none() && r.divergence.is_none() {
                if !r.profile_on_disk {
                    last_block = Some(req.block);
                }
                if req.compact_repeat {
                    let base = crate::store::pattern_base_key(&r.counters);
                    if seen.get(&base).is_some_and(|p| *p == r.counters) {
                        r.counters.clear();
                        r.counters_ref = Some(base);
                    } else {
                        seen.entry(base).or_insert_with(|| r.counters.clone());
                    }
                }
            }
            r
        };
        let mut frame = serde_json::to_vec(&resp)?;
        frame.push(b'\n');
        protocol.write_all(&frame)?;
    }
    Ok(())
}
fn protocol_channel() -> Result<File> {
    use std::os::fd::AsFd;
    let p = std::io::stdout().as_fd().try_clone_to_owned().wrap_err("duplicate stdout")?;
    let rc = unsafe { libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) };
    eyre::ensure!(rc != -1, "redirect stdout to stderr: {}", std::io::Error::last_os_error());
    Ok(File::from(p))
}
fn warm_up() {
    for &s in MegaSpecId::ALL {
        let _ = MegaPrecompiles::new_with_spec(s);
    }
    for s in (0..=u8::MAX).filter_map(SpecId::try_from_u8) {
        let _ = GasParams::new_spec(s);
    }
}
fn replay_isolated(
    spec: &ChainSpec,
    block: &Block<OpTransaction>,
    light: LightWitness,
    contracts: &HashMap<B256, Bytecode>,
    profraw: Option<&Path>,
) -> Result<(std::result::Result<BlockExecutionOutput, ValidationError>, u64)> {
    let header = &block.header.inner;
    let ext = WitnessExternalEnv::from_light_witness(&light, header.number)
        .map_err(|e| eyre::eyre!("env oracle construction: {e}"))?;
    let exec = LightWitnessExecutor::from(light);
    let db = WitnessDatabase { header, witness: &exec, contracts };
    crate::profile_rt::reset_counters();
    let t = Instant::now();
    let res = replay_block(spec, block, &db, ext);
    let ms = t.elapsed().as_millis() as u64;
    if let Some(path) = profraw {
        crate::profile_rt::write_profraw(path)?;
    }
    Ok((res.map(|(_, o)| o), ms))
}
fn dump_live_profraw(dirs: &DataDir, block: u64, last: Option<u64>) -> Result<WorkerResponse> {
    eyre::ensure!(
        last == Some(block),
        "archive requested for block {block}, but live counters hold {last:?}"
    );
    crate::profile_rt::write_profraw(&dirs.block_profraw(block))?;
    Ok(WorkerResponse { block, ..Default::default() })
}
fn err_resp(block: u64, error: String) -> WorkerResponse {
    WorkerResponse { block, error: Some(error), ..Default::default() }
}
fn process_block(
    dirs: &DataDir,
    llvm: &Llvm,
    exe: &Path,
    spec: &ChainSpec,
    covmap: Option<&mut CovMap>,
    contracts: &mut HashMap<B256, Bytecode>,
    req: &WorkerRequest,
) -> Result<WorkerResponse> {
    let start = Instant::now();
    let (block, SpoolEntry { light_witness, code_hashes, .. }) =
        SpoolEntry::open(&dirs.spool_entry(req.block), req.block)?;
    let hdr = &block.header.inner;
    dirs.ensure_contracts_cached(&code_hashes, contracts)?;
    let (profraw, in_proc) = (dirs.block_profraw(req.block), covmap.is_some());
    let (res, replay_ms) = replay_isolated(
        spec,
        &block,
        light_witness,
        contracts,
        (!in_proc).then_some(profraw.as_path()),
    )?;
    let out = match res {
        Ok(o) => o,
        Err(e) => {
            if !in_proc {
                let _ = std::fs::remove_file(&profraw);
            }
            let mut r = err_resp(req.block, format!("replay failed: {e}"));
            r.block_hash = block.header.hash;
            return Ok(r);
        }
    };
    let mm: Vec<String> = [
        (out.gas_used != hdr.gas_used)
            .then(|| format!("gas_used {} != header {}", out.gas_used, hdr.gas_used)),
        (out.receipts_root != hdr.receipts_root).then(|| {
            format!("receipts_root {:#x} != header {:#x}", out.receipts_root, hdr.receipts_root)
        }),
        (out.logs_bloom != hdr.logs_bloom).then(|| "logs_bloom != header".into()),
    ]
    .into_iter()
    .flatten()
    .collect();
    let (counters, profile_on_disk) = if let Some(cm) = covmap {
        (cm.evaluate(), false)
    } else {
        let ex = llvm.extract_covered_items(exe, &profraw, &dirs.block_profdata(req.block));
        let _ = std::fs::remove_file(&profraw);
        (ex?, true)
    };
    Ok(WorkerResponse {
        block: req.block,
        block_hash: block.header.hash,
        error: None,
        divergence: (!mm.is_empty()).then(|| mm.join(", ")),
        counters,
        counters_ref: None,
        replay_ms,
        elapsed_ms: start.elapsed().as_millis() as u64,
        tx_count: block.transactions.len() as u64,
        gas_used: out.gas_used,
        profile_on_disk,
    })
}

#[cfg(test)]
mod tests {
    static MEASURED: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[test]
    fn warm_up_builds_every_table_without_panicking() {
        let _m = MEASURED.lock().unwrap_or_else(|e| e.into_inner());
        super::warm_up();
    }
    #[cfg(coverage_replayer_instrumented)]
    #[test]
    fn every_fixture_block_replays_to_the_same_items_twice_and_matches_covmap() {
        use stateless_test_utils::fixtures::TestFixtures;

        use super::*;
        let _m = MEASURED.lock().unwrap_or_else(|e| e.into_inner());
        let fx = TestFixtures::mainnet_shared();
        let spec = ChainSpec::from_genesis(fx.load_genesis().unwrap());
        let llvm = LlvmArgs { source_dirs: Vec::new(), llvm_profdata: None, llvm_cov: None }
            .resolve()
            .unwrap();
        let exe = crate::profile_rt::own_executable().unwrap();
        let (mut covmap, dir) =
            (CovMap::load(&exe, &llvm.source_dirs).unwrap(), tempfile::tempdir().unwrap());
        warm_up();
        let mut run_one = |hash: &B256, round: &str| -> Vec<u64> {
            let (raw, data) = (
                dir.path().join(format!("{round}.profraw")),
                dir.path().join(format!("{round}.profdata")),
            );
            replay_isolated(
                &spec,
                &fx.blocks[hash],
                LightWitness::from(&fx.salt_witnesses[hash]),
                &fx.contracts,
                Some(&raw),
            )
            .unwrap()
            .0
            .unwrap();
            let in_proc = covmap.as_mut().map(CovMap::evaluate);
            let exported = llvm.extract_covered_items(&exe, &raw, &data).unwrap();
            if let Some(fast) = in_proc {
                assert_eq!(
                    fast, exported,
                    "CovMap diverged from llvm-cov export on {hash} ({round})"
                );
            }
            exported
        };
        for (n, h) in fx.paired_blocks() {
            let (a, b) = (run_one(&h, "first"), run_one(&h, "second"));
            assert!(!a.is_empty() && a == b, "block {n} mismatch");
        }
    }
}
