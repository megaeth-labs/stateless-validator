//! Pipeline + signal handling + optional validation reporter.
use std::{sync::Arc, time::Duration};

use eyre::Result;
use stateless_common::{BlockRef, RpcClient};
use stateless_core::{ChainStore, PipelineConfig, chain_spec::ChainSpec, pipeline::run_pipeline};
use stateless_db::ContractCache;
use tokio::{signal, task};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{
    anchor::ValidatorReorgResolver,
    chain_sync::{ValidatorFetcher, ValidatorHooks, ValidatorProcessor},
    metrics::{self, ReportOutcome},
    r2_witness::R2WitnessClient,
    validator_db::ValidatorDB,
};
const REPORT_INTERVAL: Duration = Duration::from_secs(1);
const FINAL_REPORT_ATTEMPTS: usize = 3;
const FINAL_REPORT_RETRY_DELAY: Duration = Duration::from_secs(1);
pub async fn run_with_signals(
    client: Arc<RpcClient>,
    r2: Option<Arc<R2WitnessClient>>,
    db: Arc<ValidatorDB>,
    cache: Arc<ContractCache>,
    spec: Arc<ChainSpec>,
    cfg: PipelineConfig,
) -> Result<()> {
    let (report, is_slice, cfg) =
        (client.reports_validation(), cfg.sync_target.is_some(), Arc::new(cfg));
    info!(
        concurrent_workers = cfg.concurrent_workers,
        poll_interval = ?cfg.poll_interval,
        error_restart_delay = ?cfg.error_restart_delay,
        report_validation = report,
        "Starting pipeline"
    );
    let (shutdown, stop_rep) = (CancellationToken::new(), CancellationToken::new());
    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
        .map_err(|e| eyre::eyre!("Failed to register SIGTERM handler: {e}"))?;
    let fetcher = Arc::new(ValidatorFetcher::new(client.clone(), r2));
    let processor = Arc::new(ValidatorProcessor {
        chain_spec: spec,
        contract_cache: cache,
        rpc_client: client.clone(),
    });
    let reporter = report.then(|| {
        task::spawn(validation_reporter(Arc::clone(&client), Arc::clone(&db), stop_rep.clone()))
    });
    let initial_tip = db.get_canonical_tip()?.map(|t| t.block_number);
    let mut handle = tokio::spawn(run_pipeline(
        fetcher,
        Arc::clone(&db),
        processor,
        Arc::new(ValidatorHooks),
        cfg,
        shutdown.clone(),
        ValidatorReorgResolver,
    ));
    let (mut result, drain) = tokio::select! {
        res = &mut handle => (res.unwrap_or_else(|e| Err(eyre::eyre!("Pipeline task panicked: {e}"))), false),
        _ = signal::ctrl_c() => { info!("SIGINT received, shutting down"); (Ok(()), true) }
        _ = sigterm.recv() => { info!("SIGTERM received, shutting down"); (Ok(()), true) }
    };
    shutdown.cancel();
    if drain && tokio::time::timeout(Duration::from_secs(60), &mut handle).await.is_err() {
        warn!("Pipeline did not drain within 60s");
    }
    stop_rep.cancel();
    if let Some(rep) = reporter &&
        let Err(e) = rep
            .await
            .unwrap_or_else(|e| Err(eyre::eyre!("validation reporter task panicked: {e}")))
    {
        error!(error = %e, "Final validation report failed");
        if is_slice {
            result = result.and(Err(e));
        }
    }
    match (initial_tip, db.get_canonical_tip()?.map(|t| t.block_number)) {
        (Some(b), Some(a)) if a > b => {
            info!(start = b + 1, end = a, count = a - b, "Validated blocks this session")
        }
        _ => info!("No blocks validated this session"),
    }
    result
}
async fn validation_reporter(
    client: Arc<RpcClient>,
    db: Arc<ValidatorDB>,
    stop: CancellationToken,
) -> Result<()> {
    info!("Starting validation reporter");
    metrics::ReportMetrics::init();
    let mut reported = None;
    loop {
        tokio::select! { _ = tokio::time::sleep(REPORT_INTERVAL) => {} _ = stop.cancelled() => break }
        report_chain_once(&client, &db, &mut reported).await;
    }
    for attempt in 1..=FINAL_REPORT_ATTEMPTS {
        if report_chain_once(&client, &db, &mut reported).await {
            return Ok(());
        }
        if attempt < FINAL_REPORT_ATTEMPTS {
            warn!(attempt, "Final validation report failed, retrying");
            tokio::time::sleep(FINAL_REPORT_RETRY_DELAY).await;
        }
    }
    Err(eyre::eyre!("final validation report failed after {FINAL_REPORT_ATTEMPTS} attempts"))
}
async fn report_chain_once(
    client: &RpcClient,
    db: &ValidatorDB,
    reported: &mut Option<(BlockRef, BlockRef)>,
) -> bool {
    let chain = match db.validated_chain() {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "Failed to read the validated chain, retrying");
            return false;
        }
    };
    let (Some(a), Some(v)) = (chain.anchor, chain.validated) else { return true };
    let pair =
        (BlockRef::new(a.block_number, a.block_hash), BlockRef::new(v.block_number, v.block_hash));
    if *reported == Some(pair) {
        return true;
    }
    let outcome = match client.set_validated_chain(pair.0, pair.1).await {
        Ok(r) if r.accepted => {
            debug!(anchor = a.block_number, validated = v.block_number, "Reported validated chain");
            *reported = Some(pair);
            ReportOutcome::Accepted
        }
        Ok(r) => {
            warn!(
                anchor = a.block_number,
                validated = v.block_number,
                upstream_anchor = ?r.anchor.map(|b| b.block_number.to::<u64>()),
                upstream_validated = ?r.validated.map(|b| b.block_number.to::<u64>()),
                "Validated chain refused"
            );
            ReportOutcome::Refused
        }
        Err(e) => {
            error!(error = %e, "Failed to report the validated chain");
            ReportOutcome::Failed
        }
    };
    metrics::ReportMetrics::record(outcome, v.block_number);
    outcome == ReportOutcome::Accepted
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Mutex};

    use jsonrpsee::types::ErrorObjectOwned;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use stateless_common::{RpcClientConfig, SetValidatedChainResponse};
    use stateless_core::ChainStore;
    use stateless_test_utils::mock_rpc::serve;

    use super::*;
    use crate::{
        metrics::names,
        test_support::{make_block_meta, temp_store},
    };
    #[derive(Clone, Copy)]
    enum Answer {
        Accept,
        Refuse,
        Fail,
    }
    fn recorded(rt: &tokio::runtime::Runtime, step: impl Future) -> ([u64; 3], Option<f64>) {
        let rec = DebuggingRecorder::new();
        let snap = rec.snapshotter();
        ::metrics::with_local_recorder(&rec, || rt.block_on(step));
        let (mut counts, mut height) = ([0; 3], None);
        for (key, _, _, val) in snap.snapshot().into_vec() {
            match val {
                DebugValue::Counter(n) if key.key().name() == names::VALIDATED_CHAIN_REPORTS => {
                    let o = key.key().labels().find(|l| l.key() == "outcome").unwrap();
                    counts[ReportOutcome::ALL
                        .iter()
                        .position(|x| x.as_str() == o.value())
                        .unwrap()] += n;
                }
                DebugValue::Gauge(v) if key.key().name() == names::REPORTED_VALIDATED_HEIGHT => {
                    height = Some(v.into_inner());
                }
                _ => {}
            }
        }
        (counts, height)
    }
    #[test]
    fn reports_are_counted_by_outcome() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let answers = Arc::new(Mutex::new(VecDeque::new()));
        let (handle, url) = rt.block_on(serve(Arc::clone(&answers), |m| {
            m.register_method("mega_setValidatedChain", |params, answers, _| {
                let (anchor, validated): (BlockRef, BlockRef) = params.parse()?;
                let accepted = match answers.lock().unwrap().pop_front().unwrap() {
                    Answer::Accept => true,
                    Answer::Refuse => false,
                    Answer::Fail => {
                        return Err(ErrorObjectOwned::owned(-32000, "scripted", None::<()>))
                    }
                };
                Ok(SetValidatedChainResponse {
                    accepted,
                    anchor: accepted.then_some(anchor),
                    validated: accepted.then_some(validated),
                })
            })
            .unwrap();
        }));
        let client =
            RpcClient::new_with_config(&[&url], &[&url], RpcClientConfig::default(), Some(&url))
                .unwrap();
        let (_dir, db) = temp_store();
        db.reset_to_anchor(&make_block_meta(5)).unwrap();
        let mut reported = None;
        let mut round = |reply: Option<Answer>| {
            answers.lock().unwrap().extend(reply);
            let res = recorded(&rt, report_chain_once(&client, &db, &mut reported));
            assert!(answers.lock().unwrap().is_empty());
            res
        };
        assert_eq!(round(None), ([0, 0, 0], None));
        db.advance_chain(&[make_block_meta(6), make_block_meta(7)]).unwrap();
        assert_eq!(round(Some(Answer::Refuse)), ([0, 1, 0], None));
        assert_eq!(round(Some(Answer::Fail)), ([0, 0, 1], None));
        assert_eq!(round(Some(Answer::Accept)), ([1, 0, 0], Some(7.0)));
        assert_eq!(round(None), ([0, 0, 0], None));
        rt.block_on(async { handle.stop().unwrap() });
    }
}
