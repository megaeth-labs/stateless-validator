//! Generic multi-provider round-robin retry and nullable-probe engine.
//!
//! Backed by a concurrency [`Semaphore`], per-attempt timeout caps ([`AttemptCap`]),
//! round-level exponential backoff ([`BackoffPolicy`]), and per-endpoint metric/log attribution
//! ([`endpoint_label`]). Completely generic over the alloy `Network` type so both data
//! (`Optimism`) and witness (`Ethereum`) provider pools share the same retry primitive.

use std::{
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_provider::RootProvider;
use eyre::{Result, eyre};
use tokio::sync::Semaphore;
use tracing::{trace, warn};

use crate::{
    BackoffPolicy,
    metrics::{RpcAttemptOutcome, RpcMethod, RpcMetrics},
};

/// Boxed, `'static` future returned by per-attempt RPC closures.
pub(super) type BoxFuture<T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;

/// Error returned by the `_with_deadline` RPC methods when a caller-supplied
/// deadline elapses before any provider succeeds.
///
/// The retry loop checks the deadline before each round and clamps inter-round
/// sleeps to not overshoot it, so the observed wall-clock of this error stays
/// within a small jitter of the requested deadline.
#[derive(Debug, thiserror::Error)]
pub struct RpcDeadlineExceeded {
    /// The RPC method whose retry loop was aborted.
    pub method: RpcMethod,
    /// Wall-clock time from the first attempt to the deadline firing.
    pub elapsed: Duration,
}

impl std::fmt::Display for RpcDeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RPC call for {} exceeded deadline after {:?}",
            self.method.as_str(),
            self.elapsed
        )
    }
}

/// Emits a tracing event at `warn!` or `debug!` depending on a runtime flag.
///
/// Used by the retry loop to escalate DEBUG → WARN after `WARN_AT_ROUND` without
/// duplicating every log call. The level ends up baked into a static `Metadata`
/// inside the expanded `tracing::warn!` / `tracing::debug!` calls, so the filter
/// short-circuit still works per-branch.
macro_rules! log_at {
    ($warn_level:expr, $($args:tt)*) => {
        if $warn_level {
            ::tracing::warn!($($args)*);
        } else {
            ::tracing::debug!($($args)*);
        }
    };
}

/// Derives a bounded, credential-free, per-endpoint metric/log label from an endpoint URL and its
/// index in the configured list.
///
/// Format is `{idx}:{host}`: the host (with port) stays human-readable, while the index keeps two
/// endpoints that share an authority (same SaaS host, different path or credentials) distinct — so
/// the per-endpoint metric split holds instead of aggregating them — and also encodes primary (0)
/// vs failover (1+). Any `user:pass@` userinfo is stripped so endpoint credentials never leak into
/// labels or logs; cardinality is bounded because the endpoint list is operator-configured. Falls
/// back to `provider_{idx}` when no host can be extracted (unreachable for the validated URLs the
/// constructor accepts, but kept total).
pub(super) fn endpoint_label(url: &str, idx: usize) -> Arc<str> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if host.is_empty() {
        Arc::from(format!("provider_{idx}"))
    } else {
        Arc::from(format!("{idx}:{host}"))
    }
}

/// Where a deadline-bound logical call's budget ran out, for the give-up WARN in
/// `round_robin_probe`. Fields appear only on the phases that measured them, so
/// "not applicable" stays distinguishable from a genuinely zero measurement in the log.
enum GiveUpPhase<'a> {
    /// The deadline had already passed before the next attempt could start.
    BeforeAttempt,
    /// The deadline elapsed while still queued for a concurrency permit, so no provider was
    /// ever contacted — the loss is queue wait behind our own cap, not endpoint latency.
    PermitWaitClamped { permit_wait: Duration },
    /// The running attempt was cut because the deadline elapsed alongside it;
    /// `permit_wait` / `attempt` split the lost hop into queue wait vs call time.
    AttemptClamped { provider: &'a str, permit_wait: Duration, attempt: Duration },
    /// Every provider failed the round and no budget remains for the backoff sleep.
    BeforeBackoff,
}

impl GiveUpPhase<'_> {
    /// Stable `phase` label for the give-up WARN.
    fn as_str(&self) -> &'static str {
        match self {
            GiveUpPhase::BeforeAttempt => "before_attempt",
            GiveUpPhase::PermitWaitClamped { .. } => "permit_wait_clamped",
            GiveUpPhase::AttemptClamped { .. } => "attempt_clamped",
            GiveUpPhase::BeforeBackoff => "before_backoff",
        }
    }
}

/// Per-attempt time-cap policy for [`round_robin_probe`] / [`round_robin_with_backoff`].
pub(super) enum AttemptCap {
    /// Every attempt gets `min(cap, remaining budget)` — the general shape: the cap detects
    /// a stalled provider, and near the deadline an attempt may use everything left.
    Fixed(Duration),
    /// Deadline-bound attempts reserve budget via halving, recomputed when the attempt starts
    /// — after any permit wait — using two distinct floors:
    /// - While untried providers remain in the round (`remaining_in_round > 0`), the window is
    ///   `remaining / 2` (capped at `ceiling`), yielding to the full `remaining` once `remaining /
    ///   2 < MIN_RESERVE_HALF_ATTEMPT` (`25ms`). This buys rotation budget for untried providers.
    /// - On the final provider slot after at least one earlier healthy provider already settled
    ///   `Ok(None)` (`remaining_in_round == 0 && unresolved < n`), no untried provider remains:
    ///   tight remaining budgets (`<= FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT`, `2s`) are handed whole
    ///   to the last provider rather than halved, so an honest response is not prematurely cut off
    ///   as `Timeout` and genuine deadline exhaustion hits `DeadlineClamped` ->
    ///   `Err(RpcDeadlineExceeded)`. Multi-second budgets (`> 2s`, e.g. 13s `block_fetch_timeout`)
    ///   are bounded to `(remaining / 2).max(FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT)` (capped at
    ///   `ceiling`), staying strictly below `remaining` so a TCP-stalled backup trips `Timeout` and
    ///   settles cleanly as `Ok(None)` before the deadline fires.
    /// - When neither holds (the last hop of an all-failing or non-probe round, and every hop of a
    ///   single-provider chain), the attempt takes `remaining` whole under `ceiling` so a
    ///   slow-but-honest transfer is never prematurely cut.
    ///
    /// Without a deadline the ceiling alone applies.
    ReserveHalf { ceiling: Duration },
}

/// Smallest attempt window worth reserving budget past when untried providers remain in the
/// round: below this an RPC round trip cannot complete anyway, so [`AttemptCap::ReserveHalf`]
/// hands the tail to one final attempt instead of splitting it into unwinnable micro-attempts.
const MIN_RESERVE_HALF_ATTEMPT: Duration = Duration::from_millis(25);

/// Minimum attempt window reserved for the final provider slot (`remaining_in_round == 0`) when
/// at least one earlier healthy provider already settled `Ok(None)` (`unresolved < n`).
///
/// Tight remaining budgets (`<= 2s`) are handed whole to the last provider instead of being
/// halved, while multi-second budgets (`> 2s`) are capped at `(remaining / 2).max(2s)` (under
/// `ceiling`) so a TCP-stalled backup still settles cleanly as `Ok(None)` before the deadline.
pub(super) const FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT: Duration = Duration::from_secs(2);

impl AttemptCap {
    /// Computes the per-attempt timeout window for the current provider slot.
    pub(super) fn window(
        &self,
        remaining: Option<Duration>,
        remaining_in_round: usize,
        unresolved: usize,
        total_providers: usize,
    ) -> Duration {
        match (remaining, self) {
            (None, AttemptCap::Fixed(cap) | AttemptCap::ReserveHalf { ceiling: cap }) => *cap,
            (Some(rem), AttemptCap::Fixed(cap)) => rem.min(*cap),
            (Some(rem), AttemptCap::ReserveHalf { ceiling }) => {
                let raw = if remaining_in_round > 0 {
                    // Untried providers remain in this round: reserve half of the remaining
                    // budget for rotation unless half drops below `MIN_RESERVE_HALF_ATTEMPT`.
                    let half = rem / 2;
                    if half >= MIN_RESERVE_HALF_ATTEMPT { half } else { rem }
                } else if unresolved < total_providers {
                    // Final provider slot after a healthy provider already settled `Ok(None)`:
                    // hand tight budgets (`<= FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT`) whole to the
                    // last provider; only bound multi-second budgets so a TCP-stalled backup
                    // trips `Timeout` and settles cleanly before the deadline fires.
                    if rem > FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT {
                        (rem / 2).max(FINAL_SLOT_RESERVE_HALF_MIN_ATTEMPT)
                    } else {
                        rem
                    }
                } else {
                    // Last hop of an all-failing or non-probe round, or a single-provider pool:
                    // take the remainder whole under `ceiling`.
                    rem
                };
                raw.min(*ceiling)
            }
        }
    }
}

/// Runs a round-robin RPC call with round-level exponential backoff and an optional deadline.
///
/// Non-nullable wrapper around [`round_robin_probe`] for callers where every `Ok` ends the call
/// (used by `RpcClient::witness_round_robin`, `RpcClient::call_with_finish`, and unit tests;
/// nullable/unmined probes funnel through `RpcClient::call_data_probe`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn round_robin_with_backoff<N, W, T>(
    providers: &[RootProvider<N>],
    provider_labels: &[Arc<str>],
    semaphore: &Semaphore,
    policy: &BackoffPolicy,
    attempt_cap: AttemptCap,
    rr_start: usize,
    method: RpcMethod,
    metrics: Option<&Arc<dyn RpcMetrics>>,
    deadline: Option<Instant>,
    best_effort: bool,
    f: impl Fn(RootProvider<N>, Arc<str>) -> BoxFuture<Result<W>>,
    finish: impl Fn(W, Arc<str>) -> BoxFuture<Result<T>>,
) -> std::result::Result<T, RpcDeadlineExceeded>
where
    N: alloy_provider::Network,
    W: Send + 'static,
    T: Send + 'static,
{
    round_robin_probe(
        providers,
        provider_labels,
        semaphore,
        policy,
        attempt_cap,
        rr_start,
        method,
        metrics,
        deadline,
        best_effort,
        f,
        |w, label| {
            let fut = finish(w, label);
            async move { fut.await.map(Some) }
        },
    )
    .await
    .map(|opt| opt.expect("round_robin_with_backoff always wraps values in Some"))
}

/// Core multi-provider retry primitive backing both [`round_robin_with_backoff`] (every `Ok`
/// returns `Some`) and nullable/probe lookups such as `RpcClient::find_header_with_deadline`
/// and `RpcClient::get_transaction_by_hash_with_deadline`.
///
/// Each round attempts every provider once in round-robin starting at `rr_start`:
/// - `Ok(Some(v))` ends the call immediately with `Ok(Some(v))`.
/// - `Ok(None)` records [`RpcAttemptOutcome::Success`] (no retry metric, no backoff sleep), marks a
///   healthy provider as settled (`unresolved -= 1`), and advances immediately to the remaining
///   providers in the round; once every provider answers `Ok(None)` (`unresolved == 0`), the call
///   returns `Ok(None)` without sleeping.
/// - Transient errors and genuine per-attempt timeouts (`RpcAttemptOutcome::Timeout`) rotate
///   immediately to the remaining providers in the round. If the round finishes with at least one
///   healthy provider having settled `Ok(None)` (`unresolved < n`) and the caller's deadline has
///   not elapsed, the call settles cleanly to `Ok(None)` rather than retrying failing backups
///   across unbounded or full-deadline rounds (which would turn N-endpoint HA into an N-of-N SPOF).
/// - Whenever `deadline` itself elapses (`BeforeAttempt`, `PermitWaitClamped`, `DeadlineClamped`,
///   or `BeforeBackoff`), the loop always records the deadline give-up and returns
///   `Err(RpcDeadlineExceeded)` — even on the final slot after an earlier `Ok(None)` — so callers
///   never confuse deadline exhaustion with an actual miss.
/// - Only when **every** provider fails in a round (`unresolved == n`, zero healthy providers
///   answered `Ok(None)`) does the loop sleep for round-level exponential backoff (capped at
///   `policy.max`, with jitter up to 50%) and start another round up to `deadline`.
///
/// When `deadline` is `Some`, the loop returns [`RpcDeadlineExceeded`] once the deadline elapses,
/// and clamps each permit wait, attempt, and inter-round sleep so none of them overshoots it.
/// When `deadline` is `None`, retry is unbounded — the function never returns an error.
///
/// `providers`/`provider_labels` may be parallel slices of the caller's full configured list;
/// attempts are identified in logs and errors by their label alone, which bakes in the endpoint's
/// index in the full list at construction, so slicing never misattributes an attempt.
// 12-argument retry primitive. Each field plays a distinct role (providers, their metric/log
// labels, concurrency, backoff policy, per-attempt cap policy, starting provider, method label,
// metrics sink, deadline, give-up disposition, windowed per-attempt closure, finalize closure)
// and bundling them into a struct would be ceremony without encapsulation — there are only two
// production callers (`call_data_probe` and `round_robin_with_backoff`). Prefer clarity at the
// definition over fewer commas at the call. `provider_labels` is parallel to `providers` by
// index. `f` runs under the attempt window; `finish` runs after it (bounded by the deadline
// alone): post-transport CPU work — the witness light decode or block verification — must neither
// burn the rotation reserve nor read as a provider stall, while its failure still counts as the
// provider's `Error` so corrupt-payload rotation is preserved.
#[allow(clippy::too_many_arguments)]
pub(super) async fn round_robin_probe<N, W, T, FFin>(
    providers: &[RootProvider<N>],
    provider_labels: &[Arc<str>],
    semaphore: &Semaphore,
    policy: &BackoffPolicy,
    attempt_cap: AttemptCap,
    rr_start: usize,
    method: RpcMethod,
    metrics: Option<&Arc<dyn RpcMetrics>>,
    deadline: Option<Instant>,
    best_effort: bool,
    f: impl Fn(RootProvider<N>, Arc<str>) -> BoxFuture<Result<W>>,
    finish: impl Fn(W, Arc<str>) -> FFin,
) -> std::result::Result<Option<T>, RpcDeadlineExceeded>
where
    N: alloy_provider::Network,
    W: Send + 'static,
    T: Send + 'static,
    FFin: std::future::Future<Output = Result<Option<T>>> + Send,
{
    debug_assert_eq!(
        providers.len(),
        provider_labels.len(),
        "provider_labels must be parallel to providers (indexed by the same slot)",
    );
    debug_assert!(!providers.is_empty(), "providers must be non-empty");

    /// Round index from which retry logs escalate DEBUG → WARN. Short blips typically resolve
    /// within the first few rounds (with `initial=500ms, max=30s` defaults that's rounds 0/1/2
    /// sleeping 500/1000/2000 ms + jitter, so cumulative 3.5–5.25 s before a round-3 WARN).
    /// Only sustained failures past that reach operator-visible WARN.
    const WARN_AT_ROUND: u32 = 3;

    let n = providers.len();
    let mut backoff = policy.schedule();
    let mut round = 0u32;
    let call_start = Instant::now();
    // Records the logical-call deadline give-up (once) and builds the typed error. Called
    // from every site that abandons the call on a blown deadline, so the "request timed
    // out" metric and the returned error stay in lockstep.
    let record_deadline = |phase: GiveUpPhase<'_>, round: u32| -> RpcDeadlineExceeded {
        let elapsed = call_start.elapsed();
        if let Some(m) = metrics {
            m.on_rpc_deadline_exceeded(method, elapsed.as_secs_f64());
        }
        let (provider, permit_wait, attempt) = match &phase {
            GiveUpPhase::BeforeAttempt | GiveUpPhase::BeforeBackoff => (None, None, None),
            GiveUpPhase::PermitWaitClamped { permit_wait } => (None, Some(*permit_wait), None),
            GiveUpPhase::AttemptClamped { provider, permit_wait, attempt } => {
                (Some(*provider), Some(*permit_wait), Some(*attempt))
            }
        };
        // tracing skips `None`-valued fields, so each phase logs exactly its own field set.
        // Best-effort callers degrade the failure themselves, so their give-up is not the
        // operator-paging signal — it logs at debug while the metric above still fires.
        log_at!(
            !best_effort,
            method = method.as_str(),
            phase = phase.as_str(),
            provider,
            round,
            elapsed_ms = elapsed.as_millis() as u64,
            permit_wait_ms = permit_wait.map(|d| d.as_millis() as u64),
            attempt_ms = attempt.map(|d| d.as_millis() as u64),
            "RPC logical call gave up on its deadline",
        );
        RpcDeadlineExceeded { method, elapsed }
    };

    loop {
        // Last error observed in this round. Used for the round-summary log at the bottom so
        // the per-provider error detail is not lost when we skip the "trying next" log for the
        // final provider (see below).
        let mut last_err: Option<eyre::Error> = None;
        // First few rounds are DEBUG — a transient blip shouldn't page anyone. After the
        // threshold the same logs escalate to WARN so sustained failures surface to ops.
        let warn_level = round >= WARN_AT_ROUND;
        // Count of providers in this round that did not settle with `Ok(None)`. Any round where
        // at least one healthy provider settles (`unresolved < n`) exits cleanly at the end of
        // the round, so later rounds only ever begin with all `n` providers unsettled.
        let mut unresolved = n;
        let mut remaining_in_round = n;

        for offset in 0..n {
            let slot = (rr_start + offset) % n;
            remaining_in_round -= 1;

            let queued = Instant::now();
            // Bail before eating the next permit if the deadline already fired — avoids
            // queueing behind the semaphore just to immediately bail.
            if let Some(d) = deadline &&
                queued >= d
            {
                return Err(record_deadline(GiveUpPhase::BeforeAttempt, round));
            }
            let provider_label: &str = &provider_labels[slot];
            // The wait sits inside the caller's deadline (metering rationale:
            // `RpcMetrics::on_rpc_permit_wait`), so the acquire is clamped to it — on a
            // saturated semaphore the whole budget can die queued right here. A cut-short
            // wait still records its sample; dropping it would censor the histogram exactly
            // when the queue is at its worst.
            let acquired = match deadline {
                Some(d) => tokio::time::timeout_at(d.into(), semaphore.acquire()).await,
                None => Ok(semaphore.acquire().await),
            };
            let permit_wait = queued.elapsed();
            if let Some(m) = metrics {
                m.on_rpc_permit_wait(method, permit_wait.as_secs_f64());
            }
            let permit = match acquired {
                Ok(acquire_result) => acquire_result.expect("semaphore closed unexpectedly"),
                Err(_) => {
                    return Err(record_deadline(
                        GiveUpPhase::PermitWaitClamped { permit_wait },
                        round,
                    ));
                }
            };
            // Per-attempt timing: record each provider call individually so histograms
            // and success/error counters reflect what actually happened in the retry loop
            // rather than always showing "success" with the cumulative logical-call time.
            let attempt_start = Instant::now();
            // Bound every attempt by the cap policy — applied even with `deadline = None`
            // so a provider that accepts the TCP connection but never replies cannot wedge
            // the retry loop. With `deadline = Some(d)` the window is further clamped so we
            // never sleep past the caller's budget; `ReserveHalf` recomputes its halving
            // here, post-permit, so queue time already spent cannot inflate the window.
            let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let attempt_timeout = attempt_cap.window(remaining, remaining_in_round, unresolved, n);
            // Classify the attempt into a value or a (typed error, reason) pair, so the failure
            // reason — a returned error vs a per-attempt stall — survives to the metrics and logs.
            let attempt: std::result::Result<Option<T>, (eyre::Error, RpcAttemptOutcome)> =
                match tokio::time::timeout(
                    attempt_timeout,
                    f(providers[slot].clone(), Arc::clone(&provider_labels[slot])),
                )
                .await
                {
                    // Transport succeeded inside the window; finalize outside it, bounded
                    // by the caller's deadline alone. A finalize that outruns the deadline
                    // classifies as `Timeout` and the deadline check below reclassifies it
                    // to `DeadlineClamped` — the abandoned blocking decode finishes in the
                    // background (it cannot be cancelled), the same accepted trade as the
                    // R2 decode.
                    Ok(Ok(wire)) => {
                        let fin = finish(wire, Arc::clone(&provider_labels[slot]));
                        let fin = match deadline {
                            Some(d) => tokio::time::timeout_at(d.into(), fin).await,
                            None => Ok(fin.await),
                        };
                        match fin {
                            Ok(Ok(v)) => Ok(v),
                            Ok(Err(e)) => Err((e, RpcAttemptOutcome::Error)),
                            Err(_) => Err((
                                eyre!(
                                    "{} finalize for provider {} outran the caller's deadline",
                                    method.as_str(),
                                    provider_label,
                                ),
                                RpcAttemptOutcome::Timeout,
                            )),
                        }
                    }
                    Ok(Err(e)) => Err((e, RpcAttemptOutcome::Error)),
                    Err(_) => Err((
                        eyre!(
                            "{} attempt against provider {} timed out after {:?} (per_attempt_timeout)",
                            method.as_str(),
                            provider_label,
                            attempt_timeout,
                        ),
                        RpcAttemptOutcome::Timeout,
                    )),
                };
            let attempt_elapsed = attempt_start.elapsed();
            drop(permit);

            let (err, mut outcome) = match attempt {
                Ok(Some(v)) => {
                    if let Some(m) = metrics {
                        m.on_rpc_attempt(
                            method,
                            provider_label,
                            RpcAttemptOutcome::Success,
                            attempt_elapsed.as_secs_f64(),
                        );
                    }
                    return Ok(Some(v));
                }
                Ok(None) => {
                    if let Some(m) = metrics {
                        m.on_rpc_attempt(
                            method,
                            provider_label,
                            RpcAttemptOutcome::Success,
                            attempt_elapsed.as_secs_f64(),
                        );
                    }
                    unresolved -= 1;
                    if unresolved == 0 {
                        return Ok(None);
                    }
                    if remaining_in_round > 0 {
                        trace!(
                            method = method.as_str(),
                            provider = %provider_label,
                            round,
                            remaining = remaining_in_round,
                            "RPC provider returned null/unmined, probing remaining providers",
                        );
                    }
                    continue;
                }
                Err(pair) => pair,
            };

            // A per-attempt timeout that also blew the overall deadline is deadline pressure,
            // not a provider stall (see `RpcAttemptOutcome::DeadlineClamped`); reclassify
            // before the single recording site below.
            if outcome == RpcAttemptOutcome::Timeout &&
                let Some(d) = deadline &&
                Instant::now() >= d
            {
                outcome = RpcAttemptOutcome::DeadlineClamped;
            }

            // Record the failed attempt against its endpoint with the reason (error vs a genuine
            // stall vs an attempt the caller's deadline cut short).
            if let Some(m) = metrics {
                m.on_rpc_attempt(method, provider_label, outcome, attempt_elapsed.as_secs_f64());
            }

            // Always abort on `DeadlineClamped`: the caller's deadline fired before this provider
            // could finish, so even on the final slot after an earlier `Ok(None)` we must not
            // silently settle `Ok(None)` and conflate deadline exhaustion with a genuine miss.
            // Returning `Err(RpcDeadlineExceeded)` keeps timeout metrics and downstream RPC error
            // codes truthful and consistent with `PermitWaitClamped` when `0ms` remains.
            if outcome == RpcAttemptOutcome::DeadlineClamped {
                return Err(record_deadline(
                    GiveUpPhase::AttemptClamped {
                        provider: provider_label,
                        permit_wait,
                        attempt: attempt_elapsed,
                    },
                    round,
                ));
            }

            let has_next = remaining_in_round > 0;
            if outcome == RpcAttemptOutcome::Timeout {
                // Stalled but budget remains. Always WARN, regardless of round — a stalled
                // provider (TCP-accept-no-reply) is the failure mode this guard exists to catch,
                // and ops need to see it on round 0 instead of waiting for the round-3 escalation.
                let attempt_timeout_ms = attempt_timeout.as_millis() as u64;
                if has_next {
                    warn!(
                        method = method.as_str(),
                        provider = %provider_label,
                        round,
                        attempt_timeout_ms,
                        "RPC provider stalled past per-attempt timeout, rotating",
                    );
                } else if unresolved < n {
                    warn!(
                        method = method.as_str(),
                        provider = %provider_label,
                        round,
                        attempt_timeout_ms,
                        "RPC final provider slot timed out, settling",
                    );
                } else {
                    warn!(
                        method = method.as_str(),
                        provider = %provider_label,
                        round,
                        attempt_timeout_ms,
                        "RPC final provider slot timed out, retrying after backoff",
                    );
                }
            }

            // Only count a retry when another attempt will actually follow: either another
            // provider in this round (`has_next`) or a subsequent round (`unresolved == n`,
            // meaning zero providers have settled with `Ok(None)` yet).
            if (has_next || unresolved == n) &&
                let Some(m) = metrics
            {
                m.on_rpc_retry(method);
            }
            // Log "trying next" only for a returned error with another provider left in this
            // round: a stall already logged its own WARN above, and the last provider's error is
            // carried into the round-summary log below.
            if has_next && outcome != RpcAttemptOutcome::Timeout {
                log_at!(
                    warn_level,
                    method = method.as_str(),
                    provider = %provider_label,
                    round,
                    error = %err,
                    "RPC provider failed, trying next",
                );
            }
            last_err = Some(err);
        }

        // `last_err` is always `Some` here: any round where every provider answered `Ok(None)`
        // drops `unresolved` to 0 and returns `Ok(None)` inside the loop above.
        let last_err = last_err.expect("last_err set when every unsettled provider failed");
        if unresolved < n {
            // At least one healthy provider settled with `Ok(None)` during this round while the
            // remaining `unresolved` provider(s) failed. Settle cleanly to `Ok(None)` rather than
            // retrying failing backups across unbounded or full-deadline rounds, which would turn
            // multi-endpoint HA into an N-of-N SPOF.
            log_at!(
                warn_level,
                method = method.as_str(),
                round,
                settled_providers = n - unresolved,
                failed_providers = unresolved,
                error = %last_err,
                "Settling probe to null/unmined after healthy provider(s) answered while other provider(s) failed",
            );
            return Ok(None);
        }

        // Every provider in this round failed (`unresolved == n`) — summarize with the last error
        // and sleep before starting the next round.
        let mut sleep_ms = backoff.next_sleep_ms();
        // Clamp the sleep so it doesn't overshoot the caller's deadline — if no time is
        // left we bail immediately rather than sleeping past the deadline and then bailing.
        if let Some(d) = deadline {
            let remaining_ms = d.saturating_duration_since(Instant::now()).as_millis() as u64;
            if remaining_ms == 0 {
                return Err(record_deadline(GiveUpPhase::BeforeBackoff, round));
            }
            // Half of what is left, not all of it: a sleep that swallows the remainder
            // wakes exactly at the deadline and forfeits the retry it was sleeping for.
            sleep_ms = sleep_ms.min((remaining_ms / 2).max(1));
        }
        log_at!(
            warn_level,
            method = method.as_str(),
            round,
            providers = unresolved,
            sleep_ms,
            error = %last_err,
            "All providers failed this round, backing off",
        );
        tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)).await;
        round += 1;
    }
}
