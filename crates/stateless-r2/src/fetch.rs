//! `GET` of witness objects with retry, backoff, and concurrency capping.
//!
//! [`R2ObjectFetcher`] is the transport core shared by every R2 witness *reader* — the
//! validator's pipeline source and the debug-trace-server's historical witness source.
//! It owns exactly the parts whose behavior must not drift between readers: the `GET`
//! itself, the response classification ([`R2GetError`]), the retry loop with jittered
//! exponential backoff, and the in-flight concurrency cap. Everything reader-specific stays
//! with the caller: payload decoding (full vs light), metrics, and the deadline each fetch
//! runs under.
//!
//! The fetcher reaches the bucket through one of two targets:
//! - the bare **S3 API endpoint** ([`R2ObjectFetcher::new`]) — SigV4-signed GETs of
//!   `/{bucket}/{key}`; the endpoint negotiates HTTP/1.1 only, so every in-flight GET holds its own
//!   connection;
//! - a **Cloudflare custom domain** fronting the bucket ([`R2ObjectFetcher::new_custom_domain`]) —
//!   unsigned GETs of `/{key}` through the CDN edge, which negotiates h2 (many in-flight GETs
//!   multiplex over a few connections) and can serve the immutable witness objects from edge cache.
//!   Access control is the domain's business: an IP allowlist needs nothing from this client, and
//!   Cloudflare Access service tokens ride along as headers via [`CfAccessCredentials`].
//!
//! The loop is optionally deadline-aware (see [`R2ObjectFetcher::get_block_object`]).

use std::{
    fmt::Display,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use chrono::Utc;
use reqwest::{
    Client,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::{debug, warn};

use crate::{
    client::is_throttle_status,
    endpoint::parse_endpoint,
    keys,
    sigv4::{SigV4Signer, encode_key_path, encode_uri_path},
};

/// Cap on the response body carried inside `Throttled`/`Status` errors.
const MAX_ERROR_BODY_BYTES: usize = 1024;

/// Default bound on connection establishment (DNS + TCP + TLS). A healthy handshake to the
/// local anycast edge is ~10-50ms. On the S3 target — where HTTP/1.1 means one connection
/// per in-flight GET — Cloudflare's per-IP connection mitigation manifests as handshakes
/// that hang without erroring, so anything past this is that signature (the one legitimate
/// slow case — a lost SYN retried at the kernel's 1s RTO — is cheaper to abort and retry on
/// a fresh attempt than to wait out); on the custom-domain target, which holds only a few
/// multiplexed connections, a slow handshake is ordinary DNS/TCP/TLS trouble. Either way
/// the bound keeps a wedged endpoint from eating the caller's whole budget before its
/// fallback gets a turn. Operators tune it via the binaries' `--r2-connect-timeout-ms`.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// The two HTTP-level bounds a fetcher applies to every GET attempt, threaded together so
/// constructor signatures stay flat.
#[derive(Clone, Copy, Debug)]
pub struct FetchTimeouts {
    /// Hard cap on a single GET attempt end-to-end; with a deadline, each attempt uses
    /// `min(per_attempt, remaining)`.
    pub per_attempt: Duration,
    /// Cap on connection establishment (see [`DEFAULT_CONNECT_TIMEOUT`]).
    pub connect: Duration,
}

/// Failure outcome of a witness-object `GET`, after the fetcher's own retries. Shared by both
/// targets: the classification happens on the response, below the signed/unsigned split.
///
/// Decode failures are deliberately absent: the fetcher stops at bytes, and each reader
/// classifies its own decode errors.
#[derive(Debug)]
pub enum R2GetError {
    /// The object is absent from the bucket (HTTP 404 `NoSuchKey`): a transient miss near
    /// the tip / right after a reorg (the uploader has not PUT the object yet), or a
    /// permanent completeness gap in R2.
    Missing { number: u64, key: String },
    /// Transport-level failure (connection reset/timeout) — the endpoint is effectively
    /// unreachable. Retried internally with backoff before surfacing.
    Transport { number: u64, key: String, source: reqwest::Error },
    /// R2 rate-limited us (429, `TooManyRequests`) or returned a server-side error (5xx,
    /// including R2's 503 `ServiceUnavailable`, a temporary unavailability rather than a rate
    /// limit). Retried internally with backoff before surfacing.
    Throttled { number: u64, key: String, status: u16, body: String },
    /// A non-success status unlikely to clear on retry: a 4xx other than 429 (e.g. 403 bad
    /// credentials, 404 NoSuchBucket) or a 3xx (redirects are never followed — see
    /// [`R2ObjectFetcher::new`]). Bodies are best-effort and capped.
    Status { number: u64, key: String, status: u16, body: String },
    /// Connection establishment failed or exceeded the connect timeout — distinct from
    /// [`Self::Transport`] because on the S3 target a hung handshake to the local anycast
    /// edge is the signature of the per-IP connection-budget mitigation, and operators
    /// alert on this kind to detect it. On the custom-domain target (a few multiplexed h2
    /// connections) this kind is ordinary DNS/TCP/TLS/edge trouble.
    Connect { number: u64, key: String, source: reqwest::Error },
    /// The caller's deadline expired while the fetch was still queued for a concurrency
    /// permit — under saturation the queue wait must not eat the budget the caller reserved
    /// for its fallback. Only produced when a deadline is passed.
    Deadline { number: u64, key: String },
}

impl R2GetError {
    /// Every label [`Self::kind`] can produce, for callers pre-registering per-kind metrics.
    pub const KINDS: &'static [&'static str] =
        &["missing", "transport", "throttled", "status", "connect", "deadline"];

    /// Stable lowercase label for this variant, for callers' per-kind error metrics. Every
    /// value returned here appears in [`Self::KINDS`].
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Missing { .. } => "missing",
            Self::Transport { .. } => "transport",
            Self::Throttled { .. } => "throttled",
            Self::Status { .. } => "status",
            Self::Connect { .. } => "connect",
            Self::Deadline { .. } => "deadline",
        }
    }

    /// Whether an immediate retry against the same endpoint could plausibly succeed
    /// (transport blips, 429, 5xx). The other variants are deterministic and are surfaced
    /// without retrying.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Transport { .. } | Self::Throttled { .. } | Self::Connect { .. })
    }
}

impl Display for R2GetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { number, key } => {
                write!(
                    f,
                    "R2 witness MISSING for block {number} (key {key}): object not found (404)"
                )
            }
            Self::Transport { number, key, source } => {
                write!(f, "R2 transport failure for block {number} (key {key}): {source}")
            }
            Self::Throttled { number, key, status, body } => {
                write!(
                    f,
                    "R2 throttled/server error {status} for block {number} (key {key}): {body}"
                )
            }
            Self::Status { number, key, status, body } => {
                write!(f, "R2 unexpected status {status} for block {number} (key {key}): {body}")
            }
            Self::Connect { number, key, source } => {
                write!(
                    f,
                    "R2 connect/TLS handshake failed or timed out for block {number} \
                     (key {key}): {source}"
                )
            }
            Self::Deadline { number, key } => {
                write!(
                    f,
                    "R2 witness fetch for block {number} (key {key}) ran out of deadline \
                     queued for a concurrency permit"
                )
            }
        }
    }
}

impl std::error::Error for R2GetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport { source, .. } | Self::Connect { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Retry pacing for retryable failures: first sleep `initial` (with up to 50% jitter),
/// doubling up to `max`.
///
/// Shared by this crate's GET loop and the RPC client's round-robin loop (which re-exports
/// it as its backoff policy); it lives here because this crate must stay free of upward
/// dependencies. Stepped through [`Self::schedule`].
#[derive(Clone, Copy, Debug)]
pub struct RetryPacing {
    /// First inter-attempt sleep.
    pub initial: Duration,
    /// Cap on the doubled sleeps.
    pub max: Duration,
}

impl RetryPacing {
    /// Creates a pacing with the given `initial` and `max` sleep durations.
    pub const fn new(initial: Duration, max: Duration) -> Self {
        Self { initial, max }
    }

    /// Starts executing this pacing, from `initial`.
    pub fn schedule(&self) -> BackoffSchedule {
        BackoffSchedule {
            current_ms: self.initial.as_millis() as u64,
            max_ms: self.max.as_millis() as u64,
        }
    }
}

/// Stepping state for a [`RetryPacing`] — the arithmetic every retry loop that paces this
/// way needs, in one place.
///
/// Owns the three invariants those loops rely on: up to 50% random jitter per sleep (keeps
/// parallel clients from retrying in lockstep through a shared outage), the `max` cap, and
/// a 1 ms floor so a zero-duration pacing cannot turn a retry loop into a busy-loop.
///
/// Deadline handling stays with the caller: whether an overrunning sleep is clamped or
/// gives up is policy, not arithmetic.
#[derive(Clone, Debug)]
pub struct BackoffSchedule {
    current_ms: u64,
    max_ms: u64,
}

impl BackoffSchedule {
    /// Returns the next sleep in milliseconds (jittered, capped, floored at 1 ms) and
    /// advances the doubling state.
    pub fn next_sleep_ms(&mut self) -> u64 {
        let jitter_ms = fastrand::u64(0..=self.current_ms / 2);
        let sleep_ms = (self.current_ms + jitter_ms).min(self.max_ms).max(1);
        self.current_ms = (self.current_ms * 2).min(self.max_ms);
        sleep_ms
    }
}

/// A successfully fetched object body plus the time the fetch spent queued on the
/// concurrency cap.
///
/// `queue_wait` is reported separately so duration metrics can subtract it: queue wait on
/// the self-imposed cap folded into a fetch-duration metric would masquerade as R2 slowness.
#[derive(Debug)]
pub struct FetchedObject {
    /// The object body. [`Bytes`] is refcounted, so the multi-MB witness is never copied
    /// between the HTTP response and the caller's decoder.
    pub bytes: Bytes,
    /// Total time spent waiting for a concurrency permit, across all attempts.
    pub queue_wait: Duration,
}

/// Cloudflare Access service-token credentials, sent as the `CF-Access-Client-Id` /
/// `CF-Access-Client-Secret` headers on every custom-domain GET.
///
/// `Debug` redacts both halves: the id alone is enough to look up the token, so it gets the
/// same treatment as the secret.
#[derive(Clone)]
pub struct CfAccessCredentials {
    /// The service token's client id.
    pub client_id: String,
    /// The service token's client secret.
    pub client_secret: String,
}

impl CfAccessCredentials {
    /// Builds the two Access headers, marked sensitive so they are never HPACK-indexed and
    /// stay redacted in header debug output.
    ///
    /// Fails when a value cannot be an HTTP header value — a trailing newline picked up from a
    /// secret file or an unquoted env line is the usual cause. The offending value is never
    /// echoed: it is the credential. Validating here turns what would otherwise be a builder
    /// error raised per GET — classified retryable and so retried forever, with no startup
    /// failure — into one named error at construction.
    fn into_header_map(self) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        for (name, value, flag) in [
            ("cf-access-client-id", self.client_id, "--r2-access-client-id"),
            ("cf-access-client-secret", self.client_secret, "--r2-access-client-secret"),
        ] {
            let mut value = HeaderValue::from_str(&value).map_err(|_| {
                format!(
                    "{flag} is not a valid HTTP header value (control characters — a trailing \
                     newline from the secret store is the usual cause)"
                )
            })?;
            value.set_sensitive(true);
            headers.insert(HeaderName::from_static(name), value);
        }
        Ok(headers)
    }
}

impl std::fmt::Debug for CfAccessCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CfAccessCredentials")
            .field("client_id", &"[redacted]")
            .field("client_secret", &"[redacted]")
            .finish()
    }
}

/// How a [`R2ObjectFetcher`] reaches the bucket. `Debug` is safe to derive: the only credential
/// holder left ([`SigV4Signer`]) redacts itself, and Access tokens live on the client's default
/// headers rather than here.
#[derive(Clone, Debug)]
enum Target {
    /// SigV4-signed GETs of `/{bucket}/{key}` against the bare S3 API endpoint.
    S3 {
        signer: SigV4Signer,
        /// Endpoint origin (`scheme://host`, no trailing slash).
        endpoint: String,
        /// SigV4 canonical host (`host[:port]`).
        host: String,
        bucket: String,
    },
    /// Unsigned GETs of `/{key}` against a Cloudflare custom domain fronting the bucket.
    ///
    /// Any Cloudflare Access service token is attached by the client's default headers, so it
    /// cannot be bypassed by a request path that does not go through `request_parts`.
    CustomDomain {
        /// Domain origin (`scheme://host`, no trailing slash).
        origin: String,
    },
}

/// Parses a target's bare origin, rejecting anything that is not `scheme://host[:port]`.
///
/// `label` and `example` name the flag the caller owns, so each target keeps its own error.
/// The raw input is never echoed back: a rejected shape may carry inline credentials
/// (userinfo), and this message ends up in startup logs.
fn parse_target_origin(
    input: &str,
    label: &str,
    example: &str,
) -> Result<(String, String), String> {
    let (origin, host) = parse_endpoint(input);
    if host.is_empty() {
        return Err(format!(
            "Invalid R2 {label}: expected a bare scheme://host origin (no path/query/userinfo), \
             e.g. {example}"
        ));
    }
    // A scheme reqwest cannot drive would pass startup and then fail inside `send()` as a
    // builder error — classified retryable, so a permanently broken URL would be retried
    // forever instead of failing once here.
    if !origin.starts_with("https://") && !origin.starts_with("http://") {
        return Err(format!(
            "Invalid R2 {label}: only http and https are supported, e.g. {example}"
        ));
    }
    Ok((origin, host))
}

/// Idle connections the pool may keep per host when `--r2-max-concurrent-requests` is unset.
///
/// Only binds on the degraded HTTP/1.1 path: an h2 pool holds a single connection whatever this
/// says. There it is what stops `pool_idle_timeout(None)` — set so the multiplexed connection
/// survives the gaps between request waves — from letting idle sockets accumulate without
/// bound, which reqwest's `pool_max_idle_per_host` default of `usize::MAX` otherwise allows.
const MAX_IDLE_CONNECTIONS_PER_HOST: usize = 64;

/// Streams a Cloudflare edge accepts on one HTTP/2 connection: its advertised
/// `SETTINGS_MAX_CONCURRENT_STREAMS`, which is Cloudflare's default since HTTP/2 Rapid Reset
/// and was read off the wire on the zone this target was built for.
pub const CLOUDFLARE_MAX_CONCURRENT_STREAMS: usize = 100;

fn version_label(version: reqwest::Version) -> &'static str {
    match version {
        v if v == reqwest::Version::HTTP_09 => "http/0.9",
        v if v == reqwest::Version::HTTP_10 => "http/1.0",
        v if v == reqwest::Version::HTTP_11 => "http/1.1",
        v if v == reqwest::Version::HTTP_2 => "h2",
        v if v == reqwest::Version::HTTP_3 => "h3",
        _ => "other",
    }
}

/// Whether `host[:port]` names the loopback interface, where plaintext `http` is the mock and
/// port-forward shape rather than a credential exposure.
fn is_loopback_host(host: &str) -> bool {
    let bare = match host.strip_prefix('[') {
        // IPv6 literal, `[::1]` or `[::1]:8080`.
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => host.split(':').next().unwrap_or(host),
    };
    bare.eq_ignore_ascii_case("localhost") ||
        bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The HTTP client settings both targets share; each constructor adds its own wire posture.
///
/// Neither target may follow a redirect. A SigV4-signed GET cannot survive one — reqwest strips
/// `authorization` on cross-host hops and a same-host hop invalidates the signed URI, so
/// following just turns the real cause into a baffling 403. A 3xx from a custom domain is
/// itself the signal (Cloudflare Access bouncing an unauthenticated client to its login page),
/// which following would bury under an HTML body. Both surface the 3xx as a `Status` error.
fn base_client(timeouts: FetchTimeouts) -> reqwest::ClientBuilder {
    let builder = Client::builder()
        .timeout(timeouts.per_attempt)
        .connect_timeout(timeouts.connect)
        .redirect(reqwest::redirect::Policy::none());
    // Operators may route R2 through a proxy; the tests' endpoints must be the ones dialed.
    #[cfg(test)]
    let builder = builder.no_proxy();
    builder
}

/// One HTTP client and the permits bounding what that client may carry.
///
/// Paired rather than kept as two parallel lists because a permit is only meaningful against
/// the connection it was taken for: the cap that binds is per connection — the edge limits
/// concurrent streams per connection, and one client holds exactly one connection.
#[derive(Debug)]
struct Connection {
    http: Client,
    permits: Semaphore,
}

/// One fetcher-wide budget divided across `connections`, rounded up.
///
/// The single home for that rounding, because three things derive from it — each connection's
/// permits, its idle-socket bound, and the share the startup advisory reports — and an
/// advisory that named a share the semaphores did not hand out would be worse than none.
/// Rounding *up* is deliberate: rounding down would round some connection to zero, and a
/// connection that can carry nothing is worse than a fetcher-wide total that overshoots by
/// less than the connection count. Callers normalise `connections` to at least 1 first.
fn per_connection(budget: usize, connections: usize) -> usize {
    budget.div_ceil(connections)
}

/// Each connection's share of the in-flight GET cap: `None` = unlimited, `Some(0)` clamps to 1
/// — a zero-permit semaphore would wedge every fetch on `acquire()` forever.
fn per_connection_permits(max_concurrent_requests: Option<usize>, connections: usize) -> usize {
    max_concurrent_requests
        .map_or(Semaphore::MAX_PERMITS, |max| per_connection(max, connections.max(1)))
        .max(1)
}

/// A version callback that prints as its presence, so the fetcher keeps deriving `Debug`.
#[derive(Clone)]
struct VersionObserver(Arc<dyn Fn(&'static str) + Send + Sync>);

impl std::fmt::Debug for VersionObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<observer>")
    }
}

/// The connections a fetcher spreads its GETs over, and the cursor that rotates between them.
///
/// One object rather than a slice beside a loose counter: the modulo that wraps the cursor is
/// only meaningful against this slice's length, so the two cannot be allowed to drift apart or
/// be cloned separately.
#[derive(Debug)]
struct ConnectionPool {
    connections: Box<[Connection]>,
    next: AtomicUsize,
}

impl ConnectionPool {
    /// Builds `connections` clients, each with its share of the in-flight budget.
    ///
    /// `connections` is the number of HTTP/2 connections the GETs are spread over, because one
    /// `reqwest::Client` is one connection to a host and hyper will not open a second when the
    /// first saturates. Anything past one connection therefore has to be asked for explicitly;
    /// `0` is read as `1` rather than rejected, matching how the cap treats `Some(0)`.
    fn build(
        build: impl Fn() -> reqwest::Result<Client>,
        connections: usize,
        max_concurrent_requests: Option<usize>,
    ) -> Result<Self, String> {
        let permits = per_connection_permits(max_concurrent_requests, connections);
        let connections = (0..connections.max(1))
            .map(|_| {
                build()
                    .map(|http| Connection { http, permits: Semaphore::new(permits) })
                    .map_err(|e| format!("Failed to build R2 HTTP client: {e}"))
            })
            .collect::<Result<Box<[Connection]>, _>>()?;
        Ok(Self { connections, next: AtomicUsize::new(0) })
    }

    fn len(&self) -> usize {
        self.connections.len()
    }

    /// A connection with a free permit and that permit, or — when every connection is full —
    /// the one to wait on.
    ///
    /// Work-conserving on purpose. Committing to the cursor's connection and then waiting on
    /// *its* semaphore would partition one budget of `max` into `N` budgets of `max/N`, which
    /// queues distinctly worse at the same offered load, and would leave a GET waiting behind
    /// a connection whose permits are held by a slow transfer while another sits idle.
    ///
    /// The connection to wait on is the cursor's own pick, not the one with the most room:
    /// under saturation that one is whichever just dropped every GET riding it, so choosing by
    /// capacity would steer the wait straight into the fault.
    ///
    /// Exactly one cursor step per attempt, both outcomes included. Stepping again on the
    /// full path would advance the cursor by two under saturation, and any stride sharing a
    /// factor with the connection count then reaches only some of the connections — at 16
    /// connections, a stride of two leaves half of them never waited on.
    fn acquire_or_wait_on(&self) -> Result<(&Connection, SemaphorePermit<'_>), &Connection> {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        for offset in 0..self.len() {
            let connection = &self.connections[(start + offset) % self.len()];
            if let Ok(permit) = connection.permits.try_acquire() {
                return Ok((connection, permit));
            }
        }
        Err(&self.connections[start % self.len()])
    }
}

/// Fetches witness objects from an R2 bucket — SigV4-signed over the S3 API, or unsigned
/// through a Cloudflare custom domain (see the module docs for the two targets).
///
/// Cloning is cheap — the `reqwest::Client` and the target's credential holders are
/// internally reference-counted / small. `Debug` is safe to derive: the target redacts.
#[derive(Clone, Debug)]
pub struct R2ObjectFetcher {
    /// The connections this fetcher spreads its GETs over, each with its own permits. One
    /// entry unless the caller asked for more. Shared across clones, so clones keep rotating
    /// over the same connections instead of each starting at zero.
    pool: Arc<ConnectionPool>,
    target: Target,
    /// Hard cap on a single GET attempt; with a deadline, each attempt uses
    /// `min(timeouts.per_attempt, remaining)`.
    per_attempt_timeout: Duration,
    pacing: RetryPacing,
    /// Protocol the first response actually used, empty until one arrives. Shared across
    /// clones so the degradation warning fires once per fetcher, not per clone.
    negotiated_version: Arc<OnceLock<&'static str>>,
    /// Notified with that protocol the once it is learned, for callers that publish it.
    /// Pushed rather than polled: the fact is knowable exactly once, and a caller that had to
    /// poll would need its own dedup and would have to remember to poll on failure paths too.
    on_version_observed: Option<VersionObserver>,
}

impl R2ObjectFetcher {
    /// This fetcher's target origin (`scheme://host[:port]`).
    ///
    /// Callers log this instead of the flag they were given: the raw operator string can carry
    /// inline credentials (userinfo), and these lines are info-level.
    pub fn origin(&self) -> &str {
        match &self.target {
            Target::S3 { endpoint, .. } => endpoint,
            Target::CustomDomain { origin, .. } => origin,
        }
    }

    /// Stable lowercase label for the configured target, for callers' metric labels.
    ///
    /// Lives here for the same reason [`R2GetError::kind`] does: the vocabulary belongs to the
    /// enum it names, so a renamed or added target cannot leave a binary publishing a stale
    /// string that nothing would flag.
    pub const fn target_label(&self) -> &'static str {
        match &self.target {
            Target::S3 { .. } => "s3",
            Target::CustomDomain { .. } => "custom_domain",
        }
    }

    /// The protocol the first response on this fetcher actually used, once one has arrived.
    ///
    /// Answers "did the custom domain really give us h2", which the configured target alone
    /// cannot: version selection is pure ALPN, so a degraded origin looks identical from the
    /// configuration side.
    pub fn negotiated_http_version(&self) -> Option<&'static str> {
        self.negotiated_version.get().copied()
    }

    /// Registers a callback invoked once, with the protocol of the first response this fetcher
    /// receives. Chained after construction so the targets that cannot degrade need not pass it.
    #[must_use]
    pub fn on_version_observed(
        mut self,
        observe: impl Fn(&'static str) + Send + Sync + 'static,
    ) -> Self {
        self.on_version_observed = Some(VersionObserver(Arc::new(observe)));
        self
    }

    /// The protocol this target is built to speak, so a response that used another one is a
    /// degradation rather than a surprise. Keeps the check off the response path's control
    /// flow: without it the observation has to be gated on the target, purely because the
    /// warning text names one.
    const fn expected_version(&self) -> reqwest::Version {
        match self.target {
            // Pinned `http1_only` at construction, so ALPN cannot move it.
            Target::S3 { .. } => reqwest::Version::HTTP_11,
            Target::CustomDomain { .. } => reqwest::Version::HTTP_2,
        }
    }

    /// Records the protocol of the first response, warning once if a custom domain did not
    /// negotiate HTTP/2.
    ///
    /// There is deliberately no `http2_prior_knowledge` — it would break the plaintext loopback
    /// path the mocks and port-forwards rely on — so an h1-only peer simply answers normally and
    /// nothing else notices. That is the trap worth naming: the three h2 knobs go inert, while
    /// `pool_idle_timeout(None)` stays in force over an HTTP/1.1 pool, and the target gauge goes
    /// on asserting the target that was *configured*. Warned once rather than per GET, which at
    /// this call rate would be thousands of lines a minute.
    fn observe_version(&self, version: reqwest::Version) {
        let label = version_label(version);
        if self.negotiated_version.set(label).is_err() {
            return; // another response was first; it already warned and notified
        }
        if let Some(observe) = &self.on_version_observed {
            (observe.0)(label);
        }
        if version != self.expected_version() {
            warn!(
                negotiated = label,
                origin = self.origin(),
                "R2 custom domain did not negotiate HTTP/2: the multiplexing this target exists \
                 for is unavailable, its h2 tuning is inert, and connection reuse now follows \
                 HTTP/1.1 pooling. Check that the domain is proxied by Cloudflare and that the \
                 zone has HTTP/2 enabled."
            );
        }
    }

    /// Each connection's share of the configured concurrency, when that share over-subscribes
    /// the edge's per-connection stream limit — that is, when the limit rather than this
    /// fetcher's semaphores is what bounds the GETs actually in flight.
    ///
    /// One client holds exactly one HTTP/2 connection, and hyper never opens a second one to
    /// relieve a saturated one: `is_open` on a pooled h2 connection reports liveness, not
    /// stream capacity, and the dispatch channel behind it is unbounded. So a request past the
    /// limit does not fail and does not get a connection of its own — it waits inside the
    /// connection, where the wait is invisible to the caller's queue-wait metric and still
    /// counts against the per-attempt timeout. Spreading the same concurrency over more
    /// connections is what actually raises the ceiling, which is why this is measured per
    /// connection rather than against the fetcher-wide total.
    ///
    /// Exactly *at* the limit is the intended sizing, not a misconfiguration: every permit maps
    /// to a stream slot and nothing queues. Unlimited is not flagged either — it is the
    /// unconfigured default, and a warning that fires on a default is one operators learn to
    /// skip.
    fn concurrency_over_edge_stream_limit(
        max_concurrent_requests: Option<usize>,
        connections: usize,
    ) -> Option<usize> {
        max_concurrent_requests
            .map(|max| per_connection(max, connections.max(1)))
            .filter(|share| *share > CLOUDFLARE_MAX_CONCURRENT_STREAMS)
    }

    /// How many HTTP/2 connections this fetcher spreads its GETs over.
    pub fn connections(&self) -> usize {
        self.pool.len()
    }

    /// Builds a fetcher from an R2 endpoint origin, bucket, and bucket-scoped S3 credentials.
    ///
    /// `timeouts` bounds each individual GET (end-to-end and connect phase). `pacing`
    /// governs the retry sleeps of retryable failures. `max_concurrent_requests` caps the
    /// number of GETs in flight at once (`None` = unlimited, `Some(0)` clamps to 1). Fails
    /// if the endpoint is not a bare `scheme://host[:port]` origin (see [`parse_endpoint`])
    /// or the HTTP client cannot be built; the error is a plain message so this crate needs
    /// no error-handling dependency.
    pub fn new(
        endpoint: &str,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        timeouts: FetchTimeouts,
        pacing: RetryPacing,
        max_concurrent_requests: Option<usize>,
    ) -> Result<Self, String> {
        let (origin, host) = parse_target_origin(
            endpoint,
            "endpoint",
            "https://<account>.r2.cloudflarestorage.com",
        )?;
        // A single connection's worth of clients: the signed endpoint speaks HTTP/1.1, whose
        // pool already opens a socket per concurrent request, so spreading over more clients
        // would buy nothing here. Spreading is a custom-domain concern, where multiplexing
        // means one client is one connection.
        let pool = ConnectionPool::build(
            || {
                base_client(timeouts)
                    // Pin the S3 target to HTTP/1.1 in the client rather than relying on the
                    // server's ALPN choice: the endpoint only speaks h1.1 today, and this keeps
                    // the signed path's wire behavior fixed even if that ever changes upstream.
                    .http1_only()
                    .build()
            },
            1,
            max_concurrent_requests,
        )?;
        Ok(Self {
            pool: Arc::new(pool),
            target: Target::S3 {
                signer: SigV4Signer::new(access_key_id, secret_access_key),
                endpoint: origin,
                host,
                bucket,
            },
            per_attempt_timeout: timeouts.per_attempt,
            pacing,
            negotiated_version: Arc::new(OnceLock::new()),
            on_version_observed: None,
        })
    }

    /// Builds a fetcher that GETs objects unsigned through a Cloudflare custom domain
    /// fronting the bucket (`https://<domain>/{key}` — no bucket path segment, the domain is
    /// bucket-scoped).
    ///
    /// `access` attaches Cloudflare Access service-token headers to every GET; leave it
    /// `None` when the domain is locked by an IP allowlist instead. The remaining parameters
    /// mean exactly what they mean on [`Self::new`]. Fails if the domain is not a bare
    /// `scheme://host[:port]` origin — the object path is appended by this fetcher, and a
    /// path-bearing domain would silently double it.
    ///
    /// `connections` is how many HTTP/2 connections the GETs are spread over, and
    /// `max_concurrent_requests` is the in-flight cap across all of them. One is the multiplexed
    /// shape this target exists for; more than one is how a caller gets past the edge's
    /// per-connection stream limit, since one client is one connection and hyper opens no
    /// second one when the first saturates. It is also how a caller stops one connection from
    /// being a single point of failure: when a connection drops, every GET riding it fails
    /// together, which matters where R2 has no fallback.
    ///
    /// The domain rides Cloudflare's h2-capable edge, so this client differs from the S3 one
    /// in its HTTP/2 posture (all three knobs are inert on an endpoint that only offers
    /// http/1.1 via ALPN, which also keeps this constructor honest against a non-h2 origin):
    /// - adaptive flow-control windows — the defaults are sized well under the bandwidth-delay
    ///   product of an intercontinental path, and would cap a multi-MB tail object far below the
    ///   link's actual capacity;
    /// - keep-alive pings, including while idle — the single multiplexed connection must survive
    ///   the gaps between request waves, or every wave re-pays the TLS handshake and
    ///   congestion-window ramp that connection reuse exists to avoid.
    pub fn new_custom_domain(
        domain: &str,
        access: Option<CfAccessCredentials>,
        timeouts: FetchTimeouts,
        pacing: RetryPacing,
        max_concurrent_requests: Option<usize>,
        connections: usize,
    ) -> Result<Self, String> {
        let (origin, host) =
            parse_target_origin(domain, "custom domain", "https://witness.example.com")?;
        // An Access service token is a bearer credential; plaintext would put it on the wire in
        // the clear on every GET. Loopback stays allowed — that is the mock and port-forward
        // shape, not an exposure.
        if access.is_some() && origin.starts_with("http://") && !is_loopback_host(&host) {
            return Err("Refusing to send Cloudflare Access credentials over plaintext http:// \
                 to a non-loopback host: give --r2-custom-domain an https:// origin"
                .to_string());
        }
        // Built once and cloned per client: `into_header_map` validates the credential, and
        // failing that validation is a property of the credential, not of a given connection.
        let headers = access.map(CfAccessCredentials::into_header_map).transpose()?;
        let connections = connections.max(1);
        // Each client's own idle bound: the fetcher-wide bound divided the same way the permits
        // are, so holding more clients cannot multiply the sockets the h1.1 fallback may keep.
        let idle_per_client = per_connection(
            max_concurrent_requests.unwrap_or(MAX_IDLE_CONNECTIONS_PER_HOST),
            connections,
        );
        let build = || {
            let mut builder = base_client(timeouts)
                // Cloudflare's Browser Integrity Check, on by default on many zones, challenges
                // requests that carry no user agent — which would arrive here as a non-retryable
                // 403 on every GET. It also makes this traffic attributable in zone analytics.
                .user_agent(concat!("stateless-r2/", env!("CARGO_PKG_VERSION")))
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Duration::from_secs(30))
                .http2_keep_alive_while_idle(true)
                // Keep-alive pings hold the connection open at the protocol level, but the pool
                // reaps idle connections on a 90s default of its own — shorter than the gaps
                // between request waves that these multiplexed connections exist to survive.
                .pool_idle_timeout(None)
                // Paired with the line above: without an idle timeout, an unbounded idle pool
                // would never release a socket. Inert on h2 (one connection per client); the
                // bound that matters is on the h1.1 path this client silently falls back to
                // against a non-h2 origin.
                .pool_max_idle_per_host(idle_per_client)
                // Stated rather than inherited: with keep-alive pings on, this is what bounds
                // how long a blackholed connection keeps accepting doomed streams.
                .http2_keep_alive_timeout(Duration::from_secs(20));
            if let Some(headers) = &headers {
                // On the client, not per attempt: authentication is then a property of every
                // request this fetcher makes, and an unusable credential fails at construction
                // instead of once per GET as a retryable transport error.
                builder = builder.default_headers(headers.clone());
            }
            builder.build()
        };
        if let Some(per_connection) =
            Self::concurrency_over_edge_stream_limit(max_concurrent_requests, connections)
        {
            warn!(
                per_connection,
                connections = connections.max(1),
                edge_stream_limit = CLOUDFLARE_MAX_CONCURRENT_STREAMS,
                "R2 custom-domain concurrency over-subscribes the edge's per-connection HTTP/2 \
                 stream limit: the surplus queues inside the connection rather than on the \
                 semaphore, where the wait escapes the queue-wait metric and still counts \
                 against the per-attempt timeout. Lower the concurrency or raise the \
                 connection count."
            );
        }
        Ok(Self {
            pool: Arc::new(ConnectionPool::build(build, connections, max_concurrent_requests)?),
            target: Target::CustomDomain { origin },
            per_attempt_timeout: timeouts.per_attempt,
            pacing,
            negotiated_version: Arc::new(OnceLock::new()),
            on_version_observed: None,
        })
    }

    /// Fetches the primary witness object for `(number, hash)`, retrying retryable failures.
    ///
    /// Transport/429/5xx failures are retried up to `max_attempts` total attempts, paced by
    /// the constructed [`RetryPacing`] with jittered doubling — jitter keeps parallel readers
    /// (several typically slice a block range) from retrying in lockstep through a shared R2
    /// brownout. `on_retry` fires once per retry, for the caller's metrics.
    ///
    /// With `deadline = Some(d)`, each attempt's HTTP timeout is clamped to the remaining
    /// budget and the loop surfaces the current error instead of starting a backoff sleep
    /// that would overrun `d`. The fetcher never sleeps after the *final* failure — surfaced
    /// failure pacing is reader policy, not transport policy.
    pub async fn get_block_object(
        &self,
        number: u64,
        hash: impl Display,
        max_attempts: usize,
        deadline: Option<Instant>,
        on_retry: impl Fn(),
    ) -> Result<FetchedObject, R2GetError> {
        let key = keys::block_object_key(number, hash);
        let mut backoff = self.pacing.schedule();
        let mut attempt = 0usize;
        let mut queue_wait = Duration::ZERO;

        loop {
            attempt += 1;
            // Permit scoped to the GET itself — holding it across the backoff sleep would
            // waste capacity other fetches could use.
            let outcome = {
                let queued = Instant::now();
                // The connection is chosen per attempt, not per fetch, so a retry lands on a
                // different one than the attempt that just failed: one client is one
                // connection, so retrying onto the same one retries into the same fault.
                let (connection, permit) = match self.pool.acquire_or_wait_on() {
                    Ok(taken) => taken,
                    // Every connection full. A deadline bounds this wait too, since under
                    // saturation the caller's budget must stay available for its fallback
                    // rather than drain here.
                    Err(connection) => {
                        let waited = match deadline {
                            None => connection.permits.acquire().await,
                            Some(d) => {
                                match tokio::time::timeout_at(
                                    d.into(),
                                    connection.permits.acquire(),
                                )
                                .await
                                {
                                    Ok(acquired) => acquired,
                                    Err(_) => return Err(R2GetError::Deadline { number, key }),
                                }
                            }
                        };
                        (connection, waited.expect("semaphore is never closed"))
                    }
                };
                queue_wait += queued.elapsed();
                let _permit = permit;
                self.get_object(connection, number, &key, deadline).await
            };
            match outcome {
                Ok(bytes) => return Ok(FetchedObject { bytes, queue_wait }),
                Err(e) => {
                    if !e.is_retryable() || attempt >= max_attempts {
                        return Err(e);
                    }
                    let sleep_ms = backoff.next_sleep_ms();
                    if deadline
                        .is_some_and(|d| Instant::now() + Duration::from_millis(sleep_ms) >= d)
                    {
                        return Err(e);
                    }
                    on_retry();
                    // Debug, not warn: callers count retries via `on_retry` and log one line
                    // per failed fetch, so per-attempt warnings only multiply it in a brownout.
                    debug!(
                        number, %key, attempt, sleep_ms, error = %e,
                        "R2 witness GET failed, backing off",
                    );
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                }
            }
        }
    }

    /// Builds one attempt's request for this fetcher's target: the signed S3 layout
    /// (`/{bucket}/{key}` plus freshly-signed SigV4 headers) or the unsigned custom-domain
    /// layout (`/{key}`, whose only credentials are the client's default headers).
    ///
    /// Called per attempt because a SigV4 signature is timestamped and cannot be reused.
    fn request(&self, connection: &Connection, key: &str) -> reqwest::RequestBuilder {
        let http = &connection.http;
        match &self.target {
            Target::S3 { signer, endpoint, host, bucket } => {
                let canonical_uri = encode_uri_path(bucket, key);
                // Signed-payload mode with an empty body: x-amz-content-sha256 = sha256("").
                let signed = signer.sign("GET", host, &canonical_uri, "", &[], b"", Utc::now());
                signed.into_iter().fold(
                    http.get(format!("{endpoint}{canonical_uri}")),
                    |request, (name, value)| request.header(name, value),
                )
            }
            Target::CustomDomain { origin } => {
                http.get(format!("{origin}{}", encode_key_path(key)))
            }
        }
    }

    /// Performs one GET against this fetcher's target and classifies the response. No retry.
    async fn get_object(
        &self,
        connection: &Connection,
        number: u64,
        key: &str,
        deadline: Option<Instant>,
    ) -> Result<Bytes, R2GetError> {
        let mut request = self.request(connection, key);
        // Clamp the attempt to the remaining budget; an already-expired deadline degrades to
        // a floor timeout whose transport error the retry loop then surfaces as out-of-time.
        if let Some(deadline) = deadline {
            let remaining =
                deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            request = request.timeout(self.per_attempt_timeout.min(remaining));
        }
        let transport = |source: reqwest::Error| {
            let key = key.to_string();
            if source.is_connect() {
                R2GetError::Connect { number, key, source }
            } else {
                R2GetError::Transport { number, key, source }
            }
        };
        let response = request.send().await.map_err(transport)?;
        self.observe_version(response.version());

        let status = response.status();
        if status.is_success() {
            return response.bytes().await.map_err(transport);
        }
        let code = status.as_u16();
        let mut body = response.text().await.unwrap_or_default();
        // Cap the body carried in the error (and re-printed by the retry `warn!`): real R2 error
        // bodies are a few hundred bytes of XML, but a misconfigured endpoint fronted by a
        // verbose proxy can return arbitrarily large HTML.
        if body.len() > MAX_ERROR_BODY_BYTES {
            let mut end = MAX_ERROR_BODY_BYTES;
            while !body.is_char_boundary(end) {
                end -= 1;
            }
            body.truncate(end);
        }
        // A 404 usually means the object is absent (`NoSuchKey`) — but S3 also 404s a missing
        // *bucket*, which is operator misconfiguration, not a data gap; keep those apart by
        // parsing the S3 XML error code. A 404 with no parseable code (a proxy's bare 404, a
        // truncated body) still counts as Missing: for a correctly configured endpoint that is
        // by far the likeliest cause, and misreading a config error as Missing only changes
        // the caller's metric kind, not the retry behavior. Custom-domain 404s carry no S3
        // XML at all, so they classify as Missing through that same arm — also the right
        // default there, where an absent object is the only routine 404.
        if code == 404 && s3_error_code(&body).is_none_or(|c| c == "NoSuchKey") {
            return Err(R2GetError::Missing { number, key: key.to_string() });
        }
        let key = key.to_string();
        if is_throttle_status(code) {
            Err(R2GetError::Throttled { number, key, status: code, body })
        } else {
            Err(R2GetError::Status { number, key, status: code, body })
        }
    }
}

/// Extracts the value of the first `<Code>…</Code>` element from an S3 XML error body, e.g.
/// `NoSuchKey` / `NoSuchBucket`. `None` when the body carries no such element (non-XML proxy
/// response, truncation that ate the element).
fn s3_error_code(body: &str) -> Option<&str> {
    let start = body.find("<Code>")? + "<Code>".len();
    let len = body[start..].find("</Code>")?;
    Some(&body[start..start + len])
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stateless_test_utils::mock_r2::{mock_r2, mock_r2_capturing, mock_r2_held};

    use super::*;

    /// Attempt budget used by the exhaust-path tests (the pipeline reader's sizing).
    const MAX_ATTEMPTS: usize = 9;

    /// Millisecond-scale retry pacing so the retry-path tests run fast.
    fn test_pacing() -> RetryPacing {
        RetryPacing { initial: Duration::from_millis(5), max: Duration::from_millis(20) }
    }

    fn fetcher(endpoint: &str) -> R2ObjectFetcher {
        fetcher_with(endpoint, None, test_pacing())
    }

    fn test_timeouts() -> FetchTimeouts {
        FetchTimeouts { per_attempt: Duration::from_secs(5), connect: DEFAULT_CONNECT_TIMEOUT }
    }

    fn fetcher_with(endpoint: &str, limit: Option<usize>, pacing: RetryPacing) -> R2ObjectFetcher {
        R2ObjectFetcher::new(
            endpoint,
            "witness-test".to_string(),
            "ak".to_string(),
            "sk".to_string(),
            test_timeouts(),
            pacing,
            limit,
        )
        .unwrap()
    }

    async fn fetch(endpoint: &str) -> Result<FetchedObject, R2GetError> {
        fetcher(endpoint).get_block_object(1, "0xhash", MAX_ATTEMPTS, None, || ()).await
    }

    #[test]
    fn rejects_endpoint_with_path() {
        // A bucket-in-path URL is the classic misconfiguration; construction must fail fast.
        let err = R2ObjectFetcher::new(
            "https://acc.r2.cloudflarestorage.com/witness-mainnet",
            "witness-mainnet".to_string(),
            "ak".to_string(),
            "sk".to_string(),
            test_timeouts(),
            test_pacing(),
            None,
        )
        .unwrap_err();
        assert!(err.contains("Invalid R2 endpoint"));
    }

    #[tokio::test]
    async fn success_returns_body_bytes() {
        let (endpoint, hits) = mock_r2(vec![(200, "witness bytes")]).await;
        let fetched = fetch(&endpoint).await.expect("200 must succeed");
        assert_eq!(fetched.bytes.as_ref(), b"witness bytes");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "a successful fetch must take exactly one GET");
    }

    #[tokio::test]
    async fn status_4xx_surfaces_without_retry() {
        let (endpoint, hits) = mock_r2(vec![(403, "SignatureDoesNotMatch")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Status { status: 403, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "4xx must not be retried");
    }

    #[tokio::test]
    async fn missing_404_surfaces_without_retry() {
        let (endpoint, hits) = mock_r2(vec![(404, "<Code>NoSuchKey</Code>")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Missing { number: 1, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "404 must not be retried");
    }

    #[tokio::test]
    async fn missing_bucket_404_is_a_config_error_not_a_gap() {
        let (endpoint, _) = mock_r2(vec![(404, "<Code>NoSuchBucket</Code>")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Status { status: 404, .. }), "{err}");
    }

    /// Any parseable S3 code other than `NoSuchKey` on a 404 is not a data gap; a 404 with no
    /// parseable code (bare proxy 404, truncated body) still counts as Missing.
    #[tokio::test]
    async fn only_no_such_key_and_bare_404s_are_missing() {
        let (endpoint, _) = mock_r2(vec![(404, "<Code>AccessDenied</Code>")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Status { status: 404, .. }), "{err}");

        let (endpoint, _) = mock_r2(vec![(404, "<html>not found</html>")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Missing { .. }), "{err}");
    }

    #[test]
    fn s3_error_code_parses_real_and_degenerate_bodies() {
        let real = r#"<?xml version="1.0" encoding="UTF-8"?>
            <Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>"#;
        assert_eq!(s3_error_code(real), Some("NoSuchKey"));
        assert_eq!(s3_error_code("<Code>NoSuchBucket</Code>"), Some("NoSuchBucket"));
        assert_eq!(s3_error_code(""), None);
        assert_eq!(s3_error_code("<html>gateway error</html>"), None);
        // Truncation that ate the closing tag must not panic or misparse.
        assert_eq!(s3_error_code("<Error><Code>NoSuchBu"), None);
    }

    #[tokio::test]
    async fn throttled_5xx_retries_until_a_deterministic_answer() {
        let (endpoint, hits) =
            mock_r2(vec![(503, "ServiceUnavailable"), (503, "ServiceUnavailable"), (403, "")])
                .await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Status { status: 403, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 3, "5xx must be retried, 4xx must stop the loop");
    }

    /// The injected pacing actually paces retries: with `initial = 50ms`, the sleep between
    /// the throttled first attempt and the second must be at least 50ms (jitter only adds).
    #[tokio::test]
    async fn retries_are_paced_by_the_injected_pacing() {
        let (endpoint, hits) = mock_r2(vec![(503, "ServiceUnavailable"), (404, "")]).await;
        let fetcher = fetcher_with(
            &endpoint,
            None,
            RetryPacing { initial: Duration::from_millis(50), max: Duration::from_millis(200) },
        );
        let started = Instant::now();
        let err =
            fetcher.get_block_object(1, "0xhash", MAX_ATTEMPTS, None, || ()).await.unwrap_err();
        assert!(matches!(err, R2GetError::Missing { .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(
            started.elapsed() >= Duration::from_millis(50),
            "retry surfaced before the pacing's initial backoff elapsed",
        );
    }

    #[tokio::test]
    async fn persistent_5xx_exhausts_attempts_and_surfaces_throttled() {
        let (endpoint, hits) = mock_r2(vec![(503, "overloaded")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Throttled { status: 503, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), MAX_ATTEMPTS, "exactly max_attempts GETs");
    }

    /// `on_retry` fires once per retry — attempts minus one.
    #[tokio::test]
    async fn on_retry_fires_once_per_retry() {
        let (endpoint, _) = mock_r2(vec![(503, "overloaded")]).await;
        let retries = AtomicUsize::new(0);
        let err = fetcher(&endpoint)
            .get_block_object(1, "0xhash", 4, None, || {
                retries.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .unwrap_err();
        assert!(matches!(err, R2GetError::Throttled { .. }), "{err}");
        assert_eq!(retries.load(Ordering::SeqCst), 3, "4 attempts = 3 retries");
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let (endpoint, hits) = mock_r2(vec![(301, "moved")]).await;
        let err = fetch(&endpoint).await.unwrap_err();
        assert!(matches!(err, R2GetError::Status { status: 301, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// A deadline too tight for another backoff sleep surfaces the current retryable error
    /// instead of sleeping through it: with pacing `initial = 1s` and a ~50ms budget, the
    /// first 503 must surface immediately after one GET.
    #[tokio::test]
    async fn deadline_stops_retries_before_the_backoff_sleep() {
        let (endpoint, hits) = mock_r2(vec![(503, "overloaded")]).await;
        let fetcher = fetcher_with(
            &endpoint,
            None,
            RetryPacing { initial: Duration::from_secs(1), max: Duration::from_secs(1) },
        );
        let started = Instant::now();
        let deadline = Instant::now() + Duration::from_millis(50);
        let err = fetcher
            .get_block_object(1, "0xhash", MAX_ATTEMPTS, Some(deadline), || ())
            .await
            .unwrap_err();
        assert!(matches!(err, R2GetError::Throttled { status: 503, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "no retry fits inside the deadline");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the loop slept through the deadline ({:?})",
            started.elapsed(),
        );
    }

    /// An already-expired deadline degrades to a floor per-attempt timeout: the GET fails as
    /// a transport timeout and surfaces without any backoff sleep.
    #[tokio::test]
    async fn expired_deadline_surfaces_a_transport_error_fast() {
        // Holds every response far past the floor timeout.
        let (endpoint, _) = mock_r2_held(404, Duration::from_secs(5)).await;
        let started = Instant::now();
        let deadline = Instant::now() - Duration::from_secs(1);
        let err = fetcher(&endpoint)
            .get_block_object(1, "0xhash", MAX_ATTEMPTS, Some(deadline), || ())
            .await
            .unwrap_err();
        assert!(matches!(err, R2GetError::Transport { .. }), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expired deadline must fail fast ({:?})",
            started.elapsed(),
        );
    }

    /// Connection-establishment failures surface as `Connect` (the mitigation-detection
    /// kind) and are bounded by [`CONNECT_TIMEOUT`] rather than the full attempt timeout.
    /// Loopback port 1 (tcpmux, which nothing serves) refuses at once. 192.0.2.1 (TEST-NET-1)
    /// is unroutable: the connect either errors immediately or blackholes until the connect
    /// timeout — both must classify as `Connect`, fast. A transparent proxy (a VPN in TUN mode)
    /// accepts every TCP connection, so there 192.0.2.1 never fails to connect and only the
    /// loopback case runs. A proxy set in the environment cannot interfere: test clients
    /// ignore it (see `base_client`).
    #[tokio::test]
    async fn unreachable_endpoint_surfaces_connect_kind_fast() {
        let mut endpoints = vec!["http://127.0.0.1:1".to_string()];
        let unroutable = "192.0.2.1:81";
        let intercepted = tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT * 2,
            tokio::net::TcpStream::connect(unroutable),
        )
        .await
        .is_ok_and(|connected| connected.is_ok());
        if intercepted {
            #[allow(clippy::print_stderr)] // Transparent-proxy skip notice in test.
            {
                eprintln!("{unroutable} accepts connections here (a transparent proxy?): skipped");
            }
        } else {
            endpoints.push(format!("http://{unroutable}"));
        }

        for endpoint in endpoints {
            let r2 = fetcher(&endpoint);
            let started = Instant::now();
            let err = r2.get_block_object(1, "0xhash", 1, None, || ()).await.unwrap_err();
            assert!(matches!(err, R2GetError::Connect { .. }), "{endpoint}: {err}");
            assert_eq!(err.kind(), "connect");
            assert!(
                started.elapsed() < DEFAULT_CONNECT_TIMEOUT + Duration::from_millis(500),
                "{endpoint}: connect failure must be bounded by the connect timeout ({:?})",
                started.elapsed(),
            );
        }
    }

    /// A fetch whose deadline expires while queued for a permit surfaces `Deadline`
    /// promptly instead of waiting out the holder — the queue wait must not consume the
    /// budget the caller reserved for its fallback.
    #[tokio::test]
    async fn queued_fetch_surfaces_deadline_before_permit_frees() {
        let (endpoint, _) = mock_r2_held(404, Duration::from_secs(3)).await;
        let fetcher = fetcher_with(&endpoint, Some(1), test_pacing());

        // Occupy the single permit with a long-held GET.
        let holder = {
            let fetcher = fetcher.clone();
            tokio::spawn(async move { fetcher.get_block_object(1, "0xhold", 1, None, || ()).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;

        let started = Instant::now();
        let deadline = Instant::now() + Duration::from_millis(150);
        let err =
            fetcher.get_block_object(2, "0xqueued", 1, Some(deadline), || ()).await.unwrap_err();
        assert!(matches!(err, R2GetError::Deadline { number: 2, .. }), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "queued fetch must surface at its deadline, not the holder's ({:?})",
            started.elapsed(),
        );
        let _ = holder.await;
    }

    fn try_custom_fetcher(
        domain: &str,
        access: Option<CfAccessCredentials>,
    ) -> Result<R2ObjectFetcher, String> {
        R2ObjectFetcher::new_custom_domain(domain, access, test_timeouts(), test_pacing(), None, 1)
    }

    fn custom_fetcher(domain: &str, access: Option<CfAccessCredentials>) -> R2ObjectFetcher {
        try_custom_fetcher(domain, access).unwrap()
    }

    fn custom_fetcher_with(
        domain: &str,
        max: Option<usize>,
        connections: usize,
    ) -> R2ObjectFetcher {
        R2ObjectFetcher::new_custom_domain(
            domain,
            None,
            test_timeouts(),
            test_pacing(),
            max,
            connections,
        )
        .unwrap()
    }

    /// A credential that cannot be a header value fails at construction, by flag name and
    /// without echoing the value. Left to `send()` it becomes a reqwest builder error, which
    /// classifies as retryable `Transport` — so every GET would burn the full retry ramp
    /// forever and no startup failure would ever name the real cause.
    #[test]
    fn access_credential_with_a_control_byte_fails_construction_without_echoing_it() {
        let err = try_custom_fetcher(
            "https://witness.example.com",
            Some(CfAccessCredentials {
                client_id: "tok-3f1.access".to_string(),
                // The shape of `$(cat secret.txt)` or an unquoted env-file line.
                client_secret: "sec-9a2\n".to_string(),
            }),
        )
        .expect_err("a trailing newline cannot be a header value");
        assert!(err.contains("--r2-access-client-secret"), "{err}");
        assert!(!err.contains("sec-9a2"), "the secret must never reach a log line: {err}");
    }

    /// An IPv6 loopback origin is still loopback. `Url::host_str` keeps the brackets on an
    /// IPv6 host, so the origin `parse_endpoint` rebuilds stays a parseable authority and the
    /// loopback check still recognises it — a plaintext port-forward to `[::1]` is the same
    /// mock shape as `127.0.0.1` and must not be refused as an exposure.
    #[test]
    fn ipv6_loopback_origins_survive_the_round_trip() {
        let creds = || {
            Some(CfAccessCredentials {
                client_id: "tok-3f1.access".to_string(),
                client_secret: "sec-9a2".to_string(),
            })
        };
        for origin in ["http://[::1]:8080", "http://[::1]"] {
            let f = try_custom_fetcher(origin, creds())
                .unwrap_or_else(|e| panic!("{origin} must be accepted as loopback: {e}"));
            assert_eq!(f.origin(), origin, "brackets must survive the origin rebuild");
        }
        // The non-loopback IPv6 case still refuses plaintext credentials.
        let err = try_custom_fetcher("http://[2001:db8::1]:8080", creds())
            .expect_err("a public IPv6 host over plaintext must be refused");
        assert!(err.contains("plaintext"), "{err}");
    }

    /// Access tokens are bearer credentials, so a plaintext non-loopback origin is refused
    /// rather than putting them on the wire in the clear on every GET.
    #[test]
    fn access_credentials_are_refused_over_plaintext_to_a_remote_host() {
        let access = || {
            Some(CfAccessCredentials {
                client_id: "tok-3f1.access".to_string(),
                client_secret: "sec-9a2".to_string(),
            })
        };
        let err = try_custom_fetcher("http://witness.example.com", access())
            .expect_err("plaintext + credentials to a remote host must be refused");
        assert!(err.contains("plaintext"), "{err}");

        // Loopback stays usable: that is the mock and port-forward shape, and every
        // custom-domain test here depends on it.
        for loopback in ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"] {
            try_custom_fetcher(loopback, access())
                .unwrap_or_else(|e| panic!("{loopback} must be allowed: {e}"));
        }
        // Plaintext without credentials has nothing to leak.
        custom_fetcher("http://witness.example.com", None);
    }

    /// A scheme reqwest cannot drive is rejected at construction on both targets; left alone it
    /// surfaces per GET as a retryable transport error, retrying a permanently broken URL.
    #[test]
    fn non_http_schemes_are_rejected_on_both_targets() {
        let custom =
            try_custom_fetcher("ftp://witness.example.com", None).expect_err("ftp is not drivable");
        assert!(custom.contains("only http and https"), "{custom}");

        let s3 = R2ObjectFetcher::new(
            "ftp://acc.r2.cloudflarestorage.com",
            "witness-mainnet".to_string(),
            "ak".to_string(),
            "sk".to_string(),
            test_timeouts(),
            test_pacing(),
            None,
        )
        .expect_err("ftp is not drivable");
        assert!(s3.contains("only http and https"), "{s3}");
    }

    /// The custom-domain target degrades to HTTP/1.1 in silence against any origin that does
    /// not offer h2 over ALPN — and every mock in this suite is exactly such an origin, so the
    /// green tests here *are* the degraded path. Pinning that keeps it visible: the protocol
    /// actually negotiated is observable, rather than inferred from the configured target.
    #[tokio::test]
    async fn custom_domain_reports_the_protocol_it_actually_negotiated() {
        let (domain, _hits) = mock_r2(vec![(200, "witness bytes")]).await;
        let fetcher = custom_fetcher(&domain, None);
        assert_eq!(fetcher.negotiated_http_version(), None, "nothing observed before a request");

        fetcher
            .get_block_object(2500, "0xblock", MAX_ATTEMPTS, None, || ())
            .await
            .expect("200 must succeed");
        assert_eq!(
            fetcher.negotiated_http_version(),
            Some("http/1.1"),
            "the plaintext mock cannot offer h2, and that must be visible rather than assumed"
        );
    }

    /// The advisory covers over-subscription only, and measures it per connection — spreading
    /// the same concurrency over more connections is precisely the fix, so it must clear the
    /// warning. Exactly at the limit every permit maps to a stream slot, which is the sizing
    /// the flag documentation asks for; warning there would fire on a correct configuration,
    /// and warning on unlimited would fire on the default.
    #[test]
    fn edge_stream_limit_advisory_covers_per_connection_over_subscription() {
        let over = R2ObjectFetcher::concurrency_over_edge_stream_limit;
        const LIMIT: usize = CLOUDFLARE_MAX_CONCURRENT_STREAMS;
        assert_eq!(over(None, 1), None, "unlimited is the default, not a misconfiguration");
        assert_eq!(over(Some(LIMIT), 1), None, "at the limit is the intended sizing");
        assert_eq!(
            over(Some(LIMIT + 1), 1),
            Some(LIMIT + 1),
            "one past the limit is one GET queued where the queue cannot be seen"
        );
        assert_eq!(over(Some(4 * LIMIT), 4), None, "spreading it over four connections fits");
        assert_eq!(
            over(Some(4 * LIMIT + 4), 4),
            Some(LIMIT + 1),
            "the warning reports the per-connection share, not the configured total"
        );
        assert_eq!(over(Some(LIMIT + 1), 0), Some(LIMIT + 1), "zero connections is read as one");
    }

    /// The cap is fetcher-wide and the semaphores are per connection, so the split has to round
    /// up: rounding down would give some connection zero permits and wedge every GET routed to
    /// it, which is a worse failure than a total that overshoots by less than the connection
    /// count.
    #[test]
    fn concurrency_splits_across_connections_rounding_up() {
        assert_eq!(per_connection_permits(Some(48), 8), 6, "an even split is exact");
        assert_eq!(per_connection_permits(Some(3), 4), 1, "never zero, so no connection wedges");
        assert_eq!(per_connection_permits(Some(0), 1), 1, "a zero cap clamps rather than wedges");
        assert_eq!(per_connection_permits(Some(10), 0), 10, "zero connections is read as one");
        assert_eq!(
            per_connection_permits(None, 8),
            Semaphore::MAX_PERMITS,
            "unlimited stays unlimited per connection rather than being divided into a cap"
        );
    }

    /// Round-robin, and per attempt rather than per fetch: a retry has to be able to leave a
    /// connection that just failed, since one connection is one client and a dropped connection
    /// takes every GET riding it down together.
    #[tokio::test]
    async fn connections_are_handed_out_round_robin() {
        let fetcher = custom_fetcher_with("https://witness.example.com", Some(12), 3);
        assert_eq!(fetcher.connections(), 3);
        let taken: Vec<_> =
            (0..6).map(|_| fetcher.pool.acquire_or_wait_on().expect("free")).collect();
        let cycle: Vec<*const Connection> =
            taken.iter().map(|(connection, _)| std::ptr::from_ref(*connection)).collect();
        assert_eq!(cycle[..3], cycle[3..], "the cursor wraps rather than drifting");
        assert_eq!(
            cycle[..3].iter().collect::<std::collections::HashSet<_>>().len(),
            3,
            "consecutive attempts land on distinct connections"
        );
    }

    /// The deployment shape this flag exists for — 16 connections under a cap of 1024 — must
    /// spread evenly, both while filling and once saturated.
    ///
    /// The saturated half is the one worth pinning. Handing out a connection and choosing the
    /// one to wait on used to be two calls, so a saturated attempt stepped the cursor twice,
    /// and a stride sharing a factor with the connection count reaches only some of them:
    /// at 16 connections a stride of two left half of them never waited on, while the other
    /// half took every waiter.
    #[tokio::test]
    async fn a_saturated_pool_spreads_evenly_over_every_connection() {
        const CONNECTIONS: usize = 16;
        const CAP: usize = 1024;
        let share = CAP / CONNECTIONS;

        let fetcher = custom_fetcher_with("https://witness.example.com", Some(CAP), CONNECTIONS);
        let base = std::ptr::from_ref(&fetcher.pool.connections[0]) as usize;
        let index = |c: &Connection| {
            (std::ptr::from_ref(c) as usize - base) / std::mem::size_of::<Connection>()
        };

        // Filling to the cap: the permits divide exactly, so every connection must end at its
        // share — anything else means the cap leaked or a connection was skipped.
        let mut held = Vec::new();
        let mut taken = [0usize; CONNECTIONS];
        for _ in 0..CAP {
            let (connection, permit) =
                fetcher.pool.acquire_or_wait_on().expect("room below the cap");
            taken[index(connection)] += 1;
            held.push(permit);
        }
        assert_eq!(taken, [share; CONNECTIONS], "the cap must divide evenly across connections");

        // Saturated: every further arrival is told which connection to wait on, and those must
        // rotate over all of them rather than a subset.
        let mut waiting = [0usize; CONNECTIONS];
        for _ in 0..CONNECTIONS * 4 {
            let connection =
                fetcher.pool.acquire_or_wait_on().expect_err("the cap is fully subscribed");
            waiting[index(connection)] += 1;
        }
        assert_eq!(waiting, [4; CONNECTIONS], "waiters must rotate over every connection");
    }

    /// A full connection is skipped rather than queued behind.
    ///
    /// Committing to the cursor's pick and then waiting on its semaphore would partition one
    /// budget of `max` into `N` budgets of `max/N` — distinctly worse queueing at the same
    /// offered load — and would strand a GET behind a connection whose permits are held by a
    /// slow transfer while another connection sits idle.
    #[tokio::test]
    async fn a_saturated_connection_is_skipped_while_another_has_room() {
        // Two connections, one permit each.
        let fetcher = custom_fetcher_with("https://witness.example.com", Some(2), 2);
        let (first, _first_permit) = fetcher.pool.acquire_or_wait_on().expect("both free");

        let (second, _second_permit) = fetcher.pool.acquire_or_wait_on().expect("one still free");
        assert!(!std::ptr::eq(first, second), "the free connection is the one handed out");

        assert!(
            fetcher.pool.acquire_or_wait_on().is_err(),
            "with both full, nothing is handed out"
        );
        // And the cursor still names one to wait on rather than deadlocking the caller.
        assert!(fetcher.pool.acquire_or_wait_on().unwrap_err().permits.try_acquire().is_err());
    }

    /// Cloudflare's Browser Integrity Check challenges user-agent-less requests, which would
    /// arrive as a non-retryable 403 on every GET, sending every block to the RPC fallback.
    #[tokio::test]
    async fn custom_domain_sends_a_user_agent() {
        let (domain, _hits, heads) = mock_r2_capturing(vec![(200, "witness bytes")]).await;
        custom_fetcher(&domain, None)
            .get_block_object(2500, "0xblock", MAX_ATTEMPTS, None, || ())
            .await
            .expect("200 must succeed");
        let head = heads.lock().unwrap()[0].to_lowercase();
        assert!(head.contains("user-agent: stateless-r2/"), "{head}");
    }

    #[test]
    fn custom_domain_rejects_origin_with_path() {
        // The fetcher appends the object path itself; a path-bearing domain would silently
        // double it, so construction must fail fast (same policy as the S3 endpoint).
        let err =
            try_custom_fetcher("https://witness.example.com/witness-mainnet", None).unwrap_err();
        assert!(err.contains("Invalid R2 custom domain"), "{err}");
    }

    /// The custom-domain wire shape: `GET /{key}` with no bucket segment, no SigV4
    /// `authorization`, and no Access headers unless configured.
    #[tokio::test]
    async fn custom_domain_gets_bare_key_path_unsigned() {
        let (domain, hits, heads) = mock_r2_capturing(vec![(200, "witness bytes")]).await;
        let fetched = custom_fetcher(&domain, None)
            .get_block_object(2500, "0xblock", MAX_ATTEMPTS, None, || ())
            .await
            .expect("200 must succeed");
        assert_eq!(fetched.bytes.as_ref(), b"witness bytes");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let head = heads.lock().unwrap()[0].to_lowercase();
        assert!(head.starts_with("get /block/2000_2999/2500.0xblock http/1.1\r\n"), "{head}");
        assert!(!head.contains("authorization:"), "custom-domain GET must be unsigned: {head}");
        assert!(!head.contains("cf-access-client-id:"), "no Access headers configured: {head}");
    }

    /// The S3 wire shape stays what it was: `GET /{bucket}/{key}` carrying a SigV4
    /// `authorization` header — pinned so the custom-domain arm can never bleed into it.
    #[tokio::test]
    async fn s3_get_prefixes_the_bucket_and_signs() {
        let (endpoint, _, heads) = mock_r2_capturing(vec![(200, "witness bytes")]).await;
        fetcher(&endpoint)
            .get_block_object(2500, "0xblock", MAX_ATTEMPTS, None, || ())
            .await
            .expect("200 must succeed");
        let head = heads.lock().unwrap()[0].to_lowercase();
        assert!(
            head.starts_with("get /witness-test/block/2000_2999/2500.0xblock http/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("authorization: aws4-hmac-sha256"), "{head}");
    }

    #[tokio::test]
    async fn custom_domain_sends_access_headers_when_configured() {
        let (domain, _, heads) = mock_r2_capturing(vec![(200, "ok")]).await;
        let access = CfAccessCredentials {
            client_id: "tok-3f1.access".to_string(),
            client_secret: "sec-9a2".to_string(),
        };
        custom_fetcher(&domain, Some(access))
            .get_block_object(1, "0xhash", 1, None, || ())
            .await
            .expect("200 must succeed");
        let head = heads.lock().unwrap()[0].to_lowercase();
        assert!(head.contains("cf-access-client-id: tok-3f1.access"), "{head}");
        assert!(head.contains("cf-access-client-secret: sec-9a2"), "{head}");
        assert!(!head.contains("authorization:"), "{head}");
    }

    /// The custom-domain client shares the no-redirect policy: a 3xx (the shape of a
    /// Cloudflare Access login bounce) must surface as `Status`, not be followed into an
    /// HTML page.
    #[tokio::test]
    async fn custom_domain_redirects_are_not_followed() {
        let (domain, hits) = mock_r2(vec![(302, "login bounce")]).await;
        let err = custom_fetcher(&domain, None)
            .get_block_object(1, "0xhash", MAX_ATTEMPTS, None, || ())
            .await
            .unwrap_err();
        assert!(matches!(err, R2GetError::Status { status: 302, .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// Credentials are rebuilt per attempt: the retry after a throttle must still carry the
    /// Access pair (custom domain) / a fresh SigV4 authorization (S3) — pinned so a future
    /// hoist of header construction out of the attempt loop cannot silently strip retries.
    #[tokio::test]
    async fn retries_resend_credentials() {
        let (domain, hits, heads) = mock_r2_capturing(vec![(503, "slow"), (200, "ok")]).await;
        let access = CfAccessCredentials {
            client_id: "tok-3f1.access".to_string(),
            client_secret: "sec-9a2".to_string(),
        };
        custom_fetcher(&domain, Some(access))
            .get_block_object(1, "0xhash", MAX_ATTEMPTS, None, || ())
            .await
            .expect("retry must succeed");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let retry_head = heads.lock().unwrap()[1].to_lowercase();
        assert!(retry_head.contains("cf-access-client-id: tok-3f1.access"), "{retry_head}");
        assert!(retry_head.contains("cf-access-client-secret: sec-9a2"), "{retry_head}");

        let (endpoint, hits, heads) = mock_r2_capturing(vec![(503, "slow"), (200, "ok")]).await;
        fetcher(&endpoint)
            .get_block_object(1, "0xhash", MAX_ATTEMPTS, None, || ())
            .await
            .expect("retry must succeed");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let retry_head = heads.lock().unwrap()[1].to_lowercase();
        assert!(retry_head.contains("authorization: aws4-hmac-sha256"), "{retry_head}");
    }

    /// A custom-domain 404 carries no S3 XML; the bare body must classify as `Missing`.
    #[tokio::test]
    async fn custom_domain_bare_404_is_missing() {
        let (domain, hits) = mock_r2(vec![(404, "<html>not found</html>")]).await;
        let err = custom_fetcher(&domain, None)
            .get_block_object(1, "0xhash", MAX_ATTEMPTS, None, || ())
            .await
            .unwrap_err();
        assert!(matches!(err, R2GetError::Missing { .. }), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "404 must not be retried");
    }

    /// Neither Access half may leak through `Debug` — the fetcher (and its target) end up in
    /// startup logs via `Debug` formatting.
    #[test]
    fn access_credentials_never_leak_through_debug() {
        let access = CfAccessCredentials {
            client_id: "tok-3f1.access".to_string(),
            client_secret: "sec-9a2".to_string(),
        };
        let direct = format!("{access:?}");
        let via_fetcher = format!("{:?}", custom_fetcher("https://w.example.com", Some(access)));
        for rendered in [direct, via_fetcher] {
            assert!(!rendered.contains("tok-3f1"), "{rendered}");
            assert!(!rendered.contains("sec-9a2"), "{rendered}");
        }
    }

    /// Six concurrent fetches against a limit of 2 must never exceed two in-flight GETs.
    #[tokio::test]
    async fn concurrency_limit_bounds_in_flight_gets() {
        const LIMIT: usize = 2;
        const FETCHES: u64 = 6;

        // Responses held 50ms so fetches pile up behind the semaphore, then answered 404
        // (deterministic -> exactly one GET per fetch).
        let (endpoint, peak) = mock_r2_held(404, Duration::from_millis(50)).await;

        let fetcher = fetcher_with(&endpoint, Some(LIMIT), test_pacing());
        let mut fetches = tokio::task::JoinSet::new();
        for number in 0..FETCHES {
            let fetcher = fetcher.clone();
            fetches.spawn(async move {
                fetcher.get_block_object(number, "0xhash", MAX_ATTEMPTS, None, || ()).await
            });
        }
        while let Some(result) = fetches.join_next().await {
            let err = result.unwrap().unwrap_err();
            assert!(matches!(err, R2GetError::Missing { .. }), "{err}");
        }

        let peak = peak.load(Ordering::SeqCst);
        assert!(peak <= LIMIT, "peak in-flight GETs {peak} exceeded the limit {LIMIT}");
        // Liveness guard: with six fetches, a 2-permit semaphore, and 50ms-held responses,
        // the limit must actually be reached — otherwise this test can't have observed it.
        assert_eq!(peak, LIMIT, "expected the fetches to saturate the concurrency limit");
    }
}
