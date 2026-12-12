//! Retrying R2 witness `GET` fetcher over signed S3 API or unsigned Cloudflare custom domain.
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
const MAX_ERROR_BODY_BYTES: usize = 1024;
const MAX_IDLE_CONNECTIONS_PER_HOST: usize = 64;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
pub const CLOUDFLARE_MAX_CONCURRENT_STREAMS: usize = 100;
#[derive(Clone, Copy, Debug)]
pub struct FetchTimeouts {
    pub per_attempt: Duration,
    pub connect: Duration,
}
#[derive(Debug)]
pub enum R2GetError {
    Missing { number: u64, key: String },
    Transport { number: u64, key: String, source: reqwest::Error },
    Throttled { number: u64, key: String, status: u16, body: String },
    Status { number: u64, key: String, status: u16, body: String },
    Connect { number: u64, key: String, source: reqwest::Error },
    Deadline { number: u64, key: String },
}
impl R2GetError {
    pub const KINDS: &'static [&'static str] =
        &["missing", "transport", "throttled", "status", "connect", "deadline"];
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
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Transport { .. } | Self::Throttled { .. } | Self::Connect { .. })
    }
}
impl Display for R2GetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { number: n, key: k } => {
                write!(f, "R2 witness MISSING for block {n} (key {k}): not found (404)")
            }
            Self::Transport { number: n, key: k, source: s } => {
                write!(f, "R2 transport failure for block {n} (key {k}): {s}")
            }
            Self::Throttled { number: n, key: k, status: st, body: b } => {
                write!(f, "R2 throttled/server error {st} for block {n} (key {k}): {b}")
            }
            Self::Status { number: n, key: k, status: st, body: b } => {
                write!(f, "R2 unexpected status {st} for block {n} (key {k}): {b}")
            }
            Self::Connect { number: n, key: k, source: s } => {
                write!(f, "R2 connect/TLS failed for block {n} (key {k}): {s}")
            }
            Self::Deadline { number: n, key: k } => {
                write!(f, "R2 witness fetch for block {n} (key {k}) hit permit deadline")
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
#[derive(Clone, Copy, Debug)]
pub struct RetryPacing {
    pub initial: Duration,
    pub max: Duration,
}
impl RetryPacing {
    pub const fn new(initial: Duration, max: Duration) -> Self {
        Self { initial, max }
    }
    pub fn schedule(&self) -> BackoffSchedule {
        BackoffSchedule {
            current_ms: self.initial.as_millis() as u64,
            max_ms: self.max.as_millis() as u64,
        }
    }
}
#[derive(Clone, Debug)]
pub struct BackoffSchedule {
    current_ms: u64,
    max_ms: u64,
}
impl BackoffSchedule {
    pub fn next_sleep_ms(&mut self) -> u64 {
        let ms = (self.current_ms + fastrand::u64(0..=self.current_ms / 2)).min(self.max_ms).max(1);
        self.current_ms = (self.current_ms * 2).min(self.max_ms);
        ms
    }
}
#[derive(Debug)]
pub struct FetchedObject {
    pub bytes: Bytes,
    pub queue_wait: Duration,
}
#[derive(Clone)]
pub struct CfAccessCredentials {
    pub client_id: String,
    pub client_secret: String,
}
impl CfAccessCredentials {
    fn into_header_map(self) -> Result<HeaderMap, String> {
        let mut hs = HeaderMap::new();
        for (n, v, fl) in [
            ("cf-access-client-id", self.client_id, "--r2-access-client-id"),
            ("cf-access-client-secret", self.client_secret, "--r2-access-client-secret"),
        ] {
            let mut hv = HeaderValue::from_str(&v)
                .map_err(|_| format!("{fl} is not a valid HTTP header value"))?;
            hv.set_sensitive(true);
            hs.insert(HeaderName::from_static(n), hv);
        }
        Ok(hs)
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
#[derive(Clone, Debug)]
enum Target {
    S3 { signer: SigV4Signer, endpoint: String, host: String, bucket: String },
    CustomDomain { origin: String },
}
fn parse_target_origin(input: &str, label: &str, ex: &str) -> Result<(String, String), String> {
    let (origin, host) = parse_endpoint(input);
    if host.is_empty() {
        return Err(format!("Invalid R2 {label}: expected bare scheme://host origin, e.g. {ex}"));
    }
    if !origin.starts_with("https://") && !origin.starts_with("http://") {
        return Err(format!("Invalid R2 {label}: only http and https are supported, e.g. {ex}"));
    }
    Ok((origin, host))
}
fn version_label(v: reqwest::Version) -> &'static str {
    match v {
        x if x == reqwest::Version::HTTP_09 => "http/0.9",
        x if x == reqwest::Version::HTTP_10 => "http/1.0",
        x if x == reqwest::Version::HTTP_11 => "http/1.1",
        x if x == reqwest::Version::HTTP_2 => "h2",
        x if x == reqwest::Version::HTTP_3 => "h3",
        _ => "other",
    }
}
fn is_loopback_host(host: &str) -> bool {
    let bare = host.strip_prefix('[').map_or_else(
        || host.split(':').next().unwrap_or(host),
        |r| r.split(']').next().unwrap_or(r),
    );
    bare.eq_ignore_ascii_case("localhost") ||
        bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}
fn base_client(t: FetchTimeouts) -> reqwest::ClientBuilder {
    let b = Client::builder()
        .timeout(t.per_attempt)
        .connect_timeout(t.connect)
        .redirect(reqwest::redirect::Policy::none());
    #[cfg(test)]
    let b = b.no_proxy();
    b
}
fn per_connection(budget: usize, conns: usize) -> usize {
    budget.div_ceil(conns)
}
fn per_connection_permits(max_c: Option<usize>, conns: usize) -> usize {
    max_c.map_or(Semaphore::MAX_PERMITS, |m| per_connection(m, conns.max(1))).max(1)
}
#[derive(Debug)]
struct Connection {
    http: Client,
    permits: Semaphore,
}
#[derive(Clone)]
struct VersionObserver(Arc<dyn Fn(&'static str) + Send + Sync>);
impl std::fmt::Debug for VersionObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<observer>")
    }
}
#[derive(Debug)]
struct ConnectionPool {
    connections: Box<[Connection]>,
    next: AtomicUsize,
}
impl ConnectionPool {
    fn build(
        build: impl Fn() -> reqwest::Result<Client>,
        conns: usize,
        max_c: Option<usize>,
    ) -> Result<Self, String> {
        let p = per_connection_permits(max_c, conns);
        let cs = (0..conns.max(1))
            .map(|_| {
                build()
                    .map(|http| Connection { http, permits: Semaphore::new(p) })
                    .map_err(|e| format!("Failed to build R2 HTTP client: {e}"))
            })
            .collect::<Result<Box<[_]>, _>>()?;
        Ok(Self { connections: cs, next: AtomicUsize::new(0) })
    }
    fn acquire_or_wait_on(&self) -> Result<(&Connection, SemaphorePermit<'_>), &Connection> {
        let (start, len) = (self.next.fetch_add(1, Ordering::Relaxed), self.connections.len());
        for off in 0..len {
            let c = &self.connections[(start + off) % len];
            if let Ok(p) = c.permits.try_acquire() {
                return Ok((c, p));
            }
        }
        Err(&self.connections[start % len])
    }
    fn len(&self) -> usize {
        self.connections.len()
    }
}
#[derive(Clone, Debug)]
pub struct R2ObjectFetcher {
    pool: Arc<ConnectionPool>,
    target: Target,
    per_attempt_timeout: Duration,
    pacing: RetryPacing,
    negotiated_version: Arc<OnceLock<&'static str>>,
    on_version_observed: Option<VersionObserver>,
}
impl R2ObjectFetcher {
    pub fn origin(&self) -> &str {
        match &self.target {
            Target::S3 { endpoint, .. } => endpoint,
            Target::CustomDomain { origin } => origin,
        }
    }
    pub const fn target_label(&self) -> &'static str {
        match &self.target {
            Target::S3 { .. } => "s3",
            Target::CustomDomain { .. } => "custom_domain",
        }
    }
    pub fn negotiated_http_version(&self) -> Option<&'static str> {
        self.negotiated_version.get().copied()
    }
    #[must_use]
    pub fn on_version_observed(
        mut self,
        obs: impl Fn(&'static str) + Send + Sync + 'static,
    ) -> Self {
        self.on_version_observed = Some(VersionObserver(Arc::new(obs)));
        self
    }
    pub fn connections(&self) -> usize {
        self.pool.len()
    }
    fn observe_version(&self, v: reqwest::Version) {
        let lbl = version_label(v);
        if self.negotiated_version.set(lbl).is_err() {
            return;
        }
        if let Some(obs) = &self.on_version_observed {
            (obs.0)(lbl);
        }
        let exp = match self.target {
            Target::S3 { .. } => reqwest::Version::HTTP_11,
            Target::CustomDomain { .. } => reqwest::Version::HTTP_2,
        };
        if v != exp {
            warn!(
                negotiated = lbl,
                origin = self.origin(),
                "R2 custom domain did not negotiate HTTP/2"
            );
        }
    }
    fn concurrency_over_edge_stream_limit(max_c: Option<usize>, conns: usize) -> Option<usize> {
        max_c
            .map(|m| per_connection(m, conns.max(1)))
            .filter(|&s| s > CLOUDFLARE_MAX_CONCURRENT_STREAMS)
    }
    fn finish(
        pool: ConnectionPool,
        target: Target,
        to: FetchTimeouts,
        pacing: RetryPacing,
    ) -> Self {
        Self {
            pool: Arc::new(pool),
            target,
            per_attempt_timeout: to.per_attempt,
            pacing,
            negotiated_version: Arc::new(OnceLock::new()),
            on_version_observed: None,
        }
    }
    pub fn new(
        endpoint: &str,
        bucket: String,
        ak: String,
        sk: String,
        to: FetchTimeouts,
        pacing: RetryPacing,
        max_c: Option<usize>,
    ) -> Result<Self, String> {
        let (ep, host) = parse_target_origin(
            endpoint,
            "endpoint",
            "https://<account>.r2.cloudflarestorage.com",
        )?;
        let pool = ConnectionPool::build(|| base_client(to).http1_only().build(), 1, max_c)?;
        let target = Target::S3 { signer: SigV4Signer::new(ak, sk), endpoint: ep, host, bucket };
        Ok(Self::finish(pool, target, to, pacing))
    }
    pub fn new_custom_domain(
        domain: &str,
        access: Option<CfAccessCredentials>,
        to: FetchTimeouts,
        pacing: RetryPacing,
        max_c: Option<usize>,
        connections: usize,
    ) -> Result<Self, String> {
        let (origin, host) =
            parse_target_origin(domain, "custom domain", "https://witness.example.com")?;
        if access.is_some() && origin.starts_with("http://") && !is_loopback_host(&host) {
            return Err("Refusing to send Cloudflare Access credentials over plaintext http:// to a non-loopback host".into());
        }
        let hs = access.map(CfAccessCredentials::into_header_map).transpose()?;
        let conns = connections.max(1);
        let idle = per_connection(max_c.unwrap_or(MAX_IDLE_CONNECTIONS_PER_HOST), conns);
        let build = || {
            let mut b = base_client(to)
                .user_agent(concat!("stateless-r2/", env!("CARGO_PKG_VERSION")))
                .http2_adaptive_window(true)
                .http2_keep_alive_interval(Duration::from_secs(30))
                .http2_keep_alive_while_idle(true)
                .pool_idle_timeout(None)
                .pool_max_idle_per_host(idle)
                .http2_keep_alive_timeout(Duration::from_secs(20));
            if let Some(h) = &hs {
                b = b.default_headers(h.clone());
            }
            b.build()
        };
        if let Some(pc) = Self::concurrency_over_edge_stream_limit(max_c, conns) {
            warn!(
                per_connection = pc,
                connections = conns,
                edge_stream_limit = CLOUDFLARE_MAX_CONCURRENT_STREAMS,
                "R2 custom-domain concurrency exceeds edge HTTP/2 stream limit"
            );
        }
        let pool = ConnectionPool::build(build, conns, max_c)?;
        Ok(Self::finish(pool, Target::CustomDomain { origin }, to, pacing))
    }
    pub async fn get_block_object(
        &self,
        number: u64,
        hash: impl Display,
        max_attempts: usize,
        deadline: Option<Instant>,
        on_retry: impl Fn(),
    ) -> Result<FetchedObject, R2GetError> {
        let (key, mut bo, mut att, mut qwait) =
            (keys::block_object_key(number, hash), self.pacing.schedule(), 0usize, Duration::ZERO);
        loop {
            att += 1;
            let outcome = {
                let q = Instant::now();
                let (c, _p) = match self.pool.acquire_or_wait_on() {
                    Ok(t) => t,
                    Err(c) => {
                        let w = match deadline {
                            None => c.permits.acquire().await,
                            Some(d) => tokio::time::timeout_at(d.into(), c.permits.acquire())
                                .await
                                .map_err(|_| R2GetError::Deadline { number, key: key.clone() })?,
                        };
                        (c, w.expect("semaphore closed"))
                    }
                };
                qwait += q.elapsed();
                self.get_object(c, number, &key, deadline).await
            };
            match outcome {
                Ok(bytes) => return Ok(FetchedObject { bytes, queue_wait: qwait }),
                Err(e) => {
                    if !e.is_retryable() || att >= max_attempts {
                        return Err(e);
                    }
                    let ms = bo.next_sleep_ms();
                    if deadline.is_some_and(|d| Instant::now() + Duration::from_millis(ms) >= d) {
                        return Err(e);
                    }
                    on_retry();
                    debug!(number, %key, attempt = att, sleep_ms = ms, error = %e, "R2 GET failed, backing off");
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
            }
        }
    }
    async fn get_object(
        &self,
        conn: &Connection,
        number: u64,
        key: &str,
        deadline: Option<Instant>,
    ) -> Result<Bytes, R2GetError> {
        let mut req = match &self.target {
            Target::S3 { signer, endpoint, host, bucket } => {
                let uri = encode_uri_path(bucket, key);
                signer
                    .sign("GET", host, &uri, "", &[], b"", Utc::now())
                    .into_iter()
                    .fold(conn.http.get(format!("{endpoint}{uri}")), |r, (k, v)| r.header(k, v))
            }
            Target::CustomDomain { origin } => {
                conn.http.get(format!("{origin}{}", encode_key_path(key)))
            }
        };
        if let Some(d) = deadline {
            req = req
                .timeout(self.per_attempt_timeout.min(
                    d.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)),
                ));
        }
        let tr = |source: reqwest::Error| {
            let key = key.to_string();
            if source.is_connect() {
                R2GetError::Connect { number, key, source }
            } else {
                R2GetError::Transport { number, key, source }
            }
        };
        let resp = req.send().await.map_err(tr)?;
        self.observe_version(resp.version());
        if resp.status().is_success() {
            return resp.bytes().await.map_err(tr);
        }
        let code = resp.status().as_u16();
        let mut body = resp.text().await.unwrap_or_default();
        if body.len() > MAX_ERROR_BODY_BYTES {
            let mut end = MAX_ERROR_BODY_BYTES;
            while !body.is_char_boundary(end) {
                end -= 1;
            }
            body.truncate(end);
        }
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
fn s3_error_code(body: &str) -> Option<&str> {
    let s = body.find("<Code>")? + 6;
    Some(&body[s..s + body[s..].find("</Code>")?])
}

#[cfg(test)]
mod tests {
    use stateless_test_utils::mock_r2::{mock_r2, mock_r2_capturing, mock_r2_held};

    use super::*;
    const MAX_ATTEMPTS: usize = 4;
    fn pacing() -> RetryPacing {
        RetryPacing::new(Duration::from_millis(5), Duration::from_millis(20))
    }
    fn timeouts() -> FetchTimeouts {
        FetchTimeouts { per_attempt: Duration::from_secs(5), connect: DEFAULT_CONNECT_TIMEOUT }
    }
    fn s3_with(ep: &str, p: RetryPacing, lim: Option<usize>) -> Result<R2ObjectFetcher, String> {
        R2ObjectFetcher::new(ep, "b".into(), "ak".into(), "sk".into(), timeouts(), p, lim)
    }
    fn s3(ep: &str, lim: Option<usize>) -> R2ObjectFetcher {
        s3_with(ep, pacing(), lim).unwrap()
    }
    fn custom(dom: &str, acc: Option<CfAccessCredentials>) -> Result<R2ObjectFetcher, String> {
        R2ObjectFetcher::new_custom_domain(dom, acc, timeouts(), pacing(), None, 1)
    }
    fn creds(id: &str, sec: &str) -> Option<CfAccessCredentials> {
        Some(CfAccessCredentials { client_id: id.into(), client_secret: sec.into() })
    }
    #[test]
    fn validation_redaction_and_pool_math() {
        let s3_err = |ep| s3_with(ep, pacing(), None).unwrap_err();
        assert!(s3_err("https://a.com/p").contains("Invalid R2 endpoint"));
        assert!(s3_err("ftp://a.com").contains("only http and https"));
        assert!(
            custom("https://w.example.com/p", None)
                .unwrap_err()
                .contains("Invalid R2 custom domain")
        );
        assert!(custom("ftp://w.example.com", None).unwrap_err().contains("only http and https"));
        let err = custom("https://w.example.com", creds("tok", "rawval\n")).unwrap_err();
        assert!(err.contains("--r2-access-client-secret") && !err.contains("rawval"));
        let acc = || creds("tok-3f1", "sec-9a2");
        for bad in ["http://w.example.com", "http://[2001:db8::1]:8080"] {
            assert!(custom(bad, acc()).unwrap_err().contains("plaintext"));
        }
        for lb in
            ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://[::1]"]
        {
            assert_eq!(custom(lb, acc()).unwrap().origin(), lb);
        }
        let dbg = format!("{:?}", custom("https://w.example.com", acc()).unwrap());
        assert!(!dbg.contains("tok-3f1") && !dbg.contains("sec-9a2"));
        assert_eq!(
            (
                s3_error_code("<Error><Code>NoSuchKey</Code></Error>"),
                s3_error_code("<Error><Code>NoSuchBu")
            ),
            (Some("NoSuchKey"), None)
        );
        const L: usize = CLOUDFLARE_MAX_CONCURRENT_STREAMS;
        let o = R2ObjectFetcher::concurrency_over_edge_stream_limit;
        assert_eq!(
            (
                o(None, 1),
                o(Some(L), 1),
                o(Some(L + 1), 1),
                o(Some(4 * L), 4),
                o(Some(4 * L + 4), 4)
            ),
            (None, None, Some(L + 1), None, Some(L + 1))
        );
        let p = per_connection_permits;
        assert_eq!(
            (p(Some(48), 8), p(Some(3), 4), p(Some(0), 1), p(None, 8)),
            (6, 1, 1, Semaphore::MAX_PERMITS)
        );
    }
    #[tokio::test]
    async fn s3_and_custom_domain_wire_retries_deadlines_and_pool() {
        let (ep, hits, heads) = mock_r2_capturing(vec![(503, "slow"), (200, "ok")]).await;
        let retries = AtomicUsize::new(0);
        let obj = s3(&ep, None)
            .get_block_object(2500, "0xblock", MAX_ATTEMPTS, None, || {
                retries.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .unwrap();
        assert_eq!(
            (obj.bytes.as_ref(), hits.load(Ordering::SeqCst), retries.load(Ordering::SeqCst)),
            (&b"ok"[..], 2, 1)
        );
        assert!(
            heads.lock().unwrap()[1].to_lowercase().contains("authorization: aws4-hmac-sha256")
        );
        for (st, body, miss) in [
            (404, "<Code>NoSuchKey</Code>", true),
            (404, "<html>not found</html>", true),
            (404, "<Code>NoSuchBucket</Code>", false),
            (403, "denied", false),
            (301, "moved", false),
        ] {
            let (ep, hits) = mock_r2(vec![(st, body)]).await;
            let err = s3(&ep, None)
                .get_block_object(1, "0xh", MAX_ATTEMPTS, None, || ())
                .await
                .unwrap_err();
            assert_eq!(
                (matches!(err, R2GetError::Missing { .. }), hits.load(Ordering::SeqCst)),
                (miss, 1)
            );
        }
        let (dom, _, heads) = mock_r2_capturing(vec![(503, "slow"), (200, "w")]).await;
        let f = custom(&dom, creds("id1", "sec1")).unwrap();
        assert_eq!(f.negotiated_http_version(), None);
        let obj = f.get_block_object(2500, "0xblock", MAX_ATTEMPTS, None, || ()).await.unwrap();
        assert_eq!(
            (obj.bytes.as_ref(), f.negotiated_http_version()),
            (&b"w"[..], Some("http/1.1"))
        );
        let h = heads.lock().unwrap()[1].to_lowercase();
        assert!(
            h.starts_with("get /block/2000_2999/2500.0xblock http/1.1\r\n") &&
                h.contains("cf-access-client-id: id1") &&
                h.contains("user-agent: stateless-r2/") &&
                !h.contains("authorization:")
        );
        assert_eq!(
            s3("http://127.0.0.1:1", None)
                .get_block_object(1, "0xh", 1, None, || ())
                .await
                .unwrap_err()
                .kind(),
            "connect"
        );
        let (ep503, h503) = mock_r2(vec![(503, "slow")]).await;
        let slow =
            s3_with(&ep503, RetryPacing::new(Duration::from_secs(1), Duration::from_secs(1)), None)
                .unwrap();
        let dl = Some(Instant::now() + Duration::from_millis(40));
        assert!(matches!(
            slow.get_block_object(1, "0xh", MAX_ATTEMPTS, dl, || ()).await,
            Err(R2GetError::Throttled { .. })
        ));
        assert_eq!(h503.load(Ordering::SeqCst), 1);
        let (ep_h, peak) = mock_r2_held(404, Duration::from_millis(60)).await;
        let cap = s3(&ep_h, Some(2));
        let mut js = tokio::task::JoinSet::new();
        for n in 0..6u64 {
            let cf = cap.clone();
            js.spawn(async move { cf.get_block_object(n, "0xh", 1, None, || ()).await });
        }
        while let Some(r) = js.join_next().await {
            assert!(matches!(r.unwrap(), Err(R2GetError::Missing { .. })));
        }
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        let pf = R2ObjectFetcher::new_custom_domain(
            "https://w.example.com",
            None,
            timeouts(),
            pacing(),
            Some(64),
            16,
        )
        .unwrap();
        let base = std::ptr::from_ref(&pf.pool.connections[0]) as usize;
        let idx = |c: &Connection| {
            (std::ptr::from_ref(c) as usize - base) / std::mem::size_of::<Connection>()
        };
        let (mut held, mut taken, mut waiting) = (Vec::new(), [0usize; 16], [0usize; 16]);
        for _ in 0..64 {
            let (c, p) = pf.pool.acquire_or_wait_on().unwrap();
            taken[idx(c)] += 1;
            held.push(p);
        }
        for _ in 0..32 {
            waiting[idx(pf.pool.acquire_or_wait_on().unwrap_err())] += 1;
        }
        assert_eq!((taken, waiting), ([4; 16], [2; 16]));
    }
}
