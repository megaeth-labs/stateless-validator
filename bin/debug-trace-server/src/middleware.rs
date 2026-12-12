//! HTTP middleware stack: body-streaming metrics -> gzip/zstd compression -> size & CPU timing.
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Buf;
use http::{HeaderName, HeaderValue, header::CONTENT_ENCODING};
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use tower::{
    Layer, Service, ServiceBuilder,
    layer::util::{Identity, Stack},
};
use tower_http::{
    CompressionLevel,
    compression::{
        CompressionLayer,
        predicate::{And, DefaultPredicate, Predicate, SizeAbove},
    },
};
pub const TIMING_HEADER_NAME: &str = "x-execution-time-ns";
pub const RESPONSE_SIZE_HEADER_NAME: &str = "x-response-size";
const MIN_COMPRESS_SIZE: u16 = 4096;
pub(crate) type HttpMiddleware = ServiceBuilder<
    Stack<
        TimingSizeLayer,
        Stack<
            CompressionLayer<And<SizeAbove, DefaultPredicate>>,
            Stack<BodyMetricsLayer, Identity>,
        >,
    >,
>;
pub(crate) fn http_middleware(compression_enabled: bool) -> HttpMiddleware {
    let comp = CompressionLayer::new()
        .quality(CompressionLevel::Fastest)
        .gzip(compression_enabled)
        .zstd(compression_enabled)
        .no_br()
        .no_deflate()
        .compress_when(SizeAbove::new(MIN_COMPRESS_SIZE).and(DefaultPredicate::new()));
    ServiceBuilder::new().layer(BodyMetricsLayer).layer(comp).layer(TimingSizeLayer)
}
#[derive(Debug, Clone, Copy)]
pub(crate) struct SpawnedCpuNanos(pub u64);
pin_project! {
    pub(crate) struct CpuSampled<F> { #[pin] inner: F, sink: Arc<AtomicU64> }
}
impl<F> CpuSampled<F> {
    pub(crate) fn new(inner: F, sink: Arc<AtomicU64>) -> Self {
        Self { inner, sink }
    }
}
impl<F: Future> Future for CpuSampled<F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let t0 = thread_cpu_time();
        let res = this.inner.poll(cx);
        this.sink
            .fetch_add(thread_cpu_time().saturating_sub(t0).as_nanos() as u64, Ordering::Relaxed);
        res
    }
}
pub(crate) fn thread_cpu_time() -> Duration {
    use libc::{CLOCK_THREAD_CPUTIME_ID, clock_gettime, timespec};
    unsafe {
        let mut ts = timespec { tv_sec: 0, tv_nsec: 0 };
        if clock_gettime(CLOCK_THREAD_CPUTIME_ID, std::ptr::addr_of_mut!(ts)) != 0 {
            return Duration::ZERO;
        }
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }
}
macro_rules! http_layer {
    ($layer:ident, $svc:ident, $fut:ident, $res_body:ty, $mk:expr) => {
        #[derive(Debug, Clone, Copy, Default)]
        pub(crate) struct $layer;
        impl<S> Layer<S> for $layer {
            type Service = $svc<S>;
            fn layer(&self, inner: S) -> Self::Service {
                $svc(inner)
            }
        }
        #[derive(Debug, Clone)]
        pub(crate) struct $svc<S>(S);
        impl<S, ReqBody, ResBody> Service<http::Request<ReqBody>> for $svc<S>
        where
            S: Service<http::Request<ReqBody>, Response = http::Response<ResBody>>
                + Clone
                + Send
                + 'static,
            S::Future: Send,
            S::Error: Send,
            ReqBody: Send + 'static,
            ResBody: Body + Send + 'static,
        {
            type Response = http::Response<$res_body>;
            type Error = S::Error;
            type Future = $fut<S::Future>;
            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                self.0.poll_ready(cx)
            }
            fn call(&mut self, req: http::Request<ReqBody>) -> Self::Future {
                ($mk)(self.0.call(req))
            }
        }
    };
}
http_layer!(TimingSizeLayer, TimingSizeService, TimingSizeFuture, ResBody, |inner| {
    TimingSizeFuture { inner, cpu: Duration::ZERO }
});
http_layer!(
    BodyMetricsLayer,
    BodyMetricsService,
    BodyMetricsFuture,
    MeasuredBody<ResBody>,
    |inner| BodyMetricsFuture { inner }
);
pin_project! { pub(crate) struct TimingSizeFuture<F> { #[pin] inner: F, cpu: Duration } }
impl<F: Future<Output = Result<http::Response<B>, E>>, E, B: Body> Future for TimingSizeFuture<F> {
    type Output = Result<http::Response<B>, E>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let t0 = thread_cpu_time();
        let res = this.inner.poll(cx);
        *this.cpu += thread_cpu_time().saturating_sub(t0);
        match res {
            Poll::Ready(Ok(mut resp)) => {
                let sz = resp.body().size_hint().exact().unwrap_or(0);
                let cpu_ns = this.cpu.as_nanos() as u64 +
                    resp.extensions().get::<SpawnedCpuNanos>().map_or(0, |s| s.0);
                let h = resp.headers_mut();
                h.insert(HeaderName::from_static(RESPONSE_SIZE_HEADER_NAME), HeaderValue::from(sz));
                h.insert(HeaderName::from_static(TIMING_HEADER_NAME), HeaderValue::from(cpu_ns));
                metrics::histogram!("debug_trace.cpu_time_seconds")
                    .record(Duration::from_nanos(cpu_ns).as_secs_f64());
                Poll::Ready(Ok(resp))
            }
            other => other,
        }
    }
}
pin_project! { pub(crate) struct BodyMetricsFuture<F> { #[pin] inner: F } }
impl<F: Future<Output = Result<http::Response<B>, E>>, E, B: Body> Future for BodyMetricsFuture<F> {
    type Output = Result<http::Response<MeasuredBody<B>>, E>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.project().inner.poll(cx).map_ok(|resp| {
            let enc = match resp.headers().get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()) {
                Some("gzip") => "gzip",
                Some("zstd") => "zstd",
                Some("br") => "br",
                Some("deflate") => "deflate",
                _ => "identity",
            };
            resp.map(|inner| MeasuredBody {
                inner,
                rec: BodyRecorder { enc, cpu: Duration::ZERO, bytes: 0, done: false },
            })
        })
    }
}
struct BodyRecorder {
    enc: &'static str,
    cpu: Duration,
    bytes: u64,
    done: bool,
}
impl BodyRecorder {
    fn finish(&mut self) {
        if !self.done {
            self.done = true;
            metrics::histogram!("debug_trace.body_cpu_time_seconds", "encoding" => self.enc)
                .record(self.cpu.as_secs_f64());
            metrics::counter!("debug_trace.wire_bytes_total", "encoding" => self.enc)
                .increment(self.bytes);
        }
    }
}
impl Drop for BodyRecorder {
    fn drop(&mut self) {
        self.finish();
    }
}
pin_project! { pub(crate) struct MeasuredBody<B> { #[pin] inner: B, rec: BodyRecorder } }
impl<B: Body> Body for MeasuredBody<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let t0 = thread_cpu_time();
        let res = this.inner.poll_frame(cx);
        this.rec.cpu += thread_cpu_time().saturating_sub(t0);
        match &res {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    this.rec.bytes += d.remaining() as u64;
                }
            }
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => this.rec.finish(),
            Poll::Pending => {}
        }
        res
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::{convert::Infallible, io::Read, sync::LazyLock};

    use bytes::Bytes;
    use http::{
        HeaderMap, Request as HttpRequest, Response as HttpResponse,
        header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, VARY},
    };
    use http_body_util::{BodyExt, Full};
    use tower::ServiceExt;

    use super::*;
    static BODY: LazyLock<Bytes> =
        LazyLock::new(|| Bytes::from(r#"{"type":"CALL","gas":"0x0","calls":[]},"#.repeat(256)));
    #[derive(Clone)]
    struct MockSvc(Bytes);
    impl Service<HttpRequest<Full<Bytes>>> for MockSvc {
        type Response = HttpResponse<Full<Bytes>>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: HttpRequest<Full<Bytes>>) -> Self::Future {
            std::future::ready(Ok(HttpResponse::builder()
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(self.0.clone()))
                .unwrap()))
        }
    }
    async fn run(enabled: bool, enc: Option<&str>, body: Bytes) -> (HeaderMap, Bytes) {
        let mut req = HttpRequest::builder().uri("/");
        if let Some(e) = enc {
            req = req.header(ACCEPT_ENCODING, e);
        }
        let (parts, b) = http_middleware(enabled)
            .service(MockSvc(body))
            .oneshot(req.body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap()
            .into_parts();
        (parts.headers, b.collect().await.unwrap().to_bytes())
    }
    #[tokio::test]
    async fn middleware_compression_headers_and_body_transparency() {
        let (h, b) = run(true, None, Bytes::new()).await;
        assert!(h.get(RESPONSE_SIZE_HEADER_NAME).unwrap() == "0" && b.is_empty());
        let (h, b) = run(true, None, BODY.clone()).await;
        assert!(h.get(CONTENT_ENCODING).is_none() && b == *BODY);
        let (h, gz) = run(true, Some("gzip"), BODY.clone()).await;
        assert_eq!(
            (
                h.get(CONTENT_ENCODING).unwrap(),
                h.get(VARY).unwrap(),
                h.get(RESPONSE_SIZE_HEADER_NAME).unwrap().to_str().unwrap(),
            ),
            (
                &HeaderValue::from_static("gzip"),
                &HeaderValue::from_static("accept-encoding"),
                BODY.len().to_string().as_str()
            )
        );
        assert!(h.get(TIMING_HEADER_NAME).is_some());
        let mut dec = Vec::new();
        flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut dec).unwrap();
        assert!(gz.len() < BODY.len() && dec == *BODY);
        let (h, zs) = run(true, Some("zstd"), BODY.clone()).await;
        assert!(
            h.get(CONTENT_ENCODING).unwrap() == "zstd" &&
                zs.len() < BODY.len() &&
                zstd::decode_all(&zs[..]).unwrap() == *BODY
        );
        let (h, _) =
            run(true, Some("gzip"), Bytes::from(vec![b'a'; MIN_COMPRESS_SIZE as usize])).await;
        assert_eq!(h.get(CONTENT_ENCODING).unwrap(), "gzip");
        let below = Bytes::from(vec![b'a'; MIN_COMPRESS_SIZE as usize - 1]);
        let (h, b) = run(true, Some("gzip, zstd"), below.clone()).await;
        assert!(h.get(CONTENT_ENCODING).is_none() && b == below);
        for (en, enc) in [(true, Some("br, deflate")), (false, Some("gzip, zstd"))] {
            let (h, b) = run(en, enc, BODY.clone()).await;
            assert!(h.get(CONTENT_ENCODING).is_none() && b == *BODY);
        }
    }
}
