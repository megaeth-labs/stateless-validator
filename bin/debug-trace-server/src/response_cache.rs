//! Bounded in-memory HTTP response cache keyed by `(CachedResource, block_hash, ResponseVariant)`.
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use alloy_primitives::B256;
use alloy_rpc_types_trace::geth::{
    GethDebugBuiltInTracerType as BuiltIn, GethDebugTracerConfig, GethDebugTracerType,
    GethDebugTracingOptions, GethDefaultTracingOptions,
};
use dashmap::DashMap;
use quick_cache::{Lifecycle, OptionsBuilder, Weighter, sync::Cache};
use rustc_hash::FxBuildHasher;
use tracing::debug;

use crate::{
    metrics::{CACHE_TYPE_DEBUG_TRACE, CACHE_TYPE_TRACE, CacheMetrics, CacheStats},
    raw_json::RawJson,
};
pub const DEFAULT_RESPONSE_CACHE_ESTIMATED_ITEMS: usize = 1_000;
const RESPONSE_CACHE_SHARDS: usize = 4;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CachedResource {
    DebugTraceBlock,
    TraceBlock,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ResponseVariant {
    #[default]
    Default,
    CallTracer(Option<bool>, Option<bool>),
    PrestateTracer(Option<bool>, Option<bool>, Option<bool>),
    FlatCallTracer(Option<bool>, Option<bool>),
    FourByteTracer,
    NoopTracer,
}
impl ResponseVariant {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::CallTracer(..) => "call_tracer",
            Self::PrestateTracer(..) => "prestate_tracer",
            Self::FlatCallTracer(..) => "flat_call_tracer",
            Self::FourByteTracer => "four_byte_tracer",
            Self::NoopTracer => "noop_tracer",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceWeight {
    Normal,
    Heavy,
}
#[derive(Debug)]
pub enum RequestShape {
    Cacheable(ResponseVariant),
    Bypass(&'static str),
    InvalidTracerConfig { label: &'static str, error: serde_json::Error },
    Unsupported { label: &'static str },
}
impl RequestShape {
    pub fn classify(opts: &GethDebugTracingOptions) -> Self {
        let c = &opts.tracer_config;
        match &opts.tracer {
            None if c.is_null() && opts.config == GethDefaultTracingOptions::default() => {
                Self::Cacheable(ResponseVariant::Default)
            }
            None => Self::Bypass("struct_logger_config"),
            Some(GethDebugTracerType::BuiltInTracer(b)) => match b {
                BuiltIn::CallTracer => {
                    Self::cfg(c, GethDebugTracerConfig::into_call_config, "call_tracer", |x| {
                        ResponseVariant::CallTracer(x.only_top_call, x.with_log)
                    })
                }
                BuiltIn::PreStateTracer => Self::cfg(
                    c,
                    GethDebugTracerConfig::into_pre_state_config,
                    "prestate_tracer",
                    |x| {
                        ResponseVariant::PrestateTracer(
                            x.diff_mode,
                            x.disable_code,
                            x.disable_storage,
                        )
                    },
                ),
                BuiltIn::FlatCallTracer => Self::cfg(
                    c,
                    GethDebugTracerConfig::into_flat_call_config,
                    "flat_call_tracer",
                    |x| {
                        ResponseVariant::FlatCallTracer(
                            x.convert_parity_errors,
                            x.include_precompiles,
                        )
                    },
                ),
                BuiltIn::FourByteTracer => Self::Cacheable(ResponseVariant::FourByteTracer),
                BuiltIn::NoopTracer => Self::Cacheable(ResponseVariant::NoopTracer),
                BuiltIn::MuxTracer => Self::Bypass("mux_tracer"),
                BuiltIn::Erc7562Tracer => Self::Unsupported { label: "erc7562_tracer" },
            },
            Some(GethDebugTracerType::JsTracer(_)) => Self::Bypass("js_tracer"),
        }
    }
    fn cfg<C>(
        cfg: &GethDebugTracerConfig,
        parse: fn(GethDebugTracerConfig) -> Result<C, serde_json::Error>,
        label: &'static str,
        wrap: fn(C) -> ResponseVariant,
    ) -> Self {
        match parse(cfg.clone()) {
            Ok(c) => Self::Cacheable(wrap(c)),
            Err(error) => Self::InvalidTracerConfig { label, error },
        }
    }
    pub fn weight(&self) -> TraceWeight {
        match self {
            Self::Cacheable(ResponseVariant::Default | ResponseVariant::PrestateTracer(..)) |
            Self::Bypass(_) => TraceWeight::Heavy,
            _ => TraceWeight::Normal,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cacheable(v) => v.label(),
            Self::Bypass(l) |
            Self::InvalidTracerConfig { label: l, .. } |
            Self::Unsupported { label: l } => l,
        }
    }
    pub fn cache_variant(&self) -> Option<ResponseVariant> {
        match self {
            Self::Cacheable(v) => Some(*v),
            _ => None,
        }
    }
}
type CacheKey = (CachedResource, B256, ResponseVariant);
#[derive(Clone, Default)]
struct ResponseWeighter;
impl Weighter<CacheKey, RawJson> for ResponseWeighter {
    fn weight(&self, _: &CacheKey, val: &RawJson) -> u64 {
        128 + val.byte_len() as u64
    }
}
struct HashIndex(DashMap<B256, Vec<CacheKey>, FxBuildHasher>);
impl HashIndex {
    fn insert(&self, key: CacheKey) {
        let mut e = self.0.entry(key.1).or_default();
        if !e.contains(&key) {
            e.push(key);
        }
    }
    fn remove_key(&self, key: &CacheKey) {
        if let dashmap::Entry::Occupied(mut occ) = self.0.entry(key.1) {
            if let Some(p) = occ.get().iter().position(|k| k == key) {
                occ.get_mut().swap_remove(p);
            }
            if occ.get().is_empty() {
                occ.remove();
            }
        }
    }
}
#[derive(Clone)]
struct EvictionLifecycle(Arc<HashIndex>);
impl Lifecycle<CacheKey, RawJson> for EvictionLifecycle {
    type RequestState = ();
    fn begin_request(&self) {}
    fn on_evict(&self, _: &mut (), key: CacheKey, _: RawJson) {
        self.0.remove_key(&key);
    }
}
#[derive(Clone)]
pub struct ResponseCache(Arc<ResponseCacheInner>);
struct ResponseCacheInner {
    cache: Cache<CacheKey, RawJson, ResponseWeighter, FxBuildHasher, EvictionLifecycle>,
    index: Arc<HashIndex>,
    hits: AtomicU64,
    misses: AtomicU64,
    metrics_debug: CacheMetrics,
    metrics_trace: CacheMetrics,
}
impl ResponseCache {
    pub fn new(max_bytes: u64, estimated_items: usize) -> Self {
        let index = Arc::new(HashIndex(DashMap::with_hasher(FxBuildHasher)));
        let shards = if max_bytes < 1024 * 1024 { 1 } else { RESPONSE_CACHE_SHARDS };
        let opts = OptionsBuilder::new()
            .estimated_items_capacity(estimated_items.max(1))
            .weight_capacity(max_bytes)
            .shards(shards)
            .build()
            .expect("valid");
        let cache = Cache::with_options(
            opts,
            ResponseWeighter,
            FxBuildHasher,
            EvictionLifecycle(Arc::clone(&index)),
        );
        Self(Arc::new(ResponseCacheInner {
            cache,
            index,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            metrics_debug: CacheMetrics::new_for_cache(CACHE_TYPE_DEBUG_TRACE),
            metrics_trace: CacheMetrics::new_for_cache(CACHE_TYPE_TRACE),
        }))
    }
    pub fn get(&self, r: CachedResource, h: B256, v: ResponseVariant) -> Option<RawJson> {
        let res = self.0.cache.get(&(r, h, v));
        let m = match r {
            CachedResource::DebugTraceBlock => &self.0.metrics_debug,
            CachedResource::TraceBlock => &self.0.metrics_trace,
        };
        if res.is_some() {
            self.0.hits.fetch_add(1, Ordering::Relaxed);
            m.record_hit();
        } else {
            self.0.misses.fetch_add(1, Ordering::Relaxed);
            m.record_miss();
        }
        res
    }
    pub fn insert(&self, r: CachedResource, h: B256, v: ResponseVariant, resp: &RawJson) {
        let k = (r, h, v);
        self.0.index.insert(k);
        self.0.cache.insert(k, resp.clone());
        self.update_size_metrics();
    }
    pub fn invalidate_blocks(&self, hashes: &[B256]) {
        let mut n = 0;
        for h in hashes {
            if let Some((_, ks)) = self.0.index.0.remove(h) {
                for k in ks {
                    self.0.cache.remove(&k);
                    n += 1;
                }
            }
        }
        if n > 0 {
            debug!(blocks = hashes.len(), entries = n, "Cache entries invalidated");
            self.update_size_metrics();
        }
    }
    pub fn invalidate_all(&self) {
        let mut ks = Vec::new();
        self.0.index.0.retain(|_, v| {
            ks.extend_from_slice(v);
            false
        });
        for k in &ks {
            self.0.cache.remove(k);
        }
        if !ks.is_empty() {
            debug!(entries = ks.len(), "Cache fully invalidated");
            self.update_size_metrics();
        }
    }
    fn update_size_metrics(&self) -> (usize, u64) {
        let (n, b) = (self.0.cache.len(), self.0.cache.weight());
        self.0.metrics_debug.set_size(n, b as usize);
        self.0.metrics_trace.set_size(n, b as usize);
        (n, b)
    }
    pub fn stats(&self) -> CacheStats {
        let (n, b) = self.update_size_metrics();
        CacheStats {
            entry_count: n as u64,
            total_bytes: b,
            hits: self.0.hits.load(Ordering::Relaxed),
            misses: self.0.misses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;
    fn builtin(t: BuiltIn) -> GethDebugTracingOptions {
        GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(t)),
            ..Default::default()
        }
    }
    fn with_cfg(t: BuiltIn, cfg: serde_json::Value) -> GethDebugTracingOptions {
        GethDebugTracingOptions { tracer_config: GethDebugTracerConfig(cfg), ..builtin(t) }
    }
    fn var(o: &GethDebugTracingOptions) -> ResponseVariant {
        RequestShape::classify(o).cache_variant().unwrap()
    }
    #[test]
    fn classify_rules_and_cache_lifecycle() {
        use BuiltIn::*;
        assert_eq!(var(&GethDebugTracingOptions::default()), ResponseVariant::Default);
        let fl = GethDebugTracingOptions {
            config: GethDefaultTracingOptions { disable_storage: Some(true), ..Default::default() },
            ..Default::default()
        };
        let js = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::JsTracer("{}".into())),
            ..Default::default()
        };
        assert!(matches!(
            RequestShape::classify(&fl),
            RequestShape::Bypass("struct_logger_config")
        ));
        assert!(matches!(RequestShape::classify(&js), RequestShape::Bypass("js_tracer")));
        assert!(matches!(
            RequestShape::classify(&builtin(MuxTracer)),
            RequestShape::Bypass("mux_tracer")
        ));
        assert!(matches!(
            RequestShape::classify(&builtin(Erc7562Tracer)),
            RequestShape::Unsupported { label: "erc7562_tracer" }
        ));
        assert_eq!(
            var(&with_cfg(CallTracer, json!({"onlyTopCall": true, "withLog": true}))),
            var(&with_cfg(CallTracer, json!({"withLog": true, "onlyTopCall": true})))
        );
        assert_eq!(
            var(&with_cfg(CallTracer, json!({"onlyTopCall": true, "pad": 1}))),
            var(&with_cfg(CallTracer, json!({"onlyTopCall": true})))
        );
        assert_eq!(var(&with_cfg(CallTracer, serde_json::Value::Null)), var(&builtin(CallTracer)));
        assert_ne!(
            var(&with_cfg(CallTracer, json!({"onlyTopCall": true}))),
            var(&with_cfg(CallTracer, json!({"withLog": true})))
        );
        for (t, f) in [
            (CallTracer, "onlyTopCall"),
            (PreStateTracer, "diffMode"),
            (FlatCallTracer, "convertParityErrors"),
        ] {
            assert!(matches!(
                RequestShape::classify(&with_cfg(t, json!({f: "yes"}))),
                RequestShape::InvalidTracerConfig { .. }
            ));
            assert!(matches!(
                RequestShape::classify(&with_cfg(t, json!(5))),
                RequestShape::InvalidTracerConfig { .. }
            ));
        }
        for (t, e) in [
            (NoopTracer, ResponseVariant::NoopTracer),
            (FourByteTracer, ResponseVariant::FourByteTracer),
        ] {
            assert_eq!(var(&with_cfg(t, json!({"onlyTopCall": "yes"}))), e);
        }
        let s: HashSet<_> =
            [CallTracer, PreStateTracer, FourByteTracer, NoopTracer, FlatCallTracer]
                .into_iter()
                .map(|t| var(&builtin(t)))
                .collect();
        assert_eq!(s.len(), 5);
        let c = ResponseCache::new(1_000_000, 100);
        let (h1, h2, call) =
            (B256::from([1u8; 32]), B256::from([2u8; 32]), ResponseVariant::CallTracer(None, None));
        let [v1, v2, v3] = [1, 2, 3].map(|i| RawJson::try_new(&json!({"v": i})).unwrap());
        let (d, tr) = (CachedResource::DebugTraceBlock, CachedResource::TraceBlock);
        assert!(c.0.cache.is_empty() && c.get(d, h1, ResponseVariant::Default).is_none());
        c.insert(d, h1, ResponseVariant::Default, &v1);
        c.insert(tr, h1, ResponseVariant::Default, &v2);
        c.insert(d, h2, call, &v3);
        assert!(c.get(d, h1, ResponseVariant::Default).unwrap().shares_bytes_with(&v1));
        assert_eq!((c.0.cache.len(), c.stats().hits, c.stats().misses), (3, 1, 1));
        c.invalidate_blocks(&[h1]);
        assert!(c.get(d, h1, ResponseVariant::Default).is_none());
        assert_eq!(c.get(d, h2, call).unwrap().as_str(), r#"{"v":3}"#);
        c.invalidate_all();
        assert!(c.0.cache.is_empty() && c.0.index.0.is_empty());
        let payload = RawJson::try_new(&json!({"data": "x".repeat(512)})).unwrap();
        let one = 128 + payload.byte_len() as u64;
        let small = ResponseCache::new(one * 3 / 2, 4);
        let hs: Vec<B256> = (1..=4u8).map(|i| B256::from([i; 32])).collect();
        for &h in &hs {
            small.insert(d, h, ResponseVariant::Default, &payload);
        }
        assert!(small.0.cache.weight() <= one * 3 / 2 && small.0.cache.len() <= 2);
        small.invalidate_blocks(&hs);
        assert!(small.0.cache.is_empty() && small.0.index.0.is_empty());
        assert!(
            (CacheStats { entry_count: 0, total_bytes: 0, hits: 80, misses: 20 }.hit_rate() - 80.0)
                .abs() <
                f64::EPSILON
        );
    }
}
