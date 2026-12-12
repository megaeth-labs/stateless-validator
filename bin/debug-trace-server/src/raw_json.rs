//! [`RawJson`] — pre-serialized reply body shared by every trace handler and response cache.
use std::{
    io,
    sync::{Arc, LazyLock},
};

use serde_json::value::RawValue;
/// Failure from bounded JSON serialization into [`RawJson`].
#[derive(Debug)]
pub enum BoundedJsonError {
    Oversized { bytes: usize, max: usize },
    Serde(serde_json::Error),
}
/// Bounded streaming JSON array builder that aborts as soon as output exceeds `limit`.
pub(crate) struct BoundedJsonBuf {
    buf: Vec<u8>,
    limit: usize,
    overflow_bytes: Option<usize>,
}
impl BoundedJsonBuf {
    pub(crate) fn new_array(cap: usize, limit: usize) -> Self {
        let mut s = Self::with_capacity(cap.max(2), limit);
        s.buf.push(b'[');
        s
    }
    fn with_capacity(cap: usize, limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(limit.saturating_add(1))),
            limit,
            overflow_bytes: None,
        }
    }
    #[inline]
    pub(crate) fn write_bytes(&mut self, f: impl FnOnce(&mut Vec<u8>)) -> Result<(), usize> {
        f(&mut self.buf);
        if self.buf.len() > self.limit { Err(self.buf.len()) } else { Ok(()) }
    }
    #[inline]
    fn serde_err(&self, e: serde_json::Error) -> BoundedJsonError {
        self.overflow_bytes.map_or(BoundedJsonError::Serde(e), |bytes| {
            BoundedJsonError::Oversized { bytes, max: self.limit }
        })
    }
    #[inline]
    pub(crate) fn write_serde_item<T: serde::Serialize>(
        &mut self,
        idx: usize,
        entry: &T,
    ) -> Result<(), BoundedJsonError> {
        if idx > 0 {
            self.buf.push(b',');
        }
        serde_json::to_writer(&mut *self, entry).map_err(|e| self.serde_err(e))
    }
    #[inline]
    pub(crate) fn finish_array(mut self) -> Result<RawJson, usize> {
        self.buf.push(b']');
        if self.buf.len() > self.limit {
            return Err(self.buf.len());
        }
        Ok(unsafe { RawJson::from_valid_json_bytes(self.buf) })
    }
}
impl io::Write for BoundedJsonBuf {
    #[inline]
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let next = self.buf.len().saturating_add(src.len());
        if next > self.limit {
            self.overflow_bytes = Some(next);
            return Err(io::Error::other("response size limit exceeded"));
        }
        self.buf.extend_from_slice(src);
        Ok(src.len())
    }
    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
/// Pre-serialized JSON response body spliced verbatim into JSON-RPC replies and shared by `Arc`.
#[derive(Debug, Clone)]
pub struct RawJson(Arc<Box<RawValue>>);
impl RawJson {
    #[cfg(test)]
    pub fn try_new<T: serde::Serialize + ?Sized>(value: &T) -> serde_json::Result<Self> {
        serde_json::value::to_raw_value(value).map(|raw| Self(Arc::new(raw)))
    }
    pub fn try_new_bounded<T: serde::Serialize + ?Sized>(
        v: &T,
        max: usize,
    ) -> Result<Self, BoundedJsonError> {
        let mut w = BoundedJsonBuf::with_capacity(256, max);
        serde_json::to_writer(&mut w, v).map_err(|e| w.serde_err(e))?;
        Ok(unsafe { Self::from_valid_json_bytes(w.buf) })
    }
    pub(crate) unsafe fn from_valid_json_bytes(bytes: Vec<u8>) -> Self {
        let s = unsafe { String::from_utf8_unchecked(bytes) };
        let raw = unsafe { RawValue::from_string_unchecked(s) };
        Self(Arc::new(raw))
    }
    pub fn byte_len(&self) -> usize {
        self.0.get().len()
    }
    pub fn null() -> Self {
        static NULL: LazyLock<RawJson> =
            LazyLock::new(|| RawJson(Arc::new(RawValue::NULL.to_owned())));
        NULL.clone()
    }

    #[cfg(test)]
    pub fn as_str(&self) -> &str {
        self.0.get()
    }

    #[cfg(test)]
    pub fn shares_bytes_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl serde::Serialize for RawJson {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    #[test]
    fn raw_json_serializes_verbatim_and_respects_bound() {
        let value = json!({"key": "value", "nested": [1, 2, {"deep": null}]});
        let raw = RawJson::try_new(&value).expect("serialize");
        assert_eq!(raw.byte_len(), raw.as_str().len());
        assert_eq!(serde_json::to_string(&raw).unwrap(), value.to_string());
        assert_eq!(serde_json::to_string(&RawJson::null()).unwrap(), "null");
        let exact = RawJson::try_new_bounded(&value, raw.byte_len()).expect("exact fit");
        assert_eq!(exact.as_str(), raw.as_str());
        assert!(matches!(
            RawJson::try_new_bounded(&value, raw.byte_len() - 1),
            Err(BoundedJsonError::Oversized { .. })
        ));
    }
}
