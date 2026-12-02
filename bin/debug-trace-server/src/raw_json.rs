//! [`RawJson`] — the pre-serialized reply body shared by every trace handler.

use std::{
    io,
    sync::{Arc, LazyLock},
};

use serde_json::value::RawValue;

/// Failure returned by [`RawJson::try_new_bounded`].
#[derive(Debug, thiserror::Error)]
pub enum RawJsonError {
    /// Serialization crossed `limit` bytes before finishing and aborted early.
    #[error("serialized response exceeds the {limit}-byte limit")]
    TooLarge {
        /// Configured byte ceiling.
        limit: usize,
    },
    /// Underlying JSON serialization error.
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
}

/// Counting [`io::Write`] sink that aborts immediately once `limit` bytes are exceeded so an
/// oversized trace never allocates a full JSON buffer.
struct BoundedJsonWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedJsonWriter {
    fn new(limit: usize) -> Self {
        Self { buf: Vec::new(), limit, exceeded: false }
    }
}

impl io::Write for BoundedJsonWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(io::ErrorKind::WriteZero, "response size limit exceeded"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A pre-serialized JSON response body: the reply type of every trace handler and the
/// value the response cache stores. Its `Serialize` impl splices the bytes verbatim (the
/// [`RawValue`] mechanism), so serving one — fresh or cached — never rebuilds or
/// re-serializes the JSON tree: [`RawJson::try_new`] is the single fill-path
/// serialization, and cloning shares the bytes without copying them.
///
/// The `Box` inside the `Arc` is deliberate: it adopts the serializer's allocation as-is.
/// `Arc<RawValue>` (an unsized pointee) cannot, so building one would memcpy the whole
/// body next to a fresh refcount — a second full-body copy on every fill.
#[derive(Debug, Clone)]
pub struct RawJson(Arc<Box<RawValue>>);

impl RawJson {
    /// Serializes a value into its `RawJson` reply body — the one serialization a
    /// response undergoes.
    #[cfg(test)]
    pub fn try_new<T: serde::Serialize + ?Sized>(value: &T) -> serde_json::Result<Self> {
        serde_json::value::to_raw_value(value).map(|raw| Self(Arc::new(raw)))
    }

    /// Serializes a value into its `RawJson` reply body while enforcing `max_bytes`
    /// incrementally so serialization aborts before allocating an oversized buffer.
    pub fn try_new_bounded<T: serde::Serialize + ?Sized>(
        value: &T,
        max_bytes: usize,
    ) -> Result<Self, RawJsonError> {
        let mut writer = BoundedJsonWriter::new(max_bytes);
        if let Err(err) = serde_json::to_writer(&mut writer, value) {
            if writer.exceeded {
                return Err(RawJsonError::TooLarge { limit: max_bytes });
            }
            return Err(RawJsonError::Serialize(err));
        }
        let json = String::from_utf8(writer.buf)
            .map_err(|e| serde_json::Error::io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        let raw = RawValue::from_string(json)?;
        Ok(Self(Arc::new(raw)))
    }

    /// The serialized length in bytes.
    pub fn byte_len(&self) -> usize {
        self.0.get().len()
    }

    /// The JSON literal `null`.
    pub fn null() -> Self {
        static NULL: LazyLock<RawJson> =
            LazyLock::new(|| RawJson(Arc::new(RawValue::NULL.to_owned())));
        NULL.clone()
    }

    /// The raw serialized JSON.
    #[cfg(test)]
    pub fn as_str(&self) -> &str {
        self.0.get()
    }

    /// Whether two handles share the same underlying bytes (a hit is an `Arc` clone).
    #[cfg(test)]
    pub fn shares_bytes_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl serde::Serialize for RawJson {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Delegate to the pointee explicitly — `Arc<T>` itself is only `Serialize`
        // behind serde's optional `rc` feature.
        self.0.as_ref().serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The property the whole design rests on: serializing a [`RawJson`] (what jsonrpsee
    /// does to build the reply) emits the stored bytes verbatim — no re-parse, no
    /// normalization, byte-for-byte what the fill request serialized.
    #[test]
    fn raw_json_serializes_verbatim() {
        let value = json!({"key": "value", "nested": [1, 2, {"deep": null}]});
        let raw = RawJson::try_new(&value).expect("serialize");
        assert_eq!(raw.byte_len(), raw.as_str().len());
        assert_eq!(serde_json::to_string(&raw).expect("splice"), raw.as_str());
        assert_eq!(serde_json::to_string(&raw).expect("splice"), value.to_string());
        assert_eq!(serde_json::to_string(&RawJson::null()).expect("splice"), "null");
    }

    /// Bounded serialization accepts a payload at the exact limit and aborts with `TooLarge`
    /// as soon as output would cross the cap.
    #[test]
    fn raw_json_try_new_bounded_enforces_limit_incrementally() {
        let value = json!({"payload": "x".repeat(4096)});
        let exact = RawJson::try_new(&value).expect("serialize");
        let len = exact.byte_len();

        let ok = RawJson::try_new_bounded(&value, len).expect("exact limit must succeed");
        assert_eq!(ok.as_str(), exact.as_str());

        let err = RawJson::try_new_bounded(&value, len - 1).expect_err("one byte over must fail");
        assert!(matches!(err, RawJsonError::TooLarge { limit } if limit == len - 1), "got: {err}");
    }
}
