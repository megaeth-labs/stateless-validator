//! [`RawJson`] — the pre-serialized reply body shared by every trace handler.

use std::{
    convert::Infallible,
    io::{self, Write as _},
    sync::{Arc, LazyLock},
};

use serde_json::value::RawValue;

const RUNTIME_CHECK_INTERVAL_BYTES: usize = 64 * 1024;

/// Failure returned by bounded [`RawJson`] serialization.
#[derive(Debug, thiserror::Error)]
pub enum RawJsonError<A = Infallible> {
    #[error("serialized response exceeds the {limit}-byte limit")]
    TooLarge { limit: usize },
    #[error(transparent)]
    Aborted(A),
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
}

/// Counting [`io::Write`] sink enforcing `limit` bytes and checking `check` every 64 KiB.
struct BoundedJsonWriter<F, A> {
    buf: Vec<u8>,
    limit: usize,
    reserved: usize,
    next_check_at: usize,
    check: F,
    err: Option<RawJsonError<A>>,
}

impl<F: FnMut() -> Result<(), A>, A> BoundedJsonWriter<F, A> {
    fn new(limit: usize, reserved: usize, opening: Option<u8>, check: F) -> Self {
        let buf = opening.into_iter().collect();
        Self { buf, limit, reserved, next_check_at: RUNTIME_CHECK_INTERVAL_BYTES, check, err: None }
    }

    fn map_err(&mut self, err: serde_json::Error) -> RawJsonError<A> {
        self.err.take().unwrap_or(RawJsonError::Serialize(err))
    }

    fn finish(mut self, closing: Option<u8>) -> Result<RawJson, RawJsonError<A>> {
        (self.check)().map_err(RawJsonError::Aborted)?;
        if let Some(byte) = closing {
            self.buf.push(byte);
        }
        let json = String::from_utf8(self.buf)
            .map_err(|e| serde_json::Error::io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        let raw = RawValue::from_string(json)?;
        // Re-check after UTF-8 and RawValue full-buffer scans so an expired result never succeeds.
        (self.check)().map_err(RawJsonError::Aborted)?;
        Ok(RawJson(Arc::new(raw)))
    }
}

impl<F: FnMut() -> Result<(), A>, A> io::Write for BoundedJsonWriter<F, A> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let new_len = self.buf.len().saturating_add(data.len());
        if new_len > self.limit.saturating_sub(self.reserved) {
            self.err = Some(RawJsonError::TooLarge { limit: self.limit });
            return Err(io::Error::new(io::ErrorKind::WriteZero, "response size limit exceeded"));
        }
        if new_len >= self.next_check_at {
            if let Err(abort) = (self.check)() {
                self.err = Some(RawJsonError::Aborted(abort));
                // Do NOT use `ErrorKind::Interrupted`: `write_all` retries it forever.
                return Err(io::Error::other("serialization aborted"));
            }
            self.next_check_at = new_len.saturating_add(RUNTIME_CHECK_INTERVAL_BYTES);
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Streaming JSON array writer backed by [`BoundedJsonWriter`].
pub struct BoundedJsonArrayWriter<F, A> {
    writer: BoundedJsonWriter<F, A>,
    elements: usize,
}

impl<F: FnMut() -> Result<(), A>, A> BoundedJsonArrayWriter<F, A> {
    pub fn new(max_bytes: usize, check: F) -> Result<Self, RawJsonError<A>> {
        if max_bytes < 2 {
            return Err(RawJsonError::TooLarge { limit: max_bytes });
        }
        // Reserve one byte for `]` so `push` aborts as soon as no room remains.
        Ok(Self { writer: BoundedJsonWriter::new(max_bytes, 1, Some(b'['), check), elements: 0 })
    }

    pub fn push<T: serde::Serialize + ?Sized>(&mut self, value: &T) -> Result<(), RawJsonError<A>> {
        if self.elements > 0 &&
            let Err(err) = self.writer.write_all(b",")
        {
            return Err(self.writer.map_err(serde_json::Error::io(err)));
        }
        serde_json::to_writer(&mut self.writer, value).map_err(|err| self.writer.map_err(err))?;
        self.elements += 1;
        Ok(())
    }

    pub fn finish(self) -> Result<RawJson, RawJsonError<A>> {
        self.writer.finish(Some(b']'))
    }
}

/// A pre-serialized JSON response body: the reply type of every trace handler and the
/// value the response cache stores. Its `Serialize` impl splices the bytes verbatim (the
/// [`RawValue`] mechanism), so serving one — fresh or cached — never rebuilds or
/// re-serializes the JSON tree: [`RawJson::try_new_bounded_with_check`] and
/// [`BoundedJsonArrayWriter`] are the fill-path serializations, and cloning shares the bytes
/// without copying them.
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

    /// Serializes `value` into [`RawJson`] while enforcing `max_bytes` and running `check`
    /// every 64 KiB and around final validation.
    pub fn try_new_bounded_with_check<
        T: serde::Serialize + ?Sized,
        F: FnMut() -> Result<(), A>,
        A,
    >(
        value: &T,
        max_bytes: usize,
        check: F,
    ) -> Result<Self, RawJsonError<A>> {
        let mut writer = BoundedJsonWriter::new(max_bytes, 0, None, check);
        serde_json::to_writer(&mut writer, value).map_err(|err| writer.map_err(err))?;
        writer.finish(None)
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
    use std::cell::Cell;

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

    #[test]
    fn bounded_writers_enforce_size_and_runtime_checks() {
        let ok = || Ok::<(), Infallible>(());
        let val = json!({"payload": "x".repeat(4096)});
        let exact = RawJson::try_new(&val).unwrap();
        assert_eq!(
            RawJson::try_new_bounded_with_check(&val, exact.byte_len(), ok).unwrap().as_str(),
            exact.as_str()
        );
        assert!(matches!(
            RawJson::try_new_bounded_with_check(&val, exact.byte_len() - 1, ok),
            Err(RawJsonError::TooLarge { limit }) if limit == exact.byte_len() - 1
        ));

        for items in [vec![], vec![json!({"a": 1})], vec![json!({"a": 1}), json!(null)]] {
            let expected = serde_json::to_string(&items).unwrap();
            let stream = |cap| {
                let mut w = BoundedJsonArrayWriter::new(cap, ok)?;
                for item in &items {
                    w.push(item)?;
                }
                w.finish()
            };
            assert_eq!(stream(expected.len()).unwrap().as_str(), expected);
            assert!(matches!(
                stream(expected.len() - 1),
                Err(RawJsonError::TooLarge { limit }) if limit == expected.len() - 1
            ));
        }
        assert!(matches!(
            BoundedJsonArrayWriter::new(1, ok),
            Err(RawJsonError::TooLarge { limit: 1 })
        ));

        // Periodic 64 KiB aborts on both writers and pre/post-validation finish checks.
        let items: Vec<_> = (0..20).map(|i| json!({"i": i, "b": "a".repeat(16 * 1024)})).collect();
        let n = &Cell::new(0usize);
        let bump = |fail_at: usize, tag: &'static str| {
            n.set(0);
            move || {
                n.set(n.get() + 1);
                if n.get() >= fail_at { Err(tag) } else { Ok(()) }
            }
        };
        assert!(matches!(
            RawJson::try_new_bounded_with_check(&items, usize::MAX, bump(2, "timeout")),
            Err(RawJsonError::Aborted("timeout"))
        ));
        assert_eq!(n.get(), 2);

        let mut pushed = 0;
        let mut w = BoundedJsonArrayWriter::new(usize::MAX, bump(2, "cancelled")).unwrap();
        let err = items.iter().find_map(|it| {
            w.push(it).err().or_else(|| {
                pushed += 1;
                None
            })
        });
        assert!(matches!(err, Some(RawJsonError::Aborted("cancelled"))) && pushed < items.len());

        for fail_on in [1usize, 2] {
            assert!(matches!(
                RawJson::try_new_bounded_with_check(
                    &json!({"ok": true}),
                    4096,
                    bump(fail_on, "exp")
                ),
                Err(RawJsonError::Aborted("exp"))
            ));
            assert_eq!(n.get(), fail_on);
        }
    }
}
