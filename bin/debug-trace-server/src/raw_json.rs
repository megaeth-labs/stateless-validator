//! [`RawJson`] — the pre-serialized reply body shared by every trace handler.

use std::{
    convert::Infallible,
    io::{self, Write as _},
    sync::{Arc, LazyLock},
};

use serde_json::value::RawValue;

/// Interval (in written JSON bytes) between periodic runtime checks inside [`BoundedJsonWriter`].
const RUNTIME_CHECK_INTERVAL_BYTES: usize = 64 * 1024;

/// Failure returned by bounded [`RawJson`] serialization.
#[derive(Debug, thiserror::Error)]
pub enum RawJsonError<A = Infallible> {
    /// Serialization crossed `limit` bytes before finishing and aborted early.
    #[error("serialized response exceeds the {limit}-byte limit")]
    TooLarge {
        /// Configured byte ceiling.
        limit: usize,
    },
    /// The caller's periodic runtime check aborted serialization (e.g., deadline or cancellation).
    #[error(transparent)]
    Aborted(A),
    /// Underlying JSON serialization error.
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
}

/// Counting [`io::Write`] sink that aborts immediately once `limit` bytes are exceeded and invokes
/// `check` every [`RUNTIME_CHECK_INTERVAL_BYTES`] bytes so an oversized or expired trace stops
/// before allocating or finishing a full JSON buffer.
struct BoundedJsonWriter<F, A> {
    buf: Vec<u8>,
    limit: usize,
    reported_limit: usize,
    next_check_at: usize,
    check: F,
    abort: Option<A>,
    limit_exceeded: bool,
}

impl<F, A> BoundedJsonWriter<F, A>
where
    F: FnMut() -> Result<(), A>,
{
    fn new(limit: usize, reported_limit: usize, check: F) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            reported_limit,
            next_check_at: RUNTIME_CHECK_INTERVAL_BYTES,
            check,
            abort: None,
            limit_exceeded: false,
        }
    }

    fn classify_serde_error(&mut self, err: serde_json::Error) -> RawJsonError<A> {
        if let Some(abort) = self.abort.take() {
            RawJsonError::Aborted(abort)
        } else if self.limit_exceeded {
            RawJsonError::TooLarge { limit: self.reported_limit }
        } else {
            RawJsonError::Serialize(err)
        }
    }

    fn classify_io_error(&mut self, err: io::Error) -> RawJsonError<A> {
        if let Some(abort) = self.abort.take() {
            RawJsonError::Aborted(abort)
        } else if self.limit_exceeded {
            RawJsonError::TooLarge { limit: self.reported_limit }
        } else {
            RawJsonError::Serialize(serde_json::Error::io(err))
        }
    }

    fn push_byte(&mut self, byte: u8) {
        self.buf.push(byte);
    }

    fn finish(mut self) -> Result<RawJson, RawJsonError<A>> {
        (self.check)().map_err(RawJsonError::Aborted)?;
        self.into_raw_json()
    }

    fn finish_with_byte(mut self, byte: u8) -> Result<RawJson, RawJsonError<A>> {
        (self.check)().map_err(RawJsonError::Aborted)?;
        self.buf.push(byte);
        self.into_raw_json()
    }

    fn into_raw_json(mut self) -> Result<RawJson, RawJsonError<A>> {
        let json = String::from_utf8(self.buf)
            .map_err(|e| serde_json::Error::io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        (self.check)().map_err(RawJsonError::Aborted)?;
        let raw = RawValue::from_string(json)?;
        // Re-check after `RawValue::from_string`'s full-buffer JSON validation pass so a
        // deadline that elapsed during validation never returns `Ok` or populates a cache.
        (self.check)().map_err(RawJsonError::Aborted)?;
        Ok(RawJson(Arc::new(raw)))
    }
}

impl<F, A> io::Write for BoundedJsonWriter<F, A>
where
    F: FnMut() -> Result<(), A>,
{
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let new_len = self.buf.len().saturating_add(data.len());
        if new_len > self.limit {
            self.limit_exceeded = true;
            return Err(io::Error::new(io::ErrorKind::WriteZero, "response size limit exceeded"));
        }
        if new_len >= self.next_check_at {
            if let Err(abort) = (self.check)() {
                self.abort = Some(abort);
                // Do NOT use `ErrorKind::Interrupted`: `io::Write::write_all` retries it forever.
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
///
/// Writes `[`, serializes each element directly into the bounded buffer separated by `,`, and
/// closes with `]` in [`Self::finish`]. Because callers serialize and drop each element before
/// computing the next, memory stays bounded by one element plus `max_bytes`, and an over-limit
/// array aborts mid-stream without producing remaining elements.
pub struct BoundedJsonArrayWriter<F, A> {
    writer: BoundedJsonWriter<F, A>,
    elements: usize,
}

impl<F, A> BoundedJsonArrayWriter<F, A>
where
    F: FnMut() -> Result<(), A>,
{
    /// Starts a bounded JSON array capped at `max_bytes`, invoking `check` periodically during
    /// serialization.
    pub fn new(max_bytes: usize, check: F) -> Result<Self, RawJsonError<A>> {
        if max_bytes < 2 {
            return Err(RawJsonError::TooLarge { limit: max_bytes });
        }
        // Reserve one byte for the closing `]` so `push` aborts immediately as soon as an
        // element leaves no room to close the array.
        let mut writer = BoundedJsonWriter::new(max_bytes - 1, max_bytes, check);
        writer.push_byte(b'[');
        Ok(Self { writer, elements: 0 })
    }

    /// Serializes one array element directly into the bounded buffer.
    pub fn push<T: serde::Serialize + ?Sized>(&mut self, value: &T) -> Result<(), RawJsonError<A>> {
        if self.elements > 0 &&
            let Err(err) = self.writer.write_all(b",")
        {
            return Err(self.writer.classify_io_error(err));
        }
        serde_json::to_writer(&mut self.writer, value)
            .map_err(|err| self.writer.classify_serde_error(err))?;
        self.elements += 1;
        Ok(())
    }

    /// Closes the JSON array with `]` and returns the validated [`RawJson`].
    pub fn finish(self) -> Result<RawJson, RawJsonError<A>> {
        self.writer.finish_with_byte(b']')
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

    /// Serializes a value into its `RawJson` reply body while enforcing `max_bytes`
    /// incrementally so serialization aborts before allocating an oversized buffer.
    #[cfg(test)]
    pub fn try_new_bounded<T: serde::Serialize + ?Sized>(
        value: &T,
        max_bytes: usize,
    ) -> Result<Self, RawJsonError> {
        Self::try_new_bounded_with_check(value, max_bytes, || Ok(()))
    }

    /// Serializes a value into its `RawJson` reply body while enforcing `max_bytes`
    /// incrementally and invoking `check` every 64 KiB of serialized output.
    pub fn try_new_bounded_with_check<T, F, A>(
        value: &T,
        max_bytes: usize,
        check: F,
    ) -> Result<Self, RawJsonError<A>>
    where
        T: serde::Serialize + ?Sized,
        F: FnMut() -> Result<(), A>,
    {
        let mut writer = BoundedJsonWriter::new(max_bytes, max_bytes, check);
        serde_json::to_writer(&mut writer, value)
            .map_err(|err| writer.classify_serde_error(err))?;
        writer.finish()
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

    /// Streaming array serialization matches `serde_json::to_string(&vec)` byte-for-byte for
    /// empty, single-element, and multi-element arrays, and enforces exact byte bounds.
    #[test]
    fn bounded_json_array_writer_matches_vec_serialization_and_bounds() {
        let cases: Vec<Vec<serde_json::Value>> = vec![
            vec![],
            vec![json!({"txHash": "0x01", "result": {"gas": 21000}})],
            vec![
                json!({"txHash": "0x01", "result": {"calls": []}}),
                json!({"txHash": "0x02", "result": {"gas": 42000, "ok": true}}),
                json!({"txHash": "0x03", "result": null}),
            ],
        ];

        for items in cases {
            let expected = serde_json::to_string(&items).expect("reference serialize");
            let mut writer =
                BoundedJsonArrayWriter::new(expected.len(), || Ok::<(), Infallible>(()))
                    .expect("exact limit opens array");
            for item in &items {
                writer.push(item).expect("element fits within exact limit");
            }
            let raw = writer.finish().expect("closing bracket fits exact limit");
            assert_eq!(raw.as_str(), expected);

            // One byte tighter must fail with `TooLarge` reporting the caller's limit.
            let tighter = expected.len() - 1;
            let err = (|| -> Result<RawJson, RawJsonError> {
                let mut writer = BoundedJsonArrayWriter::new(tighter, || Ok(()))?;
                for item in &items {
                    writer.push(item)?;
                }
                writer.finish()
            })()
            .expect_err("one byte under exact length must fail");
            assert!(
                matches!(err, RawJsonError::TooLarge { limit } if limit == tighter),
                "expected TooLarge({tighter}), got: {err}"
            );
        }

        // Limits smaller than `"[]"` fail immediately on construction.
        for too_small in [0, 1] {
            let err = BoundedJsonArrayWriter::new(too_small, || Ok::<(), Infallible>(()))
                .err()
                .expect("limit < 2 cannot hold []");
            assert!(matches!(err, RawJsonError::TooLarge { limit } if limit == too_small));
        }
    }

    /// Periodic runtime checks fire mid-serialization on payloads larger than 64 KiB and
    /// return `RawJsonError::Aborted` without conflating with `TooLarge` or serde errors.
    #[test]
    fn bounded_writers_abort_mid_serialization_when_check_fails() {
        #[derive(Debug, PartialEq, Eq)]
        enum AbortKind {
            Timeout,
            Cancelled,
        }

        let large_items: Vec<serde_json::Value> =
            (0..20).map(|i| json!({"index": i, "blob": "a".repeat(16 * 1024)})).collect();

        // Single-value writer aborts mid-serialization once the second 64 KiB check fires.
        let checks = Cell::new(0usize);
        let err = RawJson::try_new_bounded_with_check(&large_items, usize::MAX, || {
            let n = checks.get() + 1;
            checks.set(n);
            if n >= 2 { Err(AbortKind::Timeout) } else { Ok(()) }
        })
        .expect_err("second 64 KiB check must abort serialization");
        assert!(matches!(err, RawJsonError::Aborted(AbortKind::Timeout)));
        assert_eq!(checks.get(), 2, "must stop immediately when check fails");

        // Array writer aborts mid-stream before pushing subsequent elements.
        let array_checks = Cell::new(0usize);
        let mut pushed = 0usize;
        let mut writer = BoundedJsonArrayWriter::new(usize::MAX, || {
            let n = array_checks.get() + 1;
            array_checks.set(n);
            if n >= 2 { Err(AbortKind::Cancelled) } else { Ok(()) }
        })
        .expect("array writer opens");
        let mut abort_err = None;
        for item in &large_items {
            match writer.push(item) {
                Ok(()) => pushed += 1,
                Err(err) => {
                    abort_err = Some(err);
                    break;
                }
            }
        }
        assert!(
            matches!(abort_err, Some(RawJsonError::Aborted(AbortKind::Cancelled))),
            "got: {abort_err:?}"
        );
        assert!(
            pushed < large_items.len(),
            "array writer must stop before processing all elements (pushed {pushed}/{})",
            large_items.len()
        );
    }

    /// `finish` and `finish_with_byte` must re-check the runtime guard *after* UTF-8 validation
    /// and `RawValue::from_string` so a deadline expiring during those full-buffer scans never
    /// returns `Ok(RawJson)`.
    #[test]
    fn finish_rechecks_runtime_after_utf8_and_raw_value_validation() {
        #[derive(Debug, PartialEq, Eq)]
        struct TimedOut;

        // Small payload (< 64 KiB) so `write` never triggers a periodic check; the only checks
        // come from `finish` (1: before utf8, 2: after utf8, 3: after RawValue::from_string).
        let payload = json!({"ok": true});

        for fail_on_call in [1usize, 2, 3] {
            let calls = Cell::new(0usize);
            let err = RawJson::try_new_bounded_with_check(&payload, 4096, || {
                let n = calls.get() + 1;
                calls.set(n);
                if n == fail_on_call { Err(TimedOut) } else { Ok(()) }
            })
            .expect_err("expiration before/during/after finish validation must abort");
            assert!(matches!(err, RawJsonError::Aborted(TimedOut)), "call {fail_on_call}: {err:?}");
            assert_eq!(calls.get(), fail_on_call);

            // Same guarantee on the streaming array writer's `finish()`.
            let arr_calls = Cell::new(0usize);
            let mut writer = BoundedJsonArrayWriter::new(4096, || {
                let n = arr_calls.get() + 1;
                arr_calls.set(n);
                if n == fail_on_call { Err(TimedOut) } else { Ok(()) }
            })
            .expect("open array writer");
            writer.push(&payload).expect("small element fits without periodic check");
            let err = writer
                .finish()
                .expect_err("array finish must re-check after utf8 and RawValue validation");
            assert!(
                matches!(err, RawJsonError::Aborted(TimedOut)),
                "array call {fail_on_call}: {err:?}"
            );
            assert_eq!(arr_calls.get(), fail_on_call);
        }
    }
}
