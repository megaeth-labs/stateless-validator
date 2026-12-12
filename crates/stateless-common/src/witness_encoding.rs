//! Shared witness wire-format helpers: `v0:base64(zstd(bincode-legacy((SaltWitness,
//! MptWitness))))`.
use std::{cell::RefCell, io};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use salt::SaltWitness;
use stateless_core::{LightWitness, LightWitnessExecutor, withdrawals::MptWitness};
use zstd::stream::raw::{Decoder, Operation};
pub const WITNESS_RESPONSE_VERSION_PREFIX: &str = "v0:";
pub const WITNESS_ZSTD_LEVEL: i32 = 1;
const MAX_RETAINED_SCRATCH: usize = 4 * 1024 * 1024;
#[derive(Debug, thiserror::Error)]
pub enum WitnessEncodingError {
    #[error("failed to serialize witness: {0}")]
    Serialize(#[from] bincode::error::EncodeError),
    #[error("failed to compress witness payload: {0}")]
    Compress(#[from] io::Error),
}
#[derive(Debug, thiserror::Error)]
pub enum WitnessDecodingError {
    #[error("witness response missing '{WITNESS_RESPONSE_VERSION_PREFIX}' prefix")]
    MissingPrefix,
    #[error("failed to decode witness base64 payload: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("failed to decompress witness payload: {0}")]
    Decompress(#[from] io::Error),
    #[error("failed to deserialize witness: {0}")]
    Deserialize(#[from] bincode::error::DecodeError),
}
fn with_zstd_decompressed<T>(
    compressed: &[u8],
    f: impl FnOnce(&[u8]) -> Result<T, WitnessDecodingError>,
) -> Result<T, WitnessDecodingError> {
    thread_local! {
        static ZSTD_STATE: RefCell<(Option<Decoder<'static>>, Vec<u8>)> =
            const { RefCell::new((None, Vec::new())) };
    }
    ZSTD_STATE.with(|cell| {
        let mut st = cell.borrow_mut();
        let (dec_opt, buf) = &mut *st;
        let dec = match dec_opt.as_mut() {
            Some(d) => {
                d.reinit().map_err(WitnessDecodingError::Decompress)?;
                d
            }
            None => dec_opt.insert(Decoder::new().map_err(WitnessDecodingError::Decompress)?),
        };
        let hint = zstd::zstd_safe::get_frame_content_size(compressed)
            .ok()
            .flatten()
            .filter(|&n| n > 0 && n <= 256 * 1024 * 1024)
            .map_or_else(|| (compressed.len() * 4).max(4096), |n| n as usize);
        if buf.len() < hint {
            buf.resize(hint, 0);
        }
        let (mut in_pos, mut out_pos) = (0usize, 0usize);
        loop {
            if out_pos == buf.len() {
                buf.resize((buf.len() * 2).max(4096), 0);
            }
            let s = dec
                .run_on_buffers(&compressed[in_pos..], &mut buf[out_pos..])
                .map_err(WitnessDecodingError::Decompress)?;
            in_pos += s.bytes_read;
            out_pos += s.bytes_written;
            if s.remaining == 0 && in_pos == compressed.len() {
                break;
            }
            if s.bytes_read == 0 && s.bytes_written == 0 {
                return Err(WitnessDecodingError::Decompress(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated zstd witness frame",
                )));
            }
        }
        let res = f(&buf[..out_pos]);
        if buf.capacity() > MAX_RETAINED_SCRATCH {
            buf.clear();
            buf.shrink_to(MAX_RETAINED_SCRATCH);
        }
        res
    })
}
pub fn encode_witness_payload(
    sw: &SaltWitness,
    mw: &MptWitness,
) -> Result<(usize, Vec<u8>), WitnessEncodingError> {
    let raw = bincode::serde::encode_to_vec((sw, mw), bincode::config::legacy())?;
    Ok((raw.len(), zstd::bulk::compress(&raw, WITNESS_ZSTD_LEVEL)?))
}
type SplitDecoder<T> = fn(&[u8]) -> Result<(T, usize), &'static str>;
fn decode_split<T>(
    compressed: &[u8],
    dec_first: SplitDecoder<T>,
) -> Result<(T, MptWitness), WitnessDecodingError> {
    with_zstd_decompressed(compressed, |dec| {
        let (first, n) = dec_first(dec).map_err(bincode::error::DecodeError::Other)?;
        Ok((first, bincode::serde::decode_from_slice(&dec[n..], bincode::config::legacy())?.0))
    })
}
pub fn decode_witness_payload(
    compressed: &[u8],
) -> Result<(SaltWitness, MptWitness), WitnessDecodingError> {
    with_zstd_decompressed(compressed, |dec| {
        Ok(bincode::serde::decode_from_slice(dec, bincode::config::legacy())?.0)
    })
}
pub fn decode_witness_payload_light(
    compressed: &[u8],
) -> Result<(LightWitness, MptWitness), WitnessDecodingError> {
    decode_split(compressed, LightWitness::decode_legacy_from_salt_bytes)
}
pub fn decode_witness_payload_executor(
    compressed: &[u8],
) -> Result<(LightWitnessExecutor, MptWitness), WitnessDecodingError> {
    decode_split(compressed, LightWitnessExecutor::decode_legacy_from_salt_bytes)
}
pub fn encode_witness_response(
    sw: &SaltWitness,
    mw: &MptWitness,
) -> Result<String, WitnessEncodingError> {
    Ok(format!(
        "{WITNESS_RESPONSE_VERSION_PREFIX}{}",
        BASE64.encode(encode_witness_payload(sw, mw)?.1)
    ))
}
pub fn decode_witness_response(r: &str) -> Result<(SaltWitness, MptWitness), WitnessDecodingError> {
    decode_response_with(r, decode_witness_payload)
}
pub fn decode_witness_response_light(
    r: &str,
) -> Result<(LightWitness, MptWitness), WitnessDecodingError> {
    decode_response_with(r, decode_witness_payload_light)
}
pub fn decode_witness_response_executor(
    r: &str,
) -> Result<(LightWitnessExecutor, MptWitness), WitnessDecodingError> {
    decode_response_with(r, decode_witness_payload_executor)
}
fn decode_response_with<T>(
    r: &str,
    f: fn(&[u8]) -> Result<T, WitnessDecodingError>,
) -> Result<T, WitnessDecodingError> {
    let p = r
        .strip_prefix(WITNESS_RESPONSE_VERSION_PREFIX)
        .ok_or(WitnessDecodingError::MissingPrefix)?;
    thread_local! {
        static B64_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }
    B64_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        BASE64.decode_vec(p, &mut buf)?;
        let res = f(&buf);
        if buf.capacity() > MAX_RETAINED_SCRATCH {
            buf.clear();
            buf.shrink_to(MAX_RETAINED_SCRATCH);
        }
        res
    })
}

#[cfg(test)]
mod tests {
    use stateless_test_utils::fixtures::TestFixtures;

    use super::*;
    #[test]
    fn roundtrip_full_light_and_errors() {
        let (salt_w, mpt_w) = TestFixtures::mainnet_shared().first_paired_witness();
        let (orig_sz, compressed) = encode_witness_payload(&salt_w, &mpt_w).unwrap();
        assert_eq!(orig_sz, zstd::decode_all(compressed.as_slice()).unwrap().len());
        assert_eq!(decode_witness_payload(&compressed).unwrap(), (salt_w.clone(), mpt_w.clone()));
        assert_eq!(
            decode_witness_payload_light(&compressed).unwrap(),
            (LightWitness::from(&salt_w), mpt_w.clone())
        );
        let encoded = encode_witness_response(&salt_w, &mpt_w).unwrap();
        assert_eq!(decode_witness_response(&encoded).unwrap(), (salt_w.clone(), mpt_w.clone()));
        assert_eq!(
            decode_witness_response_light(&encoded).unwrap(),
            (LightWitness::from(&salt_w), mpt_w)
        );
        // Large real-mainnet bench witness (65k commitments).
        let big = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_data/mainnet/bench/6906405.zst"
        ))
        .unwrap();
        let (full_s, full_m) = decode_witness_payload(&big).unwrap();
        let (light_s, light_m) = decode_witness_payload_light(&big).unwrap();
        assert_eq!((light_s, light_m), (LightWitness::from(&full_s), full_m));
        assert!(matches!(decode_witness_response("bad"), Err(WitnessDecodingError::MissingPrefix)));
        assert!(matches!(decode_witness_response("v0:!!!"), Err(WitnessDecodingError::Base64(_))));
        assert!(matches!(
            decode_witness_response("v0:AAAA"),
            Err(WitnessDecodingError::Decompress(_))
        ));
        let bad_zst = zstd::encode_all(&b"not a witness"[..], 1).unwrap();
        let bad_resp = format!("{WITNESS_RESPONSE_VERSION_PREFIX}{}", BASE64.encode(bad_zst));
        assert!(matches!(
            decode_witness_response(&bad_resp),
            Err(WitnessDecodingError::Deserialize(_))
        ));
    }
}
