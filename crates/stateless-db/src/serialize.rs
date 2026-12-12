//! bincode + lz4 serialization helpers with version marker byte.
use stateless_core::db::{StoreError, StoreResult, StoreResultExt};
pub const BINCODE_LZ4_MARKER: u8 = 0x01;
pub fn encode_to_vec<T: serde::Serialize>(data: &T) -> StoreResult<Vec<u8>> {
    let enc = bincode::serde::encode_to_vec(data, bincode::config::standard()).store_err()?;
    let comp = lz4_flex::compress_prepend_size(&enc);
    let mut out = Vec::with_capacity(1 + comp.len());
    out.push(BINCODE_LZ4_MARKER);
    out.extend(comp);
    Ok(out)
}
pub fn decode_from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> StoreResult<T> {
    let Some((&marker, rest)) = bytes.split_first() else {
        return Err(StoreError::Corrupt("cannot deserialize empty data".into()));
    };
    if marker != BINCODE_LZ4_MARKER {
        return Err(StoreError::Corrupt(format!("unknown serialization marker: {marker:#04x}")));
    }
    let dec = lz4_flex::decompress_size_prepended(rest)
        .map_err(|e| StoreError::Corrupt(format!("lz4 decompress: {e}")))?;
    bincode::serde::decode_from_slice(&dec, bincode::config::standard())
        .map(|(v, _)| v)
        .map_err(|e| StoreError::Corrupt(format!("bincode decode: {e}")))
}

#[cfg(test)]
mod tests {
    use revm::state::Bytecode;

    use super::*;
    #[test]
    fn roundtrip_and_corruption_errors() {
        let bc = Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x60, 0x00, 0x60, 0x01]));
        let enc = encode_to_vec(&bc).unwrap();
        assert_eq!(enc[0], BINCODE_LZ4_MARKER);
        assert_eq!(decode_from_slice::<Bytecode>(&enc).unwrap().bytes_slice(), bc.bytes_slice());
        for (bad, needle) in [
            (&[][..], "empty data"),
            (&[0xFF, 0], "unknown serialization marker"),
            (&[BINCODE_LZ4_MARKER, 0xFF, 0xFF, 0xFF], "lz4"),
        ] {
            assert!(decode_from_slice::<Bytecode>(bad).unwrap_err().to_string().contains(needle));
        }
    }
}
