//! Shared R2 witness object-key layout, pointer bodies, and metadata headers.
use std::fmt::Display;

use crate::sigv4::Header;
pub const BLOCK_PREFIX: &str = "block";
pub const ATTR_PREFIX: &str = "attr";
pub const NUM_PREFIX: &str = "num";
pub const BLOCK_RANGE_SIZE: u64 = 1000;
#[inline]
pub const fn block_range_prefix(n: u64) -> u64 {
    (n / BLOCK_RANGE_SIZE) * BLOCK_RANGE_SIZE
}
pub fn block_object_key(n: u64, h: impl Display) -> String {
    let s = block_range_prefix(n);
    format!("{BLOCK_PREFIX}/{s}_{}/{n}.{h}", s + BLOCK_RANGE_SIZE - 1)
}
pub fn object_keys(
    n: u64,
    h: impl Display,
    p: impl Display,
    a: impl Display,
) -> (String, String, String) {
    let s = block_range_prefix(n);
    let r = format!("{s}_{}", s + BLOCK_RANGE_SIZE - 1);
    (block_object_key(n, h), format!("{ATTR_PREFIX}/{r}/{p}.{a}"), format!("{NUM_PREFIX}/{r}/{n}"))
}
pub fn pointer_body(n: u64, h: impl Display) -> String {
    format!("{n}.{h}")
}
pub fn witness_metadata(orig: usize, comp: usize, p: impl Display, a: impl Display) -> Vec<Header> {
    vec![
        ("x-amz-meta-compression".into(), "zstd".into()),
        ("x-amz-meta-original-size".into(), orig.to_string()),
        ("x-amz-meta-compressed-size".into(), comp.to_string()),
        ("x-amz-meta-parent-hash".into(), p.to_string()),
        ("x-amz-meta-attr-hash".into(), a.to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_layout_golden_vector_and_metadata() {
        assert_eq!(
            (block_range_prefix(0), block_range_prefix(999), block_range_prefix(2500)),
            (0, 0, 2000)
        );
        let (bk, ak, nk) = object_keys(2500, "0xblock", "0xparent", "0xattr");
        assert_eq!(
            (bk.as_str(), ak.as_str(), nk.as_str()),
            (
                "block/2000_2999/2500.0xblock",
                "attr/2000_2999/0xparent.0xattr",
                "num/2000_2999/2500"
            )
        );
        assert_eq!(bk, block_object_key(2500, "0xblock"));
        assert_eq!(
            block_object_key(
                6_632_136,
                "0x05dd41e545b25db0ce04f628e6e1705232240c70a0435c8233ac4479176fe6b0"
            ),
            "block/6632000_6632999/6632136.0x05dd41e545b25db0ce04f628e6e1705232240c70a0435c8233ac4479176fe6b0"
        );
        assert_eq!(
            (pointer_body(2500, "0xblock"), witness_metadata(4096, 1024, "0xp", "0xa").len()),
            ("2500.0xblock".into(), 5)
        );
    }
}
