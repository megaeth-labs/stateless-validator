//! Block-list files: one decimal block number per line, `#` comments, sorted & deduplicated.
use std::{collections::BTreeSet, path::Path};

use eyre::{Result, WrapErr, bail, ensure};
pub fn parse_block_list(text: &str) -> Result<Vec<u64>> {
    parse(text, "line ")
}
pub fn read_block_list(path: &Path) -> Result<Vec<u64>> {
    let text = std::fs::read_to_string(path)
        .wrap_err_with(|| format!("cannot read block list {}", path.display()))?;
    let blocks = parse(&text, &format!("{}:", path.display()))?;
    ensure!(!blocks.is_empty(), "block list {} holds no block numbers", path.display());
    Ok(blocks)
}
fn parse(text: &str, at: &str) -> Result<Vec<u64>> {
    let mut blocks = BTreeSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split_once('#').map_or(raw, |(e, _)| e).trim();
        if !line.is_empty() {
            let Ok(n) = line.parse::<u64>() else {
                bail!("{at}{}: {line:?} is not a block number", i + 1);
            };
            blocks.insert(n);
        }
    }
    Ok(blocks.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDir;
    #[test]
    fn parse_and_read_block_list() {
        assert_eq!(parse_block_list("# h\n\n  30 \n10\n20 # t\r\n10\n").unwrap(), vec![10, 20, 30]);
        assert!(
            parse_block_list("").unwrap().is_empty() &&
                parse_block_list("# h\n\n").unwrap().is_empty()
        );
        let err = parse_block_list("1\n2\nxyz\n4\n").unwrap_err().to_string();
        assert!(err.contains("line 3") && err.contains("xyz"));
        for bad in ["-1", "0x10", "5x", "5 6", "1_000"] {
            assert!(parse_block_list(bad).is_err());
        }
        let dir = ScratchDir::new("block-list");
        let p = dir.path().join("pool.txt");
        std::fs::write(&p, "# header\n7\n3\n").unwrap();
        assert_eq!(read_block_list(&p).unwrap(), vec![3, 7]);
        std::fs::write(&p, "10\n0x1f\n").unwrap();
        assert!(
            read_block_list(&p).unwrap_err().to_string().contains(&format!("{}:2:", p.display()))
        );
        std::fs::write(&p, "# only a header\n").unwrap();
        assert!(read_block_list(&p).unwrap_err().to_string().contains("holds no block numbers"));
        assert!(read_block_list(&dir.path().join("missing.txt")).is_err());
    }
}
