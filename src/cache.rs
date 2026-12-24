//! Persistent "already tested" cache.
//!
//! Seeds are stored as SHA-256 hex digests, never in plain text, so the
//! cache does not become a second copy of every seed ever generated.
//! A seed is only recorded after its batch was successfully checked, so a
//! failed batch is retried on the next run instead of being lost.

use bitcoin::hashes::{sha256, Hash};
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

pub fn seed_hash(mnemonic: &str) -> String {
    sha256::Hash::hash(mnemonic.trim().as_bytes()).to_string()
}

pub fn load_seen(path: &Path) -> HashSet<String> {
    let Ok(file) = std::fs::File::open(path) else {
        return HashSet::new();
    };
    BufReader::new(file)
        .lines()
        .filter_map(|l| l.ok())
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn append_seen(path: &Path, mnemonics: &[String]) -> std::io::Result<()> {
    if mnemonics.is_empty() {
        return Ok(());
    }
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    for m in mnemonics {
        writeln!(file, "{}", seed_hash(m))?;
    }
    file.sync_all().ok();
    Ok(())
}

pub fn resolve_cache_path(cfg_out: &Path, explicit: &Option<PathBuf>) -> PathBuf {
    explicit.clone().unwrap_or_else(|| cfg_out.join("seen.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn hash_is_stable_and_distinct() {
        let a = seed_hash("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        let b = seed_hash(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        );
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_eq!(a, seed_hash("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\n"));
    }

    #[test]
    fn roundtrip_load_append() {
        let dir = std::env::temp_dir().join(format!("bwh-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seen.txt");
        assert!(load_seen(&path).is_empty());
        append_seen(&path, &["seed um".into(), "seed dois".into()]).unwrap();
        append_seen(&path, &["seed um".into()]).unwrap(); // duplicate is caller's job; file may repeat
        let seen = load_seen(&path);
        assert!(seen.contains(&seed_hash("seed um")));
        assert!(seen.contains(&seed_hash("seed dois")));
        std::fs::remove_dir_all(&dir).unwrap();
        let _ = PathBuf::from("");
    }
}
