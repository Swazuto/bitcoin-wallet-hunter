//! SQLite store: source of truth for "already checked" so restarts and
//! parallel runs never re-query the same seed/address.
//!
//! Seeds are keyed by SHA-256 hash; the plain mnemonic is only kept for
//! seeds that produced a hit/history, so the file does not become a
//! second copy of every seed ever generated. Addresses are indexed by
//! address and by seed hash, which the .txt files cannot do efficiently.

use crate::cache::seed_hash;
use rusqlite::{params, Connection};
use std::{collections::HashSet, path::PathBuf};

#[derive(Debug, Clone)]
pub struct SeedRecord {
    pub hash: String,
    pub mnemonic: Option<String>,
    pub kind: String,
    pub words: usize,
    pub depth: usize,
}

#[derive(Debug, Clone)]
pub struct AddressRecord {
    pub address: String,
    pub seed_hash: String,
    pub kind: String,
    pub purpose: Option<u32>,
    pub change: u8,
    pub index: u32,
    /// "empty" | "history" (received, balance 0) | "found" (balance > 0)
    pub status: &'static str,
    pub final_balance_satoshis: u64,
    pub total_received_satoshis: u64,
    pub n_tx: u64,
}

pub fn open(path: &PathBuf) -> Result<Connection, Box<dyn std::error::Error>> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS seeds (
            hash TEXT PRIMARY KEY,
            mnemonic TEXT,
            kind TEXT NOT NULL,
            words INTEGER NOT NULL,
            depth INTEGER NOT NULL,
            checked_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS addresses (
            address TEXT PRIMARY KEY,
            seed_hash TEXT NOT NULL REFERENCES seeds(hash),
            kind TEXT NOT NULL,
            purpose INTEGER,
            `change` INTEGER NOT NULL,
            `index` INTEGER NOT NULL,
            status TEXT NOT NULL,
            final_balance_satoshis INTEGER NOT NULL,
            total_received_satoshis INTEGER NOT NULL,
            n_tx INTEGER NOT NULL,
            first_seen TEXT NOT NULL DEFAULT (datetime('now')),
            last_checked TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE INDEX IF NOT EXISTS idx_addresses_seed ON addresses(seed_hash);
         CREATE INDEX IF NOT EXISTS idx_addresses_status ON addresses(status);",
    )?;
    Ok(conn)
}

pub fn load_seed_hashes(conn: &Connection) -> Result<HashSet<String>, Box<dyn std::error::Error>> {
    let mut stmt = conn.prepare("SELECT hash FROM seeds")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    Ok(rows.collect::<Result<HashSet<_>, _>>()?)
}

pub fn record_batch(
    conn: &mut Connection,
    seeds: &[SeedRecord],
    addresses: &[AddressRecord],
) -> Result<(), Box<dyn std::error::Error>> {
    let tx = conn.transaction()?;
    {
        let mut insert_seed = tx.prepare(
            "INSERT OR IGNORE INTO seeds (hash, mnemonic, kind, words, depth) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for s in seeds {
            insert_seed.execute(params![s.hash, s.mnemonic, s.kind, s.words, s.depth])?;
        }
    }
    {
        let mut insert_addr = tx.prepare(
            "INSERT INTO addresses (address, seed_hash, kind, purpose, `change`, `index`, status,
                final_balance_satoshis, total_received_satoshis, n_tx, last_checked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, datetime('now'))
             ON CONFLICT(address) DO UPDATE SET
                status = excluded.status,
                final_balance_satoshis = excluded.final_balance_satoshis,
                total_received_satoshis = excluded.total_received_satoshis,
                n_tx = excluded.n_tx,
                last_checked = excluded.last_checked",
        )?;
        for a in addresses {
            insert_addr.execute(params![
                a.address,
                a.seed_hash,
                a.kind,
                a.purpose,
                a.change,
                a.index,
                a.status,
                a.final_balance_satoshis,
                a.total_received_satoshis,
                a.n_tx,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn seed_hash_of(mnemonic: &str) -> String {
    seed_hash(mnemonic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_dedupe() {
        let mut conn = open(&PathBuf::from(":memory:")).unwrap();
        let seeds = vec![SeedRecord {
            hash: "abc".into(),
            mnemonic: None,
            kind: "BIP84".into(),
            words: 12,
            depth: 3,
        }];
        let addrs = vec![AddressRecord {
            address: "bc1qtest".into(),
            seed_hash: "abc".into(),
            kind: "BIP84".into(),
            purpose: Some(84),
            change: 0,
            index: 0,
            status: "history",
            final_balance_satoshis: 0,
            total_received_satoshis: 100,
            n_tx: 1,
        }];
        record_batch(&mut conn, &seeds, &addrs).unwrap();
        record_batch(&mut conn, &seeds, &addrs).unwrap(); // second run must not duplicate
        assert_eq!(load_seed_hashes(&conn).unwrap().len(), 1);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM addresses", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let status: String = conn
            .query_row(
                "SELECT status FROM addresses WHERE address = 'bc1qtest'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "history");
    }
}
