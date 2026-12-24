//! Storage layer: SQLite by default, PostgreSQL when a `postgres://`
//! URL is configured (--db-url or DATABASE_URL).
//!
//! Same tables and semantics in both:
//! - seeds: keyed by SHA-256 hash; the plain mnemonic is only kept for
//!   seeds that produced a hit/history, so the store does not become a
//!   second copy of every seed ever generated.
//! - addresses: indexed by address and by seed hash, with status
//!   "empty" | "history" (received, balance 0) | "found" (balance > 0).

use crate::cache::seed_hash;
use sqlx::{postgres::PgPool, sqlite::SqlitePool, Executor};
use std::{collections::HashSet, path::PathBuf};

#[derive(Debug, Clone)]
pub struct SeedRecord {
    pub hash: String,
    pub mnemonic: Option<String>,
    pub kind: String,
    pub words: i64,
    pub depth: i64,
}

#[derive(Debug, Clone)]
pub struct AddressRecord {
    pub address: String,
    pub seed_hash: String,
    pub kind: String,
    pub purpose: Option<i64>,
    pub change: i64,
    pub index: i64,
    /// "empty" | "history" (received, balance 0) | "found" (balance > 0)
    pub status: &'static str,
    pub final_balance_satoshis: i64,
    pub total_received_satoshis: i64,
    pub n_tx: i64,
}

pub enum Db {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl Db {
    pub fn kind(&self) -> &'static str {
        match self {
            Db::Sqlite(_) => "SQLite",
            Db::Postgres(_) => "PostgreSQL",
        }
    }

    /// Opens the backend selected by `db_url` (Postgres) or falls back
    /// to the SQLite file at `sqlite_path`.
    pub async fn open(
        db_url: Option<&str>,
        sqlite_path: &PathBuf,
    ) -> Result<Db, Box<dyn std::error::Error>> {
        match db_url {
            Some(url) if crate::config::is_postgres_url(url) => {
                let pool = PgPool::connect(url).await?;
                pool.execute(
                    "CREATE TABLE IF NOT EXISTS seeds (
                        hash TEXT PRIMARY KEY,
                        mnemonic TEXT,
                        kind TEXT NOT NULL,
                        words INTEGER NOT NULL,
                        depth INTEGER NOT NULL,
                        checked_at TIMESTAMPTZ NOT NULL DEFAULT now()
                     );
                     CREATE TABLE IF NOT EXISTS addresses (
                        address TEXT PRIMARY KEY,
                        seed_hash TEXT NOT NULL REFERENCES seeds(hash),
                        kind TEXT NOT NULL,
                        purpose INTEGER,
                        \"change\" INTEGER NOT NULL,
                        \"index\" INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        final_balance_satoshis BIGINT NOT NULL,
                        total_received_satoshis BIGINT NOT NULL,
                        n_tx BIGINT NOT NULL,
                        first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
                        last_checked TIMESTAMPTZ NOT NULL DEFAULT now()
                     );
                     CREATE INDEX IF NOT EXISTS idx_addresses_seed ON addresses(seed_hash);
                     CREATE INDEX IF NOT EXISTS idx_addresses_status ON addresses(status)",
                )
                .await?;
                Ok(Db::Postgres(pool))
            }
            _ => {
                let url = format!("sqlite:{}?mode=rwc", sqlite_path.display());
                let pool = sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(1)
                    .connect(&url)
                    .await?;
                sqlx::query(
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
                     CREATE INDEX IF NOT EXISTS idx_addresses_status ON addresses(status)",
                )
                .execute(&pool)
                .await?;
                Ok(Db::Sqlite(pool))
            }
        }
    }

    pub async fn load_seed_hashes(&self) -> Result<HashSet<String>, Box<dyn std::error::Error>> {
        let rows: Vec<(String,)> = match self {
            Db::Sqlite(pool) => {
                sqlx::query_as("SELECT hash FROM seeds")
                    .fetch_all(pool)
                    .await?
            }
            Db::Postgres(pool) => {
                sqlx::query_as("SELECT hash FROM seeds")
                    .fetch_all(pool)
                    .await?
            }
        };
        Ok(rows.into_iter().map(|(h,)| h).collect())
    }

    pub async fn record_batch(
        &self,
        seeds: &[SeedRecord],
        addresses: &[AddressRecord],
    ) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            Db::Sqlite(pool) => {
                let mut tx = pool.begin().await?;
                for s in seeds {
                    sqlx::query(
                        "INSERT OR IGNORE INTO seeds (hash, mnemonic, kind, words, depth)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )
                    .bind(&s.hash)
                    .bind(&s.mnemonic)
                    .bind(&s.kind)
                    .bind(s.words)
                    .bind(s.depth)
                    .execute(&mut *tx)
                    .await?;
                }
                for a in addresses {
                    sqlx::query(
                        "INSERT INTO addresses (address, seed_hash, kind, purpose, `change`, `index`,
                            status, final_balance_satoshis, total_received_satoshis, n_tx, last_checked)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, datetime('now'))
                         ON CONFLICT(address) DO UPDATE SET
                            status = excluded.status,
                            final_balance_satoshis = excluded.final_balance_satoshis,
                            total_received_satoshis = excluded.total_received_satoshis,
                            n_tx = excluded.n_tx,
                            last_checked = excluded.last_checked",
                    )
                    .bind(&a.address)
                    .bind(&a.seed_hash)
                    .bind(&a.kind)
                    .bind(a.purpose)
                    .bind(a.change)
                    .bind(a.index)
                    .bind(a.status)
                    .bind(a.final_balance_satoshis)
                    .bind(a.total_received_satoshis)
                    .bind(a.n_tx)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
            }
            Db::Postgres(pool) => {
                let mut tx = pool.begin().await?;
                for s in seeds {
                    sqlx::query(
                        "INSERT INTO seeds (hash, mnemonic, kind, words, depth)
                         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (hash) DO NOTHING",
                    )
                    .bind(&s.hash)
                    .bind(&s.mnemonic)
                    .bind(&s.kind)
                    .bind(s.words)
                    .bind(s.depth)
                    .execute(&mut *tx)
                    .await?;
                }
                for a in addresses {
                    sqlx::query(
                        "INSERT INTO addresses (address, seed_hash, kind, purpose, \"change\", \"index\",
                            status, final_balance_satoshis, total_received_satoshis, n_tx, last_checked)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
                         ON CONFLICT (address) DO UPDATE SET
                            status = EXCLUDED.status,
                            final_balance_satoshis = EXCLUDED.final_balance_satoshis,
                            total_received_satoshis = EXCLUDED.total_received_satoshis,
                            n_tx = EXCLUDED.n_tx,
                            last_checked = now()",
                    )
                    .bind(&a.address)
                    .bind(&a.seed_hash)
                    .bind(&a.kind)
                    .bind(a.purpose)
                    .bind(a.change)
                    .bind(a.index)
                    .bind(a.status)
                    .bind(a.final_balance_satoshis)
                    .bind(a.total_received_satoshis)
                    .bind(a.n_tx)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
            }
        }
        Ok(())
    }
}

pub fn seed_hash_of(mnemonic: &str) -> String {
    seed_hash(mnemonic)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_record() -> SeedRecord {
        SeedRecord {
            hash: "abc".into(),
            mnemonic: None,
            kind: "BIP84".into(),
            words: 12,
            depth: 3,
        }
    }

    fn address_record() -> AddressRecord {
        AddressRecord {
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
        }
    }

    #[tokio::test]
    async fn sqlite_roundtrip_and_dedupe() {
        let db = Db::open(None, &PathBuf::from(":memory:")).await.unwrap();
        assert_eq!(db.kind(), "SQLite");
        db.record_batch(&[seed_record()], &[address_record()])
            .await
            .unwrap();
        db.record_batch(&[seed_record()], &[address_record()])
            .await
            .unwrap();
        assert_eq!(db.load_seed_hashes().await.unwrap().len(), 1);
        if let Db::Sqlite(pool) = &db {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM addresses")
                .fetch_one(pool)
                .await
                .unwrap();
            assert_eq!(count, 1);
            let status: String =
                sqlx::query_scalar("SELECT status FROM addresses WHERE address = 'bc1qtest'")
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(status, "history");
        }
    }
}
