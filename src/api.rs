use reqwest::Client;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub address: String,
    pub final_balance_satoshis: u64,
    pub total_received_satoshis: u64,
    pub n_tx: u64,
}

pub fn build_client() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("bitcoin-wallet-hunter/0.2")
        .build()?)
}

/// Queries blockchain.info/balance for a batch of addresses.
/// Retries transient failures (network, 429, 5xx) with backoff.
/// If the primary fails, falls back to mempool.space per address.
/// Returns (hits, error_count). A batch both providers miss is an error, not silence.
pub async fn check_batch(
    client: &Client,
    addresses: &[String],
    retries: usize,
    net_up: &AtomicU64,
    net_down: &AtomicU64,
) -> (Vec<Hit>, usize) {
    if addresses.is_empty() {
        return (Vec::new(), 0);
    }
    let url = format!(
        "https://blockchain.info/balance?active={}",
        addresses.join("|")
    );
    let mut last_err: Option<String> = None;

    for attempt in 0..=retries {
        net_up.fetch_add(url.len() as u64, Ordering::Relaxed);
        let resp = match client.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(e.to_string());
                if attempt < retries {
                    tokio::time::sleep(Duration::from_millis(250 * 2u64.pow(attempt as u32))).await;
                }
                continue;
            }
        };
        let status = resp.status();
        if !status.is_success() {
            last_err = Some(format!("HTTP {status}"));
            if status.as_u16() != 429 && status.as_u16() < 500 {
                break; // client error: retrying won't help
            }
            if attempt < retries {
                tokio::time::sleep(Duration::from_millis(250 * 2u64.pow(attempt as u32))).await;
            }
            continue;
        }
        let body = match resp.bytes().await {
            Ok(b) => b,
            Err(e) => {
                last_err = Some(e.to_string());
                break;
            }
        };
        net_down.fetch_add(body.len() as u64, Ordering::Relaxed);
        match parse_hits(&body) {
            Ok(hits) => return (hits, 0),
            Err(e) => last_err = Some(e),
        }
        break;
    }
    eprintln!(
        "[!] blockchain.info falhou apos {} tentativa(s): {} -> fallback mempool.space",
        retries + 1,
        last_err.unwrap_or_default()
    );
    let (hits, fallback_ok) =
        check_batch_mempool(client, addresses, retries, net_up, net_down).await;
    if fallback_ok {
        (hits, 0)
    } else {
        (Vec::new(), 1)
    }
}

/// Fallback provider: mempool.space has no batch endpoint, so addresses are
/// checked individually with limited concurrency (8 in flight).
async fn check_batch_mempool(
    client: &Client,
    addresses: &[String],
    retries: usize,
    net_up: &AtomicU64,
    net_down: &AtomicU64,
) -> (Vec<Hit>, bool) {
    let mut hits = Vec::new();
    let mut any_ok = false;
    for chunk in addresses.chunks(8) {
        let mut set = tokio::task::JoinSet::new();
        for addr in chunk {
            let addr = addr.clone();
            let client = client.clone();
            set.spawn(async move { fetch_mempool_address(&client, &addr, retries).await });
        }
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(Some(hit))) => {
                    hits.push(hit);
                    any_ok = true;
                }
                Ok(Ok(None)) => any_ok = true,
                _ => {}
            }
        }
    }
    let _ = (net_up, net_down); // fallback traffic is not split up/down; primary covers it
    (hits, any_ok)
}

async fn fetch_mempool_address(
    client: &Client,
    address: &str,
    retries: usize,
) -> Result<Option<Hit>, String> {
    let url = format!("https://mempool.space/api/address/{address}");
    let mut last_err = String::new();
    for attempt in 0..=retries {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let body = resp.bytes().await.map_err(|e| e.to_string())?;
                return parse_mempool_address(address, &body);
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status());
                if resp.status().as_u16() != 429 && resp.status().as_u16() < 500 {
                    break;
                }
            }
            Err(e) => last_err = e.to_string(),
        }
        if attempt < retries {
            tokio::time::sleep(Duration::from_millis(250 * 2u64.pow(attempt as u32))).await;
        }
    }
    Err(last_err)
}

pub fn parse_mempool_address(address: &str, body: &[u8]) -> Result<Option<Hit>, String> {
    let data: Value = serde_json::from_slice(body).map_err(|e| format!("json invalido: {e}"))?;
    let stats = &data["chain_stats"];
    let funded = stats["funded_txo_sum"].as_u64().unwrap_or(0);
    let spent = stats["spent_txo_sum"].as_u64().unwrap_or(0);
    if funded == 0 {
        return Ok(None);
    }
    Ok(Some(Hit {
        address: address.to_string(),
        final_balance_satoshis: funded.saturating_sub(spent),
        total_received_satoshis: funded,
        n_tx: stats["funded_txo_count"].as_u64().unwrap_or(0)
            + stats["spent_txo_count"].as_u64().unwrap_or(0),
    }))
}

pub fn parse_hits(body: &[u8]) -> Result<Vec<Hit>, String> {
    let data: Value = serde_json::from_slice(body).map_err(|e| format!("json invalido: {e}"))?;
    let Some(obj) = data.as_object() else {
        return Err("resposta nao era um objeto".into());
    };
    let mut hits = Vec::new();
    for (addr, info) in obj {
        let bal = info["final_balance"].as_u64().unwrap_or(0);
        let received = info["total_received"].as_u64().unwrap_or(0);
        if bal > 0 || received > 0 {
            hits.push(Hit {
                address: addr.clone(),
                final_balance_satoshis: bal,
                total_received_satoshis: received,
                n_tx: info["n_tx"].as_u64().unwrap_or(0),
            });
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mempool_uses_funded_minus_spent() {
        let body = br#"{"chain_stats": {"funded_txo_sum": 9000, "spent_txo_sum": 4000, "funded_txo_count": 2, "spent_txo_count": 1}, "mempool_stats": {}}"#;
        let hit = parse_mempool_address("bc1qtest", body).unwrap().unwrap();
        assert_eq!(hit.final_balance_satoshis, 5000);
        assert_eq!(hit.total_received_satoshis, 9000);
        assert_eq!(hit.n_tx, 3);
        let empty = br#"{"chain_stats": {"funded_txo_sum": 0, "spent_txo_sum": 0, "funded_txo_count": 0, "spent_txo_count": 0}}"#;
        assert!(parse_mempool_address("bc1qempty", empty).unwrap().is_none());
    }

    #[test]
    fn parse_hits_keeps_only_funded_addresses() {
        let body = br#"{
            "1Empty": {"final_balance": 0, "total_received": 0, "n_tx": 0},
            "1Funded": {"final_balance": 5000, "total_received": 5000, "n_tx": 2},
            "1Spent": {"final_balance": 0, "total_received": 9000, "n_tx": 3}
        }"#;
        let hits = parse_hits(body).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].final_balance_satoshis, 5000);
        assert!(parse_hits(b"not json").is_err());
        assert!(parse_hits(b"[]").is_err());
    }
}
