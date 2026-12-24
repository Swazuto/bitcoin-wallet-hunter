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
/// Returns (hits, error_count). A fully failed batch is an error, not silence.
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
        "[!] lote falhou apos {} tentativa(s): {}",
        retries + 1,
        last_err.unwrap_or_default()
    );
    (Vec::new(), 1)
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
