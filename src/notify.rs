//! Discord webhook notification for wallets that still hold a balance.

use crate::api::Hit;
use reqwest::Client;
use serde_json::json;

pub fn found_payload(hit: &Hit, seed: &str) -> serde_json::Value {
    json!({
        "content": format!("<@!324724664108843009> **BTC Wallet Hunter** encontrou uma conta com saldo!"),
        "embeds": [{
            "title": "Conta com saldo encontrada",
            "color": 0xF7931A,
            "fields": [
                { "name": "Endereco", "value": hit.address, "inline": false },
                { "name": "Saldo atual", "value": format!("{} sats", hit.final_balance_satoshis), "inline": true },
                { "name": "Total recebido", "value": format!("{} sats", hit.total_received_satoshis), "inline": true },
                { "name": "Transacoes", "value": hit.n_tx.to_string(), "inline": true },
                { "name": "Seed", "value": seed, "inline": false },
            ],
        }],
    })
}

pub async fn send_found_webhook(client: &Client, webhook_url: &str, hit: &Hit, seed: &str) {
    let payload = found_payload(hit, seed);
    match client.post(webhook_url).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => eprintln!("[!] webhook respondeu HTTP {}", resp.status()),
        Err(e) => eprintln!("[!] webhook falhou (continuando): {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_includes_address_balance_and_seed() {
        let hit = Hit {
            address: "bc1qtest".into(),
            final_balance_satoshis: 42,
            total_received_satoshis: 100,
            n_tx: 3,
        };
        let payload = found_payload(&hit, "seed de teste");
        assert_eq!(payload["embeds"][0]["fields"][0]["value"], "bc1qtest");
        assert_eq!(payload["embeds"][0]["fields"][1]["value"], "42 sats");
        assert_eq!(payload["embeds"][0]["fields"][4]["value"], "seed de teste");
    }
}
