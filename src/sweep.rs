//! Automatic sweep: when a derived address still holds a balance, spend
//! all its UTXOs into DESTINATION_WALLET in a single transaction.

use bitcoin::{
    address::Address,
    consensus::encode::serialize,
    hashes::Hash,
    network::constants::Network,
    secp256k1::{KeyPair, Message, Secp256k1, XOnlyPublicKey},
    sighash::{EcdsaSighashType, SighashCache},
    transaction::{OutPoint, Transaction, TxIn, TxOut},
    Witness,
};
use serde_json::Value;
use std::{str::FromStr, time::Duration};

use crate::config::AddressKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
}

pub async fn fetch_utxos(client: &reqwest::Client, address: &str) -> Result<Vec<Utxo>, String> {
    let url = format!("https://mempool.space/api/address/{address}/utxo");
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("mempool.space HTTP {}", resp.status()));
    }
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    let arr: Vec<Value> = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    Ok(arr
        .into_iter()
        .filter_map(|v| {
            Some(Utxo {
                txid: v["txid"].as_str()?.to_string(),
                vout: v["vout"].as_u64()? as u32,
                value: v["value"].as_u64()?,
            })
        })
        .collect())
}

fn estimate_vbytes(n_inputs: usize) -> u64 {
    // SegWit: ~10 overhead + 68/input + 31/output (p2wpkh). Legacy p2pkh
    // inputs are ~148 vB, so this stays a safe under-estimate for BIP84
    // and a slight over-estimate is absorbed by the min-balance guard.
    10 + (n_inputs as u64 * 68) + 31
}

/// Builds and signs a transaction spending every UTXO to `destination`.
/// Returns (raw tx, fee in sats). Refuses when the balance barely covers
/// the fee, so dust does not get burned by a fee.
pub fn build_sweep_tx(
    utxos: &[Utxo],
    privkey: &bitcoin::PrivateKey,
    destination: &Address,
    kind: AddressKind,
    fee_rate_sats_per_vb: u64,
) -> Result<(Transaction, u64), String> {
    if utxos.is_empty() {
        return Err("sem UTXOs".into());
    }
    let total: u64 = utxos.iter().map(|u| u.value).sum();
    let fee = estimate_vbytes(utxos.len()) * fee_rate_sats_per_vb.max(1);
    let payout = total.checked_sub(fee).ok_or("saldo nao cobre a taxa")?;
    if payout == 0 {
        return Err("saldo igual a taxa".into());
    }

    let mut inputs = Vec::with_capacity(utxos.len());
    for u in utxos {
        inputs.push(TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_str(&u.txid)
                    .map_err(|e| format!("txid invalido: {e}"))?,
                vout: u.vout,
            },
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::transaction::Sequence::from_height(1),
            witness: Witness::new(),
        });
    }
    let mut tx = Transaction {
        version: 2,
        lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
        input: inputs,
        output: vec![TxOut {
            value: payout,
            script_pubkey: destination.script_pubkey(),
        }],
    };

    let secp = Secp256k1::new();
    let pubkey = bitcoin::PublicKey::from_private_key(&secp, privkey);
    let keypair = KeyPair::from_secret_key(&secp, &privkey.inner);
    let pubkey_bytes = pubkey.to_bytes();
    let script_code = bitcoin::ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::hash(
        &pubkey_bytes,
    ));
    let redeem = match kind {
        AddressKind::Bip49 => {
            let xonly = XOnlyPublicKey::from(pubkey.inner);
            let mut bytes = vec![bitcoin::opcodes::all::OP_HASH160.to_u8()];
            push_data(&mut bytes, &xonly.serialize());
            bytes.push(bitcoin::opcodes::all::OP_EQUAL.to_u8());
            Some(bitcoin::ScriptBuf::from_bytes(bytes))
        }
        _ => None,
    };
    let is_segwit = matches!(kind, AddressKind::Bip49 | AddressKind::Bip84);

    for (idx, utxo) in utxos.iter().enumerate() {
        let sighash_bytes: [u8; 32] = if is_segwit {
            let h = SighashCache::new(&mut tx)
                .segwit_signature_hash(idx, &script_code, utxo.value, EcdsaSighashType::All)
                .map_err(|e| e.to_string())?;
            *h.as_byte_array()
        } else {
            let h = SighashCache::new(&mut tx)
                .legacy_signature_hash(idx, &script_code, 1)
                .map_err(|e| e.to_string())?;
            *h.as_byte_array()
        };
        let message = Message::from_slice(&sighash_bytes).map_err(|e| e.to_string())?;
        let sig = secp.sign_ecdsa(&message, &keypair.secret_key());
        let mut sig_bytes = sig.serialize_der().to_vec();
        sig_bytes.push(EcdsaSighashType::All as u8);

        if is_segwit {
            let mut witness = Witness::new();
            witness.push(sig_bytes);
            witness.push(pubkey_bytes.clone());
            tx.input[idx].witness = witness;
            if let Some(redeem) = &redeem {
                let mut bytes = Vec::new();
                push_data(&mut bytes, redeem.as_bytes());
                tx.input[idx].script_sig = bitcoin::ScriptBuf::from_bytes(bytes);
            }
        } else {
            let mut bytes = Vec::new();
            push_data(&mut bytes, &sig_bytes);
            push_data(&mut bytes, &pubkey_bytes);
            tx.input[idx].script_sig = bitcoin::ScriptBuf::from_bytes(bytes);
        }
    }
    Ok((tx, fee))
}

fn push_data(out: &mut Vec<u8>, data: &[u8]) {
    if data.len() < 76 {
        out.push(data.len() as u8);
    } else if data.len() <= u8::MAX as usize {
        out.push(0x4c);
        out.push(data.len() as u8);
    } else {
        out.push(0x4d);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(data);
}

pub async fn broadcast_tx(client: &reqwest::Client, tx: &Transaction) -> Result<String, String> {
    let hex: String = serialize(tx).iter().map(|b| format!("{b:02x}")).collect();
    let resp = client
        .post("https://mempool.space/api/tx")
        .body(hex)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("broadcast HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip39::{Language, Mnemonic};

    #[test]
    fn sweep_spends_all_utxos_to_destination() {
        let mnemonic = Mnemonic::parse_in(
            Language::English,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let secp = Secp256k1::new();
        let privkey =
            crate::wallet::derive_private_key(&secp, &mnemonic, AddressKind::Bip84, 0, 0).unwrap();
        let dest = Address::from_str("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap();
        let utxos = vec![
            Utxo {
                txid: "00".repeat(32),
                vout: 0,
                value: 50_000,
            },
            Utxo {
                txid: "11".repeat(32),
                vout: 1,
                value: 30_000,
            },
        ];
        let (tx, fee) = build_sweep_tx(&utxos, &privkey, &dest, AddressKind::Bip84, 2).unwrap();
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value, 80_000 - fee);
        assert!(tx.input[0].witness.len() == 2);
        // Refuses dust that cannot cover the fee
        assert!(build_sweep_tx(&utxos[..1], &privkey, &dest, AddressKind::Bip84, 10_000).is_err());
    }
}
