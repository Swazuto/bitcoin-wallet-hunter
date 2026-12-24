use bip39::{Language, Mnemonic};
use bitcoin::{
    bip32::{DerivationPath, ExtendedPrivKey},
    network::constants::Network,
    secp256k1::{All, Secp256k1},
    Address, PrivateKey, PublicKey,
};
use std::str::FromStr;

use crate::config::AddressKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub address: String,
    pub mnemonic: String,
    pub purpose: Option<u32>,
    pub change: u8,
    pub index: u32,
}

/// Derives `depth` receive + `depth` change addresses (account 0) for a mnemonic.
///
/// The old version only derived index 0, so real wallets that received funds
/// at another index were missed. BIP32 has no change branch, so it derives
/// `m/0/{index}` only.
pub fn derive_addresses(
    secp: &Secp256k1<All>,
    mnemonic: &Mnemonic,
    kind: AddressKind,
    depth: usize,
) -> Result<Vec<Derived>, Box<dyn std::error::Error>> {
    let seed = mnemonic.to_seed("");
    let root = ExtendedPrivKey::new_master(Network::Bitcoin, &seed)?;
    let mut out = Vec::with_capacity(depth * 2);

    for change in 0..(if kind == AddressKind::Bip32 { 1 } else { 2 }) {
        for index in 0..depth {
            let path = match kind.purpose() {
                None => DerivationPath::from_str(&format!("m/0/{index}"))?,
                Some(purpose) => {
                    DerivationPath::from_str(&format!("m/{purpose}'/0'/0'/{change}/{index}"))?
                }
            };
            let derived = root.derive_priv(secp, &path)?;
            let pk = PrivateKey::from_slice(&derived.private_key.secret_bytes(), Network::Bitcoin)?;
            let pubkey = PublicKey::from_private_key(secp, &pk);
            let address = match kind {
                AddressKind::Bip49 => Address::p2shwpkh(&pubkey, Network::Bitcoin)?,
                AddressKind::Bip84 => Address::p2wpkh(&pubkey, Network::Bitcoin)?,
                _ => Address::p2pkh(&pubkey, Network::Bitcoin),
            };
            out.push(Derived {
                address: address.to_string(),
                mnemonic: mnemonic.to_string(),
                purpose: kind.purpose(),
                change,
                index: index as u32,
            });
        }
    }
    Ok(out)
}

/// Re-derives the private key behind one address (used by the sweep).
pub fn derive_private_key(
    secp: &Secp256k1<All>,
    mnemonic: &Mnemonic,
    kind: AddressKind,
    change: u8,
    index: u32,
) -> Result<PrivateKey, Box<dyn std::error::Error>> {
    let seed = mnemonic.to_seed("");
    let root = ExtendedPrivKey::new_master(Network::Bitcoin, &seed)?;
    let path = match kind.purpose() {
        None => DerivationPath::from_str(&format!("m/0/{index}"))?,
        Some(purpose) => DerivationPath::from_str(&format!("m/{purpose}'/0'/0'/{change}/{index}"))?,
    };
    let derived = root.derive_priv(secp, &path)?;
    Ok(PrivateKey::from_slice(
        &derived.private_key.secret_bytes(),
        Network::Bitcoin,
    )?)
}

pub fn generate_mnemonic(word_count: usize) -> Result<Mnemonic, Box<dyn std::error::Error>> {
    Ok(Mnemonic::generate_in(Language::English, word_count)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mnemonic() -> Mnemonic {
        Mnemonic::parse_in(
            Language::English,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
    }

    #[test]
    fn bip84_derives_receive_and_change() {
        let secp = Secp256k1::new();
        let out = derive_addresses(&secp, &test_mnemonic(), AddressKind::Bip84, 2).unwrap();
        assert_eq!(out.len(), 4);
        // Well-known test vector: BIP84 m/84'/0'/0'/0/0 for the "abandon..." seed.
        assert_eq!(out[0].address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert!(out.iter().all(|d| d.address.starts_with("bc1q")));
    }

    #[test]
    fn bip44_is_legacy_and_bip32_has_no_change_branch() {
        let secp = Secp256k1::new();
        let legacy = derive_addresses(&secp, &test_mnemonic(), AddressKind::Bip44, 1).unwrap();
        assert_eq!(legacy.len(), 2);
        assert!(legacy[0].address.starts_with('1'));
        let bare = derive_addresses(&secp, &test_mnemonic(), AddressKind::Bip32, 3).unwrap();
        assert_eq!(bare.len(), 3);
    }

    #[test]
    fn bip49_is_nested_segwit() {
        let secp = Secp256k1::new();
        let out = derive_addresses(&secp, &test_mnemonic(), AddressKind::Bip49, 1).unwrap();
        assert!(out[0].address.starts_with('3'));
    }
}
