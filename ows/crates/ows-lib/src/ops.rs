use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

use ows_core::{
    universal_wallet_chains, ChainType, Config, EncryptedWallet, KeyType, WalletAccount,
    UNIVERSAL_WALLET_ACCOUNT_COUNT,
};
use ows_signer::chains::MidnightSigner;
use ows_signer::{
    decrypt, encrypt, signer_for_chain, signer_for_chain_type, ChainSigner, CryptoEnvelope, Curve,
    HdDeriver, Mnemonic, MnemonicStrength, SecretBytes, SignOutput,
};

use crate::error::OwsLibError;
use crate::types::{AccountInfo, SendResult, SignResult, WalletInfo};
use crate::vault;

/// Convert an EncryptedWallet to the binding-friendly WalletInfo.
fn wallet_to_info(w: &EncryptedWallet) -> WalletInfo {
    WalletInfo {
        id: w.id.clone(),
        name: w.name.clone(),
        accounts: w
            .accounts
            .iter()
            .map(|a| AccountInfo {
                chain_id: a.chain_id.clone(),
                address: a.address.clone(),
                derivation_path: a.derivation_path.clone(),
            })
            .collect(),
        created_at: w.created_at.clone(),
    }
}

fn parse_chain(s: &str) -> Result<ows_core::Chain, OwsLibError> {
    ows_core::parse_chain(s).map_err(OwsLibError::InvalidInput)
}

/// Derive accounts for all chain families from a mnemonic at the given index.
fn derive_all_accounts(mnemonic: &Mnemonic, index: u32) -> Result<Vec<WalletAccount>, OwsLibError> {
    let mut accounts = Vec::with_capacity(UNIVERSAL_WALLET_ACCOUNT_COUNT);
    for chain in universal_wallet_chains() {
        let signer = signer_for_chain(&chain)?;
        let paths = signer.default_derivation_paths(index);
        let curve = signer.curve();
        let keys = HdDeriver::derive_keys_from_mnemonic(mnemonic, "", paths, curve)?;
        let signing_key = signer.encode_keys(&keys)?;
        let address = signer.derive_address(signing_key.expose())?;
        let account_id = format!("{}:{}", chain.chain_id, address);
        accounts.push(WalletAccount {
            account_id,
            address,
            chain_id: chain.chain_id.to_string(),
            // TODO: Cardano addresses are derived using multiple paths, consider storing all paths in WalletAccount
            derivation_path: signer.default_derivation_path(index),
        });
    }
    Ok(accounts)
}

fn random_32() -> Result<Zeroizing<Vec<u8>>, OwsLibError> {
    let mut b = Zeroizing::new(vec![0u8; 32]);
    getrandom::getrandom(&mut b)
        .map_err(|e| OwsLibError::InvalidInput(format!("failed to generate random key: {e}")))?;
    Ok(b)
}

fn random_ed25519_bip32_key() -> Result<Zeroizing<[u8; ed25519_bip32::XPRV_SIZE]>, OwsLibError> {
    let mut key = Zeroizing::new([0u8; ed25519_bip32::XPRV_SIZE]);
    getrandom::getrandom(key.as_mut()).map_err(|e| {
        OwsLibError::InvalidInput(format!("failed to generate random Ed25519-BIP32 key: {e}"))
    })?;

    Ok(Zeroizing::new(
        ed25519_bip32::XPrv::normalize_bytes_force3rd(*key).into(),
    ))
}

fn random_ed25519_bip32() -> Result<Zeroizing<Vec<u8>>, OwsLibError> {
    let payment_key = random_ed25519_bip32_key()?;
    let stake_key = random_ed25519_bip32_key()?;
    Ok(Zeroizing::new([*payment_key, *stake_key].concat()))
}

fn validate_ed25519_bip32_key(bytes: &[u8]) -> Result<(), OwsLibError> {
    use ed25519_bip32::XPRV_SIZE;

    if bytes.len() != XPRV_SIZE && bytes.len() != XPRV_SIZE * 2 {
        return Err(OwsLibError::InvalidInput(format!(
            "Ed25519-BIP32 key must be 96 (payment) or 192 (payment||stake) bytes, got {}",
            bytes.len()
        )));
    }

    for (i, half) in bytes.chunks(XPRV_SIZE).enumerate() {
        let role = if i == 0 { "payment" } else { "stake" };
        ed25519_bip32::XPrv::from_slice_verified(half).map_err(|e| {
            OwsLibError::InvalidInput(format!("invalid Ed25519-BIP32 {role} key: {e}"))
        })?;
    }

    Ok(())
}

/// The on-disk (encrypted) form of a `KeyPair`: one hex string per curve.
///
/// The hex sits in `Zeroizing` so that every plaintext copy the serializer
/// produces or the parser hands back is wiped, including the ones dropped when
/// deserialization fails on a later field.
#[derive(serde::Serialize, serde::Deserialize)]
struct KeyPairJson {
    secp256k1: Zeroizing<String>,
    ed25519: Zeroizing<String>,
    // defaults to empty for wallets imported before Ed25519-BIP32 support,
    // which stored only the secp256k1 and ed25519 private keys
    #[serde(default)]
    ed25519_bip32: Zeroizing<String>,
}

/// A key pair: one key per curve.
/// Private key material is zeroized on drop.
struct KeyPair {
    secp256k1: Zeroizing<Vec<u8>>,
    ed25519: Zeroizing<Vec<u8>>,
    ed25519_bip32: Zeroizing<Vec<u8>>,
}

impl KeyPair {
    /// Get the key for a given curve.
    fn key_for_curve(&self, curve: ows_signer::Curve) -> &[u8] {
        match curve {
            ows_signer::Curve::Secp256k1 => &self.secp256k1,
            ows_signer::Curve::Ed25519 => &self.ed25519,
            ows_signer::Curve::Ed25519Bip32 => &self.ed25519_bip32,
        }
    }

    /// Serialize to JSON bytes for encryption.
    fn to_json_bytes(&self) -> Zeroizing<Vec<u8>> {
        let json = KeyPairJson {
            secp256k1: Zeroizing::new(hex::encode(&*self.secp256k1)),
            ed25519: Zeroizing::new(hex::encode(&*self.ed25519)),
            ed25519_bip32: Zeroizing::new(hex::encode(&*self.ed25519_bip32)),
        };

        // Sized up front for the field names, punctuation and hex: growing the
        // buffer mid-write would leave an unwiped partial copy of the keys in
        // the old allocation. The assertion below keeps that true if the shape
        // of KeyPairJson changes.
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            64 + json.secp256k1.len() + json.ed25519.len() + json.ed25519_bip32.len(),
        ));
        let capacity = bytes.capacity();
        serde_json::to_writer(&mut *bytes, &json).expect("writing JSON to a Vec cannot fail");
        debug_assert_eq!(
            bytes.capacity(),
            capacity,
            "serialized key pair outgrew its buffer"
        );
        bytes
    }

    /// Deserialize from JSON bytes after decryption.
    fn from_json_bytes(bytes: &[u8]) -> Result<Self, OwsLibError> {
        let json: KeyPairJson = serde_json::from_slice(bytes)?;

        Ok(KeyPair {
            secp256k1: Zeroizing::new(
                hex::decode(&*json.secp256k1).map_err(|e| {
                    OwsLibError::InvalidInput(format!("invalid secp256k1 hex: {e}"))
                })?,
            ),
            ed25519: Zeroizing::new(
                hex::decode(&*json.ed25519)
                    .map_err(|e| OwsLibError::InvalidInput(format!("invalid ed25519 hex: {e}")))?,
            ),
            ed25519_bip32: Zeroizing::new(hex::decode(&*json.ed25519_bip32).map_err(|e| {
                OwsLibError::InvalidInput(format!("invalid ed25519_bip32 hex: {e}"))
            })?),
        })
    }
}

/// Derive accounts for all chain families using a key pair (one key per curve).
fn derive_all_accounts_from_keys(keys: &KeyPair) -> Result<Vec<WalletAccount>, OwsLibError> {
    let mut accounts = Vec::with_capacity(UNIVERSAL_WALLET_ACCOUNT_COUNT);
    for chain in universal_wallet_chains() {
        let signer = signer_for_chain(&chain)?;
        if !signer.supports_private_key_import() {
            continue;
        }
        let key = keys.key_for_curve(signer.curve());
        let address = signer.derive_address(key)?;
        accounts.push(WalletAccount {
            account_id: format!("{}:{}", chain.chain_id, address),
            address,
            chain_id: chain.chain_id.to_string(),
            derivation_path: String::new(),
        });
    }
    Ok(accounts)
}

/// The derivation index a key is unsealed at. Without one, a Midnight key comes from the account
/// the wallet stored, the one it lists and `fund balance` reads; every other chain keeps the
/// generic default.
pub(crate) fn signing_index(
    wallet: &EncryptedWallet,
    chain_type: ChainType,
    index: Option<u32>,
) -> Result<Option<u32>, OwsLibError> {
    if index.is_some() || chain_type != ChainType::Midnight {
        return Ok(index);
    }
    let namespace = format!("{}:", ChainType::Midnight.namespace());
    let Some(account) = wallet
        .accounts
        .iter()
        .find(|a| a.chain_id.starts_with(&namespace))
    else {
        return Ok(None);
    };
    MidnightSigner::account_from_path(&account.derivation_path)
        .map(Some)
        .ok_or_else(|| {
            OwsLibError::InvalidInput(format!(
                "cannot read the Midnight account from derivation path \"{}\"",
                account.derivation_path
            ))
        })
}

pub(crate) fn secret_to_signing_key(
    secret: &SecretBytes,
    key_type: &KeyType,
    chain_type: ChainType,
    index: Option<u32>,
) -> Result<SecretBytes, OwsLibError> {
    match key_type {
        KeyType::Mnemonic => {
            // Use the SecretBytes directly as a &str to avoid un-zeroized String copies.
            let phrase = std::str::from_utf8(secret.expose()).map_err(|_| {
                OwsLibError::InvalidInput("wallet contains invalid UTF-8 mnemonic".into())
            })?;
            let mnemonic = Mnemonic::from_phrase(phrase)?;
            let signer = signer_for_chain_type(chain_type)?;
            let keys = HdDeriver::derive_keys_from_mnemonic_cached(
                &mnemonic,
                "",
                signer.default_derivation_paths(index.unwrap_or(0)),
                signer.curve(),
            )?;
            Ok(signer.encode_keys(&keys)?)
        }
        KeyType::PrivateKey => {
            // JSON key pair — extract the right key for this chain's curve
            let keys = KeyPair::from_json_bytes(secret.expose())?;
            let signer = signer_for_chain_type(chain_type)?;
            let key = keys.key_for_curve(signer.curve());

            // if the key for the requested curve is empty, it means that the wallet was imported using private keys before the support for the requested curve was added
            if key.is_empty() {
                return Err(OwsLibError::InvalidInput(format!(
                    "Private key for chain {} is empty",
                    chain_type
                )));
            }

            Ok(SecretBytes::from_slice(key))
        }
    }
}

/// Generate a new BIP-39 mnemonic phrase.
pub fn generate_mnemonic(words: u32) -> Result<String, OwsLibError> {
    let strength = match words {
        12 => MnemonicStrength::Words12,
        24 => MnemonicStrength::Words24,
        _ => return Err(OwsLibError::InvalidInput("words must be 12 or 24".into())),
    };

    let mnemonic = Mnemonic::generate(strength)?;
    let phrase = mnemonic.phrase();
    String::from_utf8(phrase.expose().to_vec())
        .map_err(|e| OwsLibError::InvalidInput(format!("invalid UTF-8 in mnemonic: {e}")))
}

/// Derive an address from a mnemonic phrase for the given chain.
pub fn derive_address(
    mnemonic_phrase: &str,
    chain: &str,
    index: Option<u32>,
) -> Result<String, OwsLibError> {
    let chain = parse_chain(chain)?;
    let mnemonic = Mnemonic::from_phrase(mnemonic_phrase)?;
    let signer = signer_for_chain(&chain)?;
    let paths = signer.default_derivation_paths(index.unwrap_or(0));
    let curve = signer.curve();

    let keys = HdDeriver::derive_keys_from_mnemonic(&mnemonic, "", paths, curve)?;
    let signing_key = signer.encode_keys(&keys)?;
    let address = signer.derive_address(signing_key.expose())?;
    Ok(address)
}

/// Create a new universal wallet: generates mnemonic, derives addresses for all chains,
/// encrypts, and saves to vault.
pub fn create_wallet(
    name: &str,
    words: Option<u32>,
    passphrase: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<WalletInfo, OwsLibError> {
    let passphrase = passphrase.unwrap_or("");
    let words = words.unwrap_or(12);
    let strength = match words {
        12 => MnemonicStrength::Words12,
        24 => MnemonicStrength::Words24,
        _ => return Err(OwsLibError::InvalidInput("words must be 12 or 24".into())),
    };

    if vault::wallet_name_exists(name, vault_path)? {
        return Err(OwsLibError::WalletNameExists(name.to_string()));
    }

    let mnemonic = Mnemonic::generate(strength)?;
    let accounts = derive_all_accounts(&mnemonic, 0)?;

    let phrase = mnemonic.phrase();
    let crypto_envelope = encrypt(phrase.expose(), passphrase)?;
    let crypto_json = serde_json::to_value(&crypto_envelope)?;

    let wallet_id = uuid::Uuid::new_v4().to_string();

    let wallet = EncryptedWallet::new(
        wallet_id,
        name.to_string(),
        accounts,
        crypto_json,
        KeyType::Mnemonic,
    );

    vault::save_encrypted_wallet(&wallet, vault_path)?;
    Ok(wallet_to_info(&wallet))
}

/// Import a wallet from a mnemonic phrase. Derives addresses for all chains.
pub fn import_wallet_mnemonic(
    name: &str,
    mnemonic_phrase: &str,
    passphrase: Option<&str>,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<WalletInfo, OwsLibError> {
    let passphrase = passphrase.unwrap_or("");
    let index = index.unwrap_or(0);

    if vault::wallet_name_exists(name, vault_path)? {
        return Err(OwsLibError::WalletNameExists(name.to_string()));
    }

    let mnemonic = Mnemonic::from_phrase(mnemonic_phrase)?;
    let accounts = derive_all_accounts(&mnemonic, index)?;

    let phrase = mnemonic.phrase();
    let crypto_envelope = encrypt(phrase.expose(), passphrase)?;
    let crypto_json = serde_json::to_value(&crypto_envelope)?;

    let wallet_id = uuid::Uuid::new_v4().to_string();

    let wallet = EncryptedWallet::new(
        wallet_id,
        name.to_string(),
        accounts,
        crypto_json,
        KeyType::Mnemonic,
    );

    vault::save_encrypted_wallet(&wallet, vault_path)?;
    Ok(wallet_to_info(&wallet))
}

/// Decode a hex-encoded key, stripping an optional `0x` prefix.
fn decode_hex_key(hex_str: &str) -> Result<Zeroizing<Vec<u8>>, OwsLibError> {
    let trimmed = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    hex::decode(trimmed)
        .map(Zeroizing::new)
        .map_err(|e| OwsLibError::InvalidInput(format!("invalid hex private key: {e}")))
}

/// Import a wallet from a hex-encoded private key.
/// The `chain` parameter specifies which chain the key originates from (e.g. "evm", "solana").
/// A random key is generated for each curve that is not supplied explicitly or via `private_key_hex`.
///
/// For each curve, the key is chosen in order: `secp256k1_key_hex` / `ed25519_key_hex` /
/// `ed25519_bip32_key_hex` if set; else `private_key_hex` when `chain` maps to that curve; else a random key.
#[allow(clippy::too_many_arguments)]
pub fn import_wallet_private_key(
    name: &str,
    private_key_hex: &str,
    chain: Option<&str>,
    passphrase: Option<&str>,
    vault_path: Option<&Path>,
    secp256k1_key_hex: Option<&str>,
    ed25519_key_hex: Option<&str>,
    ed25519_bip32_key_hex: Option<&str>,
) -> Result<WalletInfo, OwsLibError> {
    let passphrase = passphrase.unwrap_or("");

    if vault::wallet_name_exists(name, vault_path)? {
        return Err(OwsLibError::WalletNameExists(name.to_string()));
    }

    let private_key = (!private_key_hex.is_empty())
        .then(|| decode_hex_key(private_key_hex))
        .transpose()?;

    let source_curve = match chain {
        Some(c) => {
            let signer = signer_for_chain(&parse_chain(c)?)?;
            // Such a chain gets no account from raw keys, so importing one would succeed without
            // the account the caller asked for.
            if !signer.supports_private_key_import() {
                return Err(OwsLibError::InvalidInput(format!(
                    "{c} wallets can only be created from a mnemonic"
                )));
            }
            signer.curve()
        }
        None => ows_signer::Curve::Secp256k1,
    };

    let get_key =
        |key_hex: Option<&str>,
         curve: ows_signer::Curve,
         generate_random: fn() -> Result<Zeroizing<Vec<u8>>, OwsLibError>| {
            key_hex.map(decode_hex_key).transpose()?.map_or_else(
                || {
                    if curve == source_curve {
                        private_key
                            .as_ref()
                            .cloned()
                            .map_or_else(generate_random, Ok)
                    } else {
                        generate_random()
                    }
                },
                Ok,
            )
        };

    let secp256k1 = get_key(secp256k1_key_hex, ows_signer::Curve::Secp256k1, random_32)?;
    let ed25519 = get_key(ed25519_key_hex, ows_signer::Curve::Ed25519, random_32)?;
    let ed25519_bip32 = get_key(
        ed25519_bip32_key_hex,
        ows_signer::Curve::Ed25519Bip32,
        random_ed25519_bip32,
    )?;
    validate_ed25519_bip32_key(&ed25519_bip32)?;

    let keys = KeyPair {
        secp256k1,
        ed25519,
        ed25519_bip32,
    };

    let accounts = derive_all_accounts_from_keys(&keys)?;

    let payload = keys.to_json_bytes();
    let crypto_envelope = encrypt(&payload, passphrase)?;
    let crypto_json = serde_json::to_value(&crypto_envelope)?;

    let wallet_id = uuid::Uuid::new_v4().to_string();

    let wallet = EncryptedWallet::new(
        wallet_id,
        name.to_string(),
        accounts,
        crypto_json,
        KeyType::PrivateKey,
    );

    vault::save_encrypted_wallet(&wallet, vault_path)?;
    Ok(wallet_to_info(&wallet))
}

/// List all wallets in the vault.
pub fn list_wallets(vault_path: Option<&Path>) -> Result<Vec<WalletInfo>, OwsLibError> {
    let wallets = vault::list_encrypted_wallets(vault_path)?;
    Ok(wallets.iter().map(wallet_to_info).collect())
}

/// Get a single wallet by name or ID.
pub fn get_wallet(name_or_id: &str, vault_path: Option<&Path>) -> Result<WalletInfo, OwsLibError> {
    let wallet = vault::load_wallet_by_name_or_id(name_or_id, vault_path)?;
    Ok(wallet_to_info(&wallet))
}

/// Delete a wallet from the vault.
pub fn delete_wallet(name_or_id: &str, vault_path: Option<&Path>) -> Result<(), OwsLibError> {
    let wallet = vault::load_wallet_by_name_or_id(name_or_id, vault_path)?;
    vault::delete_wallet_file(&wallet.id, vault_path)?;
    Ok(())
}

/// Export a wallet's secret.
/// Mnemonic wallets return the phrase. Private key wallets return JSON with all keys.
pub fn export_wallet(
    name_or_id: &str,
    passphrase: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<String, OwsLibError> {
    let passphrase = passphrase.unwrap_or("");
    let wallet = vault::load_wallet_by_name_or_id(name_or_id, vault_path)?;
    let envelope: CryptoEnvelope = serde_json::from_value(wallet.crypto.clone())?;
    let secret = decrypt(&envelope, passphrase)?;

    match wallet.key_type {
        KeyType::Mnemonic => String::from_utf8(secret.expose().to_vec()).map_err(|_| {
            OwsLibError::InvalidInput("wallet contains invalid UTF-8 mnemonic".into())
        }),
        KeyType::PrivateKey => {
            // Return the JSON key pair as-is
            String::from_utf8(secret.expose().to_vec())
                .map_err(|_| OwsLibError::InvalidInput("wallet contains invalid key data".into()))
        }
    }
}

/// Rename a wallet.
pub fn rename_wallet(
    name_or_id: &str,
    new_name: &str,
    vault_path: Option<&Path>,
) -> Result<(), OwsLibError> {
    let mut wallet = vault::load_wallet_by_name_or_id(name_or_id, vault_path)?;

    if wallet.name == new_name {
        return Ok(());
    }

    if vault::wallet_name_exists(new_name, vault_path)? {
        return Err(OwsLibError::WalletNameExists(new_name.to_string()));
    }

    wallet.name = new_name.to_string();
    vault::save_encrypted_wallet(&wallet, vault_path)?;
    Ok(())
}

fn decode_hash_hex(hash_hex: &str) -> Result<Vec<u8>, OwsLibError> {
    let hash_hex = hash_hex.strip_prefix("0x").unwrap_or(hash_hex);
    let hash = hex::decode(hash_hex)
        .map_err(|e| OwsLibError::InvalidInput(format!("invalid hex hash: {e}")))?;

    if hash.len() != 32 {
        return Err(OwsLibError::InvalidInput(format!(
            "raw hash signing requires exactly 32 bytes, got {}",
            hash.len()
        )));
    }

    Ok(hash)
}

fn sign_hash_with_credential(
    wallet: &str,
    chain: &ows_core::Chain,
    policy_bytes: &[u8],
    hash_bytes: &[u8],
    credential: &str,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let signer = signer_for_chain(chain)?;
    if signer.curve() != Curve::Secp256k1 {
        return Err(OwsLibError::InvalidInput(
            "raw hash signing is only supported for secp256k1-backed chains".into(),
        ));
    }
    // Midnight's ledger signatures are made over a `data_to_sign` the wallet builds itself, so a
    // raw digest signed with its unshielded key could authorize a spend.
    if chain.chain_type == ChainType::Midnight {
        return Err(OwsLibError::InvalidInput(
            "raw hash signing is not supported for Midnight; sign a message or a transaction instead"
                .into(),
        ));
    }

    if hash_bytes.len() != 32 {
        return Err(OwsLibError::InvalidInput(format!(
            "raw hash signing requires exactly 32 bytes, got {}",
            hash_bytes.len()
        )));
    }

    if credential.starts_with(crate::key_store::TOKEN_PREFIX) {
        return crate::key_ops::sign_hash_with_api_key(
            credential,
            wallet,
            chain,
            policy_bytes,
            hash_bytes,
            index,
            vault_path,
        );
    }

    let key = decrypt_signing_key(wallet, chain.chain_type, credential, index, vault_path)?;
    let output = signer.sign(key.expose(), hash_bytes)?;

    Ok(SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

/// Sign a transaction. Returns hex-encoded signature.
///
/// The `passphrase` parameter accepts either the owner's passphrase or an
/// API token (`ows_key_...`). When a token is provided, policy enforcement
/// kicks in and the mnemonic is decrypted via HKDF instead of scrypt.
pub fn sign_transaction(
    wallet: &str,
    chain: &str,
    tx_hex: &str,
    passphrase: Option<&str>,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");
    let chain = parse_chain(chain)?;
    let tx_bytes = decode_tx_input(&chain, tx_hex)?;

    // Agent mode: token-based signing with policy enforcement
    if credential.starts_with(crate::key_store::TOKEN_PREFIX) {
        return crate::key_ops::sign_with_api_key(
            credential, wallet, &chain, &tx_bytes, index, vault_path,
        );
    }

    // Owner mode: passphrase-based signing — full authority, no policy gate.
    let key = decrypt_signing_key(wallet, chain.chain_type, credential, index, vault_path)?;
    let signable_tx = prepare_signable_tx(&chain, tx_bytes, &key, |_| Ok(()), vault_path)?;
    let signer = signer_for_chain(&chain)?;
    let signable = signer.extract_signable_bytes(&signable_tx)?;
    let output = signer.sign_transaction(key.expose(), signable)?;
    let transaction = signed_transaction_hex(&chain, signer.as_ref(), &signable_tx, &output)?;

    Ok(SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction,
    })
}

/// Decode the `--tx` input into transaction bytes. A hex decode for every chain; Midnight's input is
/// a DApp Connector request, normalized here into canonical request JSON — a bare `swapoffer` bech32
/// or a bare hex transaction is wrapped into the request that carries it, so a caller can hand over an
/// offer or a proven transaction without writing the envelope. Normalizing before the key-aware step
/// also lets the agent path's policy pass classify the request. Needs no signing key.
pub fn decode_tx_input(chain: &ows_core::Chain, tx_input: &str) -> Result<Vec<u8>, OwsLibError> {
    if chain.chain_type == ChainType::Midnight {
        let request = ows_midnight::normalize_connector_request(tx_input)
            .map_err(|e| OwsLibError::InvalidInput(e.to_string()))?;
        return Ok(request.into_bytes());
    }
    let clean = tx_input.strip_prefix("0x").unwrap_or(tx_input);
    hex::decode(clean)
        .map_err(|e| OwsLibError::InvalidInput(format!("invalid hex transaction: {e}")))
}

/// Second, key-aware step of preparing a signable transaction. A no-op for every chain except
/// Midnight, where the DApp Connector request carried through by `decode_tx_input` is parsed and
/// balanced — using `key` to pull in the wallet's own inputs — into the transaction to sign. Every
/// caller resolves the key first (the agent path only after the first policy pass). `gate` is the
/// second, effect-aware policy pass, run at the plan→authorize seam over the policy context
/// ows-midnight builds from the plan (its per-segment wallet-relative effects among it), handed in as
/// `chain_extra`; owner callers pass a gate that always allows. Midnight reads its indexer and proof
/// server from `vault_path`'s config and keeps its caches there, as for the wallet itself.
pub fn prepare_signable_tx(
    chain: &ows_core::Chain,
    tx_bytes: Vec<u8>,
    key: &SecretBytes,
    gate: impl FnOnce(serde_json::Value) -> Result<(), OwsLibError>,
    vault_path: Option<&Path>,
) -> Result<Vec<u8>, OwsLibError> {
    if chain.chain_type != ChainType::Midnight {
        return Ok(tx_bytes);
    }
    // decode_tx_input carried the DApp Connector request through as UTF-8; parse it and plan the
    // balancing inertly. `plan_connector_tx` routes by the connector `method` (absent `method`
    // resolves to balanceUnsealed) and returns a plan that carries no bearer instrument.
    let json = std::str::from_utf8(&tx_bytes)
        .map_err(|e| OwsLibError::InvalidInput(format!("Midnight tx input is not UTF-8: {e}")))?;

    // ows-lib holds the credential; ows-midnight never sees it. Build the Midnight crypto provider once
    // here (it owns all the wallet's key material), then hand only `&crypto_provider` across the crate
    // boundary to plan and authorize the tx.
    let crypto_provider = MidnightSigner::from_chain_id(chain.chain_id)
        .crypto_provider(key)
        .map_err(|e| OwsLibError::InvalidInput(e.to_string()))?;

    let plan = ows_midnight::plan_connector_tx(chain.chain_id, &crypto_provider, json, vault_path)
        .map_err(|e| OwsLibError::InvalidInput(e.to_string()))?;

    // ── POLICY SEAM ── the second, effect-aware policy pass. The plan is inert (no bearer instrument),
    // so its per-segment wallet-relative effects can be derived and handed to `gate` — as the chain's
    // `chain_extra` context — to veto here, before `authorize` builds and proves any spend witness. A
    // denial returns and nothing is proved; owner callers pass a gate that always allows. Only Midnight
    // reaches this: every other chain returned above, its effects already known at the first pass.
    let chain_extra = plan
        .policy_context(chain.chain_id, &crypto_provider)
        .map_err(|e| OwsLibError::InvalidInput(e.to_string()))?;
    gate(chain_extra)?;

    plan.authorize(chain.chain_id, &crypto_provider, vault_path)
        .map_err(|e| OwsLibError::InvalidInput(e.to_string()))
}

/// The fully signed, sealed transaction hex — populated only for chains that assemble a complete
/// broadcastable artifact at sign time. Midnight does: [`ChainSigner::encode_signed_transaction`]
/// reattaches the intent signature to the proven transaction and seals it (keyless), so signing
/// yields a submit-ready tx. Every other chain's signing product is the bare signature, so this is
/// `None`.
pub fn signed_transaction_hex(
    chain: &ows_core::Chain,
    signer: &dyn ChainSigner,
    signable_tx: &[u8],
    output: &SignOutput,
) -> Result<Option<String>, OwsLibError> {
    if chain.chain_type != ChainType::Midnight {
        return Ok(None);
    }
    let sealed = signer.encode_signed_transaction(signable_tx, output)?;
    Ok(Some(hex::encode(sealed)))
}

/// Sign a raw 32-byte hash using the secp256k1 key for the selected chain.
///
/// The `passphrase` parameter accepts either the owner's passphrase or an
/// API token (`ows_key_...`). Raw hash signing is only supported on
/// secp256k1-backed chains.
pub fn sign_hash(
    wallet: &str,
    chain: &str,
    hash_hex: &str,
    passphrase: Option<&str>,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");
    let chain = parse_chain(chain)?;
    let hash = decode_hash_hex(hash_hex)?;

    sign_hash_with_credential(wallet, &chain, &hash, &hash, credential, index, vault_path)
}

/// Sign an EIP-7702 authorization tuple.
///
/// This computes `keccak256(0x05 || rlp([eip155_chain_id(chain), address, nonce]))`
/// and signs the resulting digest via [`sign_hash`].
pub fn sign_authorization(
    wallet: &str,
    chain: &str,
    address: &str,
    nonce: &str,
    passphrase: Option<&str>,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");
    let chain = parse_chain(chain)?;
    if chain.chain_type != ChainType::Evm {
        return Err(OwsLibError::InvalidInput(
            "EIP-7702 authorization signing is only supported for EVM chains".into(),
        ));
    }

    let authorization_chain_id = chain.chain_id.strip_prefix("eip155:").ok_or_else(|| {
        OwsLibError::InvalidInput(format!(
            "EVM chain '{}' is missing an eip155 reference",
            chain.chain_id
        ))
    })?;

    let evm_signer = ows_signer::chains::EvmSigner;
    let payload = evm_signer.authorization_payload(authorization_chain_id, address, nonce)?;
    let hash = evm_signer.authorization_hash(authorization_chain_id, address, nonce)?;

    sign_hash_with_credential(
        wallet, &chain, &payload, &hash, credential, index, vault_path,
    )
}

/// Sign a message. Returns hex-encoded signature.
///
/// The `passphrase` parameter accepts either the owner's passphrase or an
/// API token (`ows_key_...`).
#[allow(clippy::too_many_arguments)]
pub fn sign_message(
    wallet: &str,
    chain: &str,
    message: &str,
    passphrase: Option<&str>,
    encoding: Option<&str>,
    index: Option<u32>,
    address: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");

    let encoding = encoding.unwrap_or("utf8");
    let msg_bytes = match encoding {
        "utf8" => message.as_bytes().to_vec(),
        "hex" => hex::decode(message)
            .map_err(|e| OwsLibError::InvalidInput(format!("invalid hex message: {e}")))?,
        _ => {
            return Err(OwsLibError::InvalidInput(format!(
                "unsupported encoding: {encoding} (use 'utf8' or 'hex')"
            )))
        }
    };

    // Agent mode
    if credential.starts_with(crate::key_store::TOKEN_PREFIX) {
        let chain = parse_chain(chain)?;
        return crate::key_ops::sign_message_with_api_key(
            credential, wallet, &chain, &msg_bytes, index, address, vault_path,
        );
    }

    // Owner mode
    let chain = parse_chain(chain)?;
    let key = decrypt_signing_key(wallet, chain.chain_type, credential, index, vault_path)?;
    let signer = signer_for_chain(&chain)?;
    let output = signer.sign_message(key.expose(), &msg_bytes, address)?;

    crate::types::sign_result_from_message_output(chain.chain_type, &output)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_nep413_message(
    wallet: &str,
    chain: &str,
    message: &str,
    nonce_hex: &str,
    recipient: &str,
    callback_url: Option<&str>,
    passphrase: Option<&str>,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");
    let chain = parse_chain(chain)?;
    if chain.chain_type != ChainType::Near {
        return Err(OwsLibError::InvalidInput(
            "NEP-413 message signing is only supported for NEAR chains".into(),
        ));
    }

    let nonce_clean = nonce_hex.strip_prefix("0x").unwrap_or(nonce_hex);
    let nonce: [u8; 32] = hex::decode(nonce_clean)
        .map_err(|e| OwsLibError::InvalidInput(format!("invalid hex nonce: {e}")))?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            OwsLibError::InvalidInput(format!(
                "NEP-413 nonce must be exactly 32 bytes, got {}",
                bytes.len()
            ))
        })?;
    let nep413 = ows_signer::chains::near::Nep413Message {
        message: message.to_string(),
        nonce,
        recipient: recipient.to_string(),
        callback_url: callback_url.map(String::from),
    };
    nep413.signing_preimage()?;

    if credential.starts_with(crate::key_store::TOKEN_PREFIX) {
        return crate::key_ops::sign_nep413_message_with_api_key(
            credential, wallet, &chain, &nep413, index, vault_path,
        );
    }

    let key = decrypt_signing_key(wallet, chain.chain_type, credential, index, vault_path)?;
    let output = ows_signer::chains::NearSigner.sign_nep413_message(key.expose(), &nep413)?;

    Ok(SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

/// Sign EIP-712 typed structured data. Returns hex-encoded signature.
/// Only supported for EVM chains.
///
/// Accepts either the owner's passphrase or an API token (`ows_key_...`).
/// When a token is provided, policy enforcement occurs before signing.
pub fn sign_typed_data(
    wallet: &str,
    chain: &str,
    typed_data_json: &str,
    passphrase: Option<&str>,
    index: Option<u32>,
    address: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<SignResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");
    let chain = parse_chain(chain)?;

    if chain.chain_type != ows_core::ChainType::Evm {
        return Err(OwsLibError::InvalidInput(
            "EIP-712 typed data signing is only supported for EVM chains".into(),
        ));
    }

    if credential.starts_with(crate::key_store::TOKEN_PREFIX) {
        return crate::key_ops::sign_typed_data_with_api_key(
            credential,
            wallet,
            &chain,
            typed_data_json,
            index,
            address,
            vault_path,
        );
    }

    let key = decrypt_signing_key(wallet, chain.chain_type, credential, index, vault_path)?;
    let signer = signer_for_chain(&chain)?;
    signer.verify_sign_message_address(key.expose(), address)?;
    let evm_signer = ows_signer::chains::EvmSigner;
    let output = evm_signer.sign_typed_data(key.expose(), typed_data_json)?;

    Ok(SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

/// Sign and broadcast a transaction. Returns the transaction hash.
///
/// The `passphrase` parameter accepts either the owner's passphrase or an
/// API token (`ows_key_...`). When a token is provided, policy enforcement
/// occurs before signing.
pub fn sign_and_send(
    wallet: &str,
    chain: &str,
    tx_hex: &str,
    passphrase: Option<&str>,
    index: Option<u32>,
    rpc_url: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<SendResult, OwsLibError> {
    let credential = passphrase.unwrap_or("");

    let chain_info = parse_chain(chain)?;
    // `decode_tx_input` carries a Midnight DApp Connector request through as UTF-8; every other chain
    // hex-decodes. `prepare_signable_tx` then authorizes it (for Midnight: parse, balance, prove, seal;
    // a no-op passthrough elsewhere) so the bytes handed to broadcast are the wallet's real transaction.
    let tx_bytes = decode_tx_input(&chain_info, tx_hex)?;
    let submission = midnight_submission(&chain_info, &tx_bytes)?;

    // Agent mode: first policy pass + key decryption, then authorize the balancing behind the second
    // (effect-aware) policy pass, then sign + broadcast.
    if credential.starts_with(crate::key_store::TOKEN_PREFIX) {
        let (key_file, wallet_obj) =
            crate::key_ops::load_authorized_wallet(credential, wallet, vault_path)?;
        let wallet_id = wallet_obj.id.clone();
        let signer = signer_for_chain(&chain_info)?;

        // The prefix sends the operator's Blockfrost project_id to any host, so a
        // token holder could use it to capture the key.
        if rpc_url.is_some_and(|url| url.starts_with(ows_core::BLOCKFROST_URL_PREFIX)) {
            return Err(OwsLibError::InvalidInput(format!(
                "an API token cannot select an RPC URL with the `{}` prefix; \
                 set a custom Blockfrost host in the operator config instead",
                ows_core::BLOCKFROST_URL_PREFIX
            )));
        }

        // An explicit URL wins; otherwise resolve the configured one for the chains whose
        // make_transaction_context cannot build a context without it.
        let resolved_rpc_url = match rpc_url {
            Some(url) => Some(url.to_string()),
            None if signer.transaction_context_needs_rpc() => Some(resolve_rpc_url(
                chain_info.chain_id,
                chain_info.chain_type,
                None,
            )?),
            None => None,
        };
        let rpc_url = resolved_rpc_url.as_deref();

        let policy_tx = signer.make_transaction_context(&tx_bytes, rpc_url)?;
        if let Some(submission) = submission {
            crate::key_ops::enforce_submission_policies(
                &key_file,
                &wallet_id,
                &chain_info,
                policy_tx,
                submission
                    .policy_context()
                    .map_err(|e| OwsLibError::InvalidInput(e.to_string()))?,
                vault_path,
            )?;
            return broadcast_midnight_submission(&chain_info, &submission, rpc_url, vault_path);
        }
        let (key, key_file) = crate::key_ops::enforce_policies_and_decrypt_key(
            credential,
            key_file,
            wallet_obj,
            &chain_info,
            ows_core::PolicyRequestType::SignTransaction,
            Some(policy_tx.clone()),
            None,
            index,
            vault_path,
        )?;
        // Second, effect-aware policy pass at the plan→authorize seam: a denial drops the key unused,
        // so a transaction the policy rejects is never proved.
        let signable_tx = prepare_signable_tx(
            &chain_info,
            tx_bytes,
            &key,
            |chain_extra| {
                crate::key_ops::enforce_effect_policies(
                    &key_file,
                    &wallet_id,
                    &chain_info,
                    policy_tx,
                    chain_extra,
                    vault_path,
                )
            },
            vault_path,
        )?;
        return sign_encode_and_broadcast_in(
            key.expose(),
            chain,
            &signable_tx,
            rpc_url,
            vault_path,
        );
    }

    // Owner mode — full authority, no policy gate.
    if let Some(submission) = submission {
        return submit_midnight_transaction(wallet, &chain_info, &submission, rpc_url, vault_path);
    }
    let key = decrypt_signing_key(wallet, chain_info.chain_type, credential, index, vault_path)?;
    let signable_tx = prepare_signable_tx(&chain_info, tx_bytes, &key, |_| Ok(()), vault_path)?;
    sign_encode_and_broadcast_in(key.expose(), chain, &signable_tx, rpc_url, vault_path)
}

/// The Midnight `submitTransaction` a send request carries, checked as the node checks a sealed
/// transaction's balance; `None` for every other request, which is signed before it is sent. A submit
/// relays a transaction that is already sealed, so it needs no key: [`sign_and_send`] runs a token's
/// policies over it and never decrypts the wallet.
pub fn midnight_submission(
    chain: &ows_core::Chain,
    tx_bytes: &[u8],
) -> Result<Option<ows_midnight::SubmitTransactionRequest>, OwsLibError> {
    if chain.chain_type != ChainType::Midnight {
        return Ok(None);
    }
    let json = std::str::from_utf8(tx_bytes)
        .map_err(|e| OwsLibError::InvalidInput(format!("Midnight tx input is not UTF-8: {e}")))?;
    ows_midnight::connector_submission(chain.chain_id, json)
        .map_err(|e| OwsLibError::InvalidInput(e.to_string()))
}

/// Broadcast a checked Midnight `submitTransaction` for the owner of `wallet`, with no key: the
/// transaction is already sealed, so nothing is decrypted or signed. Submitted to the node the
/// vault's config names unless `rpc_url` names one.
pub fn submit_midnight_transaction(
    wallet: &str,
    chain: &ows_core::Chain,
    submission: &ows_midnight::SubmitTransactionRequest,
    rpc_url: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<SendResult, OwsLibError> {
    vault::load_wallet_by_name_or_id(wallet, vault_path)?;
    broadcast_midnight_submission(chain, submission, rpc_url, vault_path)
}

fn broadcast_midnight_submission(
    chain: &ows_core::Chain,
    submission: &ows_midnight::SubmitTransactionRequest,
    rpc_url: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<SendResult, OwsLibError> {
    let rpc = resolve_midnight_node_rpc_url(chain.chain_id, rpc_url, vault_path)?;
    let tx_hash = submission
        .submit(&rpc)
        .map_err(|e| OwsLibError::BroadcastFailed(e.to_string()))?;
    Ok(SendResult { tx_hash })
}

/// Sign, encode, and broadcast a transaction using an already-resolved private key.
///
/// This is the shared core of the send-transaction flow. Both the library's
/// [`sign_and_send`] (which resolves keys from the vault) and the CLI (which
/// resolves keys via env vars / stdin prompts) delegate here so the
/// sign → encode → broadcast pipeline is never duplicated.
pub fn sign_encode_and_broadcast(
    private_key: &[u8],
    chain: &str,
    tx_bytes: &[u8],
    rpc_url: Option<&str>,
) -> Result<SendResult, OwsLibError> {
    sign_encode_and_broadcast_in(private_key, chain, tx_bytes, rpc_url, None)
}

/// [`sign_encode_and_broadcast`] for a caller that names its vault, whose config then names the
/// Midnight node the transaction is submitted to, as it names the indexer and proof server.
fn sign_encode_and_broadcast_in(
    private_key: &[u8],
    chain: &str,
    tx_bytes: &[u8],
    rpc_url: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<SendResult, OwsLibError> {
    let chain = parse_chain(chain)?;
    let signer = signer_for_chain(&chain)?;

    // 1. Extract signable portion (strips signature-slot headers for Solana; no-op for others)
    let signable = signer.extract_signable_bytes(tx_bytes)?;

    // 2. Sign
    let output = signer.sign_transaction(private_key, signable)?;

    // 3. Encode the full signed transaction
    let signed_tx = signer.encode_signed_transaction(tx_bytes, &output)?;

    // 4. Resolve the RPC URL. Midnight submits to a Substrate node, which is a different endpoint
    //    than the GraphQL indexer that `resolve_rpc_url` returns for balance queries.
    let rpc = if chain.chain_type == ChainType::Midnight {
        resolve_midnight_node_rpc_url(chain.chain_id, rpc_url, vault_path)?
    } else {
        resolve_rpc_url(chain.chain_id, chain.chain_type, rpc_url)?
    };

    // 5. Broadcast the full signed transaction
    let tx_hash = broadcast(chain.chain_type, &rpc, &signed_tx)?;

    Ok(SendResult { tx_hash })
}

// --- internal helpers ---

/// Decrypt a wallet and return the private key for the given chain.
///
/// This is the single code path for resolving a credential into key material.
/// Both the library's high-level signing functions and the CLI delegate here.
pub fn decrypt_signing_key(
    wallet_name_or_id: &str,
    chain_type: ChainType,
    passphrase: &str,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<SecretBytes, OwsLibError> {
    let wallet = vault::load_wallet_by_name_or_id(wallet_name_or_id, vault_path)?;
    let index = signing_index(&wallet, chain_type, index)?;
    let envelope: CryptoEnvelope = serde_json::from_value(wallet.crypto.clone())?;
    let secret = decrypt(&envelope, passphrase)?;
    secret_to_signing_key(&secret, &wallet.key_type, chain_type, index)
}

/// Resolve the RPC URL: explicit > config override (exact chain_id) > config (namespace) > built-in default.
pub fn resolve_rpc_url(
    chain_id: &str,
    chain_type: ChainType,
    explicit: Option<&str>,
) -> Result<String, OwsLibError> {
    if let Some(url) = explicit {
        return Ok(url.to_string());
    }

    let config = Config::load_or_default();
    let defaults = Config::default_rpc();

    // Try exact chain_id match first
    if let Some(url) = config.rpc.get(chain_id) {
        return Ok(url.clone());
    }
    if let Some(url) = defaults.get(chain_id) {
        return Ok(url.clone());
    }

    // Fallback to namespace match
    let namespace = chain_type.namespace();
    for (key, url) in &config.rpc {
        if key.starts_with(namespace) {
            return Ok(url.clone());
        }
    }
    for (key, url) in &defaults {
        if key.starts_with(namespace) {
            return Ok(url.clone());
        }
    }

    Err(OwsLibError::InvalidInput(format!(
        "no RPC URL configured for chain '{chain_id}'"
    )))
}

/// Resolve the Midnight node (Substrate) RPC URL for transaction submission — the endpoint that
/// accepts `Midnight::send_mn_transaction`, distinct from the GraphQL indexer used for balance
/// queries. Looks up the `{chain_id}:node` key (e.g. `midnight:preview:node`) in the config of the
/// vault the caller named; an explicit `--rpc-url` override wins. There is deliberately no namespace
/// fallback, so a missing entry errors instead of silently returning the indexer URL.
fn resolve_midnight_node_rpc_url(
    chain_id: &str,
    explicit: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<String, OwsLibError> {
    if let Some(url) = explicit {
        return Ok(url.to_string());
    }
    ows_midnight::resolve_node_url(chain_id, vault_path).ok_or_else(|| {
        OwsLibError::InvalidInput(format!(
            "no Midnight node RPC URL configured for '{chain_id}' (pass --rpc-url <node-url> or set rpc.{chain_id}:node)"
        ))
    })
}

/// Broadcast a signed transaction via curl, dispatching per chain type.
fn broadcast(chain: ChainType, rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    match chain {
        ChainType::Evm => broadcast_evm(rpc_url, signed_bytes),
        ChainType::Solana => broadcast_solana(rpc_url, signed_bytes),
        ChainType::Bitcoin => broadcast_bitcoin(rpc_url, signed_bytes),
        ChainType::Cosmos => broadcast_cosmos(rpc_url, signed_bytes),
        ChainType::Tron => broadcast_tron(rpc_url, signed_bytes),
        ChainType::Ton => broadcast_ton(rpc_url, signed_bytes),
        ChainType::Spark => Err(OwsLibError::InvalidInput(
            "broadcast not yet supported for Spark".into(),
        )),
        ChainType::Filecoin => Err(OwsLibError::InvalidInput(
            "broadcast not yet supported for Filecoin".into(),
        )),
        ChainType::Sui => broadcast_sui(rpc_url, signed_bytes),
        ChainType::Xrpl => broadcast_xrpl(rpc_url, signed_bytes),
        ChainType::Nano => broadcast_nano(rpc_url, signed_bytes),
        ChainType::Near => crate::near_rpc::broadcast_tx_commit(rpc_url, signed_bytes),
        ChainType::Cardano => broadcast_cardano(rpc_url, signed_bytes),
        ChainType::Midnight => ows_midnight::broadcast_sealed(rpc_url, signed_bytes)
            .map_err(|e| OwsLibError::BroadcastFailed(e.to_string())),
        ChainType::Bsv => broadcast_bsv(rpc_url, signed_bytes),
    }
}

fn broadcast_cardano(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    // Computed before the request so the provider's answer is checked against the
    // transaction we submitted, not merely against its own shape.
    let expected_tx_id = ows_signer::chains::CardanoSigner::transaction_id(signed_bytes)?;
    let provider = ows_core::resolve_cardano_provider(rpc_url)
        .map_err(|e| OwsLibError::BroadcastFailed(e.to_string()))?;
    provider
        .broadcast_tx(signed_bytes, &expected_tx_id)
        .map_err(|e| OwsLibError::BroadcastFailed(e.to_string()))
}

fn broadcast_xrpl(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    let tx_blob = hex::encode_upper(signed_bytes);
    let body = serde_json::json!({
        "method": "submit",
        "params": [{ "tx_blob": tx_blob }]
    });
    let resp_str = curl_post_json(rpc_url, &body.to_string())?;
    let resp: serde_json::Value = serde_json::from_str(&resp_str)?;

    // Surface engine errors before trying to extract the hash.
    let engine_result = resp["result"]["engine_result"].as_str().unwrap_or("");
    if !engine_result.starts_with("tes") {
        let msg = resp["result"]["engine_result_message"]
            .as_str()
            .unwrap_or(engine_result);
        return Err(OwsLibError::BroadcastFailed(format!(
            "XRPL submit failed ({engine_result}): {msg}"
        )));
    }

    resp["result"]["tx_json"]["hash"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| {
            OwsLibError::BroadcastFailed(format!("no hash in XRPL response: {resp_str}"))
        })
}

fn broadcast_evm(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    let hex_tx = format!("0x{}", hex::encode(signed_bytes));
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "eth_sendRawTransaction",
        "params": [hex_tx],
        "id": 1
    });
    let resp = curl_post_json(rpc_url, &body.to_string())?;
    extract_json_field(&resp, "result")
}

fn build_solana_rpc_body(signed_bytes: &[u8]) -> serde_json::Value {
    use base64::Engine;
    let b64_tx = base64::engine::general_purpose::STANDARD.encode(signed_bytes);
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "sendTransaction",
        "params": [b64_tx, {"encoding": "base64"}],
        "id": 1
    })
}

fn broadcast_solana(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    let body = build_solana_rpc_body(signed_bytes);
    let resp = curl_post_json(rpc_url, &body.to_string())?;
    extract_json_field(&resp, "result")
}

fn broadcast_bitcoin(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    let hex_tx = hex::encode(signed_bytes);
    let url = format!("{}/tx", rpc_url.trim_end_matches('/'));
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "-X",
            "POST",
            "-H",
            "Content-Type: text/plain",
            "-d",
            &hex_tx,
            &url,
        ])
        .output()
        .map_err(|e| OwsLibError::BroadcastFailed(format!("failed to run curl: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(OwsLibError::BroadcastFailed(format!(
            "broadcast failed: {stderr}"
        )));
    }

    let tx_hash = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if tx_hash.is_empty() {
        return Err(OwsLibError::BroadcastFailed(
            "empty response from broadcast".into(),
        ));
    }
    Ok(tx_hash)
}

fn broadcast_cosmos(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    use base64::Engine;
    let b64_tx = base64::engine::general_purpose::STANDARD.encode(signed_bytes);
    let url = format!("{}/cosmos/tx/v1beta1/txs", rpc_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "tx_bytes": b64_tx,
        "mode": "BROADCAST_MODE_SYNC"
    });
    let resp = curl_post_json(&url, &body.to_string())?;
    let parsed: serde_json::Value = serde_json::from_str(&resp)?;
    parsed["tx_response"]["txhash"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| OwsLibError::BroadcastFailed(format!("no txhash in response: {resp}")))
}

fn broadcast_tron(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    let hex_tx = hex::encode(signed_bytes);
    let url = format!("{}/wallet/broadcasthex", rpc_url.trim_end_matches('/'));
    let body = serde_json::json!({ "transaction": hex_tx });
    let resp = curl_post_json(&url, &body.to_string())?;
    extract_json_field(&resp, "txid")
}

fn broadcast_ton(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    use base64::Engine;
    let b64_boc = base64::engine::general_purpose::STANDARD.encode(signed_bytes);
    let url = format!("{}/sendBoc", rpc_url.trim_end_matches('/'));
    let body = serde_json::json!({ "boc": b64_boc });
    let resp = curl_post_json(&url, &body.to_string())?;
    let parsed: serde_json::Value = serde_json::from_str(&resp)?;
    parsed["result"]["hash"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| OwsLibError::BroadcastFailed(format!("no hash in response: {resp}")))
}

fn broadcast_sui(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    use ows_signer::chains::sui::WIRE_SIG_LEN;

    if signed_bytes.len() <= WIRE_SIG_LEN {
        return Err(OwsLibError::InvalidInput(
            "signed transaction too short to contain tx + signature".into(),
        ));
    }

    let split = signed_bytes.len() - WIRE_SIG_LEN;
    let tx_part = &signed_bytes[..split];
    let sig_part = &signed_bytes[split..];

    crate::sui_grpc::execute_transaction(rpc_url, tx_part, sig_part)
}

fn broadcast_nano(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    const STATE_BLOCK_LEN: usize = 176;
    const SIGNATURE_LEN: usize = 64;
    const SIGNED_BLOCK_LEN: usize = STATE_BLOCK_LEN + SIGNATURE_LEN;

    if signed_bytes.len() != SIGNED_BLOCK_LEN {
        return Err(OwsLibError::InvalidInput(format!(
            "Nano signed block must be {} bytes ({} block + {} sig), got {}",
            SIGNED_BLOCK_LEN,
            STATE_BLOCK_LEN,
            SIGNATURE_LEN,
            signed_bytes.len()
        )));
    }

    let block_bytes = &signed_bytes[..STATE_BLOCK_LEN];
    let signature = &signed_bytes[STATE_BLOCK_LEN..SIGNED_BLOCK_LEN];

    // Extract fields from the 176-byte canonical block
    let account: [u8; 32] = block_bytes[32..64]
        .try_into()
        .map_err(|_| OwsLibError::InvalidInput("invalid account bytes in block".into()))?;
    let previous = &block_bytes[64..96];
    let representative: [u8; 32] = block_bytes[96..128]
        .try_into()
        .map_err(|_| OwsLibError::InvalidInput("invalid representative bytes in block".into()))?;
    let balance_bytes: [u8; 16] = block_bytes[128..144]
        .try_into()
        .map_err(|_| OwsLibError::InvalidInput("invalid balance bytes in block".into()))?;
    let balance = u128::from_be_bytes(balance_bytes);
    let link = &block_bytes[144..STATE_BLOCK_LEN];

    let previous_is_zero = previous == [0u8; 32];

    let account_address = ows_signer::chains::nano::nano_address(&account);

    // Determine block subtype by querying current account balance
    let subtype = if previous_is_zero {
        "open"
    } else {
        match crate::nano_rpc::account_info(rpc_url, &account_address)? {
            Some(info) => {
                let prev_balance: u128 = info.balance.parse().unwrap_or(0);
                if balance < prev_balance {
                    "send"
                } else {
                    "receive"
                }
            }
            None => "open",
        }
    };

    let difficulty = match subtype {
        "send" => crate::nano_rpc::SEND_DIFFICULTY,
        _ => crate::nano_rpc::RECEIVE_DIFFICULTY,
    };

    // PoW root: for open blocks, use account pubkey; otherwise use previous hash
    let work_root = if previous_is_zero {
        hex::encode(account)
    } else {
        hex::encode(previous)
    };

    let work = crate::nano_rpc::work_generate(rpc_url, &work_root, difficulty)?;

    let block_json = serde_json::json!({
        "type": "state",
        "account": account_address,
        "previous": hex::encode(previous),
        "representative": ows_signer::chains::nano::nano_address(&representative),
        "balance": balance.to_string(),
        "link": hex::encode(link),
        "signature": hex::encode(signature),
        "work": work
    });

    crate::nano_rpc::process_block(rpc_url, &block_json, subtype)
}

/// How many times a submitted BSV transaction's status is read, and the pause before each read.
const BSV_STATUS_READS: usize = 10;
const BSV_STATUS_PAUSE: Duration = Duration::from_secs(1);

/// Send a signed Extended Format transaction through a BSV Broadcaster.
fn broadcast_bsv(rpc_url: &str, signed_bytes: &[u8]) -> Result<String, OwsLibError> {
    submit_bsv(rpc_url, signed_bytes, BSV_STATUS_READS, BSV_STATUS_PAUSE)
}

/// Submit the transaction, then read its status until the network has seen it.
///
/// An accepted submission is provisional, and only the status says how it went. A failing status
/// is not final either: a resubmitted transaction shows its previous refusal until the network
/// takes it. So only the last read decides. A transaction still on its way by then was accepted
/// and has not failed, so its id is returned.
fn submit_bsv(
    rpc_url: &str,
    signed_bytes: &[u8],
    status_reads: usize,
    status_pause: Duration,
) -> Result<String, OwsLibError> {
    // Computed before the request, so the answer is checked against the transaction submitted.
    let tx_id = ows_signer::chains::BsvSigner::transaction_id(signed_bytes)?;
    let base_url = rpc_url.trim_end_matches('/');
    let status_url = format!("{base_url}/tx/{tx_id}");
    // Unless the submission was refused, the transaction can still reach the network.
    let unconfirmed = |problem: String| {
        OwsLibError::BroadcastFailed(format!(
            "BSV transaction {tx_id} may still be sent, check it before paying again: {problem}"
        ))
    };

    let (http_status, response) =
        curl_bsv(&format!("{base_url}/tx"), Some(&hex::encode(signed_bytes)))
            .map_err(|e| unconfirmed(format!("no answer from the BSV Broadcaster: {e}")))?;
    match http_status {
        200..=299 => {
            let returned = response["txid"].as_str().unwrap_or("none");
            if returned != tx_id {
                return Err(unconfirmed(format!(
                    "the BSV Broadcaster answered with transaction id {returned}"
                )));
            }
        }
        // The network has it already. Its status below tells how it fared.
        400 if bsv_already_known(&response) => {}
        400..=499 => {
            return Err(OwsLibError::BroadcastFailed(format!(
                "BSV transaction {tx_id} was not accepted (HTTP {http_status}): {}",
                bsv_reason(&response)
            )));
        }
        _ => {
            return Err(unconfirmed(format!(
                "HTTP {http_status}: {}",
                bsv_reason(&response)
            )));
        }
    }

    let mut status = response;
    for _ in 0..status_reads {
        if let Some(
            "SEEN_ON_NETWORK" | "SEEN_MULTIPLE_NODES" | "STUMP_PROCESSING" | "MINED" | "IMMUTABLE",
        ) = status["txStatus"].as_str()
        {
            return Ok(tx_id);
        }
        std::thread::sleep(status_pause);
        // A failed read says nothing about the transaction, so it is not an error.
        if let Ok((200, latest)) = curl_bsv(&status_url, None) {
            status = latest;
        }
    }
    match status["txStatus"].as_str() {
        Some(failing @ ("REJECTED" | "DOUBLE_SPEND_ATTEMPTED" | "PENDING_RETRY")) => {
            Err(unconfirmed(format!("{failing}: {}", bsv_reason(&status))))
        }
        _ => Ok(tx_id),
    }
}

/// Whether a refusal only says that the network already has the transaction.
fn bsv_already_known(response: &serde_json::Value) -> bool {
    ["reason", "detail", "error"].iter().any(|field| {
        response[field]
            .as_str()
            .is_some_and(|text| text.contains("TX_EXISTS") || text.contains("txn-already-known"))
    })
}

/// The reason a BSV Broadcaster gives, from the most specific field that has one.
fn bsv_reason(response: &serde_json::Value) -> &str {
    ["reason", "extraInfo", "detail", "error"]
        .iter()
        .find_map(|field| response[field].as_str().filter(|text| !text.is_empty()))
        .unwrap_or("no reason given")
}

/// POST `body` to a BSV Broadcaster, or GET when there is none. Returns the HTTP status with the
/// JSON answer: a refusal's reason is in the body, which `curl -f` would discard.
fn curl_bsv(url: &str, body: Option<&str>) -> Result<(u16, serde_json::Value), String> {
    let mut command = Command::new("curl");
    command.args(["-sS", "-w", "\\n%{http_code}", "--url", url]);
    match body {
        // Read from stdin, as a large transaction does not fit on a command line.
        Some(_) => command
            .args(["--max-time", "30", "-H", "Content-Type: text/plain"])
            .args(["--data-binary", "@-"])
            .stdin(Stdio::piped()),
        None => command.args(["--max-time", "3"]).stdin(Stdio::null()),
    };
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if let (Some(mut stdin), Some(body)) = (child.stdin.take(), body) {
        // If curl stops reading, its own error below says why.
        let _ = stdin.write_all(body.as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let (body, http_status) = stdout.rsplit_once('\n').unwrap_or_default();
    let http_status = http_status
        .parse()
        .map_err(|_| "curl did not report an HTTP status".to_string())?;
    Ok((http_status, serde_json::from_str(body).unwrap_or_default()))
}

fn curl_post_json(url: &str, body: &str) -> Result<String, OwsLibError> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            body,
            url,
        ])
        .output()
        .map_err(|e| OwsLibError::BroadcastFailed(format!("failed to run curl: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(OwsLibError::BroadcastFailed(format!(
            "broadcast failed: {stderr}"
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn extract_json_field(json_str: &str, field: &str) -> Result<String, OwsLibError> {
    let parsed: serde_json::Value = serde_json::from_str(json_str)?;

    if let Some(error) = parsed.get("error") {
        return Err(OwsLibError::BroadcastFailed(format!("RPC error: {error}")));
    }

    parsed[field]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| {
            OwsLibError::BroadcastFailed(format!("no '{field}' in response: {json_str}"))
        })
}

#[cfg(test)]
mod bsv_broadcast_tests {
    use super::*;
    use mockito::{Matcher, Mock, Server, ServerGuard};

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    // The same transaction before and after signing, made with @bsv/sdk for the first account of
    // the phrase above.
    const UNSIGNED_TX: &str = "010000000000000000ef01ed2b5d1f8fb891803102035a5fc92451da16b5fa747ff902dfbe598edbcbfb040000000000ffffffff50c30000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac02409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688acf9260000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac00000000";
    const SIGNED_TX: &str = "010000000000000000ef01ed2b5d1f8fb891803102035a5fc92451da16b5fa747ff902dfbe598edbcbfb04000000006a47304402202e346566b133b02140018a61e4b7611aa438be8c9bab6312cca7ac980cadc64902207980338b22395ee800804280c33a295232c42c9057a2f8f15683d5f1b1b55094412103ded5f2bd986575aa364aafdf80756d8e215752f38a6ab217923a9dc314d37c71ffffffff50c30000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac02409c0000000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688acf9260000000000001976a914c674ac8e0534044717c9ee450d5d9f25e243645088ac00000000";
    const TX_ID: &str = "46407f102e1564a84bdf7a2cb5683ae16768e2e61188e29290c0d35b25a7ab0a";

    fn mock_submit(server: &mut ServerGuard, status: usize, body: &str) -> Mock {
        server
            .mock("POST", "/tx")
            .match_header("content-type", "text/plain")
            .match_body(SIGNED_TX)
            .with_status(status)
            .with_body(body)
            .create()
    }

    fn mock_status(server: &mut ServerGuard, status: usize, body: &str, reads: usize) -> Mock {
        server
            .mock("GET", format!("/tx/{TX_ID}").as_str())
            .with_status(status)
            .with_body(body)
            .expect(reads)
            .create()
    }

    fn accepted() -> String {
        format!(r#"{{"txid":"{TX_ID}","status":202,"txStatus":"RECEIVED"}}"#)
    }

    /// Submit with three status reads and no pause.
    fn submit(url: &str) -> Result<String, OwsLibError> {
        submit_bsv(url, &hex::decode(SIGNED_TX).unwrap(), 3, Duration::ZERO)
    }

    fn submit_error(url: &str) -> String {
        let err = submit(url).unwrap_err();
        assert!(matches!(err, OwsLibError::BroadcastFailed(_)), "{err}");
        err.to_string()
    }

    #[test]
    fn bsv_sign_and_send_returns_the_id_once_the_network_has_seen_it() {
        let dir = tempfile::tempdir().unwrap();
        import_wallet_mnemonic("bsv-send", PHRASE, None, None, Some(dir.path())).unwrap();
        let mut server = Server::new();
        let submitted = mock_submit(&mut server, 202, &accepted());
        let status = mock_status(&mut server, 200, r#"{"txStatus":"SEEN_ON_NETWORK"}"#, 1);

        let url = format!("{}/", server.url());
        let result = sign_and_send(
            "bsv-send",
            "bsv",
            UNSIGNED_TX,
            None,
            None,
            Some(&url),
            Some(dir.path()),
        )
        .unwrap();

        assert_eq!(result.tx_hash, TX_ID);
        submitted.assert();
        status.assert();
    }

    #[test]
    fn bsv_sign_transaction_returns_the_whole_signed_transaction() {
        let dir = tempfile::tempdir().unwrap();
        import_wallet_mnemonic("bsv-sign", PHRASE, None, None, Some(dir.path())).unwrap();
        let result =
            sign_transaction("bsv-sign", "bsv", UNSIGNED_TX, None, None, Some(dir.path())).unwrap();
        assert_eq!(result.signature, SIGNED_TX);
        assert_eq!(result.recovery_id, None);
    }

    #[test]
    fn bsv_other_networks_are_never_signed_for_or_sent() {
        let dir = tempfile::tempdir().unwrap();
        import_wallet_mnemonic("bsv-other", PHRASE, None, None, Some(dir.path())).unwrap();
        let mut server = Server::new();
        let request = server.mock("POST", Matcher::Any).expect(0).create();

        for chain in ["bsv:testnet", "bsv:ttn", "bsv:Mainnet"] {
            let sent = sign_and_send(
                "bsv-other",
                chain,
                UNSIGNED_TX,
                None,
                None,
                Some(&server.url()),
                Some(dir.path()),
            );
            assert!(sent.unwrap_err().to_string().contains("unsupported chain"));
            let signed = sign_transaction(
                "bsv-other",
                chain,
                UNSIGNED_TX,
                None,
                None,
                Some(dir.path()),
            );
            assert!(signed
                .unwrap_err()
                .to_string()
                .contains("unsupported chain"));
            assert!(derive_address(PHRASE, chain, None).is_err());
        }
        request.assert();
    }

    #[test]
    fn bsv_broadcast_reports_a_submission_that_failed() {
        for (http_status, body, message) in [
            (
                400,
                r#"{"error":"validation failed","reason":"fee too low","status":465}"#,
                "was not accepted (HTTP 400): fee too low",
            ),
            // The server may have stored the transaction before it failed.
            (
                500,
                r#"{"error":"failed to submit"}"#,
                "may still be sent, check it before paying again: HTTP 500: failed to submit",
            ),
            (
                504,
                "",
                "may still be sent, check it before paying again: HTTP 504: no reason given",
            ),
        ] {
            let mut server = Server::new();
            mock_submit(&mut server, http_status, body);
            let status = mock_status(&mut server, 200, "{}", 0);
            let err = submit_error(&server.url());
            assert!(err.contains(&format!("{TX_ID} {message}")), "{err}");
            status.assert();
        }
    }

    #[test]
    fn bsv_broadcast_rejects_a_missing_or_unrelated_id() {
        let zeros = "00".repeat(32);
        let unrelated = format!(r#"{{"txid":"{zeros}"}}"#);
        for (body, returned) in [("", "none"), ("{}", "none"), (&unrelated, zeros.as_str())] {
            let mut server = Server::new();
            mock_submit(&mut server, 202, body);
            let err = submit_error(&server.url());
            assert!(err.contains(&format!("{TX_ID} may still be sent")), "{err}");
            assert!(err.contains(&format!("transaction id {returned}")), "{err}");
        }
    }

    #[test]
    fn bsv_broadcast_reports_a_transaction_that_keeps_failing() {
        for (body, reason) in [
            (
                r#"{"txStatus":"REJECTED","extraInfo":"UTXO_SPENT"}"#,
                "REJECTED: UTXO_SPENT",
            ),
            (
                r#"{"txStatus":"PENDING_RETRY","extraInfo":"parent not yet accepted"}"#,
                "PENDING_RETRY: parent not yet accepted",
            ),
        ] {
            // The failure only shows on the last read.
            let mut server = Server::new();
            mock_submit(&mut server, 202, &accepted());
            let pending = mock_status(&mut server, 200, r#"{"txStatus":"RECEIVED"}"#, 2);
            let failing = mock_status(&mut server, 200, body, 1);
            let err = submit_error(&server.url());
            assert!(err.contains(reason), "{err}");
            assert!(err.contains(&format!("{TX_ID} may still be sent")), "{err}");
            pending.assert();
            failing.assert();
        }
    }

    #[test]
    fn bsv_broadcast_reads_past_the_refusal_of_an_earlier_attempt() {
        let mut server = Server::new();
        mock_submit(&mut server, 202, &accepted());
        let earlier = mock_status(&mut server, 200, r#"{"txStatus":"REJECTED"}"#, 2);
        let seen = mock_status(&mut server, 200, r#"{"txStatus":"SEEN_ON_NETWORK"}"#, 1);
        assert_eq!(submit(&server.url()).unwrap(), TX_ID);
        earlier.assert();
        seen.assert();
    }

    #[test]
    fn bsv_broadcast_reads_the_status_of_a_transaction_already_known() {
        let mut server = Server::new();
        mock_submit(&mut server, 400, r#"{"error":"txn-already-known"}"#);
        let status = mock_status(&mut server, 200, r#"{"txStatus":"MINED"}"#, 1);
        assert_eq!(submit(&server.url()).unwrap(), TX_ID);
        status.assert();
    }

    #[test]
    fn bsv_broadcast_returns_the_id_of_a_transaction_still_on_its_way() {
        for (http_status, body) in [(404, "{}"), (200, r#"{"txStatus":"ACCEPTED_BY_NETWORK"}"#)] {
            let mut server = Server::new();
            mock_submit(&mut server, 202, &accepted());
            let status = mock_status(&mut server, http_status, body, 3);
            assert_eq!(submit(&server.url()).unwrap(), TX_ID);
            status.assert();
        }
    }

    #[test]
    fn bsv_broadcast_without_an_answer_says_the_transaction_may_be_sent() {
        let err = submit_error("http://127.0.0.1:1");
        assert!(err.contains(&format!("{TX_ID} may still be sent")), "{err}");
        assert!(err.contains("no answer"), "{err}");
    }

    #[test]
    fn bsv_broadcast_rejects_an_unsigned_transaction_before_any_request() {
        let unsigned = hex::decode(UNSIGNED_TX).unwrap();
        let err = broadcast_bsv("http://127.0.0.1:1", &unsigned).unwrap_err();
        assert!(err.to_string().contains("input 0 is not signed"), "{err}");
    }
}

#[cfg(test)]
mod cardano_broadcast_tests {
    use super::*;
    use mockito::Server;

    // A signed transaction and the ID of the body it carries — the ID hashes the body,
    // not the witnessed CBOR that goes over the wire.
    const SIGNED_TX: &str = "84a300d9010281825820cafecafecafecafecafecafecafecafecafecafecafecafecafecafecafecafe00018182581d6106094a93d88f9d832697898a387d44ecf2265570a6c92718d8ed03031a001e8480021a000f4240a100d901028182582065a7f55e5fb6964610d0e220c37aadd502041e8f90a86b82c46e531a69612128584081a1235ccc8c96203f379891da1041af709f532f97a73d220eb081f444622701ce5660044f8fe90ec74d3d4ad7c1c0aece569a106f08a298566c51b139285500f5f6";
    const TX_ID: &str = "6c84b1c9ac839cad80b37ff528e7c6f9991de7d1b9b16055a6d8f7df0a7fa7ee";

    fn submit_to_mock(body: &str) -> Result<String, OwsLibError> {
        let signed = hex::decode(SIGNED_TX).unwrap();
        let mut server = Server::new();
        let mock = server
            .mock("POST", "/submittx")
            .match_header("content-type", "application/cbor")
            .match_body(signed.clone())
            .with_status(202)
            .with_body(body)
            .create();

        let result = broadcast_cardano(&format!("koios|{}", server.url()), &signed);

        mock.assert();
        result
    }

    #[test]
    fn cardano_broadcast_accepts_the_id_of_the_submitted_transaction() {
        assert_eq!(submit_to_mock(&format!("\"{TX_ID}\"")).unwrap(), TX_ID);
    }

    #[test]
    fn cardano_broadcast_rejects_a_malformed_or_unrelated_id() {
        for body in [
            "",
            "z".repeat(64).as_str(),
            &format!("\"{}\"", "00".repeat(32)),
        ] {
            let err = submit_to_mock(body).unwrap_err();
            assert!(matches!(err, OwsLibError::BroadcastFailed(_)), "{err}");
            assert!(err.to_string().contains(TX_ID), "{body:?}: {err}");
        }
    }

    #[test]
    fn cardano_broadcast_rejects_an_invalid_transaction_before_any_request() {
        let err = broadcast_cardano("koios|http://127.0.0.1:1/api/v1", &[0x80]).unwrap_err();
        assert!(err.to_string().contains("invalid transaction"), "{err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ows_core::OwsError;

    #[test]
    fn decode_tx_input_wraps_a_bare_midnight_offer_as_a_connector_request() {
        let chain = parse_chain("midnight:preview").unwrap();
        let bytes = decode_tx_input(&chain, "swapoffer1qqqmakeroffer").unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["method"], "balanceSealedTransaction");
        assert_eq!(json["makerTx"], "swapoffer1qqqmakeroffer");
    }

    // ---- helpers ----

    /// Build a private-key wallet directly in the vault, bypassing
    /// `import_wallet_private_key` (which touches all chains including TON).
    fn save_privkey_wallet(
        name: &str,
        privkey_hex: &str,
        passphrase: &str,
        vault: &Path,
    ) -> WalletInfo {
        let key_bytes = hex::decode(privkey_hex).unwrap();

        // Generate random keys for the other curves
        let mut ed_key = vec![0u8; 32];
        getrandom::getrandom(&mut ed_key).unwrap();
        let ed_bip32 = random_ed25519_bip32().unwrap();

        let keys = KeyPair {
            secp256k1: Zeroizing::new(key_bytes),
            ed25519: Zeroizing::new(ed_key),
            ed25519_bip32: ed_bip32,
        };
        let accounts = derive_all_accounts_from_keys(&keys).unwrap();
        let payload = keys.to_json_bytes();
        let crypto_envelope = encrypt(&payload, passphrase).unwrap();
        let crypto_json = serde_json::to_value(&crypto_envelope).unwrap();
        let wallet = EncryptedWallet::new(
            uuid::Uuid::new_v4().to_string(),
            name.to_string(),
            accounts,
            crypto_json,
            KeyType::PrivateKey,
        );
        vault::save_encrypted_wallet(&wallet, Some(vault)).unwrap();
        wallet_to_info(&wallet)
    }

    const TEST_PRIVKEY: &str = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

    fn save_allowed_chains_policy(vault: &Path, id: &str, chain_ids: Vec<String>) {
        let policy = ows_core::Policy {
            id: id.to_string(),
            name: format!("{id} policy"),
            version: 1,
            created_at: "2026-03-22T00:00:00Z".to_string(),
            rules: vec![ows_core::PolicyRule::AllowedChains { chain_ids }],
            executable: None,
            config: None,
            action: ows_core::PolicyAction::Deny,
        };

        crate::policy_store::save_policy(&policy, Some(vault)).unwrap();
    }

    #[test]
    fn signed_transaction_hex_is_none_for_non_midnight_chains() {
        use ows_core::{default_chain_for_type, ALL_CHAIN_TYPES};

        // The sealed-transaction artifact is Midnight-only; every other chain's signing product is
        // the bare signature, so the field stays `None` regardless of the (here unused) output.
        let output = SignOutput {
            signature: vec![],
            recovery_id: None,
            public_key: None,
        };
        for ct in ALL_CHAIN_TYPES
            .iter()
            .filter(|ct| **ct != ChainType::Midnight)
        {
            let chain = default_chain_for_type(*ct);
            let signer = signer_for_chain(&chain).unwrap();
            let sealed = signed_transaction_hex(&chain, signer.as_ref(), &[], &output).unwrap();
            assert!(
                sealed.is_none(),
                "expected no sealed transaction for {}",
                chain.chain_id
            );
        }
    }

    // ================================================================
    // 1. MNEMONIC GENERATION
    // ================================================================

    #[test]
    fn mnemonic_12_words() {
        let phrase = generate_mnemonic(12).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);
    }

    #[test]
    fn mnemonic_24_words() {
        let phrase = generate_mnemonic(24).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);
    }

    #[test]
    fn mnemonic_invalid_word_count() {
        assert!(generate_mnemonic(15).is_err());
        assert!(generate_mnemonic(0).is_err());
        assert!(generate_mnemonic(13).is_err());
    }

    #[test]
    fn mnemonic_is_unique_each_call() {
        let a = generate_mnemonic(12).unwrap();
        let b = generate_mnemonic(12).unwrap();
        assert_ne!(a, b, "two generated mnemonics should differ");
    }

    // ================================================================
    // 2. ADDRESS DERIVATION
    // ================================================================

    #[test]
    fn derive_address_all_chains() {
        let phrase = generate_mnemonic(12).unwrap();
        let chains = [
            "evm", "solana", "bitcoin", "cosmos", "tron", "ton", "sui", "xrpl", "nano", "near",
            "bsv",
        ];
        for chain in &chains {
            let addr = derive_address(&phrase, chain, None).unwrap();
            assert!(!addr.is_empty(), "address should be non-empty for {chain}");
        }
    }

    #[test]
    fn derive_address_evm_format() {
        let phrase = generate_mnemonic(12).unwrap();
        let addr = derive_address(&phrase, "evm", None).unwrap();
        assert!(addr.starts_with("0x"), "EVM address should start with 0x");
        assert_eq!(addr.len(), 42, "EVM address should be 42 chars");
    }

    #[test]
    fn derive_address_deterministic() {
        let phrase = generate_mnemonic(12).unwrap();
        let a = derive_address(&phrase, "evm", None).unwrap();
        let b = derive_address(&phrase, "evm", None).unwrap();
        assert_eq!(a, b, "same mnemonic should produce same address");
    }

    #[test]
    fn derive_address_different_index() {
        let phrase = generate_mnemonic(12).unwrap();
        let a = derive_address(&phrase, "evm", Some(0)).unwrap();
        let b = derive_address(&phrase, "evm", Some(1)).unwrap();
        assert_ne!(a, b, "different indices should produce different addresses");
    }

    #[test]
    fn derive_address_invalid_chain() {
        let phrase = generate_mnemonic(12).unwrap();
        assert!(derive_address(&phrase, "nonexistent", None).is_err());
    }

    #[test]
    fn derive_address_invalid_mnemonic() {
        assert!(derive_address("not a valid mnemonic phrase at all", "evm", None).is_err());
    }

    // ================================================================
    // 3. MNEMONIC WALLET LIFECYCLE (create → export → import → sign)
    // ================================================================

    #[test]
    fn mnemonic_wallet_create_export_reimport() {
        let v1 = tempfile::tempdir().unwrap();
        let v2 = tempfile::tempdir().unwrap();

        // Create
        let w1 = create_wallet("w1", None, None, Some(v1.path())).unwrap();
        assert!(!w1.accounts.is_empty());

        // Export mnemonic
        let phrase = export_wallet("w1", None, Some(v1.path())).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);

        // Re-import into fresh vault
        let w2 = import_wallet_mnemonic("w2", &phrase, None, None, Some(v2.path())).unwrap();

        // Addresses must match exactly
        assert_eq!(w1.accounts.len(), w2.accounts.len());
        for (a1, a2) in w1.accounts.iter().zip(w2.accounts.iter()) {
            assert_eq!(a1.chain_id, a2.chain_id);
            assert_eq!(
                a1.address, a2.address,
                "address mismatch for {}",
                a1.chain_id
            );
        }
    }

    #[test]
    fn mnemonic_wallet_sign_message_all_chains() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("multi-sign", None, None, Some(vault)).unwrap();

        // XRPL and Nano are excluded because their signers explicitly do not
        // support generic off-chain message signing without a defined convention.
        // NEAR's V1 sign_message is raw ed25519 (NEP-413 follow-up tracked).
        let chains = [
            "evm", "solana", "bitcoin", "cosmos", "tron", "ton", "spark", "sui", "near", "cardano",
            "bsv",
        ];
        for chain in &chains {
            let result = sign_message(
                "multi-sign",
                chain,
                "test msg",
                None,
                None,
                None,
                None,
                Some(vault),
            );
            assert!(
                result.is_ok(),
                "sign_message should work for {chain}: {:?}",
                result.err()
            );
            let sig = result.unwrap();
            assert!(
                !sig.signature.is_empty(),
                "signature should be non-empty for {chain}"
            );
        }
    }

    #[test]
    fn mnemonic_wallet_sign_tx_all_chains() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("tx-sign", None, None, Some(vault)).unwrap();

        let generic_tx_hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        // Solana requires a properly formatted serialized transaction:
        // [0x01 num_sigs] [64 zero bytes for sig slot] [message bytes...]
        let mut solana_tx = vec![0x01u8]; // 1 signature slot
        solana_tx.extend_from_slice(&[0u8; 64]); // placeholder signature
        solana_tx.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // message payload
        let solana_tx_hex = hex::encode(&solana_tx);

        // NEAR transactions have no envelope; the borsh-encoded Transaction
        // bytes ARE the signable payload. Any non-empty bytes exercise the
        // sha256 -> ed25519 pipeline.
        let near_tx_hex = "42".repeat(80);

        // XRPL signing decodes the tx to inject SigningPubKey, so it needs a real
        // binary-encoded *unsigned* transaction (no SigningPubKey/TxnSignature).
        let xrpl_tx_hex = "12000024000000016140000000000F424068400000000000000C8114AFF3C2E33458B30714CA16FFEE19952DD35C17C883145720939C1336A7356A70ED861D5934345C6B6360";

        // Valid Cardano Conway-era `FixedTransaction` CBOR fixture (from cardano-serialization-lib tests).
        const CARDANO_TX_HEX: &str = "84a700818258208b9c96823c19f2047f32210a330434b3d163e194ea17b2b702c0667f6fea7a7a000d80018182581d6138fe1dd1d91221a199ff0dacf41fdd5b87506b533d00e70fae8dae8f1abfbac06a021a0002b645031a03962de305a1581de1b3cabd3914ef99169ace1e8b545b635f809caa35f8b6c8bc69ae48061abf4009040e80a100828258207dc05ac55cdfb9cc24571d491d3a3bdbd7d48489a916d27fce3ffe5c9af1b7f55840d7eda8457f1814fe3333b7b1916e3b034e6d480f97f4f286b1443ef72383279718a3a3fddf127dae0505b01a48fd9ffe0f52d9d8c46d02bcb85d1d106c13aa048258201b3d6e1236891a921abf1a3f90a9fb1b2568b1096b6cd6d3eaaeb0ef0ee0802f58401ce4658303c3eb0f2b9705992ccd62de30423ade90219e2c4cfc9eb488c892ea28ba3110f0c062298447f4f6365499d97d31207075f9815c3fe530bd9a927402f5f6";

        let chains = [
            "evm", "solana", "bitcoin", "cosmos", "tron", "ton", "spark", "sui", "xrpl", "near",
            "cardano",
        ];
        for chain in &chains {
            let tx = if *chain == "solana" {
                &solana_tx_hex
            } else if *chain == "near" {
                &near_tx_hex
            } else if *chain == "xrpl" {
                xrpl_tx_hex
            } else if *chain == "cardano" {
                CARDANO_TX_HEX
            } else {
                generic_tx_hex
            };
            let result = sign_transaction("tx-sign", chain, tx, None, None, Some(vault));
            assert!(
                result.is_ok(),
                "sign_transaction should work for {chain}: {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn mnemonic_wallet_signing_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("det-sign", None, None, Some(vault)).unwrap();

        let s1 = sign_message(
            "det-sign",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        let s2 = sign_message(
            "det-sign",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert_eq!(
            s1.signature, s2.signature,
            "same message should produce same signature"
        );
    }

    #[test]
    fn mnemonic_wallet_different_messages_produce_different_sigs() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("diff-msg", None, None, Some(vault)).unwrap();

        let s1 = sign_message(
            "diff-msg",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        let s2 = sign_message(
            "diff-msg",
            "evm",
            "world",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert_ne!(s1.signature, s2.signature);
    }

    // ================================================================
    // 4. PRIVATE KEY WALLET LIFECYCLE
    // ================================================================

    #[test]
    fn privkey_wallet_sign_message() {
        let dir = tempfile::tempdir().unwrap();
        save_privkey_wallet("pk-sign", TEST_PRIVKEY, "", dir.path());

        let sig = sign_message(
            "pk-sign",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());
        assert!(sig.recovery_id.is_some());
    }

    #[test]
    fn privkey_wallet_sign_transaction() {
        let dir = tempfile::tempdir().unwrap();
        save_privkey_wallet("pk-tx", TEST_PRIVKEY, "", dir.path());

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig = sign_transaction("pk-tx", "evm", tx, None, None, Some(dir.path())).unwrap();
        assert!(!sig.signature.is_empty());
    }

    #[test]
    fn key_pair_json_round_trips() {
        let keys = KeyPair {
            secp256k1: Zeroizing::new(vec![0x11; 32]),
            ed25519: Zeroizing::new(vec![0x22; 32]),
            ed25519_bip32: Zeroizing::new(vec![0x33; 192]),
        };

        let bytes = keys.to_json_bytes();
        let obj: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(obj["secp256k1"].as_str().unwrap(), hex::encode([0x11; 32]));
        assert_eq!(obj["ed25519"].as_str().unwrap(), hex::encode([0x22; 32]));
        assert_eq!(
            obj["ed25519_bip32"].as_str().unwrap(),
            hex::encode([0x33; 192])
        );

        let parsed = KeyPair::from_json_bytes(&bytes).unwrap();
        assert_eq!(&*parsed.secp256k1, &*keys.secp256k1);
        assert_eq!(&*parsed.ed25519, &*keys.ed25519);
        assert_eq!(&*parsed.ed25519_bip32, &*keys.ed25519_bip32);
    }

    #[test]
    fn key_pair_json_accepts_payload_without_ed25519_bip32() {
        let legacy = format!(
            r#"{{"secp256k1":"{}","ed25519":"{}"}}"#,
            hex::encode([0x11; 32]),
            hex::encode([0x22; 32])
        );

        let parsed = KeyPair::from_json_bytes(legacy.as_bytes()).unwrap();
        assert_eq!(&*parsed.secp256k1, &[0x11; 32]);
        assert_eq!(&*parsed.ed25519, &[0x22; 32]);
        assert!(parsed.ed25519_bip32.is_empty());
    }

    #[test]
    fn privkey_wallet_export_returns_json() {
        let dir = tempfile::tempdir().unwrap();
        save_privkey_wallet("pk-export", TEST_PRIVKEY, "", dir.path());

        let exported = export_wallet("pk-export", None, Some(dir.path())).unwrap();
        let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(
            obj["secp256k1"].as_str().unwrap(),
            TEST_PRIVKEY,
            "exported secp256k1 key should match original"
        );
        assert!(obj["ed25519"].as_str().is_some(), "should have ed25519 key");
    }

    #[test]
    fn privkey_wallet_signing_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        save_privkey_wallet("pk-det", TEST_PRIVKEY, "", dir.path());

        let s1 = sign_message(
            "pk-det",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap();
        let s2 = sign_message(
            "pk-det",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap();
        assert_eq!(s1.signature, s2.signature);
    }

    #[test]
    fn privkey_and_mnemonic_wallets_produce_different_sigs() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        create_wallet("mn-w", None, None, Some(vault)).unwrap();
        save_privkey_wallet("pk-w", TEST_PRIVKEY, "", vault);

        let mn_sig =
            sign_message("mn-w", "evm", "hello", None, None, None, None, Some(vault)).unwrap();
        let pk_sig =
            sign_message("pk-w", "evm", "hello", None, None, None, None, Some(vault)).unwrap();
        assert_ne!(
            mn_sig.signature, pk_sig.signature,
            "different keys should produce different signatures"
        );
    }

    #[test]
    fn privkey_wallet_import_via_api() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let info = import_wallet_private_key(
            "pk-api",
            TEST_PRIVKEY,
            Some("evm"),
            None,
            Some(vault),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            !info.accounts.is_empty(),
            "should derive at least one account"
        );

        // Should be able to sign
        let sig = sign_message(
            "pk-api",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        // Export should return JSON key pair with original key
        let exported = export_wallet("pk-api", None, Some(vault)).unwrap();
        let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(obj["secp256k1"].as_str().unwrap(), TEST_PRIVKEY);
    }

    #[test]
    fn privkey_wallet_import_secp_and_ed_curve_keys() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let secp_key = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        let ed_key = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

        let info = import_wallet_private_key(
            "pk-secp-and-ed",
            "",
            None,
            None,
            Some(vault),
            Some(secp_key),
            Some(ed_key),
            None, // ed25519_bip32 will be randomly generated
        )
        .unwrap();

        let importable = universal_wallet_chains()
            .iter()
            .filter(|c| {
                signer_for_chain(c)
                    .expect("universal wallet chains resolve")
                    .supports_private_key_import()
            })
            .count();
        assert_eq!(
            info.accounts.len(),
            importable,
            "one account per private-key-importable chain (Midnight is skipped)"
        );
        assert!(
            !info
                .accounts
                .iter()
                .any(|a| a.chain_id.starts_with("midnight:")),
            "Midnight has no raw private-key import"
        );

        // Sign on EVM (secp256k1)
        let sig = sign_message(
            "pk-secp-and-ed",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        // Sign on Solana (ed25519)
        let sig = sign_message(
            "pk-secp-and-ed",
            "solana",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        let exported = export_wallet("pk-secp-and-ed", None, Some(vault)).unwrap();
        let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(obj["secp256k1"].as_str().unwrap(), secp_key);
        assert_eq!(obj["ed25519"].as_str().unwrap(), ed_key);
        assert_eq!(
            obj["ed25519_bip32"].as_str().unwrap().len(),
            ed25519_bip32::XPRV_SIZE * 2 * 2
        );
    }

    #[test]
    fn privkey_wallet_import_three_explicit_curve_keys() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let secp_key = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        let ed_key = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let ed_bip32_key = "f8a29231ee38d6c5bf715d5bac21c750577aa3798b22d79d65bf97d6fadea15adcd1ee1abdf78bd4be64731a12deb94d3671784112eb6f364b871851fd1c9a247384db9ad6003bbd08b3b1ddc0d07a597293ff85e961bf252b331262eddfad0d";

        import_wallet_private_key(
            "pk-all-explicit",
            "",
            None,
            None,
            Some(vault),
            Some(secp_key),
            Some(ed_key),
            Some(ed_bip32_key),
        )
        .unwrap();

        let exported = export_wallet("pk-all-explicit", None, Some(vault)).unwrap();
        let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(obj["secp256k1"].as_str().unwrap(), secp_key);
        assert_eq!(obj["ed25519"].as_str().unwrap(), ed_key);
        assert_eq!(obj["ed25519_bip32"].as_str().unwrap(), ed_bip32_key);
    }

    #[test]
    fn privkey_wallet_import_single_curve_key() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let ed_bip32_key = "f8a29231ee38d6c5bf715d5bac21c750577aa3798b22d79d65bf97d6fadea15adcd1ee1abdf78bd4be64731a12deb94d3671784112eb6f364b871851fd1c9a247384db9ad6003bbd08b3b1ddc0d07a597293ff85e961bf252b331262eddfad0d";

        import_wallet_private_key(
            "pk-evm-plus-bip32",
            TEST_PRIVKEY,
            Some("evm"),
            None,
            Some(vault),
            None,
            None, // ed25519 will be randomly generated
            Some(ed_bip32_key),
        )
        .unwrap();

        let exported = export_wallet("pk-evm-plus-bip32", None, Some(vault)).unwrap();
        let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(obj["secp256k1"].as_str().unwrap(), TEST_PRIVKEY);
        assert_eq!(obj["ed25519_bip32"].as_str().unwrap(), ed_bip32_key);
    }

    /// A single 96-byte payment `XPrv` and a 192-byte payment‖stake blob are the two shapes
    /// the Cardano signer decodes; both must import.
    #[test]
    fn privkey_wallet_import_accepts_both_ed25519_bip32_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let payment = "f8a29231ee38d6c5bf715d5bac21c750577aa3798b22d79d65bf97d6fadea15adcd1ee1abdf78bd4be64731a12deb94d3671784112eb6f364b871851fd1c9a247384db9ad6003bbd08b3b1ddc0d07a597293ff85e961bf252b331262eddfad0d";
        let payment_and_stake = format!("{payment}{payment}");

        for (name, key) in [("bip32-96", payment), ("bip32-192", &payment_and_stake)] {
            import_wallet_private_key(name, "", None, None, Some(vault), None, None, Some(key))
                .unwrap();
            let exported = export_wallet(name, None, Some(vault)).unwrap();
            let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
            assert_eq!(obj["ed25519_bip32"].as_str().unwrap(), key);
        }
    }

    #[test]
    fn privkey_wallet_rejects_malformed_ed25519_bip32_key() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        // A 64-byte key: valid hex, but not a shape any Cardano signer can decode.
        let too_short = "f8a29231ee38d6c5bf715d5bac21c750577aa3798b22d79d65bf97d6fadea15adcd1ee1abdf78bd4be64731a12deb94d3671784112eb6f364b871851fd1c9a24";
        // 96 bytes, but the scalar's high bits violate the Ed25519-BIP32 clamping rules
        // (first byte's low 3 bits set, byte 31 not 0b01xxxxxx).
        let bad_scalar_bits = "f".repeat(ed25519_bip32::XPRV_SIZE * 2);

        for key in [too_short, bad_scalar_bits.as_str()] {
            let err = import_wallet_private_key(
                "bip32-bad",
                "",
                None,
                None,
                Some(vault),
                None,
                None,
                Some(key),
            )
            .expect_err("expected malformed Ed25519-BIP32 key to be rejected");
            assert!(
                err.to_string().contains("Ed25519-BIP32"),
                "unexpected error: {err}"
            );
        }
    }

    // ================================================================
    // 5. PASSPHRASE PROTECTION
    // ================================================================

    #[test]
    fn passphrase_protected_mnemonic_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        create_wallet("pass-mn", None, Some("s3cret"), Some(vault)).unwrap();

        // Sign with correct passphrase
        let sig = sign_message(
            "pass-mn",
            "evm",
            "hello",
            Some("s3cret"),
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        // Export with correct passphrase
        let phrase = export_wallet("pass-mn", Some("s3cret"), Some(vault)).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);

        // Wrong passphrase should fail
        assert!(sign_message(
            "pass-mn",
            "evm",
            "hello",
            Some("wrong"),
            None,
            None,
            None,
            Some(vault)
        )
        .is_err());
        assert!(export_wallet("pass-mn", Some("wrong"), Some(vault)).is_err());

        // No passphrase should fail (defaults to empty string, which is wrong)
        assert!(sign_message(
            "pass-mn",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault)
        )
        .is_err());
    }

    #[test]
    fn passphrase_protected_privkey_wallet() {
        let dir = tempfile::tempdir().unwrap();
        save_privkey_wallet("pass-pk", TEST_PRIVKEY, "mypass", dir.path());

        // Correct passphrase
        let sig = sign_message(
            "pass-pk",
            "evm",
            "hello",
            Some("mypass"),
            None,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        let exported = export_wallet("pass-pk", Some("mypass"), Some(dir.path())).unwrap();
        let obj: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(obj["secp256k1"].as_str().unwrap(), TEST_PRIVKEY);

        // Wrong passphrase
        assert!(sign_message(
            "pass-pk",
            "evm",
            "hello",
            Some("wrong"),
            None,
            None,
            None,
            Some(dir.path())
        )
        .is_err());
        assert!(export_wallet("pass-pk", Some("wrong"), Some(dir.path())).is_err());
    }

    // ================================================================
    // 6. SIGNATURE VERIFICATION (prove signatures are cryptographically valid)
    // ================================================================

    #[test]
    fn evm_signature_is_recoverable() {
        use sha3::Digest;
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let info = create_wallet("verify-evm", None, None, Some(vault)).unwrap();
        let evm_addr = info
            .accounts
            .iter()
            .find(|a| a.chain_id.starts_with("eip155:"))
            .unwrap()
            .address
            .clone();

        let sig = sign_message(
            "verify-evm",
            "evm",
            "hello world",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();

        // EVM personal_sign: keccak256("\x19Ethereum Signed Message:\n" + len + msg)
        let msg = b"hello world";
        let prefix = format!("\x19Ethereum Signed Message:\n{}", msg.len());
        let mut prefixed = prefix.into_bytes();
        prefixed.extend_from_slice(msg);

        let hash = sha3::Keccak256::digest(&prefixed);
        let sig_bytes = hex::decode(&sig.signature).unwrap();
        assert_eq!(
            sig_bytes.len(),
            65,
            "EVM signature should be 65 bytes (r + s + v)"
        );

        // Recover public key from signature (v is 27 or 28 per EIP-191)
        let v = sig_bytes[64];
        assert!(
            v == 27 || v == 28,
            "EIP-191 v byte should be 27 or 28, got {v}"
        );
        let recid = k256::ecdsa::RecoveryId::try_from(v - 27).unwrap();
        let ecdsa_sig = k256::ecdsa::Signature::from_slice(&sig_bytes[..64]).unwrap();
        let recovered_key =
            k256::ecdsa::VerifyingKey::recover_from_prehash(&hash, &ecdsa_sig, recid).unwrap();

        // Derive address from recovered key and compare
        let pubkey_bytes = recovered_key.to_encoded_point(false);
        let pubkey_hash = sha3::Keccak256::digest(&pubkey_bytes.as_bytes()[1..]);
        let recovered_addr = format!("0x{}", hex::encode(&pubkey_hash[12..]));

        // Compare case-insensitively (EIP-55 checksum)
        assert_eq!(
            recovered_addr.to_lowercase(),
            evm_addr.to_lowercase(),
            "recovered address should match wallet's EVM address"
        );
    }

    // ================================================================
    // 7. ERROR HANDLING
    // ================================================================

    #[test]
    fn error_nonexistent_wallet() {
        let dir = tempfile::tempdir().unwrap();
        assert!(get_wallet("nope", Some(dir.path())).is_err());
        assert!(export_wallet("nope", None, Some(dir.path())).is_err());
        assert!(
            sign_message("nope", "evm", "x", None, None, None, None, Some(dir.path())).is_err()
        );
        assert!(delete_wallet("nope", Some(dir.path())).is_err());
    }

    #[test]
    fn error_duplicate_wallet_name() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("dup", None, None, Some(vault)).unwrap();
        assert!(create_wallet("dup", None, None, Some(vault)).is_err());
    }

    #[test]
    fn error_invalid_private_key_hex() {
        let dir = tempfile::tempdir().unwrap();
        assert!(import_wallet_private_key(
            "bad",
            "not-hex",
            Some("evm"),
            None,
            Some(dir.path()),
            None,
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn error_invalid_chain_for_signing() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("chain-err", None, None, Some(vault)).unwrap();
        assert!(sign_message(
            "chain-err",
            "fakecoin",
            "hi",
            None,
            None,
            None,
            None,
            Some(vault)
        )
        .is_err());
    }

    #[test]
    fn error_invalid_tx_hex() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("hex-err", None, None, Some(vault)).unwrap();
        assert!(
            sign_transaction("hex-err", "evm", "not-valid-hex!", None, None, Some(vault)).is_err()
        );
    }

    // ================================================================
    // 8. WALLET MANAGEMENT
    // ================================================================

    #[test]
    fn list_wallets_empty_vault() {
        let dir = tempfile::tempdir().unwrap();
        let wallets = list_wallets(Some(dir.path())).unwrap();
        assert!(wallets.is_empty());
    }

    #[test]
    fn get_wallet_by_name_and_id() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let info = create_wallet("lookup", None, None, Some(vault)).unwrap();

        let by_name = get_wallet("lookup", Some(vault)).unwrap();
        assert_eq!(by_name.id, info.id);

        let by_id = get_wallet(&info.id, Some(vault)).unwrap();
        assert_eq!(by_id.name, "lookup");
    }

    #[test]
    fn rename_wallet_works() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let info = create_wallet("before", None, None, Some(vault)).unwrap();

        rename_wallet("before", "after", Some(vault)).unwrap();

        assert!(get_wallet("before", Some(vault)).is_err());
        let after = get_wallet("after", Some(vault)).unwrap();
        assert_eq!(after.id, info.id);
    }

    #[test]
    fn rename_to_existing_name_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("a", None, None, Some(vault)).unwrap();
        create_wallet("b", None, None, Some(vault)).unwrap();
        assert!(rename_wallet("a", "b", Some(vault)).is_err());
    }

    #[test]
    fn delete_wallet_removes_from_list() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("del-me", None, None, Some(vault)).unwrap();
        assert_eq!(list_wallets(Some(vault)).unwrap().len(), 1);

        delete_wallet("del-me", Some(vault)).unwrap();
        assert_eq!(list_wallets(Some(vault)).unwrap().len(), 0);
    }

    // ================================================================
    // 9. MESSAGE ENCODING
    // ================================================================

    #[test]
    fn sign_message_hex_encoding() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("hex-enc", None, None, Some(vault)).unwrap();

        // "hello" in hex
        let sig = sign_message(
            "hex-enc",
            "evm",
            "68656c6c6f",
            None,
            Some("hex"),
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        // Should match utf8 encoding of the same bytes
        let sig2 = sign_message(
            "hex-enc",
            "evm",
            "hello",
            None,
            Some("utf8"),
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert_eq!(
            sig.signature, sig2.signature,
            "hex and utf8 encoding of same bytes should produce same signature"
        );
    }

    #[test]
    fn sign_message_invalid_encoding() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("bad-enc", None, None, Some(vault)).unwrap();
        assert!(sign_message(
            "bad-enc",
            "evm",
            "hello",
            None,
            Some("base64"),
            None,
            None,
            Some(vault)
        )
        .is_err());
    }

    // ================================================================
    // 10. MULTI-WALLET VAULT
    // ================================================================

    #[test]
    fn multiple_wallets_coexist() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        create_wallet("w1", None, None, Some(vault)).unwrap();
        create_wallet("w2", None, None, Some(vault)).unwrap();
        save_privkey_wallet("w3", TEST_PRIVKEY, "", vault);

        let wallets = list_wallets(Some(vault)).unwrap();
        assert_eq!(wallets.len(), 3);

        // All can sign independently
        let s1 = sign_message("w1", "evm", "test", None, None, None, None, Some(vault)).unwrap();
        let s2 = sign_message("w2", "evm", "test", None, None, None, None, Some(vault)).unwrap();
        let s3 = sign_message("w3", "evm", "test", None, None, None, None, Some(vault)).unwrap();

        // All signatures should be different (different keys)
        assert_ne!(s1.signature, s2.signature);
        assert_ne!(s1.signature, s3.signature);
        assert_ne!(s2.signature, s3.signature);

        // Delete one, others survive
        delete_wallet("w2", Some(vault)).unwrap();
        assert_eq!(list_wallets(Some(vault)).unwrap().len(), 2);
        assert!(sign_message("w1", "evm", "test", None, None, None, None, Some(vault)).is_ok());
        assert!(sign_message("w3", "evm", "test", None, None, None, None, Some(vault)).is_ok());
    }

    // ================================================================
    // 11. BUG REGRESSION: CLI send_transaction broadcasts raw signature
    // ================================================================

    #[test]
    fn signed_tx_must_differ_from_raw_signature() {
        // BUG TEST: The CLI's send_transaction.rs broadcasts `output.signature`
        // (raw 65-byte sig) instead of encoding the full signed transaction via
        // signer.encode_signed_transaction(). This test proves the two are different
        // — broadcasting the raw signature sends garbage to the RPC node.
        //
        // The library's sign_and_send correctly calls encode_signed_transaction
        // before broadcast (ops.rs:481), but the CLI skips this step
        // (send_transaction.rs:43).

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        save_privkey_wallet("send-bug", TEST_PRIVKEY, "", vault);

        // Build a minimal unsigned EIP-1559 transaction
        let items: Vec<u8> = [
            ows_signer::rlp::encode_bytes(&[1]),          // chain_id = 1
            ows_signer::rlp::encode_bytes(&[]),           // nonce = 0
            ows_signer::rlp::encode_bytes(&[1]),          // maxPriorityFeePerGas
            ows_signer::rlp::encode_bytes(&[100]),        // maxFeePerGas
            ows_signer::rlp::encode_bytes(&[0x52, 0x08]), // gasLimit = 21000
            ows_signer::rlp::encode_bytes(&[0xDE, 0xAD]), // to (truncated)
            ows_signer::rlp::encode_bytes(&[]),           // value = 0
            ows_signer::rlp::encode_bytes(&[]),           // data
            ows_signer::rlp::encode_list(&[]),            // accessList
        ]
        .concat();

        let mut unsigned_tx = vec![0x02u8];
        unsigned_tx.extend_from_slice(&ows_signer::rlp::encode_list(&items));
        let tx_hex = hex::encode(&unsigned_tx);

        // Sign the transaction via the library
        let sign_result =
            sign_transaction("send-bug", "evm", &tx_hex, None, None, Some(vault)).unwrap();
        let raw_signature = hex::decode(&sign_result.signature).unwrap();

        // Now encode the full signed transaction (what the library does correctly)
        let key = decrypt_signing_key("send-bug", ChainType::Evm, "", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Evm).unwrap();
        let output = signer.sign_transaction(key.expose(), &unsigned_tx).unwrap();
        let full_signed_tx = signer
            .encode_signed_transaction(&unsigned_tx, &output)
            .unwrap();

        // The raw signature (65 bytes) and the full signed tx are completely different.
        // Broadcasting the raw signature (as the CLI does) would always fail.
        assert_eq!(
            raw_signature.len(),
            65,
            "raw EVM signature should be 65 bytes (r || s || v)"
        );
        assert!(
            full_signed_tx.len() > raw_signature.len(),
            "full signed tx ({} bytes) must be larger than raw signature ({} bytes)",
            full_signed_tx.len(),
            raw_signature.len()
        );
        assert_ne!(
            raw_signature, full_signed_tx,
            "raw signature and full signed transaction must differ — \
             broadcasting the raw signature (as CLI send_transaction.rs:43 does) is wrong"
        );

        // The full signed tx should start with the EIP-1559 type byte
        assert_eq!(
            full_signed_tx[0], 0x02,
            "full signed EIP-1559 tx must start with type byte 0x02"
        );
    }

    // ================================================================
    // CHARACTERIZATION TESTS: lock down current signing behavior before refactoring
    // ================================================================

    #[test]
    fn char_create_wallet_sign_transaction_with_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-pass-tx", None, Some("secret"), Some(vault)).unwrap();

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig =
            sign_transaction("char-pass-tx", "evm", tx, Some("secret"), None, Some(vault)).unwrap();
        assert!(!sig.signature.is_empty());
        assert!(sig.recovery_id.is_some());
    }

    #[test]
    fn char_create_wallet_sign_transaction_empty_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-empty-tx", None, None, Some(vault)).unwrap();

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig =
            sign_transaction("char-empty-tx", "evm", tx, Some(""), None, Some(vault)).unwrap();
        assert!(!sig.signature.is_empty());
    }

    #[test]
    fn char_no_passphrase_none_none_sign_transaction() {
        // Most common real-world flow: create wallet with no passphrase (None),
        // sign with no passphrase (None). Both default to "".
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-none-none", None, None, Some(vault)).unwrap();

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig = sign_transaction("char-none-none", "evm", tx, None, None, Some(vault)).unwrap();
        assert!(!sig.signature.is_empty());
        assert!(sig.recovery_id.is_some());
    }

    #[test]
    fn char_no_passphrase_none_none_sign_message() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-none-msg", None, None, Some(vault)).unwrap();

        let sig = sign_message(
            "char-none-msg",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());
    }

    #[test]
    fn char_no_passphrase_none_none_export() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-none-exp", None, None, Some(vault)).unwrap();

        let phrase = export_wallet("char-none-exp", None, Some(vault)).unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);
    }

    #[test]
    fn char_empty_passphrase_none_and_some_empty_are_equivalent() {
        // Verify that None and Some("") produce identical behavior for both
        // create and sign — they must be interchangeable.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        // Create with None (defaults to "")
        create_wallet("char-equiv", None, None, Some(vault)).unwrap();

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

        // All four combinations of None/Some("") must produce the same signature
        let sig_none = sign_transaction("char-equiv", "evm", tx, None, None, Some(vault)).unwrap();
        let sig_empty =
            sign_transaction("char-equiv", "evm", tx, Some(""), None, Some(vault)).unwrap();

        assert_eq!(
            sig_none.signature, sig_empty.signature,
            "passphrase=None and passphrase=Some(\"\") must produce identical signatures"
        );

        // Same for sign_message
        let msg_none = sign_message(
            "char-equiv",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        let msg_empty = sign_message(
            "char-equiv",
            "evm",
            "test",
            Some(""),
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();

        assert_eq!(
            msg_none.signature, msg_empty.signature,
            "sign_message: None and Some(\"\") must be equivalent"
        );

        // Export with both
        let export_none = export_wallet("char-equiv", None, Some(vault)).unwrap();
        let export_empty = export_wallet("char-equiv", Some(""), Some(vault)).unwrap();
        assert_eq!(
            export_none, export_empty,
            "export_wallet: None and Some(\"\") must return the same mnemonic"
        );
    }

    #[test]
    fn char_create_with_some_empty_sign_with_none() {
        // Create with explicit Some(""), sign with None — should work
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-some-none", None, Some(""), Some(vault)).unwrap();

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig = sign_transaction("char-some-none", "evm", tx, None, None, Some(vault)).unwrap();
        assert!(!sig.signature.is_empty());
    }

    #[test]
    fn char_no_passphrase_wallet_rejects_nonempty_passphrase() {
        // A wallet created without passphrase must NOT be decryptable with a
        // random passphrase — this verifies the empty string is actually used
        // as the encryption key, not bypassed.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-no-pass-reject", None, None, Some(vault)).unwrap();

        let result = sign_message(
            "char-no-pass-reject",
            "evm",
            "test",
            Some("some-random-passphrase"),
            None,
            None,
            None,
            Some(vault),
        );
        assert!(
            result.is_err(),
            "non-empty passphrase on empty-passphrase wallet should fail"
        );
        match result.unwrap_err() {
            OwsLibError::Crypto(_) => {} // Expected: decryption failure
            other => panic!("expected Crypto error, got: {other}"),
        }
    }

    #[test]
    fn char_sign_transaction_wrong_passphrase_returns_crypto_error() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-wrong-pass", None, Some("correct"), Some(vault)).unwrap();

        let tx = "deadbeef";
        let result = sign_transaction(
            "char-wrong-pass",
            "evm",
            tx,
            Some("wrong"),
            None,
            Some(vault),
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::Crypto(_) => {} // Expected
            other => panic!("expected Crypto error, got: {other}"),
        }
    }

    #[test]
    fn char_sign_transaction_nonexistent_wallet_returns_wallet_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let result = sign_transaction("ghost", "evm", "deadbeef", None, None, Some(dir.path()));
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::WalletNotFound(name) => assert_eq!(name, "ghost"),
            other => panic!("expected WalletNotFound, got: {other}"),
        }
    }

    #[test]
    fn char_sign_and_send_invalid_rpc_returns_broadcast_failed() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-rpc-fail", None, None, Some(vault)).unwrap();

        // Build a minimal unsigned EIP-1559 transaction
        let items: Vec<u8> = [
            ows_signer::rlp::encode_bytes(&[1]),          // chain_id = 1
            ows_signer::rlp::encode_bytes(&[]),           // nonce = 0
            ows_signer::rlp::encode_bytes(&[1]),          // maxPriorityFeePerGas
            ows_signer::rlp::encode_bytes(&[100]),        // maxFeePerGas
            ows_signer::rlp::encode_bytes(&[0x52, 0x08]), // gasLimit = 21000
            ows_signer::rlp::encode_bytes(&[0xDE, 0xAD]), // to (truncated)
            ows_signer::rlp::encode_bytes(&[]),           // value = 0
            ows_signer::rlp::encode_bytes(&[]),           // data
            ows_signer::rlp::encode_list(&[]),            // accessList
        ]
        .concat();
        let mut unsigned_tx = vec![0x02u8];
        unsigned_tx.extend_from_slice(&ows_signer::rlp::encode_list(&items));
        let tx_hex = hex::encode(&unsigned_tx);

        let result = sign_and_send(
            "char-rpc-fail",
            "evm",
            &tx_hex,
            None,
            None,
            Some("http://127.0.0.1:1"), // unreachable RPC
            Some(vault),
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::BroadcastFailed(_) => {} // Expected
            other => panic!("expected BroadcastFailed, got: {other}"),
        }
    }

    #[test]
    fn char_create_sign_rename_sign_with_new_name() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("orig-name", None, None, Some(vault)).unwrap();

        // Sign with original name
        let sig1 = sign_message(
            "orig-name",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig1.signature.is_empty());

        // Rename
        rename_wallet("orig-name", "new-name", Some(vault)).unwrap();

        // Old name no longer works
        assert!(sign_message(
            "orig-name",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(vault)
        )
        .is_err());

        // Sign with new name — should produce same signature (same key)
        let sig2 = sign_message(
            "new-name",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert_eq!(
            sig1.signature, sig2.signature,
            "renamed wallet should produce identical signatures"
        );
    }

    #[test]
    fn char_create_sign_delete_sign_returns_wallet_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("del-me-char", None, None, Some(vault)).unwrap();

        // Sign succeeds
        let sig = sign_message(
            "del-me-char",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!sig.signature.is_empty());

        // Delete
        delete_wallet("del-me-char", Some(vault)).unwrap();

        // Sign after delete fails with WalletNotFound
        let result = sign_message(
            "del-me-char",
            "evm",
            "test",
            None,
            None,
            None,
            None,
            Some(vault),
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::WalletNotFound(name) => assert_eq!(name, "del-me-char"),
            other => panic!("expected WalletNotFound, got: {other}"),
        }
    }

    #[test]
    fn mnemonic_wallet_includes_midnight_account() {
        let dir = tempfile::tempdir().unwrap();
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let info =
            import_wallet_mnemonic("mn-midnight", phrase, None, None, Some(dir.path())).unwrap();

        let midnight = info
            .accounts
            .iter()
            .find(|a| a.chain_id == "midnight:mainnet")
            .expect("mnemonic wallet should derive a Midnight account");
        assert_eq!(
            midnight.address,
            "mn_addr1dwv2rta0a2skyhrvukaw2q9r2sq6yc4jhj63rf7afxpkrrv6g35qw3dyt6"
        );
    }

    /// Signing names no index, as `ows sign message` does by default: a Midnight wallet imported at
    /// account 3 must sign with account 3's key, the one behind its listed address.
    #[test]
    fn midnight_signing_defaults_to_the_wallets_stored_account() {
        let dir = tempfile::tempdir().unwrap();
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let info = import_wallet_mnemonic("mn-account-3", phrase, None, Some(3), Some(dir.path()))
            .unwrap();
        let stored = &info
            .accounts
            .iter()
            .find(|a| a.chain_id == "midnight:mainnet")
            .unwrap()
            .address;
        let preview = MidnightSigner::preview()
            .reencode_unshielded_address(stored)
            .unwrap();
        let sign = |index| {
            sign_message(
                "mn-account-3",
                "midnight:preview",
                "hello",
                None,
                None,
                index,
                Some(&preview),
                Some(dir.path()),
            )
        };

        sign(None).expect("the default signs with the stored account's key");
        assert!(sign(Some(0)).is_err(), "an explicit index still wins");

        let wallet = vault::load_wallet_by_name_or_id("mn-account-3", Some(dir.path())).unwrap();
        assert_eq!(
            signing_index(&wallet, ChainType::Midnight, None).unwrap(),
            Some(3)
        );
        assert_eq!(signing_index(&wallet, ChainType::Evm, None).unwrap(), None);
    }

    /// A caller that names a vault, as the bindings do, plans Midnight against that vault's indexer:
    /// one it configures as plaintext to a remote host is refused, where `~/.ows` or the built-in
    /// preview default would otherwise have been dialled.
    #[test]
    fn midnight_signing_reads_its_indexer_from_the_named_vault() {
        let dir = tempfile::tempdir().unwrap();
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        import_wallet_mnemonic("mn-vault", phrase, None, None, Some(dir.path())).unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"vault_path":"/ignored","rpc":{"midnight:preview":"http://indexer.vault.example/api/v4/graphql"}}"#,
        )
        .unwrap();
        let request = r#"{"method":"makeTransfer","desiredOutputs":[{"kind":"unshielded","type":"night","value":"5","recipient":"mn_addr_preview1dwv2rta0a2skyhrvukaw2q9r2sq6yc4jhj63rf7afxpkrrv6g35q4y8xms"}]}"#;

        let err = sign_transaction(
            "mn-vault",
            "midnight:preview",
            request,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("indexer.vault.example"),
            "the vault's indexer was not the one used: {err}"
        );
        assert!(err.to_string().contains("plaintext"), "{err}");
    }

    /// The node a send broadcasts to comes from the named vault too: a maker offer that spends no coin
    /// signs offline, and its broadcast is refused at the plaintext remote node that vault configures,
    /// where `~/.ows` or the built-in preview node would otherwise have been dialled.
    #[test]
    fn midnight_send_reads_its_node_from_the_named_vault() {
        let dir = tempfile::tempdir().unwrap();
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        import_wallet_mnemonic("mn-vault", phrase, None, None, Some(dir.path())).unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"vault_path":"/ignored","rpc":{"midnight:preview:node":"http://node.vault.example/?apikey=KEY"}}"#,
        )
        .unwrap();
        let request = r#"{"method":"makeIntent","desiredInputs":[],"desiredOutputs":[{"kind":"unshielded","type":"night","value":"5","recipient":"mn_addr_preview1dwv2rta0a2skyhrvukaw2q9r2sq6yc4jhj63rf7afxpkrrv6g35q4y8xms"}]}"#;

        let err = sign_and_send(
            "mn-vault",
            "midnight:preview",
            request,
            None,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("node.vault.example"),
            "the vault's node was not the one used: {err}"
        );
        assert!(err.to_string().contains("plaintext"), "{err}");
        assert!(!err.to_string().contains("KEY"), "{err}");
    }

    /// A sealed, balanced preview transaction; ows-midnight's `submit_transaction` tests build it.
    const SEALED_BALANCED_PREVIEW: &str =
        include_str!("../../ows-midnight/src/dapp_connector/testdata/sealed_balanced_preview.hex");

    fn submit_request(tx_hex: &str) -> String {
        serde_json::json!({ "method": "submitTransaction", "tx": tx_hex.trim() }).to_string()
    }

    /// A vault holding a Midnight wallet sealed under a passphrase, whose config points the preview
    /// node at a loopback listener that counts the connections made to it and speaks no node protocol.
    fn vault_with_listening_node() -> (
        tempfile::TempDir,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::io::Read as _;
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        import_wallet_mnemonic(
            "mn-relay",
            phrase,
            Some("owner-pass"),
            None,
            Some(dir.path()),
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let node = format!("ws://{}", listener.local_addr().unwrap());
        std::fs::write(
            dir.path().join("config.json"),
            serde_json::json!({
                "vault_path": "/ignored",
                "rpc": { "midnight:preview:node": node },
            })
            .to_string(),
        )
        .unwrap();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&connections);
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                counted.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf);
            }
        });
        (dir, connections)
    }

    /// A submitTransaction relays a transaction that is already sealed: the owner path never
    /// decrypts the wallet, so it reaches the node with no passphrase given, and a transaction the
    /// node would refuse, such as a maker offer `sign tx` sealed, never reaches it.
    #[test]
    fn a_midnight_submit_is_relayed_without_the_key() {
        use std::sync::atomic::Ordering;
        let (dir, connections) = vault_with_listening_node();
        let send = |tx_hex: &str| {
            sign_and_send(
                "mn-relay",
                "midnight:preview",
                &submit_request(tx_hex),
                None,
                None,
                None,
                Some(dir.path()),
            )
        };

        let wanting = r#"{"method":"makeIntent","desiredInputs":[],"desiredOutputs":[{"kind":"unshielded","type":"night","value":"5","recipient":"mn_addr_preview1dwv2rta0a2skyhrvukaw2q9r2sq6yc4jhj63rf7afxpkrrv6g35q4y8xms"}]}"#;
        let offer = sign_transaction(
            "mn-relay",
            "midnight:preview",
            wanting,
            Some("owner-pass"),
            None,
            Some(dir.path()),
        )
        .unwrap()
        .transaction
        .unwrap();
        let refused = send(&offer).unwrap_err();
        assert!(
            matches!(&refused, OwsLibError::InvalidInput(m) if m.contains("imbalanced")),
            "{refused:?}"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        let sent = send(SEALED_BALANCED_PREVIEW).unwrap_err();
        assert!(
            matches!(&sent, OwsLibError::BroadcastFailed(m) if m.contains("Midnight node RPC")),
            "the submit did not get as far as the node: {sent:?}"
        );
        assert!(connections.load(Ordering::SeqCst) >= 1);

        let missing = sign_and_send(
            "no-such-wallet",
            "midnight:preview",
            &submit_request(SEALED_BALANCED_PREVIEW),
            None,
            None,
            None,
            Some(dir.path()),
        )
        .unwrap_err();
        assert!(
            matches!(missing, OwsLibError::WalletNotFound(_)),
            "{missing:?}"
        );
    }

    /// A token's policies gate a relay as they gate a signing request: an executable runs over the
    /// request, then over a `chain_extra` in which the wallet moves nothing. A denial keeps the
    /// transaction from the node; an allow sends it, with the key never decrypted.
    #[test]
    fn a_token_relays_a_midnight_submit_only_past_its_policies() {
        use std::sync::atomic::Ordering;
        let (dir, connections) = vault_with_listening_node();
        let seen = dir.path().join("seen.jsonl");
        let script = dir.path().join("relay.py");
        std::fs::write(
            &script,
            format!(
                "#!/usr/bin/env python3\n\
                 import sys, json\n\
                 ctx = json.load(sys.stdin)\n\
                 open({seen:?}, 'a').write(json.dumps(ctx) + '\\n')\n\
                 allow = open({flag:?}).read().strip() == 'allow'\n\
                 print(json.dumps({{'allow': allow, 'reason': 'relay ' + ('allowed' if allow else 'refused')}}))\n",
                seen = seen.to_str().unwrap(),
                flag = dir.path().join("flag").to_str().unwrap(),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let policy = ows_core::Policy {
            id: "relay".to_string(),
            name: "Relay".to_string(),
            version: 1,
            created_at: "2026-10-29T00:00:00Z".to_string(),
            rules: vec![],
            executable: Some(script.to_str().unwrap().to_string()),
            config: None,
            action: ows_core::PolicyAction::Deny,
        };
        crate::policy_store::save_policy(&policy, Some(dir.path())).unwrap();
        let (token, _) = crate::key_ops::create_api_key(
            "relay-agent",
            &["mn-relay".to_string()],
            &["relay".to_string()],
            "owner-pass",
            None,
            Some(dir.path()),
        )
        .unwrap();
        let send = || {
            sign_and_send(
                "mn-relay",
                "midnight:preview",
                &submit_request(SEALED_BALANCED_PREVIEW),
                Some(&token),
                None,
                None,
                Some(dir.path()),
            )
        };

        std::fs::write(dir.path().join("flag"), "deny").unwrap();
        let denied = send().unwrap_err();
        assert!(
            matches!(&denied, OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) if reason == "relay refused"),
            "{denied:?}"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        std::fs::write(dir.path().join("flag"), "allow").unwrap();
        std::fs::remove_file(&seen).unwrap();
        let sent = send().unwrap_err();
        assert!(matches!(sent, OwsLibError::BroadcastFailed(_)), "{sent:?}");
        assert!(connections.load(Ordering::SeqCst) >= 1);

        let passes: Vec<serde_json::Value> = std::fs::read_to_string(&seen)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(passes.len(), 2, "one run per policy pass");
        for pass in &passes {
            assert_eq!(pass["request_type"], "sign_transaction");
        }
        assert!(passes[0]["transaction"].get("chain_extra").is_none());
        assert_eq!(
            passes[1]["transaction"]["chain_extra"],
            serde_json::json!({
                "segment_effects": [],
                "contracts": [],
                "fee": { "mode": "none", "dust_burned": "0" },
                "dust_registrations": [],
            })
        );
    }

    #[test]
    fn privkey_wallet_import_rejects_a_mnemonic_only_chain() {
        let dir = tempfile::tempdir().unwrap();

        for chain in ["midnight", "midnight:preview", "midnight:Preview"] {
            let err = import_wallet_private_key(
                "pk-midnight",
                TEST_PRIVKEY,
                Some(chain),
                None,
                Some(dir.path()),
                None,
                None,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(&err, OwsLibError::InvalidInput(msg) if msg.contains("mnemonic")),
                "{chain}: {err:?}"
            );
        }
        assert!(list_wallets(Some(dir.path())).unwrap().is_empty());
    }

    #[test]
    fn char_import_sign_export_reimport_sign_deterministic() {
        let v1 = tempfile::tempdir().unwrap();
        let v2 = tempfile::tempdir().unwrap();

        // Import with known mnemonic
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        import_wallet_mnemonic("char-det", phrase, None, None, Some(v1.path())).unwrap();

        // Sign in vault 1
        let sig1 = sign_message(
            "char-det",
            "evm",
            "determinism test",
            None,
            None,
            None,
            None,
            Some(v1.path()),
        )
        .unwrap();

        // Export
        let exported = export_wallet("char-det", None, Some(v1.path())).unwrap();
        assert_eq!(exported.trim(), phrase);

        // Re-import into vault 2
        import_wallet_mnemonic("char-det-2", &exported, None, None, Some(v2.path())).unwrap();

        // Sign in vault 2 — must produce identical signature
        let sig2 = sign_message(
            "char-det-2",
            "evm",
            "determinism test",
            None,
            None,
            None,
            None,
            Some(v2.path()),
        )
        .unwrap();

        assert_eq!(
            sig1.signature, sig2.signature,
            "import→sign→export→reimport→sign must produce identical signatures"
        );
    }

    #[test]
    fn char_import_private_key_sign_valid() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        import_wallet_private_key(
            "char-pk",
            TEST_PRIVKEY,
            Some("evm"),
            None,
            Some(vault),
            None,
            None,
            None,
        )
        .unwrap();

        let sig = sign_transaction("char-pk", "evm", "deadbeef", None, None, Some(vault)).unwrap();
        assert!(!sig.signature.is_empty());
        assert!(sig.recovery_id.is_some());
    }

    #[test]
    fn char_sign_message_all_chain_families() {
        // Verify sign_message works for every chain family (EVM, Solana, Bitcoin, Cosmos, Tron, TON, Sui, Cardano, BSV)
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-all-chains", None, None, Some(vault)).unwrap();

        let chains = [
            ("evm", true),
            ("solana", false),
            ("bitcoin", true),
            ("cosmos", true),
            ("tron", true),
            ("ton", false),
            ("spark", false),
            ("sui", false),
            ("cardano", false),
            ("bsv", true),
        ];
        for (chain, has_recovery_id) in &chains {
            let result = sign_message(
                "char-all-chains",
                chain,
                "hello",
                None,
                None,
                None,
                None,
                Some(vault),
            );
            assert!(
                result.is_ok(),
                "sign_message failed for {chain}: {:?}",
                result.err()
            );
            let sig = result.unwrap();
            assert!(!sig.signature.is_empty(), "signature empty for {chain}");
            if *has_recovery_id {
                assert!(
                    sig.recovery_id.is_some(),
                    "expected recovery_id for {chain}"
                );
            }
        }
    }

    #[test]
    fn char_sign_typed_data_evm_valid_signature() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-typed", None, None, Some(vault)).unwrap();

        let typed_data = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"}
                ],
                "Test": [{"name": "value", "type": "uint256"}]
            },
            "primaryType": "Test",
            "domain": {"name": "TestDapp", "version": "1", "chainId": "1"},
            "message": {"value": "42"}
        }"#;

        let result = sign_typed_data(
            "char-typed",
            "evm",
            typed_data,
            None,
            None,
            None,
            Some(vault),
        );
        assert!(result.is_ok(), "sign_typed_data failed: {:?}", result.err());

        let sig = result.unwrap();
        let sig_bytes = hex::decode(&sig.signature).unwrap();
        assert_eq!(sig_bytes.len(), 65, "EIP-712 signature should be 65 bytes");

        // v should be 27 or 28 per EIP-712 convention
        let v = sig_bytes[64];
        assert!(v == 27 || v == 28, "EIP-712 v should be 27 or 28, got {v}");
    }

    // ================================================================
    // CHARACTERIZATION TESTS (wave 2): refactoring-path edge cases
    // ================================================================

    #[test]
    fn char_sign_with_nonzero_account_index() {
        // The `index` parameter flows through decrypt_signing_key → HD derivation.
        // Verify that index=0 and index=1 produce different signatures via the public API.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-idx", None, None, Some(vault)).unwrap();

        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

        let sig0 = sign_transaction("char-idx", "evm", tx, None, Some(0), Some(vault)).unwrap();
        let sig1 = sign_transaction("char-idx", "evm", tx, None, Some(1), Some(vault)).unwrap();

        assert_ne!(
            sig0.signature, sig1.signature,
            "index 0 and index 1 must produce different signatures (different derived keys)"
        );

        // Index 0 should match the default (None)
        let sig_default = sign_transaction("char-idx", "evm", tx, None, None, Some(vault)).unwrap();
        assert_eq!(
            sig0.signature, sig_default.signature,
            "index=0 should match index=None (default)"
        );
    }

    #[test]
    fn char_sign_with_nonzero_index_sign_message() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-idx-msg", None, None, Some(vault)).unwrap();

        let sig0 = sign_message(
            "char-idx-msg",
            "evm",
            "hello",
            None,
            None,
            Some(0),
            None,
            Some(vault),
        )
        .unwrap();
        let sig1 = sign_message(
            "char-idx-msg",
            "evm",
            "hello",
            None,
            None,
            Some(1),
            None,
            Some(vault),
        )
        .unwrap();

        assert_ne!(
            sig0.signature, sig1.signature,
            "different account indices should yield different signatures"
        );
    }

    #[test]
    fn char_sign_transaction_0x_prefix_stripped() {
        // sign_transaction strips "0x" prefix from tx_hex. Verify both forms produce
        // the same signature.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-0x", None, None, Some(vault)).unwrap();

        let tx_no_prefix = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let tx_with_prefix = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

        let sig1 =
            sign_transaction("char-0x", "evm", tx_no_prefix, None, None, Some(vault)).unwrap();
        let sig2 =
            sign_transaction("char-0x", "evm", tx_with_prefix, None, None, Some(vault)).unwrap();

        assert_eq!(
            sig1.signature, sig2.signature,
            "0x-prefixed and bare hex should produce identical signatures"
        );
    }

    #[test]
    fn char_24_word_mnemonic_wallet_lifecycle() {
        // Verify 24-word mnemonics work identically to 12-word through the full lifecycle.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let info = create_wallet("char-24w", Some(24), None, Some(vault)).unwrap();
        assert!(!info.accounts.is_empty());

        // Export → verify 24 words
        let phrase = export_wallet("char-24w", None, Some(vault)).unwrap();
        assert_eq!(
            phrase.split_whitespace().count(),
            24,
            "should be a 24-word mnemonic"
        );

        // Sign transaction
        let tx = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig = sign_transaction("char-24w", "evm", tx, None, None, Some(vault)).unwrap();
        assert!(!sig.signature.is_empty());

        // Sign message on multiple chains
        for chain in &["evm", "solana", "bitcoin", "cosmos"] {
            let result = sign_message(
                "char-24w",
                chain,
                "test",
                None,
                None,
                None,
                None,
                Some(vault),
            );
            assert!(
                result.is_ok(),
                "24-word wallet sign_message failed for {chain}: {:?}",
                result.err()
            );
        }

        // Re-import into separate vault → deterministic
        let v2 = tempfile::tempdir().unwrap();
        import_wallet_mnemonic("char-24w-2", &phrase, None, None, Some(v2.path())).unwrap();
        let sig2 = sign_transaction("char-24w-2", "evm", tx, None, None, Some(v2.path())).unwrap();
        assert_eq!(
            sig.signature, sig2.signature,
            "reimported 24-word wallet must produce identical signature"
        );
    }

    #[test]
    fn char_concurrent_signing() {
        // Multiple threads signing with the same wallet must all succeed.
        // Relevant because agent signing will involve concurrent callers.
        use std::sync::Arc;
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let vault_path = Arc::new(dir.path().to_path_buf());
        create_wallet("char-conc", None, None, Some(&vault_path)).unwrap();

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let vp = Arc::clone(&vault_path);
                thread::spawn(move || {
                    let msg = format!("thread-{i}");
                    let result = sign_message(
                        "char-conc",
                        "evm",
                        &msg,
                        None,
                        None,
                        None,
                        None,
                        Some(vp.as_path()),
                    );
                    assert!(
                        result.is_ok(),
                        "concurrent sign_message failed in thread {i}: {:?}",
                        result.err()
                    );
                    result.unwrap()
                })
            })
            .collect();

        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        // All signatures should be non-empty
        for (i, sig) in results.iter().enumerate() {
            assert!(
                !sig.signature.is_empty(),
                "thread {i} produced empty signature"
            );
        }

        // Different messages → different signatures
        for i in 0..results.len() {
            for j in (i + 1)..results.len() {
                assert_ne!(
                    results[i].signature, results[j].signature,
                    "threads {i} and {j} should produce different signatures (different messages)"
                );
            }
        }
    }

    #[test]
    fn char_evm_sign_transaction_recoverable() {
        // Verify that EVM transaction signatures are ecrecover-compatible:
        // recover the public key from the signature and compare to the wallet's address.
        use sha3::Digest;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let info = create_wallet("char-tx-recover", None, None, Some(vault)).unwrap();
        let evm_addr = info
            .accounts
            .iter()
            .find(|a| a.chain_id.starts_with("eip155:"))
            .unwrap()
            .address
            .clone();

        let tx_hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let sig =
            sign_transaction("char-tx-recover", "evm", tx_hex, None, None, Some(vault)).unwrap();

        let sig_bytes = hex::decode(&sig.signature).unwrap();
        assert_eq!(sig_bytes.len(), 65);

        // EVM sign_transaction: keccak256(tx_bytes) then ecdsaSign
        let tx_bytes = hex::decode(tx_hex).unwrap();
        let hash = sha3::Keccak256::digest(&tx_bytes);

        let v = sig_bytes[64];
        let recid = k256::ecdsa::RecoveryId::try_from(v).unwrap();
        let ecdsa_sig = k256::ecdsa::Signature::from_slice(&sig_bytes[..64]).unwrap();
        let recovered_key =
            k256::ecdsa::VerifyingKey::recover_from_prehash(&hash, &ecdsa_sig, recid).unwrap();

        // Derive address from recovered key
        let pubkey_bytes = recovered_key.to_encoded_point(false);
        let pubkey_hash = sha3::Keccak256::digest(&pubkey_bytes.as_bytes()[1..]);
        let recovered_addr = format!("0x{}", hex::encode(&pubkey_hash[12..]));

        assert_eq!(
            recovered_addr.to_lowercase(),
            evm_addr.to_lowercase(),
            "recovered address from tx signature should match wallet's EVM address"
        );
    }

    #[test]
    fn char_solana_extract_signable_through_sign_path() {
        // Verify that the full Solana signing pipeline (extract_signable → sign → encode)
        // works correctly through the library's sign_encode_and_broadcast path (minus broadcast).
        // This locks down the Solana-specific header stripping that could regress during
        // signing path unification.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-sol-sig", None, None, Some(vault)).unwrap();

        // Build a minimal Solana serialized tx: [1 sig slot] [64 zero bytes] [message]
        let message_payload = b"test solana message payload 1234";
        let mut tx_bytes = vec![0x01u8]; // 1 signature slot
        tx_bytes.extend_from_slice(&[0u8; 64]); // placeholder signature
        tx_bytes.extend_from_slice(message_payload);
        let tx_hex = hex::encode(&tx_bytes);

        // sign_transaction goes through: hex decode → decrypt key → signer.sign_transaction(key, tx_bytes)
        // For Solana, sign_transaction signs the raw bytes (callers must pre-extract).
        // But sign_and_send does: extract_signable → sign → encode → broadcast.
        // Verify the raw sign_transaction path works:
        let sig =
            sign_transaction("char-sol-sig", "solana", &tx_hex, None, None, Some(vault)).unwrap();
        assert_eq!(
            hex::decode(&sig.signature).unwrap().len(),
            64,
            "Solana signature should be 64 bytes (Ed25519)"
        );
        assert!(sig.recovery_id.is_none(), "Ed25519 has no recovery ID");

        // Now verify the sign_encode_and_broadcast pipeline (minus actual broadcast)
        // by manually calling the signer's extract/sign/encode chain:
        let key =
            decrypt_signing_key("char-sol-sig", ChainType::Solana, "", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Solana).unwrap();

        let signable = signer.extract_signable_bytes(&tx_bytes).unwrap();
        assert_eq!(
            signable, message_payload,
            "extract_signable_bytes should return only the message portion"
        );

        let output = signer.sign_transaction(key.expose(), signable).unwrap();
        let signed_tx = signer
            .encode_signed_transaction(&tx_bytes, &output)
            .unwrap();

        // The signature should be at bytes 1..65 in the signed tx
        assert_eq!(&signed_tx[1..65], &output.signature[..]);
        // Message portion should be unchanged
        assert_eq!(&signed_tx[65..], message_payload);
        // Total length unchanged
        assert_eq!(signed_tx.len(), tx_bytes.len());

        // Verify the signature is valid
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key.expose().try_into().unwrap());
        let verifying_key = signing_key.verifying_key();
        let ed_sig = ed25519_dalek::Signature::from_bytes(&output.signature.try_into().unwrap());
        verifying_key
            .verify_strict(message_payload, &ed_sig)
            .expect("Solana signature should verify against extracted message");
    }

    #[test]
    fn char_library_encodes_before_broadcast() {
        // The library's sign_and_send correctly calls encode_signed_transaction
        // before broadcasting (unlike a raw sign_transaction call).
        // This test verifies the library path by showing that:
        // 1. sign_transaction returns a raw 65-byte signature
        // 2. The library's internal pipeline produces a full RLP-encoded signed tx
        // 3. They are fundamentally different
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("char-encode", None, None, Some(vault)).unwrap();

        // Minimal EIP-1559 tx
        let items: Vec<u8> = [
            ows_signer::rlp::encode_bytes(&[1]),          // chain_id
            ows_signer::rlp::encode_bytes(&[]),           // nonce
            ows_signer::rlp::encode_bytes(&[1]),          // maxPriorityFeePerGas
            ows_signer::rlp::encode_bytes(&[100]),        // maxFeePerGas
            ows_signer::rlp::encode_bytes(&[0x52, 0x08]), // gasLimit = 21000
            ows_signer::rlp::encode_bytes(&[0xDE, 0xAD]), // to
            ows_signer::rlp::encode_bytes(&[]),           // value
            ows_signer::rlp::encode_bytes(&[]),           // data
            ows_signer::rlp::encode_list(&[]),            // accessList
        ]
        .concat();
        let mut unsigned_tx = vec![0x02u8];
        unsigned_tx.extend_from_slice(&ows_signer::rlp::encode_list(&items));
        let tx_hex = hex::encode(&unsigned_tx);

        // Path A: sign_transaction (returns raw signature)
        let raw_sig =
            sign_transaction("char-encode", "evm", &tx_hex, None, None, Some(vault)).unwrap();
        let raw_sig_bytes = hex::decode(&raw_sig.signature).unwrap();

        // Path B: the internal pipeline (what sign_and_send uses)
        let key =
            decrypt_signing_key("char-encode", ChainType::Evm, "", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Evm).unwrap();
        let output = signer.sign_transaction(key.expose(), &unsigned_tx).unwrap();
        let full_signed_tx = signer
            .encode_signed_transaction(&unsigned_tx, &output)
            .unwrap();

        // Raw sig is 65 bytes (r || s || v)
        assert_eq!(raw_sig_bytes.len(), 65);

        // Full signed tx is RLP-encoded with type byte prefix
        assert!(full_signed_tx.len() > 65);
        assert_eq!(
            full_signed_tx[0], 0x02,
            "should preserve EIP-1559 type byte"
        );

        // They must be completely different
        assert_ne!(raw_sig_bytes, full_signed_tx);

        // The full signed tx should contain the r and s values from the signature
        // somewhere in its RLP encoding (not at the same offsets)
        let r_bytes = &raw_sig_bytes[..32];
        let _s_bytes = &raw_sig_bytes[32..64];

        // Verify r bytes appear in the full signed tx (they'll be RLP-encoded)
        let r_start = r_bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(r_bytes.len());
        let r_rlp = ows_signer::rlp::encode_bytes(&r_bytes[r_start..]);
        assert!(
            full_signed_tx
                .windows(r_rlp.len())
                .any(|window| window == r_rlp.as_slice()),
            "full signed tx should contain the r component"
        );
    }

    // ================================================================
    // EIP-712 TYPED DATA SIGNING
    // ================================================================

    #[test]
    fn sign_typed_data_rejects_non_evm_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();

        let w = save_privkey_wallet("typed-data-test", TEST_PRIVKEY, "pass", vault);

        let typed_data = r#"{
            "types": {
                "EIP712Domain": [{"name": "name", "type": "string"}],
                "Test": [{"name": "value", "type": "uint256"}]
            },
            "primaryType": "Test",
            "domain": {"name": "Test"},
            "message": {"value": "1"}
        }"#;

        let result = sign_typed_data(
            &w.id,
            "solana",
            typed_data,
            Some("pass"),
            None,
            None,
            Some(vault),
        );
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("only supported for EVM"),
            "expected EVM-only error, got: {err_msg}"
        );
    }

    #[test]
    fn sign_typed_data_evm_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();

        let w = save_privkey_wallet("typed-data-evm", TEST_PRIVKEY, "pass", vault);

        let typed_data = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"}
                ],
                "Test": [{"name": "value", "type": "uint256"}]
            },
            "primaryType": "Test",
            "domain": {"name": "TestDapp", "version": "1", "chainId": "1"},
            "message": {"value": "42"}
        }"#;

        let result = sign_typed_data(
            &w.id,
            "evm",
            typed_data,
            Some("pass"),
            None,
            None,
            Some(vault),
        );
        assert!(result.is_ok(), "sign_typed_data failed: {:?}", result.err());

        let sign_result = result.unwrap();
        assert!(
            !sign_result.signature.is_empty(),
            "signature should not be empty"
        );
        assert!(
            sign_result.recovery_id.is_some(),
            "recovery_id should be present for EVM"
        );
    }

    // ================================================================
    // RAW HASH + EIP-7702 AUTHORIZATION SIGNING
    // ================================================================

    #[test]
    fn sign_hash_refuses_midnight() {
        let tmp = tempfile::tempdir().unwrap();
        let err = sign_hash(
            "any",
            "midnight:mainnet",
            &"11".repeat(32),
            None,
            None,
            Some(tmp.path()),
        )
        .unwrap_err();
        assert!(
            matches!(&err, OwsLibError::InvalidInput(m) if m.contains("Midnight")),
            "{err}"
        );
    }

    #[test]
    fn sign_hash_owner_path_matches_direct_signer() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_privkey_wallet("hash-owner", TEST_PRIVKEY, "pass", vault);
        let hash_hex = "11".repeat(32);

        let api_result = sign_hash(
            &wallet.id,
            "base",
            &hash_hex,
            Some("pass"),
            None,
            Some(vault),
        )
        .unwrap();

        let key =
            decrypt_signing_key(&wallet.id, ChainType::Evm, "pass", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Evm).unwrap();
        let direct = signer
            .sign(key.expose(), &hex::decode(&hash_hex).unwrap())
            .unwrap();

        assert_eq!(api_result.signature, hex::encode(&direct.signature));
        assert_eq!(api_result.recovery_id, direct.recovery_id);
    }

    #[test]
    fn sign_authorization_owner_path_matches_sign_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_privkey_wallet("auth-owner", TEST_PRIVKEY, "pass", vault);

        let auth_result = sign_authorization(
            &wallet.id,
            "base",
            "0x1111111111111111111111111111111111111111",
            "7",
            Some("pass"),
            None,
            Some(vault),
        )
        .unwrap();

        let hash = ows_signer::chains::EvmSigner
            .authorization_hash("8453", "0x1111111111111111111111111111111111111111", "7")
            .unwrap();

        let hash_result = sign_hash(
            &wallet.id,
            "base",
            &hex::encode(hash),
            Some("pass"),
            None,
            Some(vault),
        )
        .unwrap();

        assert_eq!(auth_result.signature, hash_result.signature);
        assert_eq!(auth_result.recovery_id, hash_result.recovery_id);
    }

    #[test]
    fn sign_hash_rejects_non_secp256k1_chains() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = create_wallet("hash-solana", None, None, Some(vault)).unwrap();

        let err = sign_hash(
            &wallet.id,
            "solana",
            &"11".repeat(32),
            Some(""),
            None,
            Some(vault),
        )
        .unwrap_err();

        match err {
            OwsLibError::InvalidInput(msg) => {
                assert!(msg.contains("secp256k1-backed chains"));
            }
            other => panic!("expected InvalidInput, got: {other}"),
        }
    }

    #[test]
    fn sign_authorization_rejects_non_evm_chains() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = create_wallet("auth-tron", None, None, Some(vault)).unwrap();

        let err = sign_authorization(
            &wallet.id,
            "tron",
            "0x1111111111111111111111111111111111111111",
            "7",
            Some(""),
            None,
            Some(vault),
        )
        .unwrap_err();

        match err {
            OwsLibError::InvalidInput(msg) => {
                assert!(msg.contains("only supported for EVM chains"));
            }
            other => panic!("expected InvalidInput, got: {other}"),
        }
    }

    #[test]
    fn sign_hash_api_key_path_obeys_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = create_wallet("hash-agent", None, None, Some(vault)).unwrap();
        save_allowed_chains_policy(vault, "base-only-hash", vec!["eip155:8453".to_string()]);

        let (token, _) = crate::key_ops::create_api_key(
            "hash-agent-key",
            std::slice::from_ref(&wallet.id),
            &["base-only-hash".to_string()],
            "",
            None,
            Some(vault),
        )
        .unwrap();

        let allowed = sign_hash(
            &wallet.id,
            "base",
            &"22".repeat(32),
            Some(&token),
            None,
            Some(vault),
        );
        assert!(
            allowed.is_ok(),
            "allowed sign_hash failed: {:?}",
            allowed.err()
        );

        let denied = sign_hash(
            &wallet.id,
            "ethereum",
            &"22".repeat(32),
            Some(&token),
            None,
            Some(vault),
        );
        match denied.unwrap_err() {
            OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) => {
                assert!(reason.contains("not in allowlist"));
            }
            other => panic!("expected PolicyDenied, got: {other}"),
        }
    }

    #[test]
    fn sign_authorization_api_key_path_matches_allowed_sign_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = create_wallet("auth-agent", None, None, Some(vault)).unwrap();
        save_allowed_chains_policy(vault, "base-only-auth", vec!["eip155:8453".to_string()]);

        let (token, _) = crate::key_ops::create_api_key(
            "auth-agent-key",
            std::slice::from_ref(&wallet.id),
            &["base-only-auth".to_string()],
            "",
            None,
            Some(vault),
        )
        .unwrap();

        let auth_result = sign_authorization(
            &wallet.id,
            "base",
            "0x1111111111111111111111111111111111111111",
            "7",
            Some(&token),
            None,
            Some(vault),
        )
        .unwrap();

        let hash = ows_signer::chains::EvmSigner
            .authorization_hash("8453", "0x1111111111111111111111111111111111111111", "7")
            .unwrap();

        let hash_result = sign_hash(
            &wallet.id,
            "base",
            &hex::encode(hash),
            Some(&token),
            None,
            Some(vault),
        )
        .unwrap();

        assert_eq!(auth_result.signature, hash_result.signature);
        assert_eq!(auth_result.recovery_id, hash_result.recovery_id);
    }

    #[cfg(unix)]
    #[test]
    fn sign_authorization_api_key_policy_receives_authorization_payload() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = create_wallet("auth-raw-hex", None, None, Some(vault)).unwrap();
        let address = "0x1111111111111111111111111111111111111111";
        let nonce = "7";
        let payload = hex::encode(
            ows_signer::chains::EvmSigner
                .authorization_payload("8453", address, nonce)
                .unwrap(),
        );

        let script = vault.join("check-auth-payload.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif grep -q '\"raw_hex\":\"{payload}\"'; then\n  echo '{{\"allow\": true}}'\nelse\n  echo '{{\"allow\": false, \"reason\": \"unexpected raw_hex\"}}'\nfi\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let policy = ows_core::Policy {
            id: "auth-payload-only".to_string(),
            name: "auth payload only".to_string(),
            version: 1,
            created_at: "2026-03-22T00:00:00Z".to_string(),
            rules: vec![],
            executable: Some(script.display().to_string()),
            config: None,
            action: ows_core::PolicyAction::Deny,
        };
        crate::policy_store::save_policy(&policy, Some(vault)).unwrap();

        let (token, _) = crate::key_ops::create_api_key(
            "auth-payload-agent",
            std::slice::from_ref(&wallet.id),
            &["auth-payload-only".to_string()],
            "",
            None,
            Some(vault),
        )
        .unwrap();

        let auth_result = sign_authorization(
            &wallet.id,
            "base",
            address,
            nonce,
            Some(&token),
            None,
            Some(vault),
        )
        .unwrap();
        assert!(!auth_result.signature.is_empty());

        let hash = ows_signer::chains::EvmSigner
            .authorization_hash("8453", address, nonce)
            .unwrap();
        let err = sign_hash(
            &wallet.id,
            "base",
            &hex::encode(hash),
            Some(&token),
            None,
            Some(vault),
        )
        .unwrap_err();

        match err {
            OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) => {
                assert!(reason.contains("unexpected raw_hex"));
            }
            other => panic!("expected PolicyDenied, got: {other}"),
        }
    }

    const NEAR_RFC8032_SEED: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const NEP413_NONCE: &str = "4242424242424242424242424242424242424242424242424242424242424242";
    const NEP413_SIGNATURE: &str = "c76b8fd211f7545b9d3fb863ad38d9bb7fdb31521eea65e13efcf67a48ccbaef0e54c64ae2dd4fd6b8f28dba6463468487ec846e3b1e252588dfbedf0a86a709";
    const NEP413_PREIMAGE: &str = "9d010080160000005369676e20696e20746f206578616d706c652e636f6d42424242424242424242424242424242424242424242424242424242424242420b0000006578616d706c652e636f6d011c00000068747470733a2f2f6578616d706c652e636f6d2f63616c6c6261636b";

    fn save_near_wallet(name: &str, passphrase: &str, vault: &Path) -> WalletInfo {
        let keys = KeyPair {
            secp256k1: random_32().unwrap(),
            ed25519: Zeroizing::new(hex::decode(NEAR_RFC8032_SEED).unwrap()),
            ed25519_bip32: random_ed25519_bip32().unwrap(),
        };
        let accounts = derive_all_accounts_from_keys(&keys).unwrap();
        let crypto_envelope = encrypt(&keys.to_json_bytes(), passphrase).unwrap();
        let wallet = EncryptedWallet::new(
            uuid::Uuid::new_v4().to_string(),
            name.to_string(),
            accounts,
            serde_json::to_value(&crypto_envelope).unwrap(),
            KeyType::PrivateKey,
        );
        vault::save_encrypted_wallet(&wallet, Some(vault)).unwrap();
        wallet_to_info(&wallet)
    }

    fn nep413_sign(
        wallet: &str,
        chain: &str,
        nonce: &str,
        recipient: &str,
        credential: &str,
        vault: &Path,
    ) -> Result<SignResult, OwsLibError> {
        sign_nep413_message(
            wallet,
            chain,
            "Sign in to example.com",
            nonce,
            recipient,
            Some("https://example.com/callback"),
            Some(credential),
            None,
            Some(vault),
        )
    }

    #[test]
    fn sign_nep413_message_owner_path_matches_near_api_js() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_near_wallet("nep413-owner", "pass", vault);

        let result = nep413_sign(
            &wallet.id,
            "near",
            NEP413_NONCE,
            "example.com",
            "pass",
            vault,
        )
        .unwrap();
        assert_eq!(result.signature, NEP413_SIGNATURE);
        assert_eq!(result.recovery_id, None);

        let prefixed = nep413_sign(
            &wallet.id,
            "near",
            &format!("0x{NEP413_NONCE}"),
            "example.com",
            "pass",
            vault,
        )
        .unwrap();
        assert_eq!(prefixed.signature, NEP413_SIGNATURE);
    }

    #[cfg(unix)]
    #[test]
    fn sign_nep413_message_api_key_policy_sees_tagged_preimage() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_near_wallet("nep413-ctx", "", vault);

        let script = vault.join("check-nep413.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nctx=$(cat)\n\
                 case \"$ctx\" in *'\"raw_hex\":\"{NEP413_PREIMAGE}\"'*) ;; *) echo '{{\"allow\": false, \"reason\": \"raw_hex\"}}'; exit 0;; esac\n\
                 case \"$ctx\" in *'\"request_type\":\"sign_message\"'*) ;; *) echo '{{\"allow\": false, \"reason\": \"request_type\"}}'; exit 0;; esac\n\
                 case \"$ctx\" in *'\"kind\":\"nep413_message\"'*) ;; *) echo '{{\"allow\": false, \"reason\": \"kind\"}}'; exit 0;; esac\n\
                 case \"$ctx\" in *'\"recipient\":\"example.com\"'*) echo '{{\"allow\": true}}';; *) echo '{{\"allow\": false, \"reason\": \"recipient\"}}';; esac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let policy = ows_core::Policy {
            id: "nep413-ctx".to_string(),
            name: "nep413 context".to_string(),
            version: 1,
            created_at: "2026-03-22T00:00:00Z".to_string(),
            rules: vec![],
            executable: Some(script.display().to_string()),
            config: None,
            action: ows_core::PolicyAction::Deny,
        };
        crate::policy_store::save_policy(&policy, Some(vault)).unwrap();
        let (token, _) = crate::key_ops::create_api_key(
            "nep413-ctx-key",
            std::slice::from_ref(&wallet.id),
            &["nep413-ctx".to_string()],
            "",
            None,
            Some(vault),
        )
        .unwrap();

        let allowed = nep413_sign(
            &wallet.id,
            "near",
            NEP413_NONCE,
            "example.com",
            &token,
            vault,
        )
        .unwrap();
        assert_eq!(allowed.signature, NEP413_SIGNATURE);

        let denied = nep413_sign(&wallet.id, "near", NEP413_NONCE, "other.com", &token, vault);
        match denied.unwrap_err() {
            OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) => {
                assert_eq!(reason, "raw_hex");
            }
            other => panic!("expected PolicyDenied, got: {other}"),
        }
    }

    #[test]
    fn sign_nep413_message_rejects_non_near_chains() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_near_wallet("nep413-solana", "", vault);
        for credential in ["", "ows_key_not_a_real_token"] {
            let err = nep413_sign(
                &wallet.id,
                "solana",
                NEP413_NONCE,
                "example.com",
                credential,
                vault,
            )
            .unwrap_err();
            match err {
                OwsLibError::InvalidInput(msg) => {
                    assert!(msg.contains("only supported for NEAR chains"), "{msg}");
                }
                other => panic!("expected InvalidInput, got: {other}"),
            }
        }
    }

    #[test]
    fn sign_nep413_message_with_api_key_rejects_non_near_chains() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_near_wallet("nep413-direct", "", vault);
        let msg = ows_signer::chains::near::Nep413Message {
            message: "hi".into(),
            nonce: [0x42; 32],
            recipient: "example.com".into(),
            callback_url: None,
        };
        let err = crate::key_ops::sign_nep413_message_with_api_key(
            "ows_key_not_a_real_token",
            &wallet.id,
            &parse_chain("solana").unwrap(),
            &msg,
            None,
            Some(vault),
        )
        .unwrap_err();
        match err {
            OwsLibError::InvalidInput(msg) => {
                assert!(msg.contains("only supported for NEAR chains"), "{msg}");
            }
            other => panic!("expected InvalidInput, got: {other}"),
        }
    }

    #[test]
    fn sign_nep413_message_rejects_bad_nonce() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_near_wallet("nep413-nonce", "", vault);
        for (nonce, expected) in [
            (&"42".repeat(31), "exactly 32 bytes, got 31"),
            (&"42".repeat(33), "exactly 32 bytes, got 33"),
            (&String::new(), "exactly 32 bytes, got 0"),
            (&"zz".repeat(32), "invalid hex nonce"),
            (&format!("0X{NEP413_NONCE}"), "invalid hex nonce"),
        ] {
            let err = nep413_sign(&wallet.id, "near", nonce, "example.com", "", vault).unwrap_err();
            match err {
                OwsLibError::InvalidInput(msg) => assert!(msg.contains(expected), "{msg}"),
                other => panic!("expected InvalidInput for {nonce:?}, got: {other}"),
            }
        }
    }

    #[test]
    fn sign_nep413_message_rejects_empty_recipient_before_decrypting() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = save_near_wallet("nep413-recipient", "pass", vault);
        let err =
            nep413_sign(&wallet.id, "near", NEP413_NONCE, "", "wrong-pass", vault).unwrap_err();
        match err {
            OwsLibError::Signer(ows_signer::SignerError::InvalidMessage(msg)) => {
                assert!(msg.contains("recipient must not be empty"), "{msg}");
            }
            other => panic!("expected InvalidMessage, got: {other}"),
        }
    }

    // ================================================================
    // OWNER-MODE REGRESSION: prove the credential branch doesn't alter
    // existing behavior for any passphrase variant.
    // ================================================================

    #[test]
    fn regression_owner_path_identical_to_direct_signer() {
        // Proves that sign_transaction via the library produces the exact
        // same signature as calling decrypt_signing_key → signer directly.
        // If the credential branch accidentally altered the owner path,
        // these would diverge.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("reg-owner", None, None, Some(vault)).unwrap();

        let tx_hex = "deadbeefcafebabe";

        // Path A: through the public sign_transaction API (has credential branch)
        let api_result =
            sign_transaction("reg-owner", "evm", tx_hex, None, None, Some(vault)).unwrap();

        // Path B: direct signer call (no credential branch)
        let key = decrypt_signing_key("reg-owner", ChainType::Evm, "", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Evm).unwrap();
        let tx_bytes = hex::decode(tx_hex).unwrap();
        let direct_output = signer.sign_transaction(key.expose(), &tx_bytes).unwrap();

        assert_eq!(
            api_result.signature,
            hex::encode(&direct_output.signature),
            "library API and direct signer must produce identical signatures"
        );
        assert_eq!(
            api_result.recovery_id, direct_output.recovery_id,
            "recovery_id must match"
        );
    }

    #[test]
    fn regression_owner_passphrase_not_confused_with_token() {
        // Prove that a non-token passphrase never enters the agent path.
        // If it did, it would fail with ApiKeyNotFound (no such token hash).
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("reg-pass", Some(12), Some("hunter2"), Some(vault)).unwrap();

        let tx_hex = "deadbeef";

        // Signing with the correct passphrase must succeed
        let result = sign_transaction(
            "reg-pass",
            "evm",
            tx_hex,
            Some("hunter2"),
            None,
            Some(vault),
        );
        assert!(
            result.is_ok(),
            "owner-mode signing failed: {:?}",
            result.err()
        );

        // Signing with empty passphrase must fail with CryptoError (wrong passphrase),
        // NOT with ApiKeyNotFound (which would mean it entered the agent path)
        let bad = sign_transaction("reg-pass", "evm", tx_hex, Some(""), None, Some(vault));
        assert!(bad.is_err());
        match bad.unwrap_err() {
            OwsLibError::Crypto(_) => {} // correct: scrypt decryption failed
            other => panic!("expected Crypto error for wrong passphrase, got: {other}"),
        }

        // Signing with None must also fail with CryptoError
        let none_result = sign_transaction("reg-pass", "evm", tx_hex, None, None, Some(vault));
        assert!(none_result.is_err());
        match none_result.unwrap_err() {
            OwsLibError::Crypto(_) => {}
            other => panic!("expected Crypto error for None passphrase, got: {other}"),
        }
    }

    #[test]
    fn sign_and_send_refuses_a_blockfrost_prefix_from_an_api_token() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path();
        let wallet = create_wallet("bf-agent", None, None, Some(vault)).unwrap();
        let (token, _) = crate::key_ops::create_api_key(
            "bf-agent-key",
            std::slice::from_ref(&wallet.id),
            &[],
            "",
            None,
            Some(vault),
        )
        .unwrap();

        let mut server = mockito::Server::new();
        let no_request = server.mock("GET", mockito::Matcher::Any).expect(0).create();
        let rpc_url = format!("blockfrost|{}", server.url());

        let err = sign_and_send(
            &wallet.id,
            "cardano",
            "deadbeef",
            Some(&token),
            None,
            Some(&rpc_url),
            Some(vault),
        )
        .unwrap_err();
        match err {
            OwsLibError::InvalidInput(msg) => assert!(msg.contains("blockfrost|"), "{msg}"),
            other => panic!("expected InvalidInput, got: {other}"),
        }
        no_request.assert();

        // The owner may still choose a custom Blockfrost host.
        let owner = sign_and_send(
            &wallet.id,
            "cardano",
            "deadbeef",
            None,
            None,
            Some(&rpc_url),
            Some(vault),
        );
        assert!(
            !owner.unwrap_err().to_string().contains("API token"),
            "the owner path must not refuse the prefix"
        );
    }

    #[test]
    fn regression_sign_message_owner_path_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("reg-msg", None, None, Some(vault)).unwrap();

        // Through the public API
        let api_result = sign_message(
            "reg-msg",
            "evm",
            "hello",
            None,
            None,
            None,
            None,
            Some(vault),
        )
        .unwrap();

        // Direct signer
        let key = decrypt_signing_key("reg-msg", ChainType::Evm, "", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Evm).unwrap();
        let direct = signer.sign_message(key.expose(), b"hello", None).unwrap();

        assert_eq!(
            api_result.signature,
            hex::encode(&direct.signature),
            "sign_message owner path must match direct signer"
        );
    }

    // ================================================================
    // SOLANA BROADCAST ENCODING (Issue 1)
    // ================================================================

    #[test]
    fn solana_broadcast_body_includes_encoding_param() {
        let dummy_tx = vec![0x01; 100];
        let body = build_solana_rpc_body(&dummy_tx);

        assert_eq!(body["method"], "sendTransaction");
        assert_eq!(
            body["params"][1]["encoding"], "base64",
            "sendTransaction must specify encoding=base64 so Solana RPC \
             does not default to base58"
        );
    }

    #[test]
    fn solana_broadcast_body_uses_base64_encoding() {
        use base64::Engine;
        let dummy_tx = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
        let body = build_solana_rpc_body(&dummy_tx);

        let encoded = body["params"][0].as_str().unwrap();
        // Must round-trip through base64
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("params[0] should be valid base64");
        assert_eq!(
            decoded, dummy_tx,
            "base64 should round-trip to original bytes"
        );
    }

    #[test]
    fn solana_broadcast_body_is_not_hex_or_base58() {
        // Use bytes that would produce different strings in hex vs base64
        let dummy_tx = vec![0xFF; 50];
        let body = build_solana_rpc_body(&dummy_tx);

        let encoded = body["params"][0].as_str().unwrap();
        let hex_encoded = hex::encode(&dummy_tx);
        assert_ne!(encoded, hex_encoded, "broadcast should use base64, not hex");
        // base58 never contains '+' or '/' but base64 can
        // More importantly, verify it's NOT valid base58 for these bytes
        assert!(
            encoded.contains('/') || encoded.contains('+') || encoded.ends_with('='),
            "base64 of 0xFF bytes should contain characters absent from base58"
        );
    }

    #[test]
    fn solana_broadcast_body_jsonrpc_structure() {
        let body = build_solana_rpc_body(&[0u8; 10]);
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], 1);
        assert_eq!(body["method"], "sendTransaction");
        assert!(body["params"].is_array());
        assert_eq!(
            body["params"].as_array().unwrap().len(),
            2,
            "params should have [tx_data, options_object]"
        );
    }

    // ================================================================
    // SOLANA SIGN_TRANSACTION EXTRACTION (Issue 2)
    // ================================================================

    #[test]
    fn solana_sign_transaction_extracts_signable_bytes() {
        // After the fix, sign_transaction should automatically extract
        // the message portion from a full Solana transaction envelope.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("sol-extract", None, None, Some(vault)).unwrap();

        let message_payload = b"test solana message for extraction";
        let mut full_tx = vec![0x01u8]; // 1 sig slot
        full_tx.extend_from_slice(&[0u8; 64]); // placeholder signature
        full_tx.extend_from_slice(message_payload);
        let tx_hex = hex::encode(&full_tx);

        // sign_transaction through the public API (should now extract first)
        let sig_result =
            sign_transaction("sol-extract", "solana", &tx_hex, None, None, Some(vault)).unwrap();
        let sig_bytes = hex::decode(&sig_result.signature).unwrap();

        // Verify the signature is over the MESSAGE portion, not the full tx
        let key =
            decrypt_signing_key("sol-extract", ChainType::Solana, "", None, Some(vault)).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key.expose().try_into().unwrap());
        let verifying_key = signing_key.verifying_key();
        let ed_sig = ed25519_dalek::Signature::from_bytes(&sig_bytes.try_into().unwrap());

        verifying_key
            .verify_strict(message_payload, &ed_sig)
            .expect("sign_transaction should sign the message portion, not the full envelope");
    }

    #[test]
    fn solana_sign_transaction_full_tx_matches_extracted_sign() {
        // Signing a full Solana tx via sign_transaction should produce the
        // same signature as manually extracting then signing.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("sol-match", None, None, Some(vault)).unwrap();

        let message_payload = b"matching signatures test";
        let mut full_tx = vec![0x01u8];
        full_tx.extend_from_slice(&[0u8; 64]);
        full_tx.extend_from_slice(message_payload);
        let tx_hex = hex::encode(&full_tx);

        // Path A: through public sign_transaction API
        let api_sig =
            sign_transaction("sol-match", "solana", &tx_hex, None, None, Some(vault)).unwrap();

        // Path B: manual extract + sign
        let key =
            decrypt_signing_key("sol-match", ChainType::Solana, "", None, Some(vault)).unwrap();
        let signer = signer_for_chain_type(ChainType::Solana).unwrap();
        let signable = signer.extract_signable_bytes(&full_tx).unwrap();
        let direct = signer.sign_transaction(key.expose(), signable).unwrap();

        assert_eq!(
            api_sig.signature,
            hex::encode(&direct.signature),
            "sign_transaction API and manual extract+sign must produce the same signature"
        );
    }

    #[test]
    fn evm_sign_transaction_unaffected_by_extraction() {
        // Regression: EVM's extract_signable_bytes is a no-op, so the fix
        // should not change EVM signing behavior.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        create_wallet("evm-regress", None, None, Some(vault)).unwrap();

        let items: Vec<u8> = [
            ows_signer::rlp::encode_bytes(&[1]),
            ows_signer::rlp::encode_bytes(&[]),
            ows_signer::rlp::encode_bytes(&[1]),
            ows_signer::rlp::encode_bytes(&[100]),
            ows_signer::rlp::encode_bytes(&[0x52, 0x08]),
            ows_signer::rlp::encode_bytes(&[0xDE, 0xAD]),
            ows_signer::rlp::encode_bytes(&[]),
            ows_signer::rlp::encode_bytes(&[]),
            ows_signer::rlp::encode_list(&[]),
        ]
        .concat();
        let mut unsigned_tx = vec![0x02u8];
        unsigned_tx.extend_from_slice(&ows_signer::rlp::encode_list(&items));
        let tx_hex = hex::encode(&unsigned_tx);

        // Sign twice — should be deterministic and work fine
        let sig1 =
            sign_transaction("evm-regress", "evm", &tx_hex, None, None, Some(vault)).unwrap();
        let sig2 =
            sign_transaction("evm-regress", "evm", &tx_hex, None, None, Some(vault)).unwrap();
        assert_eq!(sig1.signature, sig2.signature);
        assert_eq!(hex::decode(&sig1.signature).unwrap().len(), 65);
    }

    // ================================================================
    // SOLANA DEVNET INTEGRATION
    // ================================================================

    #[test]
    #[ignore] // requires network access to Solana devnet
    fn solana_devnet_broadcast_encoding_accepted() {
        // Send a properly-structured Solana transaction to devnet.
        // The account is unfunded so the tx will fail, but the error should
        // NOT be about base58 encoding — proving the encoding fix works.

        // 1. Fetch a recent blockhash from devnet
        let bh_body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "getLatestBlockhash",
            "params": [],
            "id": 1
        });
        let bh_resp =
            curl_post_json("https://api.devnet.solana.com", &bh_body.to_string()).unwrap();
        let bh_parsed: serde_json::Value = serde_json::from_str(&bh_resp).unwrap();
        let blockhash_b58 = bh_parsed["result"]["value"]["blockhash"]
            .as_str()
            .expect("devnet should return a blockhash");
        let blockhash = bs58::decode(blockhash_b58).into_vec().unwrap();
        assert_eq!(blockhash.len(), 32);

        // 2. Derive sender pubkey from test key
        let privkey =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let signing_key =
            ed25519_dalek::SigningKey::from_bytes(&privkey.clone().try_into().unwrap());
        let sender_pubkey = signing_key.verifying_key().to_bytes();

        // 3. Build a minimal SOL transfer message
        let recipient_pubkey = [0x01; 32]; // arbitrary recipient
        let system_program = [0u8; 32]; // 11111..1 in base58 = all zeros

        let mut message = vec![
            1, // num_required_signatures
            0, // num_readonly_signed_accounts
            1, // num_readonly_unsigned_accounts
            3, // num_account_keys (compact-u16)
        ];
        message.extend_from_slice(&sender_pubkey);
        message.extend_from_slice(&recipient_pubkey);
        message.extend_from_slice(&system_program);
        // Recent blockhash
        message.extend_from_slice(&blockhash);
        // Instructions
        message.push(1); // num_instructions (compact-u16)
        message.push(2); // program_id_index (system program)
        message.push(2); // num_accounts
        message.push(0); // from
        message.push(1); // to
        message.push(12); // data_length
        message.extend_from_slice(&2u32.to_le_bytes()); // transfer opcode
        message.extend_from_slice(&1u64.to_le_bytes()); // 1 lamport

        // 4. Build full transaction envelope
        let mut tx_bytes = vec![0x01u8]; // 1 signature slot
        tx_bytes.extend_from_slice(&[0u8; 64]); // placeholder
        tx_bytes.extend_from_slice(&message);

        // 5. Sign + encode + broadcast to devnet
        let result = sign_encode_and_broadcast(
            &privkey,
            "solana",
            &tx_bytes,
            Some("https://api.devnet.solana.com"),
        );

        // 6. Verify we don't get an encoding error
        match result {
            Ok(send_result) => {
                // Unlikely (unfunded) but fine
                assert!(!send_result.tx_hash.is_empty());
            }
            Err(e) => {
                let err_str = format!("{e}");
                assert!(
                    !err_str.contains("base58"),
                    "should not get base58 encoding error: {err_str}"
                );
                assert!(
                    !err_str.contains("InvalidCharacter"),
                    "should not get InvalidCharacter error: {err_str}"
                );
                // We expect errors like "insufficient funds" or simulation failure
            }
        }
    }
}
