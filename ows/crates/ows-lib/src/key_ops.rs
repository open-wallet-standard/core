use std::collections::HashMap;
use std::path::Path;

use ows_core::{ApiKeyFile, EncryptedWallet, OwsError, PolicyRequestType};
use ows_signer::{
    decrypt, eip712, encrypt_with_hkdf, signer_for_chain, ChainSigner, CryptoEnvelope, SecretBytes,
};

use crate::error::OwsLibError;
use crate::key_store;
use crate::policy_engine;
use crate::policy_store;
use crate::vault;

/// Create an API key for agent access to one or more wallets.
///
/// 1. Authenticates with the owner's passphrase
/// 2. Decrypts the wallet secret for each wallet
/// 3. Generates a random token (`ows_key_...`)
/// 4. Re-encrypts each secret under HKDF(token)
/// 5. Stores the key file with token hash, policy IDs, and encrypted copies
/// 6. Returns the raw token (shown once to the user)
pub fn create_api_key(
    name: &str,
    wallet_ids: &[String],
    policy_ids: &[String],
    passphrase: &str,
    expires_at: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<(String, ApiKeyFile), OwsLibError> {
    // Validate that all wallets exist and passphrase works
    let mut wallet_secrets = HashMap::new();
    let mut resolved_wallet_ids = Vec::with_capacity(wallet_ids.len());
    let token = key_store::generate_token();

    for wallet_id in wallet_ids {
        let wallet = vault::load_wallet_by_name_or_id(wallet_id, vault_path)?;
        let envelope: CryptoEnvelope = serde_json::from_value(wallet.crypto.clone())?;

        // Decrypt with owner's passphrase to verify it works
        let secret = decrypt(&envelope, passphrase)?;

        // Re-encrypt under HKDF(token)
        let hkdf_envelope = encrypt_with_hkdf(secret.expose(), &token)?;
        let envelope_json = serde_json::to_value(&hkdf_envelope)?;

        wallet_secrets.insert(wallet.id.clone(), envelope_json);
        // Always persist canonical wallet IDs (UUIDs). Callers may pass names or IDs;
        // agent signing checks `contains(wallet.id)` when verifying scope.
        resolved_wallet_ids.push(wallet.id.clone());
    }

    // Validate that all policies exist
    for policy_id in policy_ids {
        policy_store::load_policy(policy_id, vault_path)?;
    }

    let id = uuid::Uuid::new_v4().to_string();
    let key_file = ApiKeyFile {
        id,
        name: name.to_string(),
        token_hash: key_store::hash_token(&token),
        created_at: chrono::Utc::now().to_rfc3339(),
        wallet_ids: resolved_wallet_ids,
        policy_ids: policy_ids.to_vec(),
        expires_at: expires_at.map(String::from),
        wallet_secrets,
    };

    key_store::save_api_key(&key_file, vault_path)?;

    Ok((token, key_file))
}

/// Sign a transaction using an API token (agent mode).
///
/// 1. Look up key file by SHA256(token)
/// 2. Check expiry and wallet scope
/// 3. Load and evaluate policies
/// 4. HKDF(token) → decrypt wallet secret
/// 5. Resolve signing key → sign
pub fn sign_with_api_key(
    token: &str,
    wallet_name_or_id: &str,
    chain: &ows_core::Chain,
    tx_bytes: &[u8],
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<crate::types::SignResult, OwsLibError> {
    let (key_file, wallet) = load_authorized_wallet(token, wallet_name_or_id, vault_path)?;
    let wallet_id = wallet.id.clone();

    let signer = signer_for_chain(chain)?;
    let rpc_url = if signer.transaction_context_needs_rpc() {
        Some(crate::ops::resolve_rpc_url(
            chain.chain_id,
            chain.chain_type,
            None,
        )?)
    } else {
        None
    };
    let policy_tx = signer.make_transaction_context(tx_bytes, rpc_url.as_deref())?;

    let (key, key_file) = enforce_policies_and_decrypt_key(
        token,
        key_file,
        wallet,
        chain,
        PolicyRequestType::SignTransaction,
        Some(policy_tx.clone()),
        None,
        index,
        vault_path,
    )?;

    // Second, effect-aware policy pass at the plan→authorize seam: a denial drops the key unused, so a
    // transaction the policy rejects is never proved.
    let signable_tx = crate::ops::prepare_signable_tx(
        chain,
        tx_bytes.to_vec(),
        &key,
        |chain_extra| {
            enforce_effect_policies(
                &key_file,
                &wallet_id,
                chain,
                policy_tx,
                chain_extra,
                vault_path,
            )
        },
        vault_path,
    )?;
    let signable = signer.extract_signable_bytes(&signable_tx)?;
    let output = signer.sign_transaction(key.expose(), signable)?;
    let transaction =
        crate::ops::signed_transaction_hex(chain, signer.as_ref(), &signable_tx, &output)?;

    Ok(crate::types::SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction,
    })
}

/// Sign a message using an API token (agent mode).
pub fn sign_message_with_api_key(
    token: &str,
    wallet_name_or_id: &str,
    chain: &ows_core::Chain,
    msg_bytes: &[u8],
    index: Option<u32>,
    address: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<crate::types::SignResult, OwsLibError> {
    let (key_file, wallet) = load_authorized_wallet(token, wallet_name_or_id, vault_path)?;
    let transaction = ows_core::policy::TransactionContext {
        effects: vec![],
        raw_hex: hex::encode(msg_bytes),
        data: None,
        chain_extra: None,
    };
    let (key, _) = enforce_policies_and_decrypt_key(
        token,
        key_file,
        wallet,
        chain,
        PolicyRequestType::SignMessage,
        Some(transaction),
        None,
        index,
        vault_path,
    )?;
    let signer = signer_for_chain(chain)?;
    let output = signer.sign_message(key.expose(), msg_bytes, address)?;

    crate::types::sign_result_from_message_output(chain.chain_type, &output)
}

pub fn sign_nep413_message_with_api_key(
    token: &str,
    wallet_name_or_id: &str,
    chain: &ows_core::Chain,
    message: &ows_signer::chains::near::Nep413Message,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<crate::types::SignResult, OwsLibError> {
    if chain.chain_type != ows_core::ChainType::Near {
        return Err(OwsLibError::InvalidInput(
            "NEP-413 message signing is only supported for NEAR chains".into(),
        ));
    }
    let preimage = message.signing_preimage()?;

    let (key_file, wallet) = load_authorized_wallet(token, wallet_name_or_id, vault_path)?;
    let transaction = ows_core::policy::TransactionContext {
        effects: vec![],
        raw_hex: hex::encode(&preimage),
        data: None,
        chain_extra: Some(serde_json::json!({
            "kind": "nep413_message",
            "message": message.message,
            "nonce": hex::encode(message.nonce),
            "recipient": message.recipient,
            "callback_url": message.callback_url,
        })),
    };
    let (key, _) = enforce_policies_and_decrypt_key(
        token,
        key_file,
        wallet,
        chain,
        PolicyRequestType::SignMessage,
        Some(transaction),
        None,
        index,
        vault_path,
    )?;

    let output = ows_signer::chains::NearSigner.sign_nep413_message(key.expose(), message)?;

    Ok(crate::types::SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

pub fn sign_delegate_action_with_api_key(
    token: &str,
    wallet_name_or_id: &str,
    chain: &ows_core::Chain,
    delegate_action: &[u8],
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<crate::types::SignResult, OwsLibError> {
    if chain.chain_type != ows_core::ChainType::Near {
        return Err(OwsLibError::InvalidInput(
            "NEP-366 delegate action signing is only supported for NEAR chains".into(),
        ));
    }
    let decoded = ows_signer::chains::near::DelegateAction::from_borsh(delegate_action)?;

    let (key_file, wallet) = load_authorized_wallet(token, wallet_name_or_id, vault_path)?;
    let transaction = ows_core::policy::TransactionContext {
        effects: vec![],
        raw_hex: hex::encode(ows_signer::chains::near::DelegateAction::signing_preimage(
            delegate_action,
        )),
        data: None,
        chain_extra: Some(decoded.to_json()?),
    };
    let (key, _) = enforce_policies_and_decrypt_key(
        token,
        key_file,
        wallet,
        chain,
        PolicyRequestType::SignTransaction,
        Some(transaction),
        None,
        index,
        vault_path,
    )?;

    let output =
        ows_signer::chains::NearSigner.sign_delegate_action(key.expose(), delegate_action)?;

    Ok(crate::types::SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

/// Sign a raw 32-byte hash using an API token (agent mode).
pub fn sign_hash_with_api_key(
    token: &str,
    wallet_name_or_id: &str,
    chain: &ows_core::Chain,
    policy_bytes: &[u8],
    hash_bytes: &[u8],
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<crate::types::SignResult, OwsLibError> {
    let (key_file, wallet) = load_authorized_wallet(token, wallet_name_or_id, vault_path)?;
    let transaction = ows_core::policy::TransactionContext {
        effects: vec![],
        raw_hex: hex::encode(policy_bytes),
        data: None,
        chain_extra: None,
    };
    let (key, _) = enforce_policies_and_decrypt_key(
        token,
        key_file,
        wallet,
        chain,
        PolicyRequestType::SignHash,
        Some(transaction),
        None,
        index,
        vault_path,
    )?;

    let signer = signer_for_chain(chain)?;
    let output = signer.sign(key.expose(), hash_bytes)?;

    Ok(crate::types::SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

/// Sign EIP-712 typed data using an API token (agent mode).
///
/// EVM-only. Parses the typed data JSON before policy evaluation so that
/// the structured `TypedDataContext` is available to declarative rules and
/// executable policies.
pub fn sign_typed_data_with_api_key(
    token: &str,
    wallet_name_or_id: &str,
    chain: &ows_core::Chain,
    typed_data_json: &str,
    index: Option<u32>,
    address: Option<&str>,
    vault_path: Option<&Path>,
) -> Result<crate::types::SignResult, OwsLibError> {
    // 1. EVM-only gate — cheapest check first
    if chain.chain_type != ows_core::ChainType::Evm {
        return Err(OwsLibError::InvalidInput(
            "EIP-712 typed data signing is only supported for EVM chains".into(),
        ));
    }

    // 2. Token lookup + expiry + wallet scope
    let (key_file, wallet) = load_authorized_wallet(token, wallet_name_or_id, vault_path)?;

    // 3. Parse typed data early — validates JSON and extracts domain fields
    let parsed = eip712::parse_typed_data(typed_data_json)?;

    // 3b. Validate domain.chainId matches the requested chain (if present)
    // Prevents bypassing AllowedChains by submitting typed data with a different chainId
    if let Some(domain_chain_id) = parsed.domain.get("chainId").and_then(parse_domain_chain_id) {
        let expected_chain_id = chain
            .evm_chain_id_u64()
            .map_err(OwsLibError::InvalidInput)?;
        if expected_chain_id != domain_chain_id {
            return Err(OwsLibError::InvalidInput(format!(
                "EIP-712 domain chainId ({}) does not match requested chain ({})",
                domain_chain_id, chain.chain_id,
            )));
        }
    }

    // 4. Build TypedDataContext (no TransactionContext — typed data is not a transaction)
    let typed_data_ctx = ows_core::policy::TypedDataContext {
        verifying_contract: parsed
            .domain
            .get("verifyingContract")
            .and_then(|v| v.as_str())
            .map(String::from),
        domain_chain_id: parsed.domain.get("chainId").and_then(parse_domain_chain_id),
        primary_type: parsed.primary_type.clone(),
        domain_name: parsed
            .domain
            .get("name")
            .and_then(|v| v.as_str())
            .map(String::from),
        domain_version: parsed
            .domain
            .get("version")
            .and_then(|v| v.as_str())
            .map(String::from),
        raw_json: typed_data_json.to_string(),
    };

    // 5. Evaluate policies
    let (key, _) = enforce_policies_and_decrypt_key(
        token,
        key_file,
        wallet,
        chain,
        PolicyRequestType::SignTypedData,
        None,
        Some(typed_data_ctx),
        index,
        vault_path,
    )?;

    // 6. Sign
    let evm_signer = ows_signer::chains::EvmSigner;
    evm_signer.verify_sign_message_address(key.expose(), address)?;
    let output = evm_signer.sign_typed_data(key.expose(), typed_data_json)?;

    Ok(crate::types::SignResult {
        signature: hex::encode(&output.signature),
        recovery_id: output.recovery_id,
        transaction: None,
    })
}

/// Token → key file lookup, expiry check, wallet load + scope check.
/// Shared by every API-key-authorized flow.
pub fn load_authorized_wallet(
    token: &str,
    wallet_name_or_id: &str,
    vault_path: Option<&Path>,
) -> Result<(ApiKeyFile, EncryptedWallet), OwsLibError> {
    let token_hash = key_store::hash_token(token);
    let key_file = key_store::load_api_key_by_token_hash(&token_hash, vault_path)?;
    check_expiry(&key_file)?;

    let wallet = vault::load_wallet_by_name_or_id(wallet_name_or_id, vault_path)?;
    if !key_file.wallet_ids.contains(&wallet.id) {
        return Err(OwsLibError::InvalidInput(format!(
            "API key '{}' does not have access to wallet '{}'",
            key_file.name, wallet.id,
        )));
    }
    Ok((key_file, wallet))
}

/// Assemble the `PolicyContext` around a caller-built `TransactionContext`
/// (and optional `TypedDataContext`), run the policy engine, and decrypt
/// the signing key on allow. `transaction` is `None` for `sign_typed_data`
/// (the payload is surfaced via `typed_data.raw_json` instead); other
/// flows pass `Some(...)` with at least `raw_hex` populated. `request_type`
/// is what a policy branches on, so every call path has to name its
/// operation rather than leave it to be inferred.
#[allow(clippy::too_many_arguments)]
pub fn enforce_policies_and_decrypt_key(
    token: &str,
    key_file: ApiKeyFile,
    wallet: EncryptedWallet,
    chain: &ows_core::Chain,
    request_type: PolicyRequestType,
    transaction: Option<ows_core::policy::TransactionContext>,
    typed_data: Option<ows_core::policy::TypedDataContext>,
    index: Option<u32>,
    vault_path: Option<&Path>,
) -> Result<(SecretBytes, ApiKeyFile), OwsLibError> {
    enforce_policies(
        &key_file,
        &wallet.id,
        chain,
        request_type,
        transaction,
        typed_data,
        vault_path,
    )?;
    let key = decrypt_key_from_api_key(&key_file, &wallet, token, chain.chain_type, index)?;
    Ok((key, key_file))
}

/// Run every policy on the key over the request, as [`enforce_policies_and_decrypt_key`] does before
/// it releases the key.
fn enforce_policies(
    key_file: &ApiKeyFile,
    wallet_id: &str,
    chain: &ows_core::Chain,
    request_type: PolicyRequestType,
    transaction: Option<ows_core::policy::TransactionContext>,
    typed_data: Option<ows_core::policy::TypedDataContext>,
    vault_path: Option<&Path>,
) -> Result<(), OwsLibError> {
    let policies = load_policies_for_key(key_file, vault_path)?;
    let now = chrono::Utc::now();
    let date = now.format("%Y-%m-%d").to_string();

    let context = ows_core::PolicyContext {
        chain_id: chain.chain_id.to_string(),
        wallet_id: wallet_id.to_string(),
        api_key_id: key_file.id.clone(),
        request_type,
        transaction,
        spending: noop_spending_context(&date),
        timestamp: now.to_rfc3339(),
        typed_data,
    };

    let result = policy_engine::evaluate_policies(&policies, &context);
    if !result.allow {
        return Err(OwsLibError::Core(OwsError::PolicyDenied {
            policy_id: result.policy_id.unwrap_or_default(),
            reason: result.reason.unwrap_or_else(|| "denied".into()),
        }));
    }
    Ok(())
}

/// The gate of a Midnight `submitTransaction`, which relays a transaction that is already sealed and
/// releases no key: the policies on the key decide whether the agent may relay it, over the request
/// as the first pass sees it and again with the `chain_extra` of a request that moves nothing, as the
/// connector seam's second pass sees it. A policy written for the two passes of a signing request
/// therefore judges a relay the same way, and the wallet is never decrypted.
pub(crate) fn enforce_submission_policies(
    key_file: &ApiKeyFile,
    wallet_id: &str,
    chain: &ows_core::Chain,
    transaction: ows_core::policy::TransactionContext,
    chain_extra: serde_json::Value,
    vault_path: Option<&Path>,
) -> Result<(), OwsLibError> {
    enforce_policies(
        key_file,
        wallet_id,
        chain,
        PolicyRequestType::SignTransaction,
        Some(transaction.clone()),
        None,
        vault_path,
    )?;
    enforce_effect_policies(
        key_file,
        wallet_id,
        chain,
        transaction,
        chain_extra,
        vault_path,
    )
}

/// The connector seam's second policy pass, as a gate: re-evaluate every policy on the key with the
/// transaction's key-derived `chain_extra` context filled in — after the balancing plan is built,
/// before it is authorized. A denial returns an error, so no bearer spend witness is ever built for a
/// transaction the policy rejects. Planning can take minutes (a cold sync), so the key is reloaded
/// from the store first: a key revoked since the first pass ([`enforce_policies_and_decrypt_key`]) is
/// refused, and the key's own expiry and its policies are those it has now. The declarative rules
/// run again too, since one may have lapsed in the meantime. An executable policy therefore sees a
/// Midnight transaction twice, first without `chain_extra` and then with it.
pub(crate) fn enforce_effect_policies(
    key_file: &ApiKeyFile,
    wallet_id: &str,
    chain: &ows_core::Chain,
    mut transaction: ows_core::policy::TransactionContext,
    chain_extra: serde_json::Value,
    vault_path: Option<&Path>,
) -> Result<(), OwsLibError> {
    let key_file = &reload_api_key(key_file, vault_path)?;
    check_expiry(key_file)?;
    let policies = load_policies_for_key(key_file, vault_path)?;
    let now = chrono::Utc::now();
    let date = now.format("%Y-%m-%d").to_string();
    transaction.chain_extra = Some(chain_extra);
    let context = ows_core::PolicyContext {
        chain_id: chain.chain_id.to_string(),
        wallet_id: wallet_id.to_string(),
        api_key_id: key_file.id.clone(),
        request_type: PolicyRequestType::SignTransaction,
        transaction: Some(transaction),
        spending: noop_spending_context(&date),
        timestamp: now.to_rfc3339(),
        typed_data: None,
    };
    let result = policy_engine::evaluate_policies(&policies, &context);
    if !result.allow {
        return Err(OwsLibError::Core(OwsError::PolicyDenied {
            policy_id: result.policy_id.unwrap_or_default(),
            reason: result.reason.unwrap_or_else(|| "denied".into()),
        }));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse a serde_json Value as a u64 chain ID.
/// Handles both string ("8453") and number (8453) representations.
fn parse_domain_chain_id(v: &serde_json::Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| v.as_u64())
}

fn noop_spending_context(date: &str) -> ows_core::policy::SpendingContext {
    ows_core::policy::SpendingContext {
        daily_total: "0".to_string(),
        date: date.to_string(),
    }
}

/// The key `key_file` was read from, as the store holds it now. Revoking a key deletes its file, so a
/// key revoked since `key_file` was read fails with `ApiKeyNotFound`, and so does one whose file now
/// holds another token.
fn reload_api_key(
    key_file: &ApiKeyFile,
    vault_path: Option<&Path>,
) -> Result<ApiKeyFile, OwsLibError> {
    let current = key_store::load_api_key(&key_file.id, vault_path)?;
    if current.token_hash != key_file.token_hash {
        return Err(OwsLibError::Core(OwsError::ApiKeyNotFound));
    }
    Ok(current)
}

fn check_expiry(key_file: &ApiKeyFile) -> Result<(), OwsLibError> {
    if let Some(ref expires) = key_file.expires_at {
        let now = chrono::Utc::now();
        let exp = chrono::DateTime::parse_from_rfc3339(expires).map_err(|e| {
            OwsLibError::Core(OwsError::InvalidInput {
                message: format!("invalid expires_at timestamp '{}': {}", expires, e),
            })
        })?;
        if now > exp {
            return Err(OwsLibError::Core(OwsError::ApiKeyExpired {
                id: key_file.id.clone(),
            }));
        }
    }
    Ok(())
}

fn load_policies_for_key(
    key_file: &ApiKeyFile,
    vault_path: Option<&Path>,
) -> Result<Vec<ows_core::Policy>, OwsLibError> {
    let mut policies = Vec::with_capacity(key_file.policy_ids.len());
    for pid in &key_file.policy_ids {
        policies.push(policy_store::load_policy(pid, vault_path)?);
    }
    Ok(policies)
}

/// The derivation index a token unseals a key at. On Midnight an index names a whole account of the
/// phrase, and neither the policy context nor the audit record says which account signed, so a token
/// signs only from the account the wallet stored: an index naming another one is refused. Other chains
/// keep the index they are given.
fn token_signing_index(
    wallet: &EncryptedWallet,
    chain_type: ows_core::ChainType,
    index: Option<u32>,
) -> Result<Option<u32>, OwsLibError> {
    let resolved = crate::ops::signing_index(wallet, chain_type, index)?;
    if chain_type != ows_core::ChainType::Midnight {
        return Ok(resolved);
    }
    let stored = crate::ops::signing_index(wallet, chain_type, None)?.unwrap_or(0);
    match index {
        Some(requested) if requested != stored => Err(OwsLibError::InvalidInput(format!(
            "an API token signs Midnight only from the wallet's stored account {stored}; index \
             {requested} is another account of the same phrase"
        ))),
        _ => Ok(resolved),
    }
}

fn decrypt_key_from_api_key(
    key_file: &ApiKeyFile,
    wallet: &EncryptedWallet,
    token: &str,
    chain_type: ows_core::ChainType,
    index: Option<u32>,
) -> Result<SecretBytes, OwsLibError> {
    let envelope_value = key_file.wallet_secrets.get(&wallet.id).ok_or_else(|| {
        OwsLibError::InvalidInput(format!(
            "API key has no encrypted secret for wallet {}",
            wallet.id
        ))
    })?;

    let index = token_signing_index(wallet, chain_type, index)?;
    let envelope: CryptoEnvelope = serde_json::from_value(envelope_value.clone())?;
    let secret = decrypt(&envelope, token)?;
    crate::ops::secret_to_signing_key(&secret, &wallet.key_type, chain_type, index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ows_core::{EncryptedWallet, KeyType, PolicyAction, PolicyRule, WalletAccount};
    use ows_signer::encrypt;

    /// Create a test wallet in the vault, return its ID.
    fn setup_test_wallet(vault: &Path, passphrase: &str) -> String {
        let mnemonic_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let envelope = encrypt(mnemonic_phrase.as_bytes(), passphrase).unwrap();
        let crypto = serde_json::to_value(&envelope).unwrap();

        let wallet = EncryptedWallet::new(
            "test-wallet-id".to_string(),
            "test-wallet".to_string(),
            vec![WalletAccount {
                account_id: "eip155:8453:0xabc".to_string(),
                address: "0xabc".to_string(),
                chain_id: "eip155:8453".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
            }],
            crypto,
            KeyType::Mnemonic,
        );

        vault::save_encrypted_wallet(&wallet, Some(vault)).unwrap();
        wallet.id
    }

    fn setup_test_policy(vault: &Path) -> String {
        let policy = ows_core::Policy {
            id: "test-policy".to_string(),
            name: "Test Policy".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![PolicyRule::AllowedChains {
                chain_ids: vec!["eip155:8453".to_string()],
            }],
            executable: None,
            config: None,
            action: PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(vault)).unwrap();
        policy.id
    }

    #[test]
    fn create_api_key_and_verify_token() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);

        let (token, key_file) = create_api_key(
            "test-agent",
            std::slice::from_ref(&wallet_id),
            std::slice::from_ref(&policy_id),
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        // Token has correct format
        assert!(token.starts_with("ows_key_"));

        // Key file has correct data
        assert_eq!(key_file.name, "test-agent");
        assert_eq!(key_file.wallet_ids, vec![wallet_id.clone()]);
        assert_eq!(key_file.policy_ids, vec![policy_id]);
        assert_eq!(key_file.token_hash, key_store::hash_token(&token));
        assert!(key_file.expires_at.is_none());

        // Wallet secret is present and decryptable
        assert!(key_file.wallet_secrets.contains_key(&wallet_id));
        let envelope: CryptoEnvelope =
            serde_json::from_value(key_file.wallet_secrets[&wallet_id].clone()).unwrap();
        let decrypted = decrypt(&envelope, &token).unwrap();
        assert_eq!(
            std::str::from_utf8(decrypted.expose()).unwrap(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );

        // Key is persisted and loadable
        let loaded = key_store::load_api_key(&key_file.id, Some(&vault)).unwrap();
        assert_eq!(loaded.name, "test-agent");
    }

    /// Regression: API key scope must store resolved wallet UUIDs even when the caller passes a
    /// wallet *name* (Node bindings and other callers pass strings that may be names).
    #[test]
    fn create_api_key_accepts_wallet_name_and_stores_canonical_ids() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);

        let (token, key_file) = create_api_key(
            "name-input-agent",
            &["test-wallet".to_string()],
            std::slice::from_ref(&policy_id),
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        assert_eq!(key_file.wallet_ids, vec![wallet_id.clone()]);

        let chain = ows_core::parse_chain("base").unwrap();
        let tx_bytes = vec![0u8; 32];
        let result =
            sign_with_api_key(&token, "test-wallet", &chain, &tx_bytes, None, Some(&vault));
        assert!(
            result.is_ok(),
            "sign_with_api_key failed: {:?}",
            result.err()
        );
    }

    #[test]
    fn create_api_key_wrong_passphrase_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();

        let wallet_id = setup_test_wallet(&vault, "correct");
        let policy_id = setup_test_policy(&vault);

        let result = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            "wrong-passphrase",
            None,
            Some(&vault),
        );
        assert!(result.is_err());
    }

    #[test]
    fn create_api_key_nonexistent_wallet_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let policy_id = setup_test_policy(&vault);

        let result = create_api_key(
            "agent",
            &["nonexistent".to_string()],
            &[policy_id],
            "pass",
            None,
            Some(&vault),
        );
        assert!(result.is_err());
    }

    #[test]
    fn create_api_key_nonexistent_policy_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();

        let wallet_id = setup_test_wallet(&vault, "pass");

        let result = create_api_key(
            "agent",
            &[wallet_id],
            &["nonexistent-policy".to_string()],
            "pass",
            None,
            Some(&vault),
        );
        assert!(result.is_err());
    }

    #[test]
    fn create_api_key_with_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();

        let wallet_id = setup_test_wallet(&vault, "pass");
        let policy_id = setup_test_policy(&vault);

        let (_, key_file) = create_api_key(
            "expiring-agent",
            &[wallet_id],
            &[policy_id],
            "pass",
            Some("2026-12-31T00:00:00Z"),
            Some(&vault),
        )
        .unwrap();

        assert_eq!(key_file.expires_at.as_deref(), Some("2026-12-31T00:00:00Z"));
    }

    #[test]
    fn sign_with_api_key_full_flow() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);

        let (token, _) = create_api_key(
            "signer-agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        // Sign a dummy transaction on the allowed chain
        let chain = ows_core::parse_chain("base").unwrap();
        let tx_bytes = vec![0u8; 32]; // dummy tx

        let result =
            sign_with_api_key(&token, "test-wallet", &chain, &tx_bytes, None, Some(&vault));

        // The signing should succeed (policy allows eip155:8453)
        assert!(
            result.is_ok(),
            "sign_with_api_key failed: {:?}",
            result.err()
        );
        let sign_result = result.unwrap();
        assert!(!sign_result.signature.is_empty());
    }

    /// A token signing without an index, as the CLI does by default, signs with the Midnight
    /// account the wallet stored rather than account 0.
    #[test]
    fn api_key_midnight_message_defaults_to_the_wallets_stored_account() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let info = crate::ops::import_wallet_mnemonic(
            "mn-agent",
            phrase,
            Some(passphrase),
            Some(2),
            Some(&vault),
        )
        .unwrap();
        let stored = &info
            .accounts
            .iter()
            .find(|a| a.chain_id == "midnight:mainnet")
            .unwrap()
            .address;
        let preview = ows_signer::chains::MidnightSigner::preview()
            .reencode_unshielded_address(stored)
            .unwrap();
        let policy = ows_core::Policy {
            id: "midnight-preview".to_string(),
            name: "Midnight preview".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![PolicyRule::AllowedChains {
                chain_ids: vec!["midnight:preview".to_string()],
            }],
            executable: None,
            config: None,
            action: PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(&vault)).unwrap();
        let (token, _) = create_api_key(
            "midnight-agent",
            &[info.id],
            &[policy.id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("midnight:preview").unwrap();
        sign_message_with_api_key(
            &token,
            "mn-agent",
            &chain,
            b"hello",
            None,
            Some(&preview),
            Some(&vault),
        )
        .expect("the token signs with the stored account's key");
    }

    /// An index names another Midnight account of the phrase, which neither the policy nor the audit
    /// record would show, so a token refuses any index but the wallet's stored account.
    #[test]
    fn api_key_midnight_refuses_an_index_naming_another_account() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let info = crate::ops::import_wallet_mnemonic(
            "mn-agent",
            phrase,
            Some(passphrase),
            Some(2),
            Some(&vault),
        )
        .unwrap();
        let stored = &info
            .accounts
            .iter()
            .find(|a| a.chain_id == "midnight:mainnet")
            .unwrap()
            .address;
        let preview = ows_signer::chains::MidnightSigner::preview()
            .reencode_unshielded_address(stored)
            .unwrap();
        let (token, _) = create_api_key(
            "midnight-agent",
            &[info.id],
            &[],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("midnight:preview").unwrap();
        let sign = |index| {
            sign_message_with_api_key(
                &token,
                "mn-agent",
                &chain,
                b"hello",
                index,
                Some(&preview),
                Some(&vault),
            )
        };

        let refused = sign(Some(0)).unwrap_err().to_string();
        assert!(
            refused.contains("stored account 2") && refused.contains("index 0"),
            "{refused}"
        );
        sign(Some(2)).expect("the stored account's own index is allowed");
    }

    #[test]
    fn imported_private_key_wallet_signs_with_api_key() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();

        let wallet = crate::import_wallet_private_key(
            "imported-wallet",
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            Some("evm"),
            Some(""),
            Some(&vault),
            None,
            None,
            None,
        )
        .unwrap();
        let policy_id = setup_test_policy(&vault);

        let (token, _) = create_api_key(
            "imported-wallet-agent",
            std::slice::from_ref(&wallet.id),
            std::slice::from_ref(&policy_id),
            "",
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("base").unwrap();
        let tx_bytes = vec![0u8; 32];

        let tx_result = sign_with_api_key(
            &token,
            "imported-wallet",
            &chain,
            &tx_bytes,
            None,
            Some(&vault),
        );
        assert!(
            tx_result.is_ok(),
            "sign_with_api_key failed: {:?}",
            tx_result.err()
        );
        assert!(!tx_result.unwrap().signature.is_empty());

        let msg_result = sign_message_with_api_key(
            &token,
            "imported-wallet",
            &chain,
            b"hello",
            None,
            None,
            Some(&vault),
        );
        assert!(
            msg_result.is_ok(),
            "sign_message_with_api_key failed: {:?}",
            msg_result.err()
        );
        assert!(!msg_result.unwrap().signature.is_empty());
    }

    #[test]
    fn sign_with_api_key_wrong_chain_denied() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault); // allows only eip155:8453

        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        // Try to sign on a chain NOT in the policy allowlist
        let chain = ows_core::parse_chain("ethereum").unwrap(); // eip155:1
        let tx_bytes = vec![0u8; 32];

        let result =
            sign_with_api_key(&token, "test-wallet", &chain, &tx_bytes, None, Some(&vault));

        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) => {
                assert!(reason.contains("not in allowlist"));
            }
            other => panic!("expected PolicyDenied, got: {other}"),
        }
    }

    #[test]
    fn sign_with_api_key_expired_key_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);

        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            Some("2020-01-01T00:00:00Z"), // already expired
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("base").unwrap();
        let tx_bytes = vec![0u8; 32];

        let result =
            sign_with_api_key(&token, "test-wallet", &chain, &tx_bytes, None, Some(&vault));

        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::Core(OwsError::ApiKeyExpired { .. }) => {}
            other => panic!("expected ApiKeyExpired, got: {other}"),
        }
    }

    #[test]
    fn sign_with_wrong_token_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);

        let (_token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("base").unwrap();
        let tx_bytes = vec![0u8; 32];

        let result = sign_with_api_key(
            "ows_key_wrong_token",
            "test-wallet",
            &chain,
            &tx_bytes,
            None,
            Some(&vault),
        );

        assert!(result.is_err());
    }

    #[test]
    fn sign_wallet_not_in_scope_fails() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";

        // Create two wallets
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);

        // Create a second wallet
        let mnemonic2 = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
        let envelope2 = encrypt(mnemonic2.as_bytes(), passphrase).unwrap();
        let crypto2 = serde_json::to_value(&envelope2).unwrap();
        let wallet2 = EncryptedWallet::new(
            "wallet-2-id".to_string(),
            "other-wallet".to_string(),
            vec![],
            crypto2,
            KeyType::Mnemonic,
        );
        vault::save_encrypted_wallet(&wallet2, Some(&vault)).unwrap();

        // API key only has access to first wallet
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("base").unwrap();
        let tx_bytes = vec![0u8; 32];

        // Try to sign with the second wallet → should fail
        let result = sign_with_api_key(
            &token,
            "other-wallet",
            &chain,
            &tx_bytes,
            None,
            Some(&vault),
        );

        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::InvalidInput(msg) => {
                assert!(msg.contains("does not have access"));
            }
            other => panic!("expected InvalidInput, got: {other}"),
        }
    }

    fn test_typed_data_json() -> String {
        serde_json::json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "PermitSingle": [
                    {"name": "spender", "type": "address"},
                    {"name": "value", "type": "uint256"}
                ]
            },
            "primaryType": "PermitSingle",
            "domain": {
                "name": "Permit2",
                "chainId": "8453",
                "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3"
            },
            "message": {
                "spender": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD0C",
                "value": "1000000"
            }
        })
        .to_string()
    }

    fn setup_typed_data_policy(vault: &Path) -> String {
        let policy = ows_core::Policy {
            id: "td-policy".to_string(),
            name: "Typed Data Policy".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![
                PolicyRule::AllowedChains {
                    chain_ids: vec!["eip155:8453".to_string()],
                },
                PolicyRule::AllowedTypedDataContracts {
                    contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".to_string()],
                },
            ],
            executable: None,
            config: None,
            action: PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(vault)).unwrap();
        policy.id
    }

    #[test]
    fn sign_typed_data_with_api_key_happy_path() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_typed_data_policy(&vault);
        let (token, _) = create_api_key(
            "td-agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("base").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &test_typed_data_json(),
            None,
            None,
            Some(&vault),
        );
        assert!(
            result.is_ok(),
            "sign_typed_data_with_api_key failed: {:?}",
            result.err()
        );
        let sign_result = result.unwrap();
        assert!(!sign_result.signature.is_empty());
        let v = sign_result.recovery_id.unwrap();
        assert!(v == 27 || v == 28, "unexpected v value: {v}");
    }

    #[test]
    fn sign_typed_data_with_api_key_non_evm_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("solana").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &test_typed_data_json(),
            None,
            None,
            Some(&vault),
        );
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("EVM"));
    }

    #[test]
    fn sign_typed_data_with_api_key_wrong_contract_denied() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_typed_data_policy(&vault);
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let wrong_contract_td = serde_json::json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Order": [{"name": "maker", "type": "address"}]
            },
            "primaryType": "Order",
            "domain": {
                "name": "Seaport",
                "verifyingContract": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC"
            },
            "message": {"maker": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD0C"}
        })
        .to_string();
        let chain = ows_core::parse_chain("base").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &wrong_contract_td,
            None,
            None,
            Some(&vault),
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) => {
                assert!(reason.contains("not in allowed list"));
            }
            other => panic!("expected PolicyDenied, got: {other}"),
        }
    }

    #[test]
    fn sign_typed_data_with_api_key_malformed_json_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("base").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            "not valid json",
            None,
            None,
            Some(&vault),
        );
        assert!(result.is_err());
    }

    #[test]
    fn sign_typed_data_with_api_key_expired_key_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            Some("2020-01-01T00:00:00Z"),
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("base").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &test_typed_data_json(),
            None,
            None,
            Some(&vault),
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::Core(OwsError::ApiKeyExpired { .. }) => {}
            other => panic!("expected ApiKeyExpired, got: {other}"),
        }
    }

    #[test]
    fn sign_typed_data_with_api_key_wallet_not_in_scope() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy_id = setup_test_policy(&vault);
        let mnemonic2 = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
        let envelope2 = encrypt(mnemonic2.as_bytes(), passphrase).unwrap();
        let crypto2 = serde_json::to_value(&envelope2).unwrap();
        let wallet2 = EncryptedWallet::new(
            "wallet-2-id".to_string(),
            "other-wallet".to_string(),
            vec![],
            crypto2,
            KeyType::Mnemonic,
        );
        vault::save_encrypted_wallet(&wallet2, Some(&vault)).unwrap();
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("base").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "other-wallet",
            &chain,
            &test_typed_data_json(),
            None,
            None,
            Some(&vault),
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            OwsLibError::InvalidInput(msg) => {
                assert!(msg.contains("does not have access"));
            }
            other => panic!("expected InvalidInput, got: {other}"),
        }
    }

    #[test]
    fn sign_typed_data_with_api_key_chain_mismatch_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        // Policy allows Base (eip155:8453) — use a policy WITHOUT AllowedTypedDataContracts
        // so the only gate is AllowedChains
        let policy_id = setup_test_policy(&vault); // allows eip155:8453
        let (token, _) = create_api_key(
            "agent",
            &[wallet_id],
            &[policy_id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        // Typed data has domain.chainId = 1 (mainnet), but we request chain = base (8453)
        let mismatched_td = serde_json::json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Permit": [{"name": "spender", "type": "address"}]
            },
            "primaryType": "Permit",
            "domain": {
                "name": "Token",
                "chainId": "1",
                "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3"
            },
            "message": {"spender": "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD0C"}
        })
        .to_string();

        let chain = ows_core::parse_chain("base").unwrap(); // eip155:8453
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &mismatched_td,
            None,
            None,
            Some(&vault),
        );

        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("domain chainId"),
            "expected chain mismatch error, got: {err_msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sign_typed_data_with_api_key_executable_policy_receives_raw_json_no_transaction() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let typed_data_json = test_typed_data_json();

        let script = vault.join("check-typed-data.py");
        std::fs::write(
            &script,
            format!(
                r#"#!/usr/bin/env python3
import json
import sys

payload = json.load(sys.stdin)
typed_data = payload.get("typed_data") or {{}}

if (typed_data.get("raw_json") == {typed_data_json:?}
        and "transaction" not in payload
        and payload.get("request_type") == "sign_typed_data"):
    print('{{"allow": true}}')
else:
    print(json.dumps({{"allow": False, "reason": f"request_type={{payload.get('request_type')!r}} transaction={{payload.get('transaction')!r}} raw_json={{typed_data.get('raw_json')}}"}}))
"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let policy = ows_core::Policy {
            id: "typed-data-exe".to_string(),
            name: "typed data executable".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![],
            executable: Some(script.display().to_string()),
            config: None,
            action: ows_core::PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(&vault)).unwrap();

        let (token, _) = create_api_key(
            "td-exe-agent",
            &[wallet_id],
            &["typed-data-exe".to_string()],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("base").unwrap();
        let result = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &typed_data_json,
            None,
            None,
            Some(&vault),
        );

        assert!(
            result.is_ok(),
            "typed-data executable policy rejected context: {:?}",
            result.err()
        );
    }

    /// A policy that reads the transaction context defensively (`or {}`) cannot tell an
    /// absent `transaction` from an empty one, so it cannot recognize a typed-data
    /// request that way. `request_type` is what lets it deny one, and it must not deny
    /// the other operations along with it.
    #[cfg(unix)]
    #[test]
    fn executable_policy_denies_typed_data_by_request_type_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);

        let script = vault.join("no-typed-data.py");
        std::fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json
import sys

payload = json.load(sys.stdin)
tx = payload.get("transaction") or {}
if payload["request_type"] == "sign_typed_data":
    print(json.dumps({"allow": False, "reason": "typed data signing is not permitted"}))
else:
    print(json.dumps({"allow": True, "reason": tx.get("raw_hex")}))
"#,
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let policy = ows_core::Policy {
            id: "no-typed-data".to_string(),
            name: "no typed data".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![],
            executable: Some(script.display().to_string()),
            config: None,
            action: ows_core::PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(&vault)).unwrap();

        let (token, _) = create_api_key(
            "no-td-agent",
            &[wallet_id],
            &["no-typed-data".to_string()],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("base").unwrap();

        let denied = sign_typed_data_with_api_key(
            &token,
            "test-wallet",
            &chain,
            &test_typed_data_json(),
            None,
            None,
            Some(&vault),
        );
        assert!(
            matches!(
                denied,
                Err(OwsLibError::Core(OwsError::PolicyDenied { .. }))
            ),
            "typed data should be denied, got {denied:?}"
        );

        let allowed = sign_message_with_api_key(
            &token,
            "test-wallet",
            &chain,
            b"hello",
            None,
            None,
            Some(&vault),
        );
        assert!(
            allowed.is_ok(),
            "message signing should still be allowed: {:?}",
            allowed.err()
        );
    }

    // ================================================================
    // NEAR: decoded transaction context + near_transaction_limits
    // ================================================================

    /// near-api-js 7.3.1: `alice.near` -> `ft.example.near` with storage_deposit
    /// (1250000000000000000000 yocto), ft_transfer of 42 to `bob.near` (1 yocto)
    /// and transfer(10), signed by the RFC 8032 vector 1 key.
    const NEAR_TX: &str = "0a000000616c6963652e6e65617200d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a07000000000000000f00000066742e6578616d706c652e6e656172a0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeaf03000000020f00000073746f726167655f6465706f7369741b0000007b226163636f756e745f6964223a22616c6963652e6e656172227d00e057eb481b00000000485637193cc34300000000000000020b00000066745f7472616e73666572280000007b2272656365697665725f6964223a22626f622e6e656172222c22616d6f756e74223a223432227d00e057eb481b000001000000000000000000000000000000030a000000000000000000000000000000";
    const NEAR_TX_SIGNATURE: &str = "c0b4334753921bab761842bea9f215a02926612c5e8b67f81488f3f9e2f9f2b74d91502cbf98cba7095aa682e8a8059f1e5a3170c11798ce71caf50329dc570b";
    /// near-api-js 7.3.1 delegate action: `ft_transfer` of 1000000 to
    /// `merchant.example.near` on `ft.example.near`, and its NEP-366 signature.
    const NEAR_DELEGATE: &str = "40000000643735613938303138326231306162376435346266656433633936343037336130656531373266336461613632333235616630323161363866373037353131610f00000066742e6578616d706c652e6e65617201000000020b00000066745f7472616e736665723a0000007b2272656365697665725f6964223a226d65726368616e742e6578616d706c652e6e656172222c22616d6f756e74223a2231303030303030227d00e057eb481b0000010000000000000000000000000000002a0000000000000000e1f5050000000000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const NEAR_DELEGATE_SIGNATURE: &str = "b01b4df30474223b0892e3bc1fe7b8fb9362b8783e89017be2e9a4bbc88d9c9054e6f33067c97fc2de71602b54844990cc72c382a23b1a5e0a1390b9b72c4200";

    /// A wallet whose NEAR key is the RFC 8032 vector 1 seed, plus an API key
    /// bound to `rules`. Returns (wallet id, token).
    fn near_agent(vault: &Path, rules: Vec<ows_core::PolicyRule>) -> (String, String) {
        let wallet = crate::ops::import_wallet_private_key(
            "near-agent",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            Some("near"),
            None,
            Some(vault),
            None,
            None,
            None,
        )
        .unwrap();
        let policy = ows_core::Policy {
            id: "near-policy".to_string(),
            name: "near policy".to_string(),
            version: 1,
            created_at: "2026-03-22T00:00:00Z".to_string(),
            rules,
            executable: None,
            config: None,
            action: ows_core::PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(vault)).unwrap();
        let (token, _) = create_api_key(
            "near-agent-key",
            std::slice::from_ref(&wallet.id),
            &["near-policy".to_string()],
            "",
            None,
            Some(vault),
        )
        .unwrap();
        (wallet.id, token)
    }

    fn near_limits(max_deposit: &str, max_ft: &str) -> ows_core::PolicyRule {
        ows_core::PolicyRule::NearTransactionLimits(ows_core::NearTransactionLimits {
            receivers: Some(vec!["ft.example.near".into()]),
            methods: Some(vec!["storage_deposit".into(), "ft_transfer".into()]),
            max_deposit: Some(max_deposit.into()),
            actions: None,
            max_ft_amount: Some(std::collections::BTreeMap::from([(
                "ft.example.near".to_string(),
                max_ft.to_string(),
            )])),
            ft_receivers: None,
        })
    }

    fn policy_denied_reason(err: OwsLibError) -> String {
        match err {
            OwsLibError::Core(OwsError::PolicyDenied { reason, .. }) => reason,
            other => panic!("expected PolicyDenied, got: {other}"),
        }
    }

    #[test]
    fn near_transaction_limits_gate_agent_transaction_signing() {
        let sign = |rule| {
            let dir = tempfile::tempdir().unwrap();
            let (wallet_id, token) = near_agent(dir.path(), vec![rule]);
            crate::ops::sign_transaction(
                &wallet_id,
                "near",
                NEAR_TX,
                Some(&token),
                None,
                Some(dir.path()),
            )
        };
        let signed = sign(near_limits("1250000000000000000011", "42")).unwrap();
        assert_eq!(signed.signature, NEAR_TX_SIGNATURE);

        // One yoctoNEAR, or one token unit, less of headroom and it is refused.
        let reason =
            policy_denied_reason(sign(near_limits("1250000000000000000010", "42")).unwrap_err());
        assert!(reason.contains("exceeds max_deposit"), "{reason}");
        let reason =
            policy_denied_reason(sign(near_limits("1250000000000000000011", "41")).unwrap_err());
        assert!(reason.contains("exceeds max_ft_amount"), "{reason}");
    }

    #[test]
    fn near_transaction_limits_gate_agent_sign_and_send() {
        // sign_and_send runs the same policy pass as sign_transaction: one
        // yoctoNEAR less of headroom is denied before any RPC call.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let (wallet_id, token) =
            near_agent(vault, vec![near_limits("1250000000000000000010", "42")]);
        let err = crate::ops::sign_and_send(
            &wallet_id,
            "near",
            NEAR_TX,
            Some(&token),
            None,
            Some("http://127.0.0.1:9"),
            Some(vault),
        )
        .unwrap_err();
        let reason = policy_denied_reason(err);
        assert!(reason.contains("exceeds max_deposit"), "{reason}");
    }

    #[test]
    fn near_transaction_limits_gate_agent_delegate_actions() {
        let sign = |max_ft: &str| {
            let dir = tempfile::tempdir().unwrap();
            let (wallet_id, token) = near_agent(dir.path(), vec![near_limits("1", max_ft)]);
            crate::ops::sign_delegate_action(
                &wallet_id,
                "near",
                NEAR_DELEGATE,
                Some(&token),
                None,
                Some(dir.path()),
            )
        };
        assert_eq!(sign("1000000").unwrap().signature, NEAR_DELEGATE_SIGNATURE);
        let reason = policy_denied_reason(sign("999999").unwrap_err());
        assert!(reason.contains("exceeds max_ft_amount"), "{reason}");
    }

    #[test]
    fn agent_near_signing_requires_a_decodable_transaction() {
        // Even without a NEAR rule, an API token only signs bytes that decode as
        // a NEAR transaction, so every policy sees what it is authorizing.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let (wallet_id, token) = near_agent(
            vault,
            vec![ows_core::PolicyRule::AllowedChains {
                chain_ids: vec!["near:mainnet".into()],
            }],
        );
        let err = crate::ops::sign_transaction(
            &wallet_id,
            "near",
            &"42".repeat(80),
            Some(&token),
            None,
            Some(vault),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                OwsLibError::Signer(ows_signer::SignerError::InvalidTransaction(_))
            ),
            "{err}"
        );

        // The owner passphrase path does not decode and keeps signing raw bytes.
        let owner = crate::ops::sign_transaction(
            &wallet_id,
            "near",
            &"42".repeat(80),
            Some(""),
            None,
            Some(vault),
        );
        assert!(owner.is_ok(), "{:?}", owner.err());
    }

    #[test]
    fn near_transaction_limits_block_raw_32_byte_agent_messages() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let (wallet_id, token) = near_agent(vault, vec![near_limits("0", "0")]);

        // sha256(NEAR_TX) signed raw would be a valid signature for NEAR_TX.
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            hex::decode(NEAR_TX).unwrap(),
        ));
        let err = crate::ops::sign_message(
            &wallet_id,
            "near",
            &digest,
            Some(&token),
            Some("hex"),
            None,
            None,
            Some(vault),
        )
        .unwrap_err();
        assert!(policy_denied_reason(err).contains("32 raw bytes"));

        // Messages of any other length still sign, and so does NEP-413, whose
        // tagged pre-image is never 32 bytes.
        let ok = crate::ops::sign_message(
            &wallet_id,
            "near",
            "hello near",
            Some(&token),
            None,
            None,
            None,
            Some(vault),
        );
        assert!(ok.is_ok(), "{:?}", ok.err());
        let nep413 = crate::ops::sign_nep413_message(
            &wallet_id,
            "near",
            "",
            &"00".repeat(32),
            "ab",
            None,
            Some(&token),
            None,
            Some(vault),
        );
        assert!(nep413.is_ok(), "{:?}", nep413.err());
    }

    #[test]
    fn near_transaction_limits_close_the_shared_key_route_through_solana() {
        // A wallet imported from a raw Ed25519 key signs Solana with the NEAR key,
        // and Solana message signing is raw Ed25519: signing sha256(NEAR_TX) there
        // yields the NEAR transaction signature itself.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let (wallet_id, token) = near_agent(vault, vec![near_limits("0", "0")]);
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            hex::decode(NEAR_TX).unwrap(),
        ));

        let owner = crate::ops::sign_message(
            &wallet_id,
            "solana",
            &digest,
            Some(""),
            Some("hex"),
            None,
            None,
            Some(vault),
        )
        .unwrap();
        assert_eq!(owner.signature, NEAR_TX_SIGNATURE, "the route is real");

        let err = crate::ops::sign_message(
            &wallet_id,
            "solana",
            &digest,
            Some(&token),
            Some("hex"),
            None,
            None,
            Some(vault),
        )
        .unwrap_err();
        assert!(policy_denied_reason(err).contains("32 raw bytes"));
    }

    #[test]
    fn near_transaction_limits_deny_raw_hash_signing_on_sui() {
        // Sui's signer signs a raw hash with the Ed25519 key a raw-imported wallet
        // shares with NEAR, so sign_hash there would yield the NEAR signature.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let (wallet_id, token) = near_agent(vault, vec![near_limits("0", "0")]);
        let digest = <sha2::Sha256 as sha2::Digest>::digest(hex::decode(NEAR_TX).unwrap());
        let err = sign_hash_with_api_key(
            &token,
            &wallet_id,
            &ows_core::parse_chain("sui").unwrap(),
            &digest,
            &digest,
            None,
            Some(vault),
        )
        .unwrap_err();
        assert!(policy_denied_reason(err).contains("raw hash signing"));
    }

    /// Save an executable policy capping a Midnight transaction's summed absolute movement across its
    /// per-segment `chain_extra` effects at `cap`, the kind of cap a real deployment writes as a custom
    /// program. It is written as `docs/midnight.md` recommends: it tells the first pass by the request
    /// being a Midnight `sign_transaction`, never by `chain_extra` being absent, and denies anything
    /// else.
    fn save_midnight_cap_policy(dir: &Path, vault: &Path, cap: u64) -> ows_core::Policy {
        let script = dir.join("cap.py");
        std::fs::write(
            &script,
            r#"#!/usr/bin/env python3
import sys, json
ctx = json.load(sys.stdin)
midnight = ctx["chain_id"].startswith("midnight:")
signing = ctx["request_type"] == "sign_transaction"
extra = (ctx.get("transaction") or {}).get("chain_extra")
def verdict(allow, reason):
    print(json.dumps({"allow": allow, "reason": reason}))
    sys.exit()
if midnight and ctx["request_type"] == "read_balance":
    verdict(True, "balance read")
if not (midnight and signing):
    verdict(False, ctx["request_type"] + " on " + ctx["chain_id"] + " is not what this key is for")
if extra is None:
    verdict(True, "first pass")
segs = extra.get("segment_effects", [])
total = sum(abs(int(d)) for s in segs for e in s.get("effects", []) for _, d in e.get("diff", []))
verdict(total <= CAP, "summed movement %d (cap CAP)" % total)
"#
            .replace("CAP", &cap.to_string()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let policy = ows_core::Policy {
            id: "effect-cap".to_string(),
            name: "Effect Cap".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![],
            executable: Some(script.to_str().unwrap().to_string()),
            config: None,
            action: PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(vault)).unwrap();
        policy
    }

    /// The connector seam's second, effect-aware pass denies a signing request whose wallet-relative
    /// movement exceeds an executable policy's cap, and allows one within it — driving
    /// `enforce_effect_policies` (the gate `prepare_signable_tx` runs between planning and authorizing)
    /// over constructed effects, the way the executable programs consume `transaction.effects`.
    #[test]
    fn effect_policy_pass_gates_via_executable_policy() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let policy = save_midnight_cap_policy(dir.path(), &vault, 1000);

        let (_token, key_file) = create_api_key(
            "agent",
            std::slice::from_ref(&wallet_id),
            std::slice::from_ref(&policy.id),
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("midnight:mainnet").unwrap();
        let tx = || ows_core::policy::TransactionContext {
            effects: vec![],
            raw_hex: "00".into(),
            data: None,
            chain_extra: None,
        };
        // The per-segment `chain_extra` a Midnight plan hands to the seam: one guaranteed-segment native
        // movement of `amount`.
        let chain_extra = |amount: i64| {
            serde_json::json!({
                "segment_effects": [{
                    "segment": 0,
                    "effects": [{
                        "address": "mn_addr_wallet",
                        "diff": [["0".repeat(64), amount.to_string()]],
                    }],
                }],
            })
        };

        // Over the cap → denied at the seam (in the real path the key drops unused, nothing is proved).
        let denied = enforce_effect_policies(
            &key_file,
            &wallet_id,
            &chain,
            tx(),
            chain_extra(-5_000),
            Some(&vault),
        );
        assert!(matches!(
            denied,
            Err(OwsLibError::Core(OwsError::PolicyDenied { .. }))
        ));

        // Within the cap → allowed.
        let allowed = enforce_effect_policies(
            &key_file,
            &wallet_id,
            &chain,
            tx(),
            chain_extra(-500),
            Some(&vault),
        );
        assert!(
            allowed.is_ok(),
            "within-cap movement should pass: {allowed:?}"
        );
    }

    /// The seam is wired into the token entry points, not only callable: a makeIntent that spends no
    /// coin plans without a network, so `sign_with_api_key` and `sign_and_send` must refuse one over
    /// the token's cap at the second pass, and `sign_with_api_key` must sign one within it. A gate
    /// replaced by a no-op signs the first; one that always denies refuses the second.
    #[test]
    fn token_entry_points_gate_a_midnight_request_at_the_seam() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let info = crate::ops::import_wallet_mnemonic(
            "mn-agent",
            phrase,
            Some(passphrase),
            None,
            Some(&vault),
        )
        .unwrap();
        let stored = &info
            .accounts
            .iter()
            .find(|a| a.chain_id == "midnight:mainnet")
            .unwrap()
            .address;
        let own = ows_signer::chains::MidnightSigner::preview()
            .reencode_unshielded_address(stored)
            .unwrap();
        let policy = save_midnight_cap_policy(dir.path(), &vault, 1_000_000);
        let (token, _) = create_api_key(
            "midnight-agent",
            &[info.id],
            &[policy.id],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        let chain = ows_core::parse_chain("midnight:preview").unwrap();
        let asking = |value: u64| {
            format!(
                r#"{{"method":"makeIntent","desiredInputs":[],"desiredOutputs":[{{"kind":"unshielded","type":"night","value":"{value}","recipient":"{own}"}}],"options":{{"intentId":1}}}}"#
            )
        };
        let over_cap = asking(5_000_000);
        let denied_at_seam = |result: Result<(), OwsLibError>| match result {
            Err(OwsLibError::Core(OwsError::PolicyDenied { reason, .. })) => assert!(
                reason.contains("summed movement 5000000"),
                "denied for another reason: {reason}"
            ),
            other => panic!("expected the seam to deny, got {other:?}"),
        };

        denied_at_seam(
            sign_with_api_key(
                &token,
                "mn-agent",
                &chain,
                over_cap.as_bytes(),
                None,
                Some(&vault),
            )
            .map(|_| ()),
        );
        denied_at_seam(
            crate::ops::sign_and_send(
                "mn-agent",
                "midnight:preview",
                &over_cap,
                Some(&token),
                None,
                None,
                Some(&vault),
            )
            .map(|_| ()),
        );
        let signed = sign_with_api_key(
            &token,
            "mn-agent",
            &chain,
            asking(500).as_bytes(),
            None,
            Some(&vault),
        )
        .expect("an intent within the cap passes the seam");
        assert!(signed.transaction.is_some(), "{signed:?}");
    }

    /// The second pass re-runs the declarative rules, not only the executables: planning can outlast a
    /// rule that held at the first pass, such as an expiry, and the seam must still deny.
    #[test]
    fn effect_policy_pass_rechecks_declarative_rules() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);

        let policy = ows_core::Policy {
            id: "expired".to_string(),
            name: "Expired".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![PolicyRule::ExpiresAt {
                timestamp: "2020-01-01T00:00:00Z".to_string(),
            }],
            executable: None,
            config: None,
            action: PolicyAction::Deny,
        };
        policy_store::save_policy(&policy, Some(&vault)).unwrap();
        let (_token, key_file) = create_api_key(
            "agent",
            std::slice::from_ref(&wallet_id),
            std::slice::from_ref(&policy.id),
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();

        let chain = ows_core::parse_chain("midnight:mainnet").unwrap();
        let tx = ows_core::policy::TransactionContext {
            effects: vec![],
            raw_hex: "00".into(),
            data: None,
            chain_extra: None,
        };
        let denied = enforce_effect_policies(
            &key_file,
            &wallet_id,
            &chain,
            tx,
            serde_json::json!({ "segment_effects": [] }),
            Some(&vault),
        );
        assert!(matches!(
            denied,
            Err(OwsLibError::Core(OwsError::PolicyDenied { .. }))
        ));
    }

    /// The key's own expiry is not a policy rule, so re-running the rules alone would miss it: a token
    /// that lapses while the plan is built must still be refused at the seam.
    #[test]
    fn effect_policy_pass_rechecks_the_keys_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let (_token, mut key_file) = create_api_key(
            "agent",
            std::slice::from_ref(&wallet_id),
            &[],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        key_file.expires_at = Some("2020-01-01T00:00:00Z".to_string());
        key_store::save_api_key(&key_file, Some(&vault)).unwrap();

        let chain = ows_core::parse_chain("midnight:mainnet").unwrap();
        let tx = ows_core::policy::TransactionContext {
            effects: vec![],
            raw_hex: "00".into(),
            data: None,
            chain_extra: None,
        };
        let denied = enforce_effect_policies(
            &key_file,
            &wallet_id,
            &chain,
            tx,
            serde_json::json!({ "segment_effects": [] }),
            Some(&vault),
        );
        assert!(matches!(
            denied,
            Err(OwsLibError::Core(OwsError::ApiKeyExpired { .. }))
        ));
    }

    /// Revoking a key deletes its file, and planning can outlast that: the seam reloads the key, so a
    /// token revoked while the plan is built is refused before anything is signed.
    #[test]
    fn effect_policy_pass_refuses_a_key_revoked_since_the_first_pass() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().to_path_buf();
        let passphrase = "test-pass";
        let wallet_id = setup_test_wallet(&vault, passphrase);
        let (_token, key_file) = create_api_key(
            "agent",
            std::slice::from_ref(&wallet_id),
            &[],
            passphrase,
            None,
            Some(&vault),
        )
        .unwrap();
        key_store::delete_api_key(&key_file.id, Some(&vault)).unwrap();

        let chain = ows_core::parse_chain("midnight:mainnet").unwrap();
        let tx = ows_core::policy::TransactionContext {
            effects: vec![],
            raw_hex: "00".into(),
            data: None,
            chain_extra: None,
        };
        let denied = enforce_effect_policies(
            &key_file,
            &wallet_id,
            &chain,
            tx,
            serde_json::json!({ "segment_effects": [] }),
            Some(&vault),
        );
        assert!(matches!(
            denied,
            Err(OwsLibError::Core(OwsError::ApiKeyNotFound))
        ));
    }
}
