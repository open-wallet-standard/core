use crate::curve::Curve;
use crate::traits::{ChainSigner, SignOutput, SignerError};
use base64::Engine;
use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use ows_core::policy::TransactionContext;
use ows_core::ChainType;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// NEAR Protocol chain signer (Ed25519 over Borsh-serialized transactions).
///
/// # Wire format
///
/// NEAR uses [Borsh](https://borsh.io/) for canonical, deterministic transaction
/// serialization. The signature is computed over `sha256(borsh(Transaction))`
/// and the final `SignedTransaction` is `borsh(Transaction) || borsh(Signature)`,
/// where `Signature` is an enum with discriminant `0x00` (ED25519) followed by
/// the 64-byte signature.
///
/// # Address format
///
/// `derive_address` returns the NEAR **implicit account ID**: the lowercase hex
/// encoding of the 32-byte ed25519 public key (64 chars, no `0x` prefix).
/// Named accounts (e.g. `alice.near`) require on-chain registration and are out
/// of scope for a stateless signer.
///
/// # Network binding
///
/// The signer is genesis-agnostic. Network binding is carried inside the
/// `Transaction.block_hash` field, which callers populate from the target chain
/// via JSON-RPC `block` query.
pub struct NearSigner;

/// Borsh enum discriminant for ED25519 signatures (and public keys) in NEAR.
const KEY_TYPE_ED25519: u8 = 0x00;

pub const NEP413_TAG: u32 = (1 << 31) + 413;

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize)]
pub struct Nep413Message {
    pub message: String,
    pub nonce: [u8; 32],
    pub recipient: String,
    pub callback_url: Option<String>,
}

impl Nep413Message {
    pub fn signing_preimage(&self) -> Result<Vec<u8>, SignerError> {
        if self.recipient.is_empty() {
            return Err(SignerError::InvalidMessage(
                "NEP-413 recipient must not be empty".into(),
            ));
        }
        let mut out = NEP413_TAG.to_le_bytes().to_vec();
        borsh::to_writer(&mut out, self)
            .map_err(|e| SignerError::InvalidMessage(format!("NEP-413 payload: {e}")))?;
        Ok(out)
    }

    pub fn signing_hash(&self) -> Result<[u8; 32], SignerError> {
        Ok(Sha256::digest(self.signing_preimage()?).into())
    }
}

pub const NEP366_TAG: u32 = (1 << 30) + 366;

const ACTION_DELEGATE: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum NearPublicKey {
    Ed25519([u8; 32]),
    Secp256k1([u8; 64]),
}

impl NearPublicKey {
    fn to_json(&self) -> Value {
        match self {
            NearPublicKey::Ed25519(key) => {
                json!(format!("ed25519:{}", bs58::encode(key).into_string()))
            }
            NearPublicKey::Secp256k1(key) => {
                json!(format!("secp256k1:{}", bs58::encode(key).into_string()))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum AccessKeyPermission {
    FunctionCall {
        allowance: Option<u128>,
        receiver_id: String,
        method_names: Vec<String>,
    },
    FullAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AccessKey {
    pub nonce: u64,
    pub permission: AccessKeyPermission,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum NonDelegateAction {
    CreateAccount,
    DeployContract {
        code: Vec<u8>,
    },
    FunctionCall {
        method_name: String,
        args: Vec<u8>,
        gas: u64,
        deposit: u128,
    },
    Transfer {
        deposit: u128,
    },
    Stake {
        stake: u128,
        public_key: NearPublicKey,
    },
    AddKey {
        public_key: NearPublicKey,
        access_key: AccessKey,
    },
    DeleteKey {
        public_key: NearPublicKey,
    },
    DeleteAccount {
        beneficiary_id: String,
    },
}

impl NonDelegateAction {
    fn deposit(&self) -> u128 {
        match self {
            NonDelegateAction::FunctionCall { deposit, .. }
            | NonDelegateAction::Transfer { deposit } => *deposit,
            _ => 0,
        }
    }

    fn to_json(&self) -> Value {
        match self {
            NonDelegateAction::CreateAccount => json!({ "type": "create_account" }),
            NonDelegateAction::DeployContract { code } => json!({
                "type": "deploy_contract",
                "code_hash": bs58::encode(Sha256::digest(code)).into_string(),
                "code_len": code.len(),
            }),
            NonDelegateAction::FunctionCall {
                method_name,
                args,
                gas,
                deposit,
            } => {
                let mut call = json!({
                    "type": "function_call",
                    "method_name": method_name,
                    "args": base64::engine::general_purpose::STANDARD.encode(args),
                    "gas": gas.to_string(),
                    "deposit": deposit.to_string(),
                });
                if let Some(transfer) = nep141_transfer(method_name, args) {
                    call["nep141_transfer"] = transfer;
                }
                call
            }
            NonDelegateAction::Transfer { deposit } => json!({
                "type": "transfer",
                "deposit": deposit.to_string(),
            }),
            NonDelegateAction::Stake { stake, public_key } => json!({
                "type": "stake",
                "stake": stake.to_string(),
                "public_key": public_key.to_json(),
            }),
            NonDelegateAction::AddKey {
                public_key,
                access_key,
            } => {
                let permission = match &access_key.permission {
                    AccessKeyPermission::FunctionCall {
                        allowance,
                        receiver_id,
                        method_names,
                    } => json!({
                        "type": "function_call",
                        "allowance": allowance.map(|a| a.to_string()),
                        "receiver_id": receiver_id,
                        "method_names": method_names,
                    }),
                    AccessKeyPermission::FullAccess => json!({ "type": "full_access" }),
                };
                json!({
                    "type": "add_key",
                    "public_key": public_key.to_json(),
                    "access_key": {
                        "nonce": access_key.nonce.to_string(),
                        "permission": permission,
                    },
                })
            }
            NonDelegateAction::DeleteKey { public_key } => json!({
                "type": "delete_key",
                "public_key": public_key.to_json(),
            }),
            NonDelegateAction::DeleteAccount { beneficiary_id } => json!({
                "type": "delete_account",
                "beneficiary_id": beneficiary_id,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DelegateAction {
    pub sender_id: String,
    pub receiver_id: String,
    #[borsh(deserialize_with = "deserialize_non_delegate_actions")]
    pub actions: Vec<NonDelegateAction>,
    pub nonce: u64,
    pub max_block_height: u64,
    pub public_key: NearPublicKey,
}

fn deserialize_non_delegate_actions<R: std::io::Read>(
    reader: &mut R,
) -> std::io::Result<Vec<NonDelegateAction>> {
    let len = u32::deserialize_reader(reader)?;
    let mut actions = Vec::new();
    for _ in 0..len {
        let tag = u8::deserialize_reader(reader)?;
        if tag == ACTION_DELEGATE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "a delegate action cannot contain another delegate action",
            ));
        }
        actions.push(
            <NonDelegateAction as borsh::BorshDeserialize>::deserialize_reader(
                &mut std::io::Read::chain(&[tag][..], &mut *reader),
            )?,
        );
    }
    Ok(actions)
}

impl DelegateAction {
    pub fn from_borsh(bytes: &[u8]) -> Result<Self, SignerError> {
        borsh::from_slice(bytes)
            .map_err(|e| SignerError::InvalidTransaction(format!("NEP-366 delegate action: {e}")))
    }

    pub fn signing_preimage(bytes: &[u8]) -> Vec<u8> {
        let mut out = NEP366_TAG.to_le_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    pub fn total_deposit(&self) -> Result<u128, SignerError> {
        self.actions.iter().try_fold(0u128, |sum, action| {
            sum.checked_add(action.deposit()).ok_or_else(|| {
                SignerError::InvalidTransaction("NEP-366 total deposit overflows u128".into())
            })
        })
    }

    pub fn to_json(&self) -> Result<Value, SignerError> {
        let mut json = self.fields_json();
        json["kind"] = json!("nep366_delegate_action");
        json["total_deposit"] = json!(self.total_deposit()?.to_string());
        Ok(json)
    }

    /// The delegate action's own fields, without `kind` or `total_deposit`.
    fn fields_json(&self) -> Value {
        json!({
            "sender_id": self.sender_id,
            "receiver_id": self.receiver_id,
            "actions": self.actions.iter().map(NonDelegateAction::to_json).collect::<Vec<_>>(),
            "nonce": self.nonce.to_string(),
            "max_block_height": self.max_block_height.to_string(),
            "public_key": self.public_key.to_json(),
        })
    }
}

/// `ft_transfer` arguments as a near-sdk token contract reads them: serde's
/// derived `Deserialize` (a duplicate field is an error, unknown fields are
/// ignored), `receiver_id` an `AccountId` and `amount` a `U128`, which is a
/// JSON string parsed with `u128::from_str`.
#[derive(Deserialize)]
struct FtTransferArgs {
    receiver_id: String,
    amount: String,
    #[allow(dead_code)]
    memo: Option<String>,
}

/// `ft_transfer_call` arguments: the `ft_transfer` ones plus a required `msg`.
#[derive(Deserialize)]
struct FtTransferCallArgs {
    receiver_id: String,
    amount: String,
    #[allow(dead_code)]
    memo: Option<String>,
    #[allow(dead_code)]
    msg: String,
}

/// The NEP-141 methods whose arguments carry a token transfer
/// (`nep141_transfer` in the decoded JSON).
pub const NEP141_TRANSFER_METHODS: &[&str] = &["ft_transfer", "ft_transfer_call"];

/// The NEP-141 transfer a `function_call` makes: `{ receiver_id, amount }` when
/// the method is `ft_transfer` or `ft_transfer_call` and its arguments decode
/// the way a near-sdk token contract decodes them (such a contract refuses
/// anything else). The token is the receiver of the enclosing transaction or
/// delegate action.
fn nep141_transfer(method_name: &str, args: &[u8]) -> Option<Value> {
    let (receiver_id, amount) = match method_name {
        "ft_transfer" => {
            let args: FtTransferArgs = serde_json::from_slice(args).ok()?;
            (args.receiver_id, args.amount)
        }
        "ft_transfer_call" => {
            let args: FtTransferCallArgs = serde_json::from_slice(args).ok()?;
            (args.receiver_id, args.amount)
        }
        _ => return None,
    };
    validate_account_id(&receiver_id).ok()?;
    let amount: u128 = amount.parse().ok()?;
    Some(json!({ "receiver_id": receiver_id, "amount": amount.to_string() }))
}

/// Every `type` an action can have in the decoded JSON of a transaction or a
/// delegate action.
pub const ACTION_TYPES: &[&str] = &[
    "create_account",
    "deploy_contract",
    "function_call",
    "transfer",
    "stake",
    "add_key",
    "delete_key",
    "delete_account",
    "delegate",
];

/// A NEAR signature (`Signature` enum), as a relayed signed delegate action
/// carries it.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum NearSignature {
    Ed25519([u8; 64]),
    Secp256k1([u8; 65]),
}

impl NearSignature {
    fn to_json(&self) -> Value {
        match self {
            NearSignature::Ed25519(sig) => {
                json!(format!("ed25519:{}", bs58::encode(sig).into_string()))
            }
            NearSignature::Secp256k1(sig) => {
                json!(format!("secp256k1:{}", bs58::encode(sig).into_string()))
            }
        }
    }
}

/// NEP-366 `SignedDelegateAction`, which a relayer submits in a `delegate`
/// action of its own transaction.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SignedDelegateAction {
    pub delegate_action: DelegateAction,
    pub signature: NearSignature,
}

/// An action of a NEAR transaction: any action a delegate action can carry,
/// or `Delegate` (tag 8), a relayed signed delegate action. Later nearcore
/// actions (global contracts, state init, gas keys, `DelegateV2`) do not
/// decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    NonDelegate(NonDelegateAction),
    Delegate(Box<SignedDelegateAction>),
}

impl BorshDeserialize for Action {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let tag = u8::deserialize_reader(reader)?;
        if tag == ACTION_DELEGATE {
            return Ok(Action::Delegate(Box::new(
                SignedDelegateAction::deserialize_reader(reader)?,
            )));
        }
        NonDelegateAction::deserialize_reader(&mut std::io::Read::chain(&[tag][..], &mut *reader))
            .map(Action::NonDelegate)
    }
}

impl BorshSerialize for Action {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        match self {
            Action::NonDelegate(action) => action.serialize(writer),
            Action::Delegate(signed) => {
                ACTION_DELEGATE.serialize(writer)?;
                signed.serialize(writer)
            }
        }
    }
}

impl Action {
    /// yoctoNEAR the transaction's signer pays as deposits for this action, as
    /// nearcore's `total_deposit` counts them: for a relayed delegate action,
    /// the deposits of its inner actions, which the relayer prepays.
    fn deposit(&self) -> Result<u128, SignerError> {
        match self {
            Action::NonDelegate(action) => Ok(action.deposit()),
            Action::Delegate(signed) => signed.delegate_action.total_deposit(),
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Action::NonDelegate(action) => action.to_json(),
            Action::Delegate(signed) => json!({
                "type": "delegate",
                "delegate_action": signed.delegate_action.fields_json(),
                "signature": signed.signature.to_json(),
            }),
        }
    }
}

/// An unsigned NEAR `Transaction` (V0): the bytes `sign_transaction` signs.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Transaction {
    pub signer_id: String,
    pub public_key: NearPublicKey,
    pub nonce: u64,
    pub receiver_id: String,
    pub block_hash: [u8; 32],
    pub actions: Vec<Action>,
}

impl Transaction {
    /// Decode `borsh(Transaction)`; the whole input must be consumed.
    ///
    /// Account IDs are checked with nearcore's rules. That also keeps this
    /// reader in step with nearcore, which reads a `TransactionV1` when the
    /// second byte is not zero: a valid signer ID is at most 64 bytes, so the
    /// second byte of its length is always zero.
    pub fn from_borsh(bytes: &[u8]) -> Result<Self, SignerError> {
        let tx: Self = borsh::from_slice(bytes)
            .map_err(|e| SignerError::InvalidTransaction(format!("NEAR transaction: {e}")))?;
        check_account_id("signer_id", &tx.signer_id)?;
        check_account_id("receiver_id", &tx.receiver_id)?;
        for action in &tx.actions {
            match action {
                Action::NonDelegate(action) => check_action_account_ids(action)?,
                Action::Delegate(signed) => {
                    let delegate = &signed.delegate_action;
                    check_account_id("delegate sender_id", &delegate.sender_id)?;
                    check_account_id("delegate receiver_id", &delegate.receiver_id)?;
                    for action in &delegate.actions {
                        check_action_account_ids(action)?;
                    }
                }
            }
        }
        Ok(tx)
    }

    /// The deposits the signer pays, in yoctoNEAR, as nearcore's `total_deposit`
    /// computes it (see [`Action`]). An overflow is an error, as in nearcore.
    pub fn total_deposit(&self) -> Result<u128, SignerError> {
        self.actions.iter().try_fold(0u128, |sum, action| {
            sum.checked_add(action.deposit()?).ok_or_else(|| {
                SignerError::InvalidTransaction("NEAR total deposit overflows u128".into())
            })
        })
    }

    /// The policy-facing JSON (`TransactionContext::chain_extra`).
    pub fn to_json(&self) -> Result<Value, SignerError> {
        Ok(json!({
            "kind": "transaction",
            "signer_id": self.signer_id,
            "public_key": self.public_key.to_json(),
            "nonce": self.nonce.to_string(),
            "receiver_id": self.receiver_id,
            "block_hash": bs58::encode(self.block_hash).into_string(),
            "actions": self.actions.iter().map(Action::to_json).collect::<Vec<_>>(),
            "total_deposit": self.total_deposit()?.to_string(),
        }))
    }
}

fn check_action_account_ids(action: &NonDelegateAction) -> Result<(), SignerError> {
    match action {
        NonDelegateAction::DeleteAccount { beneficiary_id } => {
            check_account_id("beneficiary_id", beneficiary_id)
        }
        _ => Ok(()),
    }
}

fn check_account_id(field: &str, id: &str) -> Result<(), SignerError> {
    validate_account_id(id).map_err(|reason| {
        SignerError::InvalidTransaction(format!(
            "NEAR {field} is not a valid account ID ({reason}): {id:?}"
        ))
    })
}

/// nearcore's account ID rules: 2 to 64 bytes of `a-z`, `0-9` and the
/// separators `-`, `_` and `.`, with no separator first, last or next to
/// another.
fn validate_account_id(id: &str) -> Result<(), &'static str> {
    if !(2..=64).contains(&id.len()) {
        return Err("length must be 2 to 64");
    }
    let mut previous_was_separator = true; // rejects a leading separator
    for c in id.bytes() {
        match c {
            b'a'..=b'z' | b'0'..=b'9' => previous_was_separator = false,
            b'-' | b'_' | b'.' if !previous_was_separator => previous_was_separator = true,
            b'-' | b'_' | b'.' => return Err("separator at the start or next to another"),
            _ => return Err("only a-z, 0-9, '-', '_' and '.' are allowed"),
        }
    }
    if previous_was_separator {
        return Err("separator at the end");
    }
    Ok(())
}

impl NearSigner {
    fn signing_key(private_key: &[u8]) -> Result<SigningKey, SignerError> {
        let key_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
            SignerError::InvalidPrivateKey(format!("expected 32 bytes, got {}", private_key.len()))
        })?;
        Ok(SigningKey::from_bytes(&key_bytes))
    }

    pub fn sign_nep413_message(
        &self,
        private_key: &[u8],
        message: &Nep413Message,
    ) -> Result<SignOutput, SignerError> {
        let hash = message.signing_hash()?;
        self.sign(private_key, &hash)
    }

    pub fn sign_delegate_action(
        &self,
        private_key: &[u8],
        delegate_action: &[u8],
    ) -> Result<SignOutput, SignerError> {
        let decoded = DelegateAction::from_borsh(delegate_action)?;
        let public_key = Self::signing_key(private_key)?.verifying_key().to_bytes();
        if decoded.public_key != NearPublicKey::Ed25519(public_key) {
            return Err(SignerError::InvalidTransaction(
                "NEP-366 delegate action public_key is not the signing key".into(),
            ));
        }
        let hash = Sha256::digest(DelegateAction::signing_preimage(delegate_action));
        self.sign(private_key, &hash)
    }
}

impl ChainSigner for NearSigner {
    fn chain_type(&self) -> ChainType {
        ChainType::Near
    }

    fn curve(&self) -> Curve {
        Curve::Ed25519
    }

    fn coin_type(&self) -> u32 {
        397
    }

    fn derive_address(&self, private_key: &[u8]) -> Result<String, SignerError> {
        let signing_key = Self::signing_key(private_key)?;
        let verifying_key: VerifyingKey = signing_key.verifying_key();
        Ok(hex::encode(verifying_key.as_bytes()))
    }

    fn sign(&self, private_key: &[u8], message: &[u8]) -> Result<SignOutput, SignerError> {
        let signing_key = Self::signing_key(private_key)?;
        let signature = signing_key.sign(message);
        Ok(SignOutput {
            signature: signature.to_bytes().to_vec(),
            recovery_id: None,
            public_key: Some(signing_key.verifying_key().as_bytes().to_vec()),
        })
    }

    fn sign_message(
        &self,
        private_key: &[u8],
        message: &[u8],
        address: Option<&str>,
    ) -> Result<SignOutput, SignerError> {
        self.verify_sign_message_address(private_key, address)?;
        self.sign(private_key, message)
    }

    fn sign_transaction(
        &self,
        private_key: &[u8],
        tx_bytes: &[u8],
    ) -> Result<SignOutput, SignerError> {
        // tx_bytes = borsh-serialized NEAR `Transaction`.
        // Signing input is sha256(tx_bytes); ed25519 signs that 32-byte digest.
        if tx_bytes.is_empty() {
            return Err(SignerError::InvalidTransaction("empty transaction".into()));
        }
        let digest = Sha256::digest(tx_bytes);
        self.sign(private_key, &digest)
    }

    fn encode_signed_transaction(
        &self,
        tx_bytes: &[u8],
        signature: &SignOutput,
    ) -> Result<Vec<u8>, SignerError> {
        // borsh(SignedTransaction) = borsh(Transaction) || borsh(Signature)
        // borsh(Signature::ED25519(sig)) = 0x00 (enum tag) || sig (64 bytes)
        if signature.signature.len() != 64 {
            return Err(SignerError::InvalidTransaction(
                "expected 64-byte Ed25519 signature".into(),
            ));
        }
        if tx_bytes.is_empty() {
            return Err(SignerError::InvalidTransaction("empty transaction".into()));
        }
        let mut signed = Vec::with_capacity(tx_bytes.len() + 1 + 64);
        signed.extend_from_slice(tx_bytes);
        signed.push(KEY_TYPE_ED25519);
        signed.extend_from_slice(&signature.signature);
        Ok(signed)
    }

    fn extract_signable_bytes<'a>(&self, tx_bytes: &'a [u8]) -> Result<&'a [u8], SignerError> {
        // NEAR transactions have no envelope; the borsh-serialized Transaction
        // *is* the signable payload. sign_transaction handles the sha256 hashing.
        if tx_bytes.is_empty() {
            return Err(SignerError::InvalidTransaction("empty transaction".into()));
        }
        Ok(tx_bytes)
    }

    /// Decode the Borsh `Transaction` so policies see what it does: the
    /// decoded fields go in `chain_extra` (`kind: "transaction"`). `effects`
    /// stays empty, because a NEAR transaction's balance change is not fully
    /// determined by its bytes (gas refunds, `delete_account`, contract logic).
    /// Bytes that do not decode are an error, so an API token cannot sign them.
    fn make_transaction_context(
        &self,
        tx_bytes: &[u8],
        _rpc_url: Option<&str>,
    ) -> Result<TransactionContext, SignerError> {
        let tx = Transaction::from_borsh(tx_bytes)?;
        Ok(TransactionContext {
            effects: vec![],
            raw_hex: hex::encode(tx_bytes),
            data: None,
            chain_extra: Some(tx.to_json()?),
        })
    }

    fn default_derivation_path(&self, index: u32) -> String {
        // NEAR Foundation / Sender Wallet convention: single hardened account index.
        // SLIP-44 coin type 397. Multi-account variation uses different index values.
        format!("m/44'/397'/{}'", index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    /// RFC 8032 test vector 1 — used as a stable seed across the suite.
    const RFC_8032_SEED_HEX: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const RFC_8032_PUBKEY_HEX: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    fn rfc_seed() -> Vec<u8> {
        hex::decode(RFC_8032_SEED_HEX).unwrap()
    }

    #[test]
    fn test_chain_properties() {
        let signer = NearSigner;
        assert_eq!(signer.chain_type(), ChainType::Near);
        assert_eq!(signer.curve(), Curve::Ed25519);
        assert_eq!(signer.coin_type(), 397);
    }

    #[test]
    fn test_derivation_path() {
        let signer = NearSigner;
        assert_eq!(signer.default_derivation_path(0), "m/44'/397'/0'");
        assert_eq!(signer.default_derivation_path(1), "m/44'/397'/1'");
    }

    #[test]
    fn test_implicit_address_is_lowercase_hex_pubkey() {
        // For RFC 8032 vector 1, the 32-byte pubkey hex IS the implicit
        // NEAR account ID. This is the canonical NEAR rule and the same
        // result `hex(borsh(public_key.data))` produces in near-api-js.
        let signer = NearSigner;
        let address = signer.derive_address(&rfc_seed()).unwrap();
        assert_eq!(address, RFC_8032_PUBKEY_HEX);
        assert_eq!(address.len(), 64);
        assert!(address
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let signer = NearSigner;
        let message = b"test message for near";
        let result = signer.sign(&rfc_seed(), message).unwrap();
        assert_eq!(result.signature.len(), 64);
        assert!(result.recovery_id.is_none());
        assert_eq!(result.public_key.as_ref().map(|p| p.len()), Some(32));

        let signing_key = SigningKey::from_bytes(&rfc_seed().try_into().unwrap());
        let verifying_key = signing_key.verifying_key();
        let sig = ed25519_dalek::Signature::from_bytes(&result.signature.try_into().unwrap());
        verifying_key.verify(message, &sig).expect("should verify");
    }

    #[test]
    fn test_deterministic_signature() {
        let signer = NearSigner;
        let sig1 = signer.sign(&rfc_seed(), b"hello").unwrap();
        let sig2 = signer.sign(&rfc_seed(), b"hello").unwrap();
        assert_eq!(sig1.signature, sig2.signature);
    }

    #[test]
    fn test_sign_message_matches_sign() {
        let signer = NearSigner;
        let msg = b"hello near";
        let s1 = signer.sign(&rfc_seed(), msg).unwrap();
        let s2 = signer.sign_message(&rfc_seed(), msg, None).unwrap();
        assert_eq!(s1.signature, s2.signature);
    }

    #[test]
    fn test_invalid_key_length() {
        let signer = NearSigner;
        assert!(signer.derive_address(&[0u8; 16]).is_err());
        assert!(signer.sign(&[0u8; 33], b"x").is_err());
    }

    #[test]
    fn test_sign_transaction_hashes_with_sha256() {
        // sign_transaction must produce a signature over sha256(tx_bytes),
        // NOT a signature over tx_bytes directly. This is the NEAR convention.
        let signer = NearSigner;
        let tx_bytes = b"borsh-serialized-transaction-placeholder-bytes";

        let signed_tx_output = signer.sign_transaction(&rfc_seed(), tx_bytes).unwrap();
        let signed_raw_output = signer.sign(&rfc_seed(), tx_bytes).unwrap();

        // The two must differ because sign_transaction hashes first.
        assert_ne!(
            signed_tx_output.signature, signed_raw_output.signature,
            "sign_transaction must hash with sha256 before ed25519, not pass-through"
        );

        // Verify the sign_transaction output against sha256(tx_bytes).
        let digest = Sha256::digest(tx_bytes);
        let signing_key = SigningKey::from_bytes(&rfc_seed().try_into().unwrap());
        let verifying_key = signing_key.verifying_key();
        let sig =
            ed25519_dalek::Signature::from_bytes(&signed_tx_output.signature.try_into().unwrap());
        verifying_key
            .verify(&digest, &sig)
            .expect("sign_transaction output must verify against sha256(tx_bytes)");
    }

    #[test]
    fn test_sign_transaction_empty_errors() {
        let signer = NearSigner;
        assert!(signer.sign_transaction(&rfc_seed(), &[]).is_err());
    }

    #[test]
    fn test_extract_signable_bytes_passthrough() {
        let signer = NearSigner;
        let tx_bytes = b"any-borsh-serialized-bytes";
        let extracted = signer.extract_signable_bytes(tx_bytes).unwrap();
        assert_eq!(extracted, tx_bytes);
    }

    #[test]
    fn test_extract_signable_bytes_empty_errors() {
        let signer = NearSigner;
        assert!(signer.extract_signable_bytes(&[]).is_err());
    }

    #[test]
    fn test_encode_signed_transaction_layout() {
        // borsh(SignedTransaction) = tx_bytes || 0x00 (ED25519 tag) || 64-byte sig.
        let signer = NearSigner;
        let tx_bytes = b"FAKE_TX_BORSH";
        let sig = SignOutput {
            signature: vec![0xAB; 64],
            recovery_id: None,
            public_key: None,
        };

        let encoded = signer.encode_signed_transaction(tx_bytes, &sig).unwrap();
        assert_eq!(encoded.len(), tx_bytes.len() + 1 + 64);
        assert_eq!(&encoded[..tx_bytes.len()], tx_bytes);
        assert_eq!(encoded[tx_bytes.len()], KEY_TYPE_ED25519);
        assert_eq!(&encoded[tx_bytes.len() + 1..], &[0xAB; 64]);
    }

    #[test]
    fn test_encode_signed_transaction_rejects_wrong_sig_len() {
        let signer = NearSigner;
        let bad = SignOutput {
            signature: vec![0xAB; 32],
            recovery_id: None,
            public_key: None,
        };
        assert!(signer.encode_signed_transaction(b"tx", &bad).is_err());
    }

    #[test]
    fn test_encode_signed_transaction_rejects_empty_tx() {
        let signer = NearSigner;
        let sig = SignOutput {
            signature: vec![0xAB; 64],
            recovery_id: None,
            public_key: None,
        };
        assert!(signer.encode_signed_transaction(&[], &sig).is_err());
    }

    /// Byte-parity test against the canonical `near-api-js` reference vector.
    ///
    /// Source: `near/near-api-js`, `test/unit/transactions/data/transaction1.json`.
    /// This is a transfer of 1 yoctoNEAR from `test.near` to `whatever.near`
    /// (nonce=1) signed by ed25519 pubkey
    /// `Anu7LYDfpLtkP7E16LT9imXF694BdQaa9ufVkQiwTQxC` over block_hash
    /// `244ZQ9cgj3CQ6bWBdytfrJMuMQ1jdXLFGnr4HhvtCTnM`.
    ///
    /// Verifies:
    /// 1. `extract_signable_bytes` is a no-op on canonical NEAR borsh tx bytes.
    /// 2. `encode_signed_transaction` emits exactly
    ///    `tx_bytes || 0x00 || sig` (the canonical Borsh layout for
    ///    `SignedTransaction { transaction, signature: Signature::ED25519(_) }`).
    ///
    /// The signature segment itself cannot be byte-matched without the original
    /// private key (which is not part of the public near-api-js fixture); we
    /// verify the wrapping layout instead. Round-trip signing of this exact
    /// `tx_bytes` with our own deterministic ed25519 key is covered by
    /// `test_full_pipeline_extract_sign_encode_roundtrip` below.
    #[test]
    fn test_borsh_byte_parity_with_near_api_js_transaction1() {
        let tx_hex = "09000000746573742e6e65617200917b3d268d4b58f7fec1b150bd68\
                      d69be3ee5d4cc39855e341538465bb77860d01000000000000000d00\
                      00007768617465766572\
                      2e6e6561720fa473fd26901df296be6adc4cc4df34d040efa2435224\
                      b6986910e630c2fef6010000000301000000000000000000000000\
                      000000";
        let tx_bytes = hex::decode(tx_hex).unwrap();

        let signer = NearSigner;

        // (1) extract_signable_bytes is identity for NEAR.
        let signable = signer.extract_signable_bytes(&tx_bytes).unwrap();
        assert_eq!(signable, tx_bytes.as_slice());

        // (2) encode_signed_transaction layout matches near-api-js:
        //     borsh(SignedTransaction) = borsh(Transaction) || 0x00 || sig64
        let dummy_sig = SignOutput {
            signature: vec![0xAB; 64],
            recovery_id: None,
            public_key: None,
        };
        let signed = signer
            .encode_signed_transaction(&tx_bytes, &dummy_sig)
            .unwrap();
        assert_eq!(signed.len(), tx_bytes.len() + 1 + 64);
        assert_eq!(&signed[..tx_bytes.len()], tx_bytes.as_slice());
        assert_eq!(signed[tx_bytes.len()], 0x00, "ED25519 enum discriminant");
        assert_eq!(&signed[tx_bytes.len() + 1..], &[0xAB; 64]);
    }

    struct Nep413Vector {
        message: &'static str,
        nonce_hex: &'static str,
        recipient: &'static str,
        callback_url: Option<&'static str>,
        preimage_hex: &'static str,
        hash_hex: &'static str,
        signature_hex: &'static str,
    }

    const NEP413_VECTORS: &[Nep413Vector] = &[
        Nep413Vector {
            message: "Login request",
            nonce_hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            recipient: "example.near",
            callback_url: None,
            preimage_hex: "9d0100800d0000004c6f67696e2072657175657374000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0c0000006578616d706c652e6e65617200",
            hash_hex: "42489eb3ff8180ce947da4a8fc2199a4c3e1a3aeecae967ecdf1db2565ad463f",
            signature_hex: "2320b020f1863ff45a5117fa91ce190e3edab6d000d52d7980822bdf5756457390732bae65729ab62ef33c098407609801fb1cfd5d450a17313bc4885b1c370f",
        },
        Nep413Vector {
            message: "Sign in to example.com",
            nonce_hex: "4242424242424242424242424242424242424242424242424242424242424242",
            recipient: "example.com",
            callback_url: Some("https://example.com/callback"),
            preimage_hex: "9d010080160000005369676e20696e20746f206578616d706c652e636f6d42424242424242424242424242424242424242424242424242424242424242420b0000006578616d706c652e636f6d011c00000068747470733a2f2f6578616d706c652e636f6d2f63616c6c6261636b",
            hash_hex: "73f940eb786541d16f6ddad2977cc10ab9fddee98bcb1f8255dbe5e873b681cb",
            signature_hex: "c76b8fd211f7545b9d3fb863ad38d9bb7fdb31521eea65e13efcf67a48ccbaef0e54c64ae2dd4fd6b8f28dba6463468487ec846e3b1e252588dfbedf0a86a709",
        },
        Nep413Vector {
            message: "h\u{e9}llo \u{2713} \u{4e16}\u{754c}",
            nonce_hex: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            recipient: "app.example.near",
            callback_url: Some(""),
            preimage_hex: "9d0100801100000068c3a96c6c6f20e29c9320e4b896e7958cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff100000006170702e6578616d706c652e6e6561720100000000",
            hash_hex: "02709f711f9702f740233322954d854e33c2ed04e52a18d9898f9f54b1d113fa",
            signature_hex: "77b14a2e6dd8543aee54d6f5f6188f2c6c0b7fe0b6a2999c0b02a6c47c4fc1140c48c6910ec65e2350dc9fd0fb543228f9f3472683e30c5eaaf465254acf240c",
        },
        Nep413Vector {
            message: "",
            nonce_hex: "0000000000000000000000000000000000000000000000000000000000000000",
            recipient: "verifier.near",
            callback_url: None,
            preimage_hex: "9d0100800000000000000000000000000000000000000000000000000000000000000000000000000d00000076657269666965722e6e65617200",
            hash_hex: "1003082300749f958b1aa80e496a32b3ce6b4377b52e6ed5782a686aeb59a69a",
            signature_hex: "feda994ffe3a2d87dbffa707a6ec36001a35b0da521470b2560865bf8b2e70dd5262bfcb3505da5ba3212fed34c735ef870f67295d29176eaf48ab2f382f7c02",
        },
    ];

    fn nep413_message(v: &Nep413Vector) -> Nep413Message {
        Nep413Message {
            message: v.message.to_string(),
            nonce: hex::decode(v.nonce_hex).unwrap().try_into().unwrap(),
            recipient: v.recipient.to_string(),
            callback_url: v.callback_url.map(String::from),
        }
    }

    #[test]
    fn test_nep413_matches_near_api_js_vectors() {
        let signer = NearSigner;
        let verifying_key = SigningKey::from_bytes(&rfc_seed().try_into().unwrap()).verifying_key();
        for v in NEP413_VECTORS {
            let msg = nep413_message(v);
            assert_eq!(
                hex::encode(msg.signing_preimage().unwrap()),
                v.preimage_hex,
                "preimage for {:?}",
                v.message
            );
            assert_eq!(hex::encode(msg.signing_hash().unwrap()), v.hash_hex);

            let out = signer.sign_nep413_message(&rfc_seed(), &msg).unwrap();
            assert_eq!(hex::encode(&out.signature), v.signature_hex);
            assert_eq!(
                out.public_key.as_deref(),
                Some(verifying_key.as_bytes().as_slice())
            );
            let sig = ed25519_dalek::Signature::from_bytes(&out.signature.try_into().unwrap());
            verifying_key
                .verify(&msg.signing_hash().unwrap(), &sig)
                .expect("NEP-413 signature must verify against the payload hash");
        }
    }

    #[test]
    fn test_nep413_rejects_empty_recipient() {
        let signer = NearSigner;
        let mut msg = nep413_message(&NEP413_VECTORS[0]);
        msg.recipient = String::new();
        assert!(matches!(
            msg.signing_preimage(),
            Err(SignerError::InvalidMessage(_))
        ));
        assert!(signer.sign_nep413_message(&rfc_seed(), &msg).is_err());
    }

    #[test]
    fn test_nep413_rejects_invalid_key() {
        let signer = NearSigner;
        let msg = nep413_message(&NEP413_VECTORS[0]);
        assert!(signer.sign_nep413_message(&[0u8; 31], &msg).is_err());
    }

    #[test]
    fn test_full_pipeline_extract_sign_encode_roundtrip() {
        let signer = NearSigner;
        let tx_bytes = b"a-realistic-looking-borsh-transaction-payload";

        // Pipeline mirrors how ops.rs invokes the signer:
        //   extract -> sign_transaction -> encode_signed_transaction
        let signable = signer.extract_signable_bytes(tx_bytes).unwrap();
        assert_eq!(signable, tx_bytes);

        let output = signer.sign_transaction(&rfc_seed(), signable).unwrap();
        let encoded = signer.encode_signed_transaction(tx_bytes, &output).unwrap();

        // The encoded SignedTransaction must contain the original tx unchanged.
        assert_eq!(&encoded[..tx_bytes.len()], tx_bytes);
        // Followed by the ED25519 tag.
        assert_eq!(encoded[tx_bytes.len()], KEY_TYPE_ED25519);
        // Followed by the 64-byte signature.
        assert_eq!(&encoded[tx_bytes.len() + 1..], output.signature.as_slice());

        // And the signature must verify against sha256(tx_bytes).
        let digest = Sha256::digest(tx_bytes);
        let signing_key = SigningKey::from_bytes(&rfc_seed().try_into().unwrap());
        let verifying_key = signing_key.verifying_key();
        let sig =
            ed25519_dalek::Signature::from_bytes(&output.signature.clone().try_into().unwrap());
        verifying_key
            .verify(&digest, &sig)
            .expect("signature must verify against sha256(tx_bytes)");
    }

    struct DelegateVector {
        delegate_action_hex: &'static str,
        signature_hex: &'static str,
        expected: &'static str,
    }

    const DELEGATE_VECTORS: &[DelegateVector] = &[
        DelegateVector {
            delegate_action_hex: "40000000643735613938303138326231306162376435346266656433633936343037336130656531373266336461613632333235616630323161363866373037353131610f00000066742e6578616d706c652e6e65617201000000020b00000066745f7472616e736665723a0000007b2272656365697665725f6964223a226d65726368616e742e6578616d706c652e6e656172222c22616d6f756e74223a2231303030303030227d00e057eb481b0000010000000000000000000000000000002a0000000000000000e1f5050000000000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            signature_hex: "b01b4df30474223b0892e3bc1fe7b8fb9362b8783e89017be2e9a4bbc88d9c9054e6f33067c97fc2de71602b54844990cc72c382a23b1a5e0a1390b9b72c4200",
            expected: r#"{"kind":"nep366_delegate_action","sender_id":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","receiver_id":"ft.example.near","actions":[{"type":"function_call","method_name":"ft_transfer","args":"eyJyZWNlaXZlcl9pZCI6Im1lcmNoYW50LmV4YW1wbGUubmVhciIsImFtb3VudCI6IjEwMDAwMDAifQ==","gas":"30000000000000","deposit":"1","nep141_transfer":{"receiver_id":"merchant.example.near","amount":"1000000"}}],"nonce":"42","max_block_height":"100000000","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z","total_deposit":"1"}"#,
        },
        DelegateVector {
            delegate_action_hex: "120000006167656e742e6578616d706c652e6e65617213000000657363726f772e6578616d706c652e6e6561720300000003000000a1edccce1bc2d3000000000000021000000066745f7472616e736665725f63616c6c3b0000007b2272656365697665725f6964223a22657363726f772e6578616d706c652e6e656172222c22616d6f756e74223a2235222c226d7367223a22227d00203d88792d0000010000000000000000000000000000000500070707070707070707070707070707070707070707070707070707070707070700000000000000000001000040683bb3f386f03400000000000013000000657363726f772e6578616d706c652e6e6561720200000005000000636c61696d06000000726566756e64ffffffffffffffff010000000000000000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            signature_hex: "aa2272bbd8b8169ddeccf62735c11f69e87c66d14ad30702c9cf4692c793a2cb29fe8e9d8557847ccc2296eb1ce5827e67162b0eba997ceefb62fd53c0025f0b",
            expected: r#"{"kind":"nep366_delegate_action","sender_id":"agent.example.near","receiver_id":"escrow.example.near","actions":[{"type":"transfer","deposit":"1000000000000000000000000"},{"type":"function_call","method_name":"ft_transfer_call","args":"eyJyZWNlaXZlcl9pZCI6ImVzY3Jvdy5leGFtcGxlLm5lYXIiLCJhbW91bnQiOiI1IiwibXNnIjoiIn0=","gas":"50000000000000","deposit":"1","nep141_transfer":{"receiver_id":"escrow.example.near","amount":"5"}},{"type":"add_key","public_key":"ed25519:US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx","access_key":{"nonce":"0","permission":{"type":"function_call","allowance":"250000000000000000000000","receiver_id":"escrow.example.near","method_names":["claim","refund"]}}}],"nonce":"18446744073709551615","max_block_height":"1","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z","total_deposit":"1000000000000000000000001"}"#,
        },
    ];

    #[test]
    fn test_nep366_tag_bytes() {
        assert_eq!(NEP366_TAG.to_le_bytes(), [0x6e, 0x01, 0x00, 0x40]);
    }

    #[test]
    fn test_delegate_actions_match_near_api_js() {
        for v in DELEGATE_VECTORS {
            let bytes = hex::decode(v.delegate_action_hex).unwrap();
            let decoded = DelegateAction::from_borsh(&bytes).unwrap();
            let expected: Value = serde_json::from_str(v.expected).unwrap();
            assert_eq!(decoded.to_json().unwrap(), expected);
            assert_eq!(borsh::to_vec(&decoded).unwrap(), bytes);

            let out = NearSigner
                .sign_delegate_action(&rfc_seed(), &bytes)
                .unwrap();
            assert_eq!(hex::encode(&out.signature), v.signature_hex);
        }
    }

    #[test]
    fn test_delegate_action_requires_the_signing_key() {
        let bytes = hex::decode(DELEGATE_VECTORS[0].delegate_action_hex).unwrap();
        let err = NearSigner
            .sign_delegate_action(&[0x01; 32], &bytes)
            .unwrap_err();
        assert!(err.to_string().contains("is not the signing key"), "{err}");

        let mut decoded = DelegateAction::from_borsh(&bytes).unwrap();
        decoded.public_key = NearPublicKey::Secp256k1([0x02; 64]);
        let secp = borsh::to_vec(&decoded).unwrap();
        assert!(DelegateAction::from_borsh(&secp).is_ok());
        assert!(NearSigner.sign_delegate_action(&rfc_seed(), &secp).is_err());
        assert!(NearSigner
            .sign_delegate_action(&[0x01; 31], &bytes)
            .is_err());
    }

    #[test]
    fn test_delegate_action_rejects_malformed_input() {
        let bytes = hex::decode(DELEGATE_VECTORS[0].delegate_action_hex).unwrap();
        let prefixed = DelegateAction::signing_preimage(&bytes);
        assert!(NearSigner
            .sign_delegate_action(&rfc_seed(), &prefixed)
            .is_err());

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(DelegateAction::from_borsh(&trailing).is_err());
        assert!(DelegateAction::from_borsh(&bytes[..bytes.len() - 1]).is_err());
        assert!(DelegateAction::from_borsh(&[]).is_err());
    }

    #[test]
    fn test_delegate_action_rejects_nested_delegate() {
        let outer = DelegateAction {
            sender_id: "a.near".into(),
            receiver_id: "b.near".into(),
            actions: vec![],
            nonce: 1,
            max_block_height: 1,
            public_key: NearPublicKey::Ed25519([0; 32]),
        };
        let mut bytes = borsh::to_vec(&outer.sender_id).unwrap();
        bytes.extend(borsh::to_vec(&outer.receiver_id).unwrap());
        bytes.extend(1u32.to_le_bytes());
        bytes.push(ACTION_DELEGATE);
        bytes.extend(borsh::to_vec(&outer).unwrap());
        bytes.push(0);
        bytes.extend([0u8; 64]);
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(borsh::to_vec(&outer.public_key).unwrap());
        let err = DelegateAction::from_borsh(&bytes).unwrap_err();
        assert!(
            err.to_string().contains("cannot contain another delegate"),
            "{err}"
        );
    }

    #[test]
    fn test_delegate_action_total_deposit_overflow_is_an_error() {
        let delegate = DelegateAction {
            sender_id: "a.near".into(),
            receiver_id: "b.near".into(),
            actions: vec![
                NonDelegateAction::Transfer { deposit: u128::MAX },
                NonDelegateAction::Transfer { deposit: 1 },
            ],
            nonce: 1,
            max_block_height: 1,
            public_key: NearPublicKey::Ed25519([0; 32]),
        };
        assert!(delegate.to_json().is_err());
    }

    // ----- NEAR transactions (policy context) -----

    /// near-api-js 7.3.1 `createTransaction` + `encodeTransaction`: `alice.near`
    /// -> `ft.example.near` with storage_deposit, ft_transfer and transfer(10).
    /// Signed with `KeyPairSigner.signTransaction` and the RFC 8032 vector 1 key.
    const TX_TRANSFER_AND_CALL: &str = "0a000000616c6963652e6e65617200d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a07000000000000000f00000066742e6578616d706c652e6e656172a0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeaf03000000020f00000073746f726167655f6465706f7369741b0000007b226163636f756e745f6964223a22616c6963652e6e656172227d00e057eb481b00000000485637193cc34300000000000000020b00000066745f7472616e73666572280000007b2272656365697665725f6964223a22626f622e6e656172222c22616d6f756e74223a223432227d00e057eb481b000001000000000000000000000000000000030a000000000000000000000000000000";
    const TX_TRANSFER_AND_CALL_SIGNATURE: &str = "c0b4334753921bab761842bea9f215a02926612c5e8b67f81488f3f9e2f9f2b74d91502cbf98cba7095aa682e8a8059f1e5a3170c11798ce71caf50329dc570b";
    /// The policy JSON, built from near-api-js's own `decodeTransaction`.
    const TX_TRANSFER_AND_CALL_JSON: &str = r#"{"kind":"transaction","signer_id":"alice.near","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z","nonce":"7","receiver_id":"ft.example.near","block_hash":"Bp3BbhbyBNoTt3LgewDgCezdiUAWKxiWq18vdj3PVUiS","actions":[{"type":"function_call","method_name":"storage_deposit","args":"eyJhY2NvdW50X2lkIjoiYWxpY2UubmVhciJ9","gas":"30000000000000","deposit":"1250000000000000000000"},{"type":"function_call","method_name":"ft_transfer","args":"eyJyZWNlaXZlcl9pZCI6ImJvYi5uZWFyIiwiYW1vdW50IjoiNDIifQ==","gas":"30000000000000","deposit":"1","nep141_transfer":{"receiver_id":"bob.near","amount":"42"}},{"type":"transfer","deposit":"10"}],"total_deposit":"1250000000000000000011"}"#;

    /// Every action near-api-js 7.3.1 encodes up to `signedDelegate` (tag 8),
    /// with a secp256k1 key and a relayed delegate action signed by
    /// `KeyPairSigner.signDelegateAction`. A `u128::MAX - 1` transfer plus the
    /// delegate's 1 yocto make the total exactly `u128::MAX`.
    const TX_ALL_ACTIONS: &str = "400000006437356139383031383262313061623764353462666564336339363430373361306565313732663364616136323332356166303231613638663730373531316100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a79df0d86487000000e0000007375622e616c6963652e6e656172a0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeaf0a0000000001080000000061736d0100000002030000006e657704000000deadbeef01000000000000000000000000000000000000000000000003feffffffffffffffffffffffffffffff04e803000000000000000000000000000000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a05010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f400000000000000000010500070707070707070707070707070707070707070707070707070707070707070700000000000000000000080000006170702e6e6561720000000006000707070707070707070707070707070707070707070707070707070707070707071000000062656e65666963696172792e6e6561720840000000643735613938303138326231306162376435346266656433633936343037336130656531373266336461613632333235616630323161363866373037353131610f00000066742e6578616d706c652e6e65617201000000020b00000066745f7472616e736665723a0000007b2272656365697665725f6964223a226d65726368616e742e6578616d706c652e6e656172222c22616d6f756e74223a2231303030303030227d00e057eb481b0000010000000000000000000000000000002a0000000000000000e1f5050000000000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00b01b4df30474223b0892e3bc1fe7b8fb9362b8783e89017be2e9a4bbc88d9c9054e6f33067c97fc2de71602b54844990cc72c382a23b1a5e0a1390b9b72c4200";
    const TX_ALL_ACTIONS_JSON: &str = r#"{"kind":"transaction","signer_id":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z","nonce":"123456789012345","receiver_id":"sub.alice.near","block_hash":"Bp3BbhbyBNoTt3LgewDgCezdiUAWKxiWq18vdj3PVUiS","actions":[{"type":"create_account"},{"type":"deploy_contract","code_hash":"AwLEfgaHQguPVVLGUV9Sf5QKGrMMMr2N6MVSjBj9dJAh","code_len":8},{"type":"function_call","method_name":"new","args":"3q2+7w==","gas":"1","deposit":"0"},{"type":"transfer","deposit":"340282366920938463463374607431768211454"},{"type":"stake","stake":"1000","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z"},{"type":"add_key","public_key":"secp256k1:2Ana1pUpv2ZbMVkwF5FXapYeBEjdxDatLn7nvJkhgTSXbs59SyZSx866bXirPgj8QQVB57uxHJBG1YFvkRbFj4T","access_key":{"nonce":"0","permission":{"type":"full_access"}}},{"type":"add_key","public_key":"ed25519:US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx","access_key":{"nonce":"0","permission":{"type":"function_call","allowance":null,"receiver_id":"app.near","method_names":[]}}},{"type":"delete_key","public_key":"ed25519:US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx"},{"type":"delete_account","beneficiary_id":"beneficiary.near"},{"type":"delegate","delegate_action":{"sender_id":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","receiver_id":"ft.example.near","actions":[{"type":"function_call","method_name":"ft_transfer","args":"eyJyZWNlaXZlcl9pZCI6Im1lcmNoYW50LmV4YW1wbGUubmVhciIsImFtb3VudCI6IjEwMDAwMDAifQ==","gas":"30000000000000","deposit":"1","nep141_transfer":{"receiver_id":"merchant.example.near","amount":"1000000"}}],"nonce":"42","max_block_height":"100000000","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z"},"signature":"ed25519:4XDRtxVr4CbfZBC5CmD3xY8B4LyK8BpJ2bGRqzcghpxtC5gtT1zBNU1kvL1u5ko9PxHVjVKyjHtBBGFtsH4VQiEK"}],"total_deposit":"340282366920938463463374607431768211455"}"#;

    #[test]
    fn test_transactions_match_near_api_js() {
        for (tx_hex, expected) in [
            (TX_TRANSFER_AND_CALL, TX_TRANSFER_AND_CALL_JSON),
            (TX_ALL_ACTIONS, TX_ALL_ACTIONS_JSON),
        ] {
            let bytes = hex::decode(tx_hex).unwrap();
            let tx = Transaction::from_borsh(&bytes).unwrap();
            let expected: Value = serde_json::from_str(expected).unwrap();
            assert_eq!(tx.to_json().unwrap(), expected);
            assert_eq!(borsh::to_vec(&tx).unwrap(), bytes);
        }
        let all = Transaction::from_borsh(&hex::decode(TX_ALL_ACTIONS).unwrap()).unwrap();
        assert_eq!(all.total_deposit().unwrap(), u128::MAX);
    }

    /// near-api-js 7.3.1: `relayer.near` relays to `alice.near` a delegate
    /// action (`ft_transfer` of 5 to `bob.near`) signed by
    /// `KeyPairSigner.signDelegateAction` with a secp256k1 key, then sends
    /// transfer(2). The secp256k1 signature is 65 bytes (r, s, recovery id).
    const TX_RELAYED_SECP256K1: &str = "0c00000072656c617965722e6e65617200d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0b000000000000000a000000616c6963652e6e656172a0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeaf02000000080a000000616c6963652e6e6561720f00000066742e6578616d706c652e6e65617201000000020b00000066745f7472616e73666572270000007b2272656365697665725f6964223a22626f622e6e656172222c22616d6f756e74223a2235227d00e057eb481b0000010000000000000000000000000000000300000000000000e8030000000000000184bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b08cc43d63b2859d469fee15f31c9edb5324266e6fd0407e87382d60fc4511acd80158937a34b1586cbd50df4a8757a382024b2d818cf0d8a3027da09e73931458ba65cfe11e26488b0bdb961381f7cda281c2f6adb10c19d76dfa08915ceabc40e1000302000000000000000000000000000000";
    /// The policy JSON, built from near-api-js's own `decodeTransaction`.
    const TX_RELAYED_SECP256K1_JSON: &str = r#"{"kind":"transaction","signer_id":"relayer.near","public_key":"ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z","nonce":"11","receiver_id":"alice.near","block_hash":"Bp3BbhbyBNoTt3LgewDgCezdiUAWKxiWq18vdj3PVUiS","actions":[{"type":"delegate","delegate_action":{"sender_id":"alice.near","receiver_id":"ft.example.near","actions":[{"type":"function_call","method_name":"ft_transfer","args":"eyJyZWNlaXZlcl9pZCI6ImJvYi5uZWFyIiwiYW1vdW50IjoiNSJ9","gas":"30000000000000","deposit":"1","nep141_transfer":{"receiver_id":"bob.near","amount":"5"}}],"nonce":"3","max_block_height":"1000","public_key":"secp256k1:3ewF4NQgt5bPC4poahSay91pL76oniREy2B81BQuYVWbvuGLAFvttB6XioKNyczqKykPyXBuQ5Md2uGU2dJBXPL3"},"signature":"secp256k1:8pMcdvwSrjwfsufryC87S9CTiXwZFDtWQwhgNtxN6ViqpKu7etMdzBZq4woNne59ia7jNSF5mDWZ2JbFwXf565upT"},{"type":"transfer","deposit":"2"}],"total_deposit":"3"}"#;

    #[test]
    fn test_transaction_decodes_a_relayed_secp256k1_signature() {
        // nearcore Secp256K1Signature and near-api-js Secp256k1Signature are 65
        // bytes; the action after the delegate only decodes if all 65 are read.
        let bytes = hex::decode(TX_RELAYED_SECP256K1).unwrap();
        let tx = Transaction::from_borsh(&bytes).unwrap();
        let expected: Value = serde_json::from_str(TX_RELAYED_SECP256K1_JSON).unwrap();
        assert_eq!(tx.to_json().unwrap(), expected);
        assert_eq!(borsh::to_vec(&tx).unwrap(), bytes);
        match &tx.actions[0] {
            Action::Delegate(signed) => {
                assert!(matches!(signed.signature, NearSignature::Secp256k1(_)))
            }
            other => panic!("expected a relayed delegate action, got {other:?}"),
        }
        assert_eq!(tx.total_deposit().unwrap(), 3);
    }

    #[test]
    fn test_action_types_lists_every_decoded_type() {
        let json: Value = serde_json::from_str(TX_ALL_ACTIONS_JSON).unwrap();
        let mut types: Vec<&str> = json["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["type"].as_str().unwrap())
            .collect();
        types.sort_unstable();
        types.dedup();
        let mut listed = ACTION_TYPES.to_vec();
        listed.sort_unstable();
        assert_eq!(types, listed);
    }

    #[test]
    fn test_near_signer_builds_policy_context() {
        let tx = hex::decode(TX_TRANSFER_AND_CALL).unwrap();
        let out = NearSigner.sign_transaction(&rfc_seed(), &tx).unwrap();
        assert_eq!(hex::encode(&out.signature), TX_TRANSFER_AND_CALL_SIGNATURE);

        let ctx = NearSigner.make_transaction_context(&tx, None).unwrap();
        assert!(ctx.effects.is_empty());
        assert_eq!(ctx.raw_hex, TX_TRANSFER_AND_CALL);
        assert!(ctx.data.is_none());
        let expected: Value = serde_json::from_str(TX_TRANSFER_AND_CALL_JSON).unwrap();
        assert_eq!(ctx.chain_extra, Some(expected));
        assert!(!NearSigner.transaction_context_needs_rpc());

        // Bytes that are not a NEAR transaction get no context, so an API token
        // cannot sign them.
        assert!(NearSigner
            .make_transaction_context(&[0x42; 80], None)
            .is_err());
        assert!(NearSigner.make_transaction_context(&[], None).is_err());
    }

    fn ed25519(byte: u8) -> NearPublicKey {
        NearPublicKey::Ed25519([byte; 32])
    }

    fn tx_with(signer_id: &str, receiver_id: &str, actions: Vec<Action>) -> Transaction {
        Transaction {
            signer_id: signer_id.into(),
            public_key: ed25519(0xd7),
            nonce: 1,
            receiver_id: receiver_id.into(),
            block_hash: [0xaa; 32],
            actions,
        }
    }

    fn transfer(deposit: u128) -> NonDelegateAction {
        NonDelegateAction::Transfer { deposit }
    }

    fn relayed(sender_id: &str, receiver_id: &str, actions: Vec<NonDelegateAction>) -> Action {
        Action::Delegate(Box::new(SignedDelegateAction {
            delegate_action: DelegateAction {
                sender_id: sender_id.into(),
                receiver_id: receiver_id.into(),
                actions,
                nonce: 5,
                max_block_height: 9,
                public_key: ed25519(0x11),
            },
            signature: NearSignature::Ed25519([0x22; 64]),
        }))
    }

    fn tx_error(bytes: &[u8]) -> String {
        match Transaction::from_borsh(bytes) {
            Err(SignerError::InvalidTransaction(msg)) => msg,
            other => panic!("expected InvalidTransaction, got {other:?}"),
        }
    }

    #[test]
    fn test_transaction_rejects_truncated_and_trailing_bytes() {
        let bytes = borsh::to_vec(&tx_with(
            "alice.near",
            "bob.near",
            vec![
                Action::NonDelegate(transfer(5)),
                relayed("carol.near", "dave.near", vec![transfer(1)]),
            ],
        ))
        .unwrap();
        assert!(Transaction::from_borsh(&bytes).is_ok());
        for len in 0..bytes.len() {
            assert!(
                Transaction::from_borsh(&bytes[..len]).is_err(),
                "a {len}-byte prefix must not decode"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Transaction::from_borsh(&trailing).is_err());
    }

    /// `borsh(Transaction)` with one action whose bytes are `action`.
    fn tx_with_raw_action(action: &[u8]) -> Vec<u8> {
        let mut bytes = borsh::to_vec(&tx_with("alice.near", "bob.near", vec![])).unwrap();
        let n = bytes.len();
        bytes[n - 4..].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(action);
        bytes
    }

    #[test]
    fn test_transaction_rejects_unknown_tags() {
        // Global contracts (9, 10) and later actions are not decoded.
        for tag in [9u8, 10, 11, 0xff] {
            assert!(
                Transaction::from_borsh(&tx_with_raw_action(&[tag, 0, 0, 0, 0])).is_err(),
                "action tag {tag}"
            );
        }
        // Key type 2 (ML-DSA-65) in a delete_key action.
        let mut delete_key = vec![6, 2];
        delete_key.extend_from_slice(&[0x5a; 64]);
        assert!(Transaction::from_borsh(&tx_with_raw_action(&delete_key)).is_err());
        // Signature type 2 on a relayed delegate action.
        let mut relay = borsh::to_vec(&relayed("carol.near", "dave.near", vec![])).unwrap();
        let n = relay.len();
        relay[n - 65] = 2;
        assert!(Transaction::from_borsh(&tx_with_raw_action(&relay)).is_err());
        relay[n - 65] = 0;
        assert!(Transaction::from_borsh(&tx_with_raw_action(&relay)).is_ok());
    }

    #[test]
    fn test_transaction_rejects_nested_delegate() {
        // nearcore forbids a delegate action inside a relayed delegate action.
        let mut inner = borsh::to_vec(&relayed("carol.near", "dave.near", vec![])).unwrap();
        let mut outer = vec![ACTION_DELEGATE];
        outer.extend(borsh::to_vec(&"carol.near".to_string()).unwrap());
        outer.extend(borsh::to_vec(&"dave.near".to_string()).unwrap());
        outer.extend(1u32.to_le_bytes());
        outer.append(&mut inner);
        outer.extend(5u64.to_le_bytes());
        outer.extend(9u64.to_le_bytes());
        outer.extend(borsh::to_vec(&ed25519(0x11)).unwrap());
        outer.push(0);
        outer.extend([0x22; 64]);
        let err = tx_error(&tx_with_raw_action(&outer));
        assert!(err.contains("cannot contain another delegate"), "{err}");
    }

    #[test]
    fn test_transaction_validates_account_ids() {
        let decodes = |tx: &Transaction| Transaction::from_borsh(&borsh::to_vec(tx).unwrap());
        let implicit = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        for ok in ["ab", "alice.near", "a-b_c.d1", implicit] {
            assert!(decodes(&tx_with(ok, ok, vec![])).is_ok(), "{ok}");
        }
        let too_long = "a".repeat(65);
        for bad in [
            "a",
            "",
            too_long.as_str(),
            "Alice.near",
            "alice..near",
            ".alice",
            "alice.",
            "alice-.near",
            "al ice",
            "alice@near",
            "ali\u{e7}e",
        ] {
            let err = decodes(&tx_with("alice.near", bad, vec![])).unwrap_err();
            assert!(
                err.to_string().contains("NEAR receiver_id"),
                "{bad:?}: {err}"
            );
            let err = decodes(&tx_with(bad, "bob.near", vec![])).unwrap_err();
            assert!(err.to_string().contains("NEAR signer_id"), "{bad:?}: {err}");
        }
        let delete = |beneficiary: &str| NonDelegateAction::DeleteAccount {
            beneficiary_id: beneficiary.into(),
        };
        for (actions, field) in [
            (vec![Action::NonDelegate(delete("Bad"))], "beneficiary_id"),
            (
                vec![relayed("Bad", "dave.near", vec![])],
                "delegate sender_id",
            ),
            (
                vec![relayed("carol.near", "Bad", vec![])],
                "delegate receiver_id",
            ),
            (
                vec![relayed("carol.near", "dave.near", vec![delete("Bad")])],
                "beneficiary_id",
            ),
        ] {
            let err = decodes(&tx_with("alice.near", "bob.near", actions)).unwrap_err();
            assert!(err.to_string().contains(field), "{field}: {err}");
        }
    }

    #[test]
    fn test_transaction_rejects_invalid_utf8_and_v1_shaped_prefixes() {
        let mut bytes = 2u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        assert!(Transaction::from_borsh(&bytes).is_err());

        // nearcore reads bytes whose second byte is not zero as a TransactionV1.
        // A V0 signer ID that long is not a valid account ID, so the two readers
        // cannot disagree on which transaction the bytes are.
        let long = borsh::to_vec(&tx_with(&"a".repeat(257), "bob.near", vec![])).unwrap();
        assert_ne!(long[1], 0);
        assert!(tx_error(&long).contains("NEAR signer_id"));
    }

    #[test]
    fn test_transaction_huge_length_prefix_is_an_error() {
        assert!(Transaction::from_borsh(&u32::MAX.to_le_bytes()).is_err());
        let mut many = borsh::to_vec(&tx_with("alice.near", "bob.near", vec![])).unwrap();
        let n = many.len();
        many[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Transaction::from_borsh(&many).is_err());
    }

    #[test]
    fn test_transaction_total_deposit_counts_relayed_delegates() {
        // nearcore `total_deposit`: the relayer prepays a delegate's deposits.
        let tx = tx_with(
            "alice.near",
            "bob.near",
            vec![
                Action::NonDelegate(transfer(7)),
                relayed("carol.near", "dave.near", vec![transfer(1_000)]),
            ],
        );
        assert_eq!(tx.total_deposit().unwrap(), 1_007);
        assert_eq!(tx.to_json().unwrap()["total_deposit"], "1007");

        for actions in [
            vec![
                Action::NonDelegate(transfer(u128::MAX)),
                Action::NonDelegate(transfer(1)),
            ],
            vec![
                Action::NonDelegate(transfer(u128::MAX)),
                relayed("carol.near", "dave.near", vec![transfer(1)]),
            ],
        ] {
            let tx = tx_with("alice.near", "bob.near", actions);
            assert!(tx.total_deposit().is_err());
            assert!(tx.to_json().is_err());
        }
    }

    #[test]
    fn test_nep141_transfer_reads_args_like_near_sdk() {
        let some = |method: &str, args: &str| nep141_transfer(method, args.as_bytes());
        let transfer = |receiver: &str, amount: &str| {
            Some(json!({ "receiver_id": receiver, "amount": amount }))
        };
        for (args, expected) in [
            (r#"{"receiver_id":"bob.near","amount":"42"}"#, "42"),
            (
                r#" {"amount":"42","receiver_id":"bob.near","memo":"x"} "#,
                "42",
            ),
            (
                r#"{"receiver_id":"bob.near","amount":"42","memo":null}"#,
                "42",
            ),
            (
                r#"{"receiver_id":"bob.near","amount":"42","extra":[1]}"#,
                "42",
            ),
            // near-sdk's U128 is `str::parse::<u128>`, which takes `+` and leading zeros.
            (r#"{"receiver_id":"bob.near","amount":"+42"}"#, "42"),
            (r#"{"receiver_id":"bob.near","amount":"0042"}"#, "42"),
            (
                r#"{"receiver_id":"bob.near","amount":"340282366920938463463374607431768211455"}"#,
                "340282366920938463463374607431768211455",
            ),
        ] {
            assert_eq!(
                some("ft_transfer", args),
                transfer("bob.near", expected),
                "{args}"
            );
        }
        for args in [
            r#"{"receiver_id":"bob.near","amount":42}"#,
            r#"{"receiver_id":"bob.near","amount":""}"#,
            r#"{"receiver_id":"bob.near","amount":" 42"}"#,
            r#"{"receiver_id":"bob.near","amount":"-1"}"#,
            r#"{"receiver_id":"bob.near","amount":"1e3"}"#,
            r#"{"receiver_id":"bob.near","amount":"0x10"}"#,
            r#"{"receiver_id":"bob.near","amount":"340282366920938463463374607431768211456"}"#,
            r#"{"receiver_id":"Bob.near","amount":"42"}"#,
            r#"{"receiver_id":"bob.near"}"#,
            r#"{"amount":"42"}"#,
            r#"{"receiver_id":"bob.near","amount":"42","memo":7}"#,
            // serde's derived Deserialize refuses a duplicate field, as near-sdk does.
            r#"{"receiver_id":"bob.near","amount":"1","amount":"42"}"#,
            r#"{"receiver_id":"bob.near","amount":"42"} x"#,
            "not json",
            "",
        ] {
            assert_eq!(some("ft_transfer", args), None, "{args}");
        }
        assert_eq!(nep141_transfer("ft_transfer", &[0xff, 0xfe]), None);
        // serde's derived Deserialize, which near-sdk uses too, also takes the
        // positional array form; an `Option` cannot be left out of it.
        assert_eq!(
            some("ft_transfer", r#"["bob.near","42",null]"#),
            transfer("bob.near", "42")
        );
        assert_eq!(some("ft_transfer", r#"["bob.near","42"]"#), None);

        let call = r#"{"receiver_id":"escrow.near","amount":"5","msg":""}"#;
        assert_eq!(some("ft_transfer_call", call), transfer("escrow.near", "5"));
        for args in [
            r#"{"receiver_id":"escrow.near","amount":"5"}"#,
            r#"{"receiver_id":"escrow.near","amount":"5","msg":null}"#,
        ] {
            assert_eq!(some("ft_transfer_call", args), None, "{args}");
        }
        // Only the two NEP-141 transfer methods, matched exactly.
        let args = r#"{"receiver_id":"bob.near","amount":"42"}"#;
        for method in [
            "FT_TRANSFER",
            "ft_transfer ",
            "ft_transfer_v2",
            "storage_deposit",
        ] {
            assert_eq!(some(method, args), None, "{method}");
        }
    }
}
