use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Action taken when a policy rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Deny,
}

/// A declarative policy rule evaluated in-process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyRule {
    /// Deny if `chain_id` is not in the allowlist.
    AllowedChains { chain_ids: Vec<String> },

    /// Deny if current time is past the timestamp.
    ExpiresAt { timestamp: String },

    /// Deny typed data signing if `domain.verifyingContract` is not in the allowlist.
    /// Passes through for non-typed-data signing operations.
    AllowedTypedDataContracts { contracts: Vec<String> },

    /// Limit what an API key may sign on NEAR (`near:*` chains): which
    /// receivers, function-call methods and action types a transaction or a
    /// NEP-366 delegate action may use, how much NEAR it may attach and how
    /// many NEP-141 tokens it may transfer. Also denies 32-byte raw Ed25519
    /// payloads on NEAR and on the chains that can share its key (Solana,
    /// TON), and raw hash signing on every Ed25519 chain; everything else
    /// passes through.
    NearTransactionLimits(NearTransactionLimits),
}

/// Fields of [`PolicyRule::NearTransactionLimits`]. Every field is optional,
/// and an omitted one does not restrict, except `actions`, which defaults to
/// [`NearTransactionLimits::DEFAULT_ACTIONS`]. Unknown fields are rejected, so
/// a misspelled limit cannot silently allow everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NearTransactionLimits {
    /// Allowed receivers (`receiver_id`), compared exactly.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub receivers: Option<Vec<String>>,
    /// Allowed `function_call` method names, compared exactly.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub methods: Option<Vec<String>>,
    /// Most yoctoNEAR a request may attach in total (`total_deposit`), as a
    /// decimal string.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_deposit: Option<String>,
    /// Allowed action types (`transfer`, `function_call`, `add_key`, ...).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub actions: Option<Vec<String>>,
    /// Most NEP-141 tokens a request may move with `ft_transfer` and
    /// `ft_transfer_call`, by token contract, in the token's smallest unit as a
    /// decimal string. When set, those calls to a contract that is not listed
    /// are denied.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_ft_amount: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ft_receivers: Option<Vec<String>>,
}

impl NearTransactionLimits {
    /// Action types allowed when `actions` is omitted: moving value and calling
    /// contracts, but nothing that changes the account's keys, code or existence.
    pub const DEFAULT_ACTIONS: &'static [&'static str] = &["transfer", "function_call"];
}

/// Deserialize a limit that is present. Serde only calls this for a field that
/// appears, and an omitted one falls back to `default` (`None`), so `null` is
/// an error instead of meaning "unrestricted".
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A stored policy definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub version: u32,
    pub created_at: String,
    pub rules: Vec<PolicyRule>,
    /// Path to a custom executable policy program (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Opaque configuration passed to the executable (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<serde_json::Value>,
    pub action: PolicyAction,
}

/// Which operation a [`PolicyContext`] was built for. Always present in the serialized
/// context, so a policy can branch on the operation rather than infer it from which
/// optional fields happen to be populated. Not every operation signs: unsealing an
/// account key to read balances is gated by the same policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRequestType {
    SignTransaction,
    SignMessage,
    SignHash,
    SignTypedData,
    /// Unseal an account key to read balances — no signature is produced.
    ReadBalance,
}

/// Context passed to policy evaluation (and to executable policies via stdin).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyContext {
    pub chain_id: String,
    pub wallet_id: String,
    pub api_key_id: String,
    pub request_type: PolicyRequestType,
    /// Transaction-shaped context for the signing request. Present for
    /// `sign_transaction`, `sign_message`, and `sign_hash` (the latter two
    /// surface their payload through `raw_hex`). Omitted for `sign_typed_data`,
    /// which exposes its payload via [`TypedDataContext::raw_json`] instead —
    /// branch on [`PolicyContext::request_type`] rather than on this field's
    /// absence, which a defensively written policy cannot distinguish from an
    /// empty transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<TransactionContext>,
    pub spending: SpendingContext,
    pub timestamp: String,
    /// EIP-712 typed data context (only present for `sign_typed_data` calls).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typed_data: Option<TypedDataContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionEffect {
    pub address: String,
    /// Per-asset balance change for `address`, as `(asset, signed decimal amount)`
    /// in the asset's smallest unit. The amount is a string because it has no
    /// domain ceiling — wei exceeds `i64` above ~9.22 ETH, and a JSON number
    /// above 2^53 does not survive a policy written in JavaScript.
    pub diff: Vec<(String, String)>,
}

/// Signing-request fields available for policy evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionContext {
    pub effects: Vec<TransactionEffect>,
    /// Raw transaction hex.
    pub raw_hex: String,
    /// Calldata / input data (EVM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Chain-specific extra context as opaque JSON, for signing requests whose per-transaction detail is
    /// richer than the flat `effects` list. A chain populates this when it has structured context to
    /// expose to executable policies that `effects` cannot carry; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_extra: Option<serde_json::Value>,
}

/// Carried in [`PolicyContext`] for executable policies (opaque JSON). Not used by built-in rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendingContext {
    /// Reserved for future use / custom tooling.
    pub daily_total: String,
    /// Date string (YYYY-MM-DD).
    pub date: String,
}

/// EIP-712 typed data context for policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedDataContext {
    /// The `domain.verifyingContract` address (if present in the EIP-712 domain).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verifying_contract: Option<String>,
    /// The `domain.chainId` (if present in the EIP-712 domain).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_chain_id: Option<u64>,
    /// The EIP-712 `primaryType` (e.g. "Permit", "Order").
    pub primary_type: String,
    /// The `domain.name` (if present).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    /// The `domain.version` (if present).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_version: Option<String>,
    /// The full typed data JSON for executable policies to inspect.
    pub raw_json: String,
}

/// Result of policy evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyResult {
    pub allow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Which policy produced the denial (if denied).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
}

impl PolicyResult {
    pub fn allowed() -> Self {
        Self {
            allow: true,
            reason: None,
            policy_id: None,
        }
    }

    pub fn denied(policy_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            allow: false,
            reason: Some(reason.into()),
            policy_id: Some(policy_id.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_rule_serde_allowed_chains() {
        let rule = PolicyRule::AllowedChains {
            chain_ids: vec!["eip155:8453".into(), "eip155:84532".into()],
        };
        let json = serde_json::to_value(&rule).unwrap();
        assert_eq!(json["type"], "allowed_chains");
        assert_eq!(json["chain_ids"][0], "eip155:8453");

        let deserialized: PolicyRule = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized, rule);
    }

    #[test]
    fn test_policy_rule_serde_expires_at() {
        let rule = PolicyRule::ExpiresAt {
            timestamp: "2026-04-01T00:00:00Z".to_string(),
        };
        let json = serde_json::to_value(&rule).unwrap();
        assert_eq!(json["type"], "expires_at");
        assert_eq!(json["timestamp"], "2026-04-01T00:00:00Z");

        let deserialized: PolicyRule = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized, rule);
    }

    #[test]
    fn test_policy_serde_roundtrip() {
        let policy = Policy {
            id: "base-agent-limits".into(),
            name: "Base Agent Safety Limits".into(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".into(),
            rules: vec![
                PolicyRule::AllowedChains {
                    chain_ids: vec!["eip155:8453".into()],
                },
                PolicyRule::ExpiresAt {
                    timestamp: "2026-12-31T23:59:59Z".into(),
                },
            ],
            executable: None,
            config: None,
            action: PolicyAction::Deny,
        };

        let json = serde_json::to_string(&policy).unwrap();
        let deserialized: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.id, "base-agent-limits");
        assert_eq!(deserialized.rules.len(), 2);
        assert!(deserialized.executable.is_none());
    }

    #[test]
    fn test_policy_with_executable() {
        let json = r#"{
            "id": "sim-policy",
            "name": "Simulation Policy",
            "version": 1,
            "created_at": "2026-03-22T10:00:00Z",
            "rules": [],
            "executable": "/usr/local/bin/simulate-tx",
            "config": {"rpc": "https://mainnet.base.org"},
            "action": "deny"
        }"#;
        let policy: Policy = serde_json::from_str(json).unwrap();
        assert_eq!(policy.executable.unwrap(), "/usr/local/bin/simulate-tx");
        assert!(policy.config.is_some());
    }

    #[test]
    fn test_policy_context_serde() {
        let ctx = PolicyContext {
            chain_id: "eip155:8453".into(),
            wallet_id: "3198bc9c-6672-5ab3-d995-4942343ae5b6".into(),
            api_key_id: "7a2f1b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c".into(),
            request_type: PolicyRequestType::SignTransaction,
            transaction: Some(TransactionContext {
                effects: vec![TransactionEffect {
                    address: "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD0C".into(),
                    diff: vec![("ETH".into(), "100000000000000000".into())],
                }],
                raw_hex: "0x02f8...".into(),
                data: None,
                chain_extra: None,
            }),
            spending: SpendingContext {
                daily_total: "50000000000000000".into(),
                date: "2026-03-22".into(),
            },
            timestamp: "2026-03-22T10:35:22Z".into(),
            typed_data: None,
        };

        let json = serde_json::to_string(&ctx).unwrap();
        let deserialized: PolicyContext = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.chain_id, "eip155:8453");
        assert_eq!(
            deserialized.transaction.unwrap().effects.first().unwrap(),
            &TransactionEffect {
                address: "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD0C".into(),
                diff: vec![("ETH".into(), "100000000000000000".into())],
            }
        );
        // data was None, should be absent from serialized form
        assert!(!json.contains("\"data\""));
    }

    #[test]
    fn test_policy_result_allowed() {
        let result = PolicyResult::allowed();
        assert!(result.allow);
        assert!(result.reason.is_none());
        assert!(result.policy_id.is_none());

        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["allow"], true);
        assert!(!json.as_object().unwrap().contains_key("reason"));
    }

    #[test]
    fn test_policy_result_denied() {
        let result = PolicyResult::denied(
            "spending-limit",
            "Daily spending limit exceeded: 0.95 / 1.0 ETH",
        );
        assert!(!result.allow);
        assert_eq!(
            result.reason.as_deref(),
            Some("Daily spending limit exceeded: 0.95 / 1.0 ETH")
        );
        assert_eq!(result.policy_id.as_deref(), Some("spending-limit"));
    }

    #[test]
    fn test_policy_action_serde() {
        let action = PolicyAction::Deny;
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(json, "deny");

        let deserialized: PolicyAction = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized, PolicyAction::Deny);
    }

    #[test]
    fn test_typed_data_context_serde() {
        let ctx = TypedDataContext {
            verifying_contract: Some("0x000000000022D473030F116dDEE9F6B43aC78BA3".into()),
            domain_chain_id: Some(8453),
            primary_type: "PermitSingle".into(),
            domain_name: Some("Permit2".into()),
            domain_version: Some("1".into()),
            raw_json: r#"{"types":{},"primaryType":"PermitSingle","domain":{},"message":{}}"#
                .into(),
        };

        let json = serde_json::to_string(&ctx).unwrap();
        let deserialized: TypedDataContext = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.primary_type, "PermitSingle");
        assert_eq!(
            deserialized.verifying_contract.as_deref(),
            Some("0x000000000022D473030F116dDEE9F6B43aC78BA3")
        );
        assert_eq!(deserialized.domain_chain_id, Some(8453));
    }

    #[test]
    fn test_typed_data_context_optional_fields_omitted() {
        let ctx = TypedDataContext {
            verifying_contract: None,
            domain_chain_id: None,
            primary_type: "Mail".into(),
            domain_name: None,
            domain_version: None,
            raw_json: "{}".into(),
        };

        let json = serde_json::to_string(&ctx).unwrap();
        assert!(!json.contains("verifying_contract"));
        assert!(!json.contains("domain_chain_id"));
        assert!(!json.contains("domain_name"));
        assert!(!json.contains("domain_version"));
    }

    #[test]
    fn test_policy_rule_serde_allowed_typed_data_contracts() {
        let rule = PolicyRule::AllowedTypedDataContracts {
            contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
        };
        let json = serde_json::to_value(&rule).unwrap();
        assert_eq!(json["type"], "allowed_typed_data_contracts");
        assert_eq!(
            json["contracts"][0],
            "0x000000000022D473030F116dDEE9F6B43aC78BA3"
        );

        let deserialized: PolicyRule = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized, rule);
    }

    #[test]
    fn test_policy_rule_serde_near_transaction_limits() {
        let json = serde_json::json!({
            "type": "near_transaction_limits",
            "receivers": ["usdc.example.near"],
            "methods": ["ft_transfer"],
            "max_deposit": "1",
            "actions": ["function_call"],
            "max_ft_amount": { "usdc.example.near": "5000000" },
            "ft_receivers": ["merchant.example.near"],
        });
        let rule: PolicyRule = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(
            rule,
            PolicyRule::NearTransactionLimits(NearTransactionLimits {
                receivers: Some(vec!["usdc.example.near".into()]),
                methods: Some(vec!["ft_transfer".into()]),
                max_deposit: Some("1".into()),
                actions: Some(vec!["function_call".into()]),
                max_ft_amount: Some(BTreeMap::from([(
                    "usdc.example.near".into(),
                    "5000000".into()
                )])),
                ft_receivers: Some(vec!["merchant.example.near".into()]),
            })
        );
        assert_eq!(serde_json::to_value(&rule).unwrap(), json);

        // Every limit is optional; omitted ones are not serialized.
        let bare: PolicyRule =
            serde_json::from_value(serde_json::json!({ "type": "near_transaction_limits" }))
                .unwrap();
        assert_eq!(
            bare,
            PolicyRule::NearTransactionLimits(NearTransactionLimits::default())
        );
        assert_eq!(
            serde_json::to_value(&bare).unwrap(),
            serde_json::json!({ "type": "near_transaction_limits" })
        );
    }

    #[test]
    fn test_near_transaction_limits_rejects_unknown_fields() {
        // A misspelled limit must fail to parse rather than restrict nothing.
        for misspelled in ["receiver", "max_ft_amounts"] {
            let err = serde_json::from_value::<PolicyRule>(serde_json::json!({
                "type": "near_transaction_limits",
                misspelled: ["usdc.example.near"],
            }))
            .unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{err}");
        }
    }

    #[test]
    fn test_near_transaction_limits_rejects_null_limits() {
        // `null` must not parse as an omitted (unrestricted) limit.
        for field in [
            "receivers",
            "methods",
            "max_deposit",
            "actions",
            "max_ft_amount",
            "ft_receivers",
        ] {
            let err = serde_json::from_value::<PolicyRule>(serde_json::json!({
                "type": "near_transaction_limits",
                field: null,
            }))
            .unwrap_err();
            assert!(
                err.to_string().contains("invalid type: null"),
                "{field}: {err}"
            );
        }
    }

    #[test]
    fn test_policy_context_typed_data_none_omitted() {
        let ctx = PolicyContext {
            chain_id: "eip155:8453".into(),
            wallet_id: "w".into(),
            api_key_id: "k".into(),
            request_type: PolicyRequestType::SignTransaction,
            transaction: Some(TransactionContext {
                effects: vec![],
                raw_hex: "0x00".into(),
                data: None,
                chain_extra: None,
            }),
            spending: SpendingContext {
                daily_total: "0".into(),
                date: "2026-03-30".into(),
            },
            timestamp: "2026-03-30T12:00:00Z".into(),
            typed_data: None,
        };

        let json = serde_json::to_string(&ctx).unwrap();
        assert!(!json.contains("typed_data"));
    }

    #[test]
    fn test_policy_context_transaction_none_omitted() {
        let ctx = PolicyContext {
            chain_id: "eip155:8453".into(),
            wallet_id: "w".into(),
            api_key_id: "k".into(),
            request_type: PolicyRequestType::SignTypedData,
            transaction: None,
            spending: SpendingContext {
                daily_total: "0".into(),
                date: "2026-03-30".into(),
            },
            timestamp: "2026-03-30T12:00:00Z".into(),
            typed_data: None,
        };

        let json: serde_json::Value = serde_json::to_value(&ctx).unwrap();
        assert!(json.get("transaction").is_none());
        // The absent key is not what a policy should key off; request_type is.
        assert_eq!(json["request_type"], "sign_typed_data");
    }

    #[test]
    fn test_policy_request_type_serde() {
        for (variant, expected) in [
            (PolicyRequestType::SignTransaction, "sign_transaction"),
            (PolicyRequestType::SignMessage, "sign_message"),
            (PolicyRequestType::SignHash, "sign_hash"),
            (PolicyRequestType::SignTypedData, "sign_typed_data"),
            (PolicyRequestType::ReadBalance, "read_balance"),
        ] {
            assert_eq!(serde_json::to_value(variant).unwrap(), expected);
            assert_eq!(
                serde_json::from_value::<PolicyRequestType>(expected.into()).unwrap(),
                variant
            );
        }
    }
}
