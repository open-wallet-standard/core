use crate::commands::read_passphrase;
use crate::CliError;
use ows_core::ChainType;
use ows_lib::nano_rpc::NanoAccountInfo;
use ows_pay::{PayError, PayErrorCode};
use ows_signer::chains::nano::{build_state_block, nano_address, nano_pubkey_from_address};

/// Concrete WalletAccess backed by ows-lib.
struct OwsLibWallet {
    wallet_name: String,
    passphrase: String,
}

impl ows_pay::WalletAccess for OwsLibWallet {
    fn supported_chains(&self) -> Vec<ChainType> {
        if let Ok(info) = ows_lib::get_wallet(&self.wallet_name, None) {
            let mut chains = Vec::new();
            for acct in &info.accounts {
                let ns = acct.chain_id.split(':').next().unwrap_or("");
                if let Some(ct) = ChainType::from_namespace(ns) {
                    if !chains.contains(&ct) {
                        chains.push(ct);
                    }
                }
            }
            if chains.is_empty() {
                vec![ChainType::Evm]
            } else {
                chains
            }
        } else {
            vec![ChainType::Evm]
        }
    }

    fn account(&self, network: &str) -> Result<ows_pay::Account, ows_pay::PayError> {
        let info = ows_lib::get_wallet(&self.wallet_name, None).map_err(|e| {
            ows_pay::PayError::new(ows_pay::PayErrorCode::WalletNotFound, e.to_string())
        })?;
        let ns = network.split(':').next().unwrap_or("eip155");
        let acct = info
            .accounts
            .iter()
            .find(|a| a.chain_id.starts_with(&format!("{ns}:")))
            .ok_or_else(|| {
                ows_pay::PayError::new(
                    ows_pay::PayErrorCode::WalletNotFound,
                    format!("no {ns} account in wallet"),
                )
            })?;
        Ok(ows_pay::Account {
            address: acct.address.clone(),
        })
    }

    fn sign_payload(
        &self,
        scheme: &str,
        network: &str,
        payload: &str,
    ) -> Result<String, ows_pay::PayError> {
        match scheme {
            "exact" => {
                // EIP-712 typed data signing.
                // ows_lib::sign_typed_data accepts both names ("base") and CAIP-2 IDs.
                let result = ows_lib::sign_typed_data(
                    &self.wallet_name,
                    network,
                    payload,
                    Some(&self.passphrase),
                    None,
                    None,
                    None,
                )
                .map_err(|e| {
                    ows_pay::PayError::new(ows_pay::PayErrorCode::SigningFailed, e.to_string())
                })?;
                Ok(format!("0x{}", result.signature))
            }
            other => Err(ows_pay::PayError::new(
                ows_pay::PayErrorCode::ProtocolUnknown,
                format!("unsupported payment scheme: {other}"),
            )),
        }
    }

    fn sign_native_send(
        &self,
        network: &str,
        to: &str,
        amount: &str,
    ) -> Result<serde_json::Value, PayError> {
        let chain = ows_core::parse_chain(network)
            .map_err(|e| PayError::new(PayErrorCode::UnsupportedChain, e))?;
        if chain.chain_type != ChainType::Nano || chain.chain_id != "nano:mainnet" {
            return Err(PayError::new(
                PayErrorCode::UnsupportedChain,
                format!("native payments are not supported on {network}"),
            ));
        }

        let from = self.account(network)?.address;
        let rpc_url = ows_lib::resolve_rpc_url(chain.chain_id, chain.chain_type, None)
            .map_err(|e| PayError::new(PayErrorCode::InvalidInput, e.to_string()))?;
        let info = ows_lib::nano_rpc::account_info(&rpc_url, &from)
            .map_err(|e| PayError::new(PayErrorCode::HttpTransport, e.to_string()))?
            .ok_or_else(|| {
                PayError::new(
                    PayErrorCode::UnsupportedChain,
                    format!("nano account {from} has no balance (not opened)"),
                )
            })?;

        let block = nano_send_block(&from, &info, to, amount)?;

        // Sign only: the server verifies and publishes the block (x402nano exact).
        let signed = ows_lib::sign_transaction(
            &self.wallet_name,
            network,
            &hex::encode(block),
            Some(&self.passphrase),
            None,
            None,
        )
        .map_err(|e| PayError::new(PayErrorCode::SigningFailed, e.to_string()))?;
        let work = ows_lib::nano_rpc::work_generate(
            &rpc_url,
            &info.frontier,
            ows_lib::nano_rpc::SEND_DIFFICULTY,
        )
        .map_err(|e| PayError::new(PayErrorCode::HttpTransport, e.to_string()))?;
        nano_block_json(&block, &signed.signature, &work)
    }
}

/// The x402nano `payload.block` object for a signed 176-byte state block.
fn nano_block_json(
    block: &[u8; 176],
    signature: &str,
    work: &str,
) -> Result<serde_json::Value, PayError> {
    let invalid = |msg: String| PayError::new(PayErrorCode::InvalidData, msg);
    let key = |range: std::ops::Range<usize>| -> [u8; 32] {
        block[range].try_into().expect("32-byte field")
    };
    if hex::decode(signature).map(|b| b.len()) != Ok(64) {
        return Err(invalid(format!(
            "expected a 64-byte signature, got {signature:?}"
        )));
    }
    if work.len() != 16 || hex::decode(work).is_err() {
        return Err(invalid(format!(
            "expected 16 hex digits of work, got {work:?}"
        )));
    }
    let balance = u128::from_be_bytes(block[128..144].try_into().expect("16-byte balance"));
    let link = key(144..176);
    Ok(serde_json::json!({
        "type": "state",
        "account": nano_address(&key(32..64)),
        "previous": hex::encode_upper(&block[64..96]),
        "representative": nano_address(&key(96..128)),
        "balance": balance.to_string(),
        "link": hex::encode_upper(link),
        "link_as_account": nano_address(&link),
        "signature": signature.to_uppercase(),
        "work": work.to_lowercase(),
    }))
}

/// Build the unsigned 176-byte state block that sends `amount` raw from
/// `from` (whose current state is `info`) to `to`.
fn nano_send_block(
    from: &str,
    info: &NanoAccountInfo,
    to: &str,
    amount: &str,
) -> Result<[u8; 176], PayError> {
    let malformed = |msg: String| PayError::new(PayErrorCode::ProtocolMalformed, msg);
    let invalid = |msg: String| PayError::new(PayErrorCode::InvalidData, msg);

    let account = nano_pubkey_from_address(from)
        .ok_or_else(|| invalid(format!("invalid nano account address: {from}")))?;
    let link = nano_pubkey_from_address(to)
        .ok_or_else(|| malformed(format!("invalid nano payTo: {to}")))?;
    let representative = nano_pubkey_from_address(&info.representative).ok_or_else(|| {
        invalid(format!(
            "invalid representative from RPC: {}",
            info.representative
        ))
    })?;
    let previous: [u8; 32] = hex::decode(&info.frontier)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid(format!("invalid frontier from RPC: {}", info.frontier)))?;
    let balance: u128 = info
        .balance
        .parse()
        .map_err(|_| invalid(format!("invalid balance from RPC: {}", info.balance)))?;
    let amount: u128 = amount
        .parse()
        .ok()
        .filter(|a| *a > 0)
        .ok_or_else(|| malformed(format!("invalid nano amount: {amount:?}")))?;
    let new_balance = balance.checked_sub(amount).ok_or_else(|| {
        PayError::new(
            PayErrorCode::UnsupportedChain,
            format!("insufficient XNO balance: have {balance} raw, need {amount} raw"),
        )
    })?;

    Ok(build_state_block(
        &account,
        &previous,
        &representative,
        new_balance,
        &link,
    ))
}

/// `ows pay request <url> --wallet <name> [--method GET] [--body '{}']`
pub fn run(
    url: &str,
    wallet_name: &str,
    method: &str,
    body: Option<&str>,
    skip_passphrase: bool,
) -> Result<(), CliError> {
    let passphrase = if skip_passphrase {
        String::new()
    } else {
        read_passphrase().to_string()
    };

    let wallet = OwsLibWallet {
        wallet_name: wallet_name.to_string(),
        passphrase,
    };

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| CliError::InvalidArgs(format!("tokio: {e}")))?;

    let result = rt.block_on(ows_pay::pay(&wallet, url, method, body))?;

    if result.status < 400 {
        if let Some(ref payment) = result.payment {
            if !payment.amount.is_empty() {
                eprintln!(
                    "Paid {} on {} via {}",
                    payment.amount, payment.network, result.protocol
                );
            } else {
                eprintln!("Paid via {}", result.protocol);
            }
        }
    } else {
        if result.payment.is_some() {
            eprintln!("HTTP {} — payment rejected by server", result.status);
        } else {
            eprintln!("HTTP {}", result.status);
        }
    }

    println!("{}", result.body);
    Ok(())
}

/// `ows pay discover [--query <search>] [--limit N] [--offset N]`
pub fn discover(
    query: Option<&str>,
    limit: Option<u64>,
    offset: Option<u64>,
) -> Result<(), CliError> {
    let rt =
        tokio::runtime::Runtime::new().map_err(|e| CliError::InvalidArgs(format!("tokio: {e}")))?;

    let result = rt.block_on(ows_pay::discover(query, limit, offset))?;

    if result.services.is_empty() {
        eprintln!("No services found.");
        return Ok(());
    }

    eprintln!(
        "Showing {}-{} of {} services:\n",
        result.offset + 1,
        result.offset + result.services.len() as u64,
        result.total,
    );
    for svc in &result.services {
        println!(
            "  {:>8}  {:<8}  {}",
            svc.price, svc.network, svc.description
        );
        println!("  {:>8}  {:8}  {}", "", "", svc.url);
        println!();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(balance: &str) -> NanoAccountInfo {
        NanoAccountInfo {
            frontier: "11".repeat(32),
            balance: balance.to_string(),
            representative: nano_address(&[3u8; 32]),
        }
    }

    #[test]
    fn nano_send_block_debits_amount_and_links_destination() {
        let from = nano_address(&[1u8; 32]);
        let to = nano_address(&[2u8; 32]);
        let block = nano_send_block(&from, &info("1000"), &to, "250").unwrap();

        let expected = build_state_block(&[1u8; 32], &[0x11; 32], &[3u8; 32], 750, &[2u8; 32]);
        assert_eq!(block, expected);
    }

    #[test]
    fn nano_send_block_insufficient_balance_is_unsupported() {
        let from = nano_address(&[1u8; 32]);
        let to = nano_address(&[2u8; 32]);
        let err = nano_send_block(&from, &info("100"), &to, "250").unwrap_err();
        assert_eq!(err.code, PayErrorCode::UnsupportedChain);
    }

    #[test]
    fn nano_send_block_rejects_bad_destination_and_amount() {
        let from = nano_address(&[1u8; 32]);
        let to = nano_address(&[2u8; 32]);
        let err = nano_send_block(&from, &info("1000"), "0xabc", "1").unwrap_err();
        assert_eq!(err.code, PayErrorCode::ProtocolMalformed);
        for amount in ["0", "abc", ""] {
            let err = nano_send_block(&from, &info("1000"), &to, amount).unwrap_err();
            assert_eq!(err.code, PayErrorCode::ProtocolMalformed);
        }
    }

    #[test]
    fn sign_native_send_rejects_non_nano_before_touching_wallet() {
        let wallet = OwsLibWallet {
            wallet_name: "does-not-exist".into(),
            passphrase: String::new(),
        };
        let err = ows_pay::WalletAccess::sign_native_send(&wallet, "eip155:8453", "0xabc", "1")
            .unwrap_err();
        assert_eq!(err.code, PayErrorCode::UnsupportedChain);
    }

    #[test]
    fn sign_native_send_rejects_unknown_nano_network_before_touching_wallet() {
        let wallet = OwsLibWallet {
            wallet_name: "does-not-exist".into(),
            passphrase: String::new(),
        };
        let err = ows_pay::WalletAccess::sign_native_send(&wallet, "nano:testnet", "nano_1", "1")
            .unwrap_err();
        assert_eq!(err.code, PayErrorCode::UnsupportedChain);
    }

    #[test]
    fn nano_block_json_is_the_x402nano_block() {
        let from = nano_address(&[1u8; 32]);
        let to = nano_address(&[2u8; 32]);
        let block = nano_send_block(&from, &info("1000"), &to, "250").unwrap();
        let sig = "ab".repeat(64);
        let v = nano_block_json(&block, &sig, "0123456789ABCDEF").unwrap();
        assert_eq!(v["type"], "state");
        assert_eq!(v["account"], from);
        assert_eq!(v["previous"], "11".repeat(32));
        assert_eq!(v["representative"], nano_address(&[3u8; 32]));
        assert_eq!(v["balance"], "750");
        assert_eq!(v["link"], "02".repeat(32));
        assert_eq!(v["link_as_account"], to);
        assert_eq!(v["signature"], "AB".repeat(64));
        assert_eq!(v["work"], "0123456789abcdef");
        // The keys are exactly the x402nano exact-scheme block fields.
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "account",
                "balance",
                "link",
                "link_as_account",
                "previous",
                "representative",
                "signature",
                "type",
                "work"
            ]
        );
    }

    #[test]
    fn nano_block_json_refuses_bad_signature_or_work() {
        let from = nano_address(&[1u8; 32]);
        let to = nano_address(&[2u8; 32]);
        let block = nano_send_block(&from, &info("1000"), &to, "250").unwrap();
        assert!(nano_block_json(&block, "ab", "0123456789abcdef").is_err());
        assert!(nano_block_json(&block, &"ab".repeat(64), "xyz").is_err());
        assert!(nano_block_json(&block, &"ab".repeat(64), "0123456789abcdeg").is_err());
    }
}
