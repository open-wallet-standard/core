use ows_core::Chain;

use crate::{audit, CliError};

pub fn parse_chain(value: &str) -> Result<Chain, String> {
    // The legacy "evm" alias defaults to Ethereum. Chain ID zero authorizes all chains.
    if value.eq_ignore_ascii_case("evm") {
        return Err("specify a particular EVM chain for an EIP-7702 authorization".into());
    }
    let chain = ows_core::parse_chain(value)?;
    let reference = chain.evm_chain_reference()?;
    if reference.starts_with('0') || !reference.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected a nonzero decimal EVM chain ID without leading zeros".into());
    }
    Ok(chain)
}

pub fn parse_nonce(value: &str) -> Result<u64, String> {
    let (digits, radix) = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => (hex, 16),
        None => (value, 10),
    };
    // The authorization increments the account nonce, so u64::MAX cannot be used.
    u64::from_str_radix(digits, radix)
        .ok()
        .filter(|&n| n < u64::MAX && !digits.starts_with('+'))
        .ok_or_else(|| "expected a decimal or 0x-prefixed nonce below 2^64 - 1".into())
}

pub fn run(
    chain: &Chain,
    wallet: &str,
    address: &str,
    nonce: u64,
    index: Option<u32>,
    json_output: bool,
) -> Result<(), CliError> {
    let passphrase = super::read_passphrase();
    let actor = audit::Actor::from_passphrase(Some(&passphrase));
    let result = ows_lib::sign_authorization(
        wallet,
        chain.chain_id,
        address,
        &nonce.to_string(),
        Some(&passphrase),
        index,
        None,
    );
    let outcome = match &result {
        Ok(_) => Some(audit::Outcome::Allowed),
        Err(err) => audit::denial(err),
    };
    if let Some(outcome) = outcome {
        if let Ok(info) = ows_lib::get_wallet(wallet, None) {
            audit::log_authorization_signed(&info.id, chain.chain_id, &actor, &outcome);
        }
    }
    let result = result?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", result.signature);
    }
    Ok(())
}
