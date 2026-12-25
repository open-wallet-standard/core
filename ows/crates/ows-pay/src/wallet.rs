use crate::error::{PayError, PayErrorCode};
use ows_core::ChainType;

/// An account on any chain.
#[derive(Debug, Clone)]
pub struct Account {
    /// Address in the chain's native format (e.g. "0x..." for EVM, base58 for Solana).
    pub address: String,
}

/// Trait abstracting wallet access for payment operations.
///
/// Each method takes a CAIP-2 network identifier (e.g. `"eip155:8453"`,
/// `"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"`) to identify the chain.
///
/// The private key NEVER leaves the implementation — all signing happens
/// inside the wallet.
pub trait WalletAccess: Send + Sync {
    /// Chain families this wallet can operate on.
    fn supported_chains(&self) -> Vec<ChainType>;

    /// Get the account for a CAIP-2 network.
    fn account(&self, network: &str) -> Result<Account, PayError>;

    /// Sign a payment payload for the given scheme and network.
    ///
    /// The payload format depends on the scheme:
    /// - `"exact"`: EIP-712 typed data JSON (EVM chains)
    ///
    /// Returns the signature as a hex string with `0x` prefix.
    fn sign_payload(&self, scheme: &str, network: &str, payload: &str) -> Result<String, PayError>;

    /// Build and sign a send of `amount` (in the chain's smallest unit) of the
    /// native asset to `to`, and return the signed block WITHOUT publishing it.
    ///
    /// Used by schemes where the server publishes the payer's signed transfer
    /// (e.g. `"exact"` on `nano:mainnet`, whose payload is `{ "block": {...} }`
    /// per the x402nano exact scheme). Returns the block as JSON.
    ///
    /// The default implementation supports no chain.
    fn sign_native_send(
        &self,
        network: &str,
        to: &str,
        amount: &str,
    ) -> Result<serde_json::Value, PayError> {
        let _ = (to, amount);
        Err(PayError::new(
            PayErrorCode::UnsupportedChain,
            format!("wallet cannot sign native payments on {network}"),
        ))
    }
}
