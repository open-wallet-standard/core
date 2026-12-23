# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Validate Cardano submission responses against the locally computed transaction
  ID instead of accepting any 64-character response. Reject malformed or mismatched
  hashes, and accept matching JSON/bare hashes with surrounding whitespace or uppercase hex.

### Added
- NEAR NEP-413 message signing: `sign_nep413_message` (`signNep413Message` in Node) signs
  `sha256(borsh(2^31 + 413) || borsh({ message, nonce, recipient, callbackUrl }))`, byte-for-byte
  what `near-api-js` produces. In agent mode policies see a `sign_message` request whose `raw_hex`
  is the tagged pre-image, with the decoded fields in `chain_extra`
- NEAR NEP-366 delegate action signing: `sign_delegate_action` (`signDelegateAction` in Node) takes
  `borsh(DelegateAction)` and signs `sha256(borsh(2^30 + 366) || borsh(DelegateAction))`, byte-for-byte
  what `near-api-js` produces. The bytes must decode, must not nest another delegate action, and must
  name the wallet's key as `public_key`. In agent mode policies see a `sign_transaction` request whose
  `raw_hex` is the tagged pre-image, with the decoded delegate action in `chain_extra`
- NEAR transaction context for policies: in agent mode the NEAR signer decodes the Borsh
  `Transaction` (every action up to a relayed `delegate`) into `chain_extra` (`kind: "transaction"`,
  `receiver_id`, `actions` with method names and deposits, `total_deposit` in yoctoNEAR). In a
  transaction or a delegate action, an `ft_transfer` / `ft_transfer_call` whose arguments decode as a
  near-sdk token contract decodes them carries `nep141_transfer` (`receiver_id`, `amount`)
- `near_transaction_limits` declarative rule for `near:` chains, over transactions and delegate
  actions: allowed receivers, function-call methods and action types (default `transfer` and
  `function_call`), a `max_deposit` cap on attached yoctoNEAR, and a per-token `max_ft_amount` cap
  on NEP-141 transfers, and an `ft_receivers` allowlist for who receives those tokens. It also refuses 32-byte raw Ed25519 payloads on NEAR, Solana and TON, and
  raw hash signing on Ed25519 chains, which could otherwise carry a NEAR signature past it (an
  imported Ed25519 key is shared across those chains). A `null` limit is rejected
- Cardano support across mainnet, preprod and preview (`cip34:` CAIP-2 namespace):
  Ed25519-BIP32 curve with CIP-3 Icarus master-key derivation, CIP-1852 payment and
  stake paths, Shelley base/enterprise/reward addresses, CIP-8 COSE message signing,
  CBOR transaction signing and submission, and ADA/native-asset balance queries via
  Koios
- `PolicyContext.request_type` names the operation being authorized
  (`sign_transaction`, `sign_message`, `sign_hash`, `sign_typed_data`)
- `TransactionContext.effects`: per-address, per-asset movement a transaction causes,
  populated by chains whose signer implements flow analysis (Cardano today)
- `TransactionContext.chain_extra`: opaque per-chain JSON for detail `effects` cannot
  carry. Cardano reports contingent collateral loss in `chain_extra.collateral_effects`
- `ChainSigner`: `make_transaction_context`, `default_derivation_paths`, `encode_keys`,
  `verify_sign_message_address` and `transaction_context_needs_rpc`, all defaulted
- Optional `address` argument on `sign_message` / `sign_typed_data`, which refuses to
  sign for an address the key does not derive (`AddressMismatch`)

### Breaking

These are contract changes and warrant a major version; the number itself is set by
the release tag (`.github/workflows/version-bump.yml`).

Policy contract, as executable policies see it on stdin:

- `PolicyContext.transaction` is now **optional** and is omitted for `sign_typed_data`,
  which previously carried a `TransactionContext` with `raw_hex: ""`. **A policy that
  detected typed data by that empty string can fail open**: written as
  `tx = payload.get("transaction") or {}`, the `raw_hex == ""` test becomes false, so a
  policy that denied typed data signing now allows it, with no error and no log entry.
  Branch on `request_type == "sign_typed_data"` instead. See `docs/03-policy-engine.md`
  for the failure direction of each policy style. Rust consumers break at compile time.
- `TransactionContext.to` and `.value` are removed in favour of `effects`. Neither was
  ever populated by any chain, so a policy reading them always saw `null`.
- `TransactionEffect.diff` amounts are signed decimal **strings**, not integers: wei
  overflows an `i64` above ~9.22 ETH, and a JSON integer above 2^53 does not survive
  `JSON.parse`. Parse with `int()` / `BigInt()`.
- On NEAR, an API token only signs bytes that decode as a Borsh `Transaction`
  (`sign_transaction` / `sign_and_send` decode before the policy pass); the owner passphrase
  path still signs any bytes.

Rust API:

- `ChainSigner::sign_message` gains an `address: Option<&str>` parameter
- `ows_pay::fund::get_balances` gains an `rpc_url` parameter (required for Cardano)
- `BalanceInfo.value` and `.price` are `Option<f64>`, absent on chains without pricing
- `enforce_policy_and_decrypt_key` is split into `load_authorized_wallet` and
  `enforce_policies_and_decrypt_key`
- `signer_for_chain` now takes `&Chain` instead of `ChainType` (so Cardano can see the
  network reference), and both it and `signer_for_chain_type` return
  `Result<Box<dyn ChainSigner>, SignerError>`: Cardano rejects a `cip34:` reference it
  does not know (`SignerError::UnsupportedChain`) rather than assuming mainnet
- New enum variants break downstream exhaustive `match`es: `ChainType::Cardano`,
  `Curve::Ed25519Bip32`, `SignerError::{RpcError, UnsupportedChain}`,
  `PayErrorCode::InvalidData`, and `PolicyRule::NearTransactionLimits`

Node and Python SDKs — arity changes only. Every new parameter is at the **end** of
the list, so existing positional calls are unaffected:

- `sign_message(wallet, chain, message, passphrase?, encoding?, index?, vaultPath?, address?)`
- `sign_typed_data(wallet, chain, typedDataJson, passphrase?, index?, vaultPath?, address?)`
- `import_wallet_private_key(…, secp256k1Key?, ed25519Key?, ed25519Bip32Key?)`

## [0.2.18] - 2026-03-09

### Fixed
- Python bindings packaging

### Changed
- Updated README and website copy

## [0.2.17] - 2026-03

### Added
- TON wallet upgraded to v5r1

### Fixed
- Clippy and formatting cleanup

## [0.2.16] - 2026-03

### Added
- TON chain support (Ed25519, raw/bounceable addresses)
- SDK documentation for Node.js and Python

### Fixed
- Wallet import bug
- CLI improvements

## [0.2.15] - 2026-02

### Changed
- Improved install script reliability
- Updated website and install instructions

## [0.2.14] - 2026-02

### Fixed
- Node.js publishing scripts
- Install script during release periods

## [0.2.10 - 0.2.12] - 2026-02

### Fixed
- Python package release process
- npm CI publishing
- Install script fixes

## [0.2.9] - 2026-01

### Changed
- Updated Python bindings and GitHub workflow

## [0.2.8] - 2026-01

### Fixed
- Release script fixes across all platforms

### Added
- Publish flows for Node.js and Python bindings

## [0.2.0] - 2025-12

### Added
- Universal wallet layer with multi-chain support
- Native Node.js bindings via NAPI-RS
- Native Python bindings via PyO3/Maturin
- Release workflow with cross-compiled CLI binaries
- Pre-signing policy engine
- Chain-agnostic addressing (CAIP-2/CAIP-10)
- Support for EVM, Solana, Bitcoin, Cosmos, and Tron

### Changed
- Replaced SDK clients with native FFI bindings
- Reorganized CLI command framework

## [0.1.0] - 2025-11

### Added
- Initial wallet specification
- CLI implementation
- HD key derivation and signing
- Vault storage format
- Website and documentation
