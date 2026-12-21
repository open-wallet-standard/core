# Policy Engine

> How transaction policies are defined, evaluated, and enforced before any key material is touched.

## Access Model

```
sign_transaction(wallet, chain, tx, credential)
                                       │
                          ┌────────────┴────────────┐
                          │                          │
                     passphrase                 ows_key_...
                          │                          │
                     owner mode                 agent mode
                     no policy                  policies enforced
                     scrypt decrypt             HKDF decrypt
```

| Caller | Authentication | Policy Evaluation |
|---|---|---|
| **Owner** | Passphrase | **None.** Full access to all wallets. |
| **Agent** | `ows_key_...` token | **All policies attached to the API key** are evaluated. Every policy must allow (AND semantics). |

The credential itself determines the access tier. No bypass flags. The owner uses the passphrase; agents use tokens. Different agents get different tokens with different policies.

If the owner wants policy-constrained access for themselves, they create an API key and use the token instead of the passphrase.

## API Key Cryptography

### Token-as-capability

When the owner creates an API key, OWS decrypts the wallet secret using the owner's passphrase and **re-encrypts it under a key derived from the API token**. The encrypted copy is stored in the API key file. The agent presents the token with each signing request; the token serves as both authentication and decryption capability.

### Key derivation (HKDF-SHA256)

API tokens are 256-bit random values (`ows_key_<64 hex chars>`). HKDF-SHA256 is used to derive the encryption key:

```
token = ows_key_<random 256 bits, hex-encoded>
salt  = random 32 bytes (stored in CryptoEnvelope)
prk   = HKDF-Extract(salt, token)
key   = HKDF-Expand(prk, "ows-api-key-v1", 32)  →  AES-256-GCM key
```

The `CryptoEnvelope` struct is reused with a new KDF identifier:

```json
{
  "cipher": "aes-256-gcm",
  "cipherparams": { "iv": "..." },
  "ciphertext": "...",
  "auth_tag": "...",
  "kdf": "hkdf-sha256",
  "kdfparams": { "dklen": 32, "salt": "...", "info": "ows-api-key-v1" }
}
```

### Key creation flow

```bash
ows key create --name "claude-agent" --wallet agent-treasury --policy spending-limit
```

1. Owner enters wallet passphrase
2. OWS decrypts the wallet secret using scrypt(passphrase)
3. Generates random token: `T = "ows_key_" + hex(random 256 bits)`
4. Generates random salt S
5. Derives key: `K = HKDF-SHA256(S, T, "ows-api-key-v1", 32)`
6. Encrypts the wallet secret with K via AES-256-GCM
7. Stores key file with `token_hash: SHA256(T)`, policy IDs, and encrypted secret copy
8. Displays T once — owner provisions it to the agent
9. Zeroizes the decrypted secret from memory

### Agent signing flow

```
Agent calls: sign_transaction(wallet, chain, tx, "ows_key_a1b2c3...")

1. Detect ows_key_ prefix → agent mode
2. SHA256(token) → look up API key file
3. Check expires_at (if set)
4. Verify wallet is in key's wallet_ids scope
5. Load policies from key's policy_ids
6. Build `PolicyContext` (chain ID, wallet ID, API key ID, transaction context, spending context, timestamp)
7. Evaluate all policies (AND semantics, short-circuit on first deny)
8. If denied → return POLICY_DENIED error (key material never touched)
9. HKDF-SHA256(salt, token) → AES key → decrypt secret from key.wallet_secrets
10. Resolve the chain-specific signing key from that secret (HD derivation for mnemonic wallets, direct curve-key selection for private-key wallets)
11. Sign transaction
12. Zeroize decrypted secret and derived key
13. Return signature
```

### Revocation

Delete the API key file. The encrypted secret copy is gone. `SHA256(T)` matches nothing. The token is useless. The original wallet and other API keys are unaffected.

### Security properties

| Threat | Mitigation |
|---|---|
| Token stolen, no disk access | Useless — encrypted key file not accessible |
| Disk access, no token | Can't decrypt — HKDF + AES-256-GCM |
| Token + disk access | Can decrypt, but requires bypassing OWS process entirely |
| Owner passphrase changed | API keys unaffected (independently encrypted) |
| API key revoked | Encrypted copy deleted — token decrypts nothing |
| Multiple API keys | Independent encrypted copies; revoking one doesn't affect others |

## Declarative Policy Rules

These rule types are evaluated in-process (microseconds, no subprocess). Apart from `near_transaction_limits` on NEAR (see its limits below), per-transaction value caps and recipient allowlists are **not** implemented as declarative rules, and cumulative daily spend is not implemented on any chain; use an **`executable`** policy (see below) if you need that level of control.

### `allowed_chains`

Restricts which CAIP-2 chain IDs can be signed for.

```json
{ "type": "allowed_chains", "chain_ids": ["eip155:8453", "eip155:84532"] }
```

### `expires_at`

Time-bound access (compares `PolicyContext.timestamp` to this ISO-8601 string).

```json
{ "type": "expires_at", "timestamp": "2026-04-01T00:00:00Z" }
```

### `allowed_typed_data_contracts`

Restricts which smart contracts an API key can sign EIP-712 typed data for. The rule checks the `domain.verifyingContract` field of the typed data against an allowlist of addresses.

```json
{
  "type": "allowed_typed_data_contracts",
  "contracts": ["0x000000000022D473030F116dDEE9F6B43aC78BA3"]
}
```

**Behavior:**
- For `sign_message` and `sign_transaction` calls, this rule **passes through** (does not restrict).
- For `sign_typed_data` calls where the domain includes a `verifyingContract`, the address must be in the `contracts` list (case-insensitive comparison).
- For `sign_typed_data` calls where the domain **omits** `verifyingContract`, the rule **denies** — the contract cannot be verified.

**Example policy:**
```json
{
  "id": "permit2-only",
  "name": "Restrict to Permit2 typed data",
  "version": 1,
  "created_at": "2026-03-30T00:00:00Z",
  "rules": [
    { "type": "allowed_chains", "chain_ids": ["eip155:8453"] },
    { "type": "allowed_typed_data_contracts", "contracts": ["0x000000000022D473030F116dDEE9F6B43aC78BA3"] }
  ],
  "action": "deny"
}
```

### `near_transaction_limits`

Restricts what an API key can sign on NEAR (`near:*` chains): transactions and NEP-366 delegate actions. The rule reads what the NEAR signer decodes into `transaction.chain_extra` (see [NEAR](#near-transactions-and-delegate-actions) below).

```json
{
  "type": "near_transaction_limits",
  "receivers": ["usdc.example.near", "escrow.example.near"],
  "methods": ["ft_transfer", "ft_transfer_call", "storage_deposit"],
  "max_deposit": "1250000000000000000000",
  "max_ft_amount": { "usdc.example.near": "5000000" },
  "ft_receivers": ["merchant.example.near", "escrow.example.near"],
  "actions": ["function_call"]
}
```

| Field | Default | Meaning |
|---|---|---|
| `receivers` | any | The `receiver_id` of the transaction or delegate action must be one of these (exact match). |
| `methods` | any | Every `function_call` action's `method_name` must be one of these (exact match). |
| `max_deposit` | none | `total_deposit`, the yoctoNEAR the request attaches (`transfer` plus `function_call` deposits), must not exceed this decimal string. Inclusive. |
| `max_ft_amount` | none | NEP-141 tokens moved by `ft_transfer` and `ft_transfer_call`, keyed by token contract (the `receiver_id`), in the token's smallest unit as a decimal string. The request's transfers of that token are summed and the sum must not exceed the limit. Inclusive. When set, an `ft_transfer` or `ft_transfer_call` to a contract that is not listed, or whose arguments do not decode (no `nep141_transfer`), is denied. |
| `ft_receivers` | any | Every `ft_transfer` and `ft_transfer_call` must send the tokens to one of these accounts (`nep141_transfer.receiver_id`, exact match). `receivers` limits the token contract; this field limits who gets the tokens. When set, an `ft_transfer` or `ft_transfer_call` whose arguments do not decode is denied. |
| `actions` | `["transfer", "function_call"]` | Every action's type must be one of these: `create_account`, `deploy_contract`, `function_call`, `transfer`, `stake`, `add_key`, `delete_key`, `delete_account`, `delegate`. |

**Behavior:**
- Applies to `near:` chains, plus the 32-byte guard on `solana:` and `ton:` and the `sign_hash` denial on Ed25519 chains described below; every other chain passes through.
- `sign_transaction`, `signAndSend` and `signDelegateAction`: every listed limit must hold. A request the signer could not decode is denied.
- Limits are per request. The rule keeps no history, so it does not cap what an API key spends over time.
- Omitting `actions` still restricts: keys, contract code, staking and account deletion must be listed explicitly. An empty list (`"receivers": []`, `"methods": []`, `"max_ft_amount": {}`) allows nothing of that kind.
- `actions` beyond the defaults give up most of what the rule limits: `add_key` can add a full-access key that OWS never sees, `deploy_contract` lets later calls to the account run any action, `delete_account` sends the whole balance to a `beneficiary_id` that `receivers` does not check, and `stake` amounts are not deposits.
- `max_deposit` limits what is attached, not what the wallet spends: a `delete_account` sends the whole balance to `beneficiary_id` with a deposit of 0, which is why `delete_account` is not allowed by default. Token payments are limited by `max_ft_amount`, not `max_deposit` (a NEP-141 transfer attaches 1 yoctoNEAR).
- For an `ft_transfer_call`, the account in `ft_receivers` is the contract that runs `ft_on_transfer`, and that contract can credit someone else. NEAR Intents (`intents.near`), for example, credits the account named in `msg`, so listing `intents.near` allows paying any account through it. List only receivers that keep the tokens.
- `max_ft_amount` and `ft_receivers` read only `ft_transfer` and `ft_transfer_call`. A contract can move tokens through other methods (wNEAR's `near_withdraw`, for example); allow only the methods you mean with `methods`.
- `delegate` (relaying someone else's NEP-366 signed delegate action) checks only the outer action type: the inner actions are authorized by the delegate's own signature and run as its sender, so their token transfers do not count toward `max_ft_amount`. Their NEAR deposits, however, are prepaid by the relayer (nearcore's `total_deposit`), so they count toward `max_deposit`.
- `sign_message` is denied when the message is exactly 32 bytes. NEAR transactions and delegate actions are Ed25519 signatures over a SHA-256 digest, so a raw signature over 32 bytes could authorize any of them and bypass the rule. Messages of any other length pass, and so does `signNep413Message`, whose tagged pre-image is never 32 bytes.
- On `solana:` and `ton:` chains, `sign_message` and `sign_transaction` are denied when the bytes those chains sign are exactly 32 long (for Solana, the message after the signature slots). Both sign the caller's bytes as raw Ed25519, and a wallet imported from a raw Ed25519 private key uses the same key for them as for NEAR. Other payloads on those chains pass. OWS signs a TON transaction as the 32-byte cell hash the wallet expects, though, so a token carrying this rule cannot sign TON transactions.
- `sign_hash` is denied on NEAR and on every other Ed25519 chain, and on a chain OWS cannot resolve (defense in depth: OWS only signs raw hashes on secp256k1 chains); `sign_typed_data` and `read_balance` pass through.
- Unknown fields, a `null` limit, an unknown action type, or a `max_deposit` or `max_ft_amount` value that is not a decimal integer fail closed (the policy does not load, or the request is denied). Omit a field to leave it unrestricted.

**What the rule does not limit:**
- Other credentials. The rule binds the API keys whose policies carry it; the owner passphrase and other API keys are not limited. On a wallet imported from a raw Ed25519 private key, Solana and TON sign with the NEAR key, so an API key without this rule that can sign raw 32-byte payloads on `solana:` or `ton:` can produce a signature for any NEAR transaction. The same holds for every wallet that holds that key: OWS lets the same raw key be imported into more than one wallet. Every API key on any wallet that holds the same Ed25519 key, and that can sign on those chains, must carry this rule too, or be kept off them with `allowed_chains`. A wallet created from a mnemonic derives a different key per chain.
- Off-chain signatures. `sign_message` of any length other than 32 bytes and `signNep413Message` pass, whatever the recipient. Some contracts act on signed messages: NEAR Intents (`intents.near`), for example, executes signed transfers and withdrawals of the balances it holds, and accepts both NEP-413 messages and `raw_ed25519` payloads (a plain Ed25519 signature over the payload's JSON). A key that must not move such balances must not sign messages for them: an executable policy has to deny, or parse, raw `sign_message` on `near:` (and on `solana:` / `ton:` for a raw-imported key) as well as check a NEP-413 message's `chain_extra.recipient`.

## Custom Executable Policies

For anything declarative rules can't express — on-chain simulation, external API calls, complex business logic. Custom executables are the escape hatch.

### Protocol

```
echo '<PolicyContext JSON>' | /path/to/policy-executable
```

- The executable receives the full `PolicyContext` as a single JSON object on stdin
- The executable MUST write a single `PolicyResult` JSON object to stdout
- A non-zero exit code is treated as a denial
- Stderr is captured by the evaluation path and may be surfaced in denial details

### Evaluation order within a policy

A policy can have both `rules` (declarative) and `executable` (custom). When both are present:

1. Declarative rules evaluate first (in-process, fast)
2. If declarative rules deny → skip executable (no subprocess spawned)
3. If declarative rules allow → spawn executable for final verdict
4. Both must allow

Declarative rules act as a fast pre-filter. The executable only runs for requests that pass basic checks.

## Policy File Format

Policies are JSON files stored in `~/.ows/policies/`:

```json
{
  "id": "base-agent-limits",
  "name": "Base Agent Safety Limits",
  "version": 1,
  "created_at": "2026-03-22T10:00:00Z",
  "rules": [
    { "type": "allowed_chains", "chain_ids": ["eip155:8453", "eip155:84532"] },
    { "type": "expires_at", "timestamp": "2026-12-31T23:59:59Z" }
  ],
  "executable": null,
  "config": null,
  "action": "deny"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Unique policy identifier |
| `name` | string | yes | Human-readable policy name |
| `version` | integer | yes | Policy schema version (currently `1`) |
| `created_at` | string | yes | ISO 8601 creation timestamp |
| `rules` | array | no | Declarative rules (see above). Evaluated in-process. |
| `executable` | string | no | Absolute path to a custom policy executable |
| `config` | object | no | Static configuration passed to the executable via `PolicyContext.policy_config` |
| `action` | string | yes | Currently `"deny"` only. Denied policies block the request. |

A policy MUST have at least one of `rules` or `executable`. If `executable` is set, it MUST point to an executable file when the policy is evaluated.

## PolicyContext

The base JSON object available to policy evaluation:

```json
{
  "chain_id": "cip34:1-764824073",
  "wallet_id": "3198bc9c-6672-5ab3-d995-4942343ae5b6",
  "api_key_id": "7a2f1b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c",
  "request_type": "sign_transaction",
  "transaction": {
    "effects": [
      { "address": "addr1qx2f...", "diff": [["lovelace", "-4200000"]] },
      { "address": "addr1v9zk...", "diff": [["lovelace", "3000000"]] }
    ],
    "raw_hex": "84a400d9010281825820..."
  },
  "spending": {
    "daily_total": "50000000000000000",
    "date": "2026-03-22"
  },
  "timestamp": "2026-03-22T10:35:22Z"
}
```

| Field | Type | Always Present | Description |
|---|---|---|---|
| `chain_id` | string | yes | CAIP-2 chain identifier |
| `wallet_id` | string | yes | Wallet ID in scope for this request |
| `api_key_id` | string | yes | The ID of the API key making this request |
| `request_type` | string | yes | Which operation is being authorized: `sign_transaction`, `sign_message`, `sign_hash`, `sign_typed_data`, or `read_balance` (unsealing an account key to read balances, which produces no signature). **Branch on this**, not on which optional fields are populated. |
| `transaction` | object | no | The signing payload. Present for `sign_transaction`, `sign_message`, and `sign_hash`; omitted for `sign_typed_data`, which exposes its payload via `typed_data.raw_json` instead, and for `read_balance`, which signs nothing. See below. |
| `spending` | object | yes | Lightweight spending metadata currently exposed by the engine |
| `timestamp` | string | yes | ISO 8601 timestamp of the signing request |

For executable policies, the engine injects `policy_config` into the JSON payload when the policy file includes a `config` object.

### `transaction` (optional)

| Field | Type | Always Present | Description |
|---|---|---|---|
| `effects` | array | yes | Per-address asset movement the transaction causes. Empty on chains whose signer does not implement flow analysis. |
| `effects[].address` | string | yes | The address whose balance changes |
| `effects[].diff` | array | yes | `[asset, amount]` pairs. `amount` is a **signed decimal string** in the asset's smallest unit, so it has no upper bound — parse it with `int()` / `BigInt()`, never as a JSON number. The reserved asset id `"lovelace"` denotes ADA; a Cardano native asset is keyed by its hex policy id concatenated with its hex asset name. |
| `raw_hex` | string | yes | The raw unsigned payload: the transaction bytes for `sign_transaction`, the message bytes for `sign_message` (for a NEAR NEP-413 message, the tagged pre-image `borsh(2^31 + 413) \|\| borsh(payload)`), the pre-image for `sign_hash` |
| `chain_extra` | object | no | Chain-specific detail that `effects` cannot carry. Present only when a chain populates it; see the chain's own document (Cardano puts contingent collateral loss in `chain_extra.collateral_effects`; a NEAR NEP-413 message carries its decoded fields with `kind: "nep413_message"`, a NEAR transaction with `kind: "transaction"` and a NEAR NEP-366 delegate action with `kind: "nep366_delegate_action"`). |
| `data` | string | no | Reserved for calldata. Not populated by any chain in the reference implementation. |

Only chains whose signer overrides `make_transaction_context` fill `effects`; today that is Cardano. Everywhere else — EVM included — `effects` is empty and `raw_hex` is the whole payload, so a policy that needs parsed transaction fields has to decode `raw_hex` itself.

Midnight also leaves `effects` empty, but a cap can still see its movement. The wallet plans a Midnight transaction only after the first policy pass, then runs the key's policies a second time with its own wallet-relative movement, per execution segment, in `chain_extra.segment_effects`. A cap meant to cover Midnight reads that field at the second pass. It tells the first pass by what the request is, a `sign_transaction` on a `midnight:` chain, and never by `chain_extra` being absent: `chain_extra` is just as absent for a message signature, a balance read and every other chain the same wallet signs for, so a cap that allows whenever it is missing lets the key sign all of those without a limit. See "Effect-aware policies" in `docs/midnight.md`.

#### NEAR transactions and delegate actions

NEAR decodes the request but leaves `effects` empty, because a NEAR transaction's balance change is not determined by its bytes (gas refunds, `delete_account`, contract logic). For `sign_transaction` on a `near:` chain, `chain_extra` is the decoded Borsh `Transaction`. This is the `chain_extra` of a transaction near-api-js 7.3.1 built:

```json
{
  "kind": "transaction",
  "signer_id": "alice.near",
  "public_key": "ed25519:FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z",
  "nonce": "7",
  "receiver_id": "ft.example.near",
  "block_hash": "Bp3BbhbyBNoTt3LgewDgCezdiUAWKxiWq18vdj3PVUiS",
  "actions": [
    { "type": "function_call", "method_name": "storage_deposit", "args": "eyJhY2NvdW50X2lkIjoiYWxpY2UubmVhciJ9", "gas": "30000000000000", "deposit": "1250000000000000000000" },
    { "type": "function_call", "method_name": "ft_transfer", "args": "eyJyZWNlaXZlcl9pZCI6ImJvYi5uZWFyIiwiYW1vdW50IjoiNDIifQ==", "gas": "30000000000000", "deposit": "1",
      "nep141_transfer": { "receiver_id": "bob.near", "amount": "42" } },
    { "type": "transfer", "deposit": "10" }
  ],
  "total_deposit": "1250000000000000000011"
}
```

A NEP-366 delegate action (`signDelegateAction`, see [the signing interface](02-signing-interface.md)) has the same `receiver_id`, `actions` and `total_deposit` fields, with `kind: "nep366_delegate_action"`.

- Integers (`nonce`, `gas`, deposits, amounts) are decimal strings, `args` is base64, keys and hashes use NEAR's base58 forms, and contract code appears as `code_hash` (base58 SHA-256) plus `code_len`. Each action has the snake_case `type` listed for `near_transaction_limits`.
- `nep141_transfer` is present on an `ft_transfer` or `ft_transfer_call` whose `args` decode the way a near-sdk token contract decodes them: serde's derived `Deserialize` over an account-ID `receiver_id`, a string `amount` that `u128::from_str` parses, an optional `memo` and, for `ft_transfer_call`, a required `msg` (a JSON object, or the positional array form serde also accepts). A near-sdk contract refuses the call otherwise. The token is the `receiver_id` of the transaction or delegate action. `amount` is in the token's smallest unit, normalized to a plain decimal (`"+0042"` reads as `"42"`, as near-sdk reads it).
- A `delegate` action (a relayed signed delegate action) nests the delegate's `sender_id`, `receiver_id`, `actions`, `nonce`, `max_block_height` and `public_key`, plus its `signature`.
- `total_deposit` follows nearcore's `total_deposit`: the `transfer` and `function_call` deposits, including those inside a relayed delegate action, which the relayer prepays. It is what the request attaches, not what the wallet spends.
- Account IDs in a transaction are validated with nearcore's rules. Bytes that do not decode as a NEAR transaction, including transactions that use actions newer than `delegate` (global contracts, state init, gas keys, `DelegateV2`) or keys other than ed25519 and secp256k1, are refused before the policy pass, so an API token cannot sign them. The owner passphrase path signs any bytes.

> **Earlier versions documented `transaction.to` and `transaction.value`.** Both fields existed on the struct but were never populated by any chain, on any code path, so a policy reading them always saw `null`. They are removed in favour of `effects`; nothing that worked has stopped working.

### Migrating a policy that detects typed data

`transaction` used to be present on every request, with `raw_hex` set to `""` for `sign_typed_data`. It is now omitted for that operation, and **the direction in which an existing policy breaks depends on how it was written**:

| Policy style | Before | After |
|---|---|---|
| `payload["transaction"]["raw_hex"] == ""` | deny | `KeyError`, non-zero exit, **deny** |
| `payload.get("transaction", {}).get("raw_hex", "")` | deny | deny |
| `tx = payload.get("transaction") or {}` | deny | `None == ""` is False, **allow** |
| `const tx = ctx.transaction \|\| {}` | deny | `undefined === ""` is False, **allow** |

The defensively written script is the one that fails **open**. It does not raise, so the engine has nothing to catch, and a policy that blocks typed data signing today silently stops blocking it — with no error and no log entry.

Check `request_type` instead. It is always present, it names the operation directly, and a policy that reads it cannot be fooled by an optional field's absence:

```python
if ctx["request_type"] == "sign_typed_data":
    json.dump({"allow": False, "reason": "typed data signing is not permitted"}, sys.stdout)
```

Rust consumers are unaffected: the type change breaks at compile time.

### `typed_data` (optional)

Present only for `sign_typed_data` calls. Omitted entirely for `sign_message` and `sign_transaction`.

```json
{
  "typed_data": {
    "verifying_contract": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
    "domain_chain_id": 8453,
    "primary_type": "PermitSingle",
    "domain_name": "Permit2",
    "domain_version": "1",
    "raw_json": "{...full EIP-712 JSON...}"
  }
}
```

All fields except `primary_type` and `raw_json` are optional (the EIP-712 domain can omit any field). Executable policies can use `raw_json` to inspect the full typed data structure including message fields.

## PolicyResult

```json
{ "allow": true }
```

```json
{ "allow": false, "reason": "Daily spending limit exceeded: 0.95 / 1.0 ETH" }
```

| Field | Type | Required | Description |
|---|---|---|---|
| `allow` | boolean | yes | `true` to permit the transaction, `false` to deny |
| `reason` | string | no | Human-readable explanation returned in the denial path |

## Timeout and Failure Semantics

For custom executable policies only (declarative rules cannot fail in these ways):

| Scenario | Behavior |
|---|---|
| Executable exits with code 0, valid JSON on stdout | Use the `PolicyResult` as the verdict |
| Executable exits with non-zero code | **Deny.** Treat as `{ "allow": false }`. |
| Executable does not produce valid JSON on stdout | **Deny.** |
| Executable does not exit within 5 seconds | **Deny.** Kill the process. |
| Executable not found or not executable | **Deny.** |
| Unknown declarative rule type | **Deny.** Fail closed on unrecognized rules. |

The default-deny stance ensures that policy failures are never silently bypassed.

## Policy Actions

| Action | Behavior |
|---|---|
| `deny` | Block the transaction and return a `POLICY_DENIED` error |

## Policy Attachment

Policies are attached to API keys, not wallets. When an API key is created, it is scoped to specific wallets and policies:

```bash
# Create a policy
ows policy create --file base-agent-limits.json

# Create an API key with wallet scope and policy attachment
ows key create --name "claude-agent" --wallet agent-treasury --policy base-agent-limits
# => ows_key_a1b2c3d4e5f6...  (shown once, store securely)
```

An API key can have multiple policies attached. All attached policies are evaluated — every policy must allow the transaction for it to proceed (AND semantics). Evaluation short-circuits on the first denial.

## Example: Custom Spending Cap

Per-transaction value caps are not a declarative rule, so a cap is an executable policy over `transaction.effects`.

```python
#!/usr/bin/env python3
"""Cap the ADA one transaction may move out of the wallet's own addresses."""
import json, sys

ctx = json.load(sys.stdin)
config = ctx.get("policy_config") or {}
owned = set(config.get("addresses", []))
limit = int(config.get("max_lovelace_out", "0"))

if ctx["request_type"] == "sign_typed_data":
    # Typed data carries no transaction context, so a spending cap cannot bound it.
    json.dump({"allow": False, "reason": "typed data signing is not permitted"}, sys.stdout)
    sys.exit(0)

if ctx["request_type"] == "read_balance":
    # Reading balances moves nothing, so there is nothing to cap.
    json.dump({"allow": True}, sys.stdout)
    sys.exit(0)

tx = ctx["transaction"]

def outflow(effects):
    total = 0
    for effect in effects:
        if effect["address"] not in owned:
            continue
        for asset, amount in effect["diff"]:
            # amount is a signed decimal string, not a number
            if asset == "lovelace" and int(amount) < 0:
                total -= int(amount)
    return total

spent = outflow(tx["effects"])
# Collateral is consumed only if the transaction's scripts fail, and it never reduces
# the change output, so effects does not account for it. Count it against the cap.
at_risk = outflow((tx.get("chain_extra") or {}).get("collateral_effects", []))

if spent + at_risk > limit:
    json.dump({"allow": False,
               "reason": f"{spent + at_risk} lovelace out, cap is {limit}"}, sys.stdout)
else:
    json.dump({"allow": True}, sys.stdout)
```

The corresponding policy file:

```json
{
  "id": "ada-spend-cap",
  "name": "Max 5 ADA out per transaction",
  "version": 1,
  "created_at": "2026-03-22T10:00:00Z",
  "rules": [
    { "type": "allowed_chains", "chain_ids": ["cip34:1-764824073"] }
  ],
  "executable": "/home/user/.ows/plugins/policies/ada-spend-cap.py",
  "config": {
    "addresses": ["addr1qx2f..."],
    "max_lovelace_out": "5000000"
  },
  "action": "deny"
}
```

On a chain whose signer does not fill `effects`, the same policy has to decode `transaction.raw_hex` itself before it can decide anything about value.

## References

- [ERC-4337 Session Keys](https://eips.ethereum.org/EIPS/eip-4337)
