//! Nano RPC helpers (account_info, work_generate, process).
//!
//! Uses `curl` for HTTP, consistent with the rest of ows-lib (no added HTTP deps).

use crate::error::OwsLibError;
use std::process::Command;

/// Call a Nano RPC action via curl and return the parsed JSON response.
fn nano_rpc_call(
    rpc_url: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, OwsLibError> {
    let body_str = body.to_string();
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body_str,
            rpc_url,
        ])
        .output()
        .map_err(|e| OwsLibError::BroadcastFailed(format!("failed to run curl: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(OwsLibError::BroadcastFailed(format!(
            "Nano RPC call failed: {stderr}"
        )));
    }

    let resp_str = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&resp_str)?;

    // Check for Nano RPC error field
    if let Some(error) = parsed.get("error") {
        let msg = error.as_str().unwrap_or("unknown error");
        return Err(OwsLibError::BroadcastFailed(format!(
            "Nano RPC error: {msg}"
        )));
    }

    Ok(parsed)
}

/// Account info from the Nano network.
#[derive(Debug, Clone)]
pub struct NanoAccountInfo {
    /// Current frontier (head block hash), hex-encoded.
    pub frontier: String,
    /// Current balance in raw (decimal string).
    pub balance: String,
    /// Representative nano_ address.
    pub representative: String,
}

/// Query `account_info` for a Nano account.
///
/// Returns `None` if the account is not yet opened (no blocks published).
pub fn account_info(rpc_url: &str, account: &str) -> Result<Option<NanoAccountInfo>, OwsLibError> {
    let body = serde_json::json!({
        "action": "account_info",
        "account": account,
        "representative": "true"
    });

    match nano_rpc_call(rpc_url, &body) {
        Ok(resp) => {
            let frontier = resp["frontier"]
                .as_str()
                .ok_or_else(|| {
                    OwsLibError::BroadcastFailed("no frontier in account_info response".into())
                })?
                .to_string();
            let balance = resp["balance"]
                .as_str()
                .ok_or_else(|| {
                    OwsLibError::BroadcastFailed("no balance in account_info response".into())
                })?
                .to_string();
            let representative = resp["representative"]
                .as_str()
                .ok_or_else(|| {
                    OwsLibError::BroadcastFailed(
                        "no representative in account_info response".into(),
                    )
                })?
                .to_string();

            Ok(Some(NanoAccountInfo {
                frontier,
                balance,
                representative,
            }))
        }
        Err(OwsLibError::BroadcastFailed(msg)) if msg.contains("Account not found") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Request proof-of-work from a single RPC endpoint.
fn work_generate_single(
    rpc_url: &str,
    hash: &str,
    difficulty: &str,
) -> Result<String, OwsLibError> {
    let body = serde_json::json!({
        "action": "work_generate",
        "hash": hash,
        "difficulty": difficulty
    });

    let resp = nano_rpc_call(rpc_url, &body)?;

    resp["work"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| OwsLibError::BroadcastFailed("no work in work_generate response".into()))
}

/// Default PoW fallback endpoint, tried when the primary RPC fails work_generate.
const FALLBACK_WORK_URL: &str = "https://rpc.nano.to";

/// Request proof-of-work with multi-endpoint fallback.
///
/// Tries endpoints in order:
/// 1. The primary `rpc_url`
/// 2. URLs from `NANO_WORK_URL` env var (semicolon-separated URLs)
/// 3. Built-in fallback endpoint
///
/// All remote errors are collected and logged to stderr. Work a remote returns
/// is checked against `difficulty` and skipped if it falls short. If every
/// remote fails, the work is computed on this machine (see [`cpu_work_generate`]),
/// unless `NANO_CPU_POW=0` is set.
pub fn work_generate(rpc_url: &str, hash: &str, difficulty: &str) -> Result<String, OwsLibError> {
    let mut endpoints: Vec<String> = vec![rpc_url.to_string()];

    if let Ok(urls) = std::env::var("NANO_WORK_URL") {
        for url in urls.split(';') {
            let url = url.trim();
            if !url.is_empty() && url != rpc_url {
                endpoints.push(url.to_string());
            }
        }
    }

    if !endpoints.iter().any(|e| e == FALLBACK_WORK_URL) {
        endpoints.push(FALLBACK_WORK_URL.to_string());
    }

    let mut last_error = None;

    for endpoint in &endpoints {
        match work_generate_single(endpoint, hash, difficulty) {
            Ok(work) if work_meets(hash, &work, difficulty)? => return Ok(work),
            Ok(work) => {
                eprintln!("  PoW from {endpoint} does not reach {difficulty}: {work}");
                last_error = Some(OwsLibError::BroadcastFailed(format!(
                    "work {work} from {endpoint} is below difficulty {difficulty}"
                )));
            }
            Err(e) => {
                eprintln!("  PoW failed on {endpoint}: {e}");
                last_error = Some(e);
            }
        }
    }

    if std::env::var("NANO_CPU_POW")
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
    {
        eprintln!("  computing PoW on this machine");
        return cpu_work_generate(hash, difficulty);
    }

    Err(last_error
        .unwrap_or_else(|| OwsLibError::BroadcastFailed("no PoW endpoints available".into())))
}

fn parse_root(hash: &str) -> Result<[u8; 32], OwsLibError> {
    let bytes = hex::decode(hash.trim())
        .map_err(|e| OwsLibError::BroadcastFailed(format!("invalid work root {hash}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| OwsLibError::BroadcastFailed(format!("work root {hash} is not 32 bytes")))
}

fn parse_u64(value: &str) -> Result<u64, OwsLibError> {
    let value = value.trim();
    if value.len() != 16 {
        return Err(OwsLibError::BroadcastFailed(format!(
            "{value} is not 8 bytes of hex"
        )));
    }
    u64::from_str_radix(value, 16)
        .map_err(|e| OwsLibError::BroadcastFailed(format!("invalid hex {value}: {e}")))
}

/// The value of a work nonce for a root: blake2b-64 over the nonce
/// (little-endian) followed by the root, read as a little-endian u64.
fn work_value(root: &[u8; 32], nonce: u64) -> u64 {
    use blake2::digest::{Update, VariableOutput};
    let mut hasher = blake2::Blake2bVar::new(8).expect("8 is a valid blake2b output size");
    hasher.update(&nonce.to_le_bytes());
    hasher.update(root);
    let mut out = [0u8; 8];
    hasher
        .finalize_variable(&mut out)
        .expect("output buffer has the requested size");
    u64::from_le_bytes(out)
}

/// Whether `work` (16 hex digits, as in a block's `work` field) reaches
/// `difficulty` for the root `hash`.
pub fn work_meets(hash: &str, work: &str, difficulty: &str) -> Result<bool, OwsLibError> {
    Ok(work_value(&parse_root(hash)?, parse_u64(work)?) >= parse_u64(difficulty)?)
}

/// Compute proof of work on this machine, one thread per available core.
///
/// Each thread starts from its own random nonce and counts up; the first nonce
/// whose value reaches `difficulty` is returned as 16 hex digits.
pub fn cpu_work_generate(hash: &str, difficulty: &str) -> Result<String, OwsLibError> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};

    let root = parse_root(hash)?;
    let threshold = parse_u64(difficulty)?;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let found = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();

    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let mut start = [0u8; 8];
        getrandom::getrandom(&mut start)
            .map_err(|e| OwsLibError::BroadcastFailed(format!("no randomness for PoW: {e}")))?;
        let found = Arc::clone(&found);
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let mut nonce = u64::from_le_bytes(start);
            while !found.load(Ordering::Relaxed) {
                // Check the flag every 4096 nonces, not on every hash.
                for _ in 0..4096 {
                    if work_value(&root, nonce) >= threshold {
                        found.store(true, Ordering::Relaxed);
                        let _ = tx.send(nonce);
                        return;
                    }
                    nonce = nonce.wrapping_add(1);
                }
            }
        }));
    }
    drop(tx);

    let nonce = rx
        .recv()
        .map_err(|_| OwsLibError::BroadcastFailed("PoW threads stopped without work".into()))?;
    found.store(true, Ordering::Relaxed);
    for handle in handles {
        let _ = handle.join();
    }
    Ok(format!("{nonce:016x}"))
}

/// Publish a block to the Nano network via `process` RPC.
///
/// Returns the block hash on success.
pub fn process_block(
    rpc_url: &str,
    block_json: &serde_json::Value,
    subtype: &str,
) -> Result<String, OwsLibError> {
    let body = serde_json::json!({
        "action": "process",
        "json_block": "true",
        "subtype": subtype,
        "block": block_json
    });

    let resp = nano_rpc_call(rpc_url, &body)?;

    resp["hash"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| OwsLibError::BroadcastFailed(format!("no hash in process response: {resp}")))
}

/// PoW difficulty thresholds (as hex strings for work_generate RPC).
pub const SEND_DIFFICULTY: &str = "fffffff800000000";
pub const RECEIVE_DIFFICULTY: &str = "fffffe0000000000";

#[cfg(test)]
mod tests {
    use super::*;

    // Mainnet receive blocks: previous block hash, work, and the work's value.
    const MAINNET: [(&str, &str, u64); 2] = [
        (
            "4270F4FB3A820FE81827065F967A9589DF5CA860443F812D21ECE964AC359E05",
            "7202df8a7c380578",
            0xffffffd79dae6c80,
        ),
        (
            "6E5404423E7DDD30A0287312EC79DFF5B2841EADCD5082B9A035BCD5DB4301B6",
            "f9cd475c7c684bc5",
            0xffffffc970f79684,
        ),
    ];

    #[test]
    fn work_value_matches_mainnet_blocks() {
        for (root, work, value) in MAINNET {
            let root = parse_root(root).unwrap();
            assert_eq!(work_value(&root, parse_u64(work).unwrap()), value);
        }
    }

    #[test]
    fn work_meets_compares_against_difficulty() {
        let (root, work, _) = MAINNET[0];
        // 0xffffffd79dae6c80 is above the receive threshold and below the send threshold.
        assert!(work_meets(root, work, RECEIVE_DIFFICULTY).unwrap());
        assert!(!work_meets(root, work, SEND_DIFFICULTY).unwrap());
    }

    #[test]
    fn work_meets_rejects_malformed_input() {
        assert!(work_meets("00", "0000000000000000", RECEIVE_DIFFICULTY).is_err());
        assert!(work_meets(MAINNET[0].0, "123", RECEIVE_DIFFICULTY).is_err());
    }

    #[test]
    fn cpu_work_generate_reaches_difficulty() {
        let root = "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948";
        // A low difficulty keeps the test fast in debug builds.
        let difficulty = "ffff000000000000";
        let work = cpu_work_generate(root, difficulty).unwrap();
        assert_eq!(work.len(), 16);
        assert!(work_meets(root, &work, difficulty).unwrap());
    }
}
