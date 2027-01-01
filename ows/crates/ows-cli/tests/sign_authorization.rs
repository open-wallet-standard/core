use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

const DELEGATE: &str = "0x1111111111111111111111111111111111111111";
const REVOKE: &str = "0x0000000000000000000000000000000000000000";

fn command(home: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ows"));
    command
        .env_clear()
        .env("HOME", home.path())
        .args(["sign", "authorization"]);
    command
}

#[test]
fn signs_delegation_and_revocation_with_explicit_account_and_nonce() {
    let home = tempfile::tempdir().unwrap();
    let vault = home.path().join(".ows");
    let wallet = ows_lib::create_wallet("test", None, Some("test-pass"), Some(&vault)).unwrap();
    for (address, json) in [(DELEGATE, true), (REVOKE, false)] {
        let mut cmd = command(&home);
        cmd.env("OWS_PASSPHRASE", "test-pass").args([
            "--wallet",
            "test",
            "--chain",
            "31337",
            "--address",
            address,
            "--nonce",
            "0x10",
            "--index",
            "2",
        ]);
        if json {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success());
        let expected = ows_lib::sign_authorization(
            &wallet.id,
            "eip155:31337",
            address,
            "16",
            Some("test-pass"),
            Some(2),
            Some(&vault),
        )
        .unwrap();
        if json {
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result, serde_json::to_value(expected).unwrap());
        } else {
            assert_eq!(
                String::from_utf8(output.stdout).unwrap().trim(),
                expected.signature
            );
        }
    }
    let log = std::fs::read_to_string(vault.join("logs/audit.jsonl")).unwrap();
    assert_eq!(log.matches("actor=owner, outcome=allowed").count(), 2);
    assert!(!log.contains("test-pass"));
}

#[test]
fn api_key_policy_allow_and_deny_are_audited() {
    let home = tempfile::tempdir().unwrap();
    let vault = home.path().join(".ows");
    let wallet = ows_lib::create_wallet("test", None, None, Some(&vault)).unwrap();
    let policy = ows_core::Policy {
        id: "local-only".into(),
        name: "Local only".into(),
        version: 1,
        created_at: "2026-03-22T00:00:00Z".into(),
        rules: vec![ows_core::PolicyRule::AllowedChains {
            chain_ids: vec!["eip155:31337".into()],
        }],
        executable: None,
        config: None,
        action: ows_core::PolicyAction::Deny,
    };
    ows_lib::policy_store::save_policy(&policy, Some(&vault)).unwrap();
    let (token, _) = ows_lib::key_ops::create_api_key(
        "test-key",
        std::slice::from_ref(&wallet.id),
        &[policy.id],
        "",
        None,
        Some(&vault),
    )
    .unwrap();
    let sign = |chain: &str| {
        command(&home)
            .env("OWS_PASSPHRASE", &token)
            .args([
                "--wallet",
                &wallet.id,
                "--chain",
                chain,
                "--address",
                DELEGATE,
                "--nonce",
                "0",
            ])
            .output()
            .unwrap()
    };
    let allowed = sign("31337");
    assert!(allowed.status.success());
    let signature = String::from_utf8(allowed.stdout).unwrap();
    assert_eq!(signature.trim().len(), 130);
    let denied = sign("eip155:31338");
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let log = std::fs::read_to_string(vault.join("logs/audit.jsonl")).unwrap();
    assert!(!log.contains(&token));
    assert!(!log.contains(signature.trim()));
    let records: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(record["operation"], "sign_authorization");
        assert_eq!(record["wallet_id"], wallet.id);
    }
    assert_eq!(records[0]["chain_id"], "eip155:31337");
    assert_eq!(records[0]["details"], "actor=api_key, outcome=allowed");
    assert_eq!(records[1]["chain_id"], "eip155:31338");
    assert!(records[1]["details"]
        .as_str()
        .unwrap()
        .contains("actor=api_key, outcome=denied, policy=local-only"));
}

#[test]
fn requires_explicit_inputs_and_rejects_invalid_authorizations() {
    let home = tempfile::tempdir().unwrap();
    let args = [
        "--wallet",
        "test",
        "--chain",
        "31337",
        "--address",
        DELEGATE,
        "--nonce",
        "1",
    ];
    for i in (0..args.len()).step_by(2) {
        let missing = command(&home)
            .env("OWS_WALLET", "test")
            .args(&args[..i])
            .args(&args[i + 2..])
            .output()
            .unwrap();
        assert_eq!(missing.status.code(), Some(2));
        assert!(missing.stdout.is_empty());
    }
    for (index, invalid) in [
        (3, "evm"),
        (3, "solana"),
        (3, "0"),
        (3, "eip155:00"),
        (3, "eip155:0x0"),
        (5, "0x00"),
        (7, "0x"),
        (7, "18446744073709551615"),
        (7, "0x10000000000000000"),
    ] {
        let mut bad = args;
        bad[index] = invalid;
        let rejected = command(&home).args(bad).output().unwrap();
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&rejected.stderr).contains("wallet not found"));
    }
    assert!(!home.path().join(".ows/logs/audit.jsonl").exists());
}

#[test]
fn accepts_piped_evm_envelopes_without_echoing_bad_input() {
    use std::io::Write;
    use std::process::Stdio;
    let home = tempfile::tempdir().unwrap();
    let vault = home.path().join(".ows");
    ows_lib::create_wallet("test", None, None, Some(&vault)).unwrap();
    let run = |action: &str, text: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ows"))
            .env_clear()
            .env("HOME", home.path())
            .args([
                "sign", action, "--chain", "ethereum", "--wallet", "test", "--tx", "-", "--json",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let tx = format!(
        "0x04f83c01800102830186a094{}8080c0dbda0194{}01800102",
        "11".repeat(20),
        "22".repeat(20)
    );
    let signed = run("tx", &format!("{tx}\n"));
    assert!(signed.status.success());
    let result: Value = serde_json::from_slice(&signed.stdout).unwrap();
    assert_eq!(
        result["signature"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x")
            .len(),
        130
    );
    for op in ["tx", "send-tx"] {
        for invalid in ["", "0x123", "invalid-envelope", "0xc0\n0xff"] {
            let out = run(op, invalid);
            assert!(!out.status.success());
            assert!(out.stdout.is_empty());
            assert!(String::from_utf8_lossy(&out.stderr)
                .contains("expected one hex-encoded transaction"));
            assert!(!String::from_utf8_lossy(&out.stderr).contains("invalid-envelope"));
        }
    }
}
