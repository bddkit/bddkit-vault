//! The real `bddkit` binary and this crate's `cdylib`: the host's loader
//! accepts the library, reads its manifest, and runs it shared at more than
//! one worker.

#![allow(
    clippy::expect_used,
    reason = "`allow-*-in-tests` covers only `#[test]` functions, not the helpers here"
)]

mod common;

use common::{SEALED_ROLE_ID, bddkit, combined, project, run_with_junit, vault_project};
use serde_json::Value;

/// A plain `doctor` never calls `bddkit_init_instance` (eager or not): it is
/// a static check, so this address need not even resolve there. `doctor
/// --live` is a different story — it calls `bddkit_probe_config`, which
/// does dial this one, and is expected to fail doing so.
const MAIN_DOCTOR: &str = "    main:\n      address: \"http://127.0.0.1:1\"\n      method: token\n      token: dev-only-token\n";

/// `run` DOES call it, through the manifest's `eager_init`, so this one
/// needs a real server. `approle`, not `token`, so the run also exercises
/// the revoke-on-drop path (a `method: token` token is never revoked).
fn main_run(address: &str) -> String {
    format!(
        "    main:\n      address: \"{address}\"\n      method: approle\n      role_id: r\n      secret_id: s\n"
    )
}

fn path(p: &std::path::Path) -> &str {
    p.to_str().expect("utf-8 path")
}

#[test]
fn doctor_loads_the_library_and_lists_the_instance() {
    let bin = require_bddkit!();
    let cfg = project("doctor", MAIN_DOCTOR);
    let out = bddkit(&bin, &["doctor", "--config", path(&cfg)]);
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("vault main"), "{text}");
}

/// `doctor --live` goes through the real binary end to end: it must call
/// `bddkit_probe_config` (never `bddkit_init_instance`, so the revoke count
/// proves the probe's own revoke ran, not the eager-login one) and report
/// the instance as reachable with the server's detail text.
#[test]
fn doctor_live_probes_the_instance_and_leaves_no_token_behind() {
    let bin = require_bddkit!();
    let (address, revokes) = common::spawn_vault_stub();
    let cfg = project("doctor-live", &main_run(&address));
    let out = bddkit(&bin, &["doctor", "--config", path(&cfg), "--live"]);
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("Vault 2.2.2"), "{text}");
    assert_eq!(
        revokes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the probe's own token must be revoked"
    );
}

/// The four live-check failures all reach `doctor --live` through the same
/// path; this pins the one a real misconfigured address gives, as a
/// regression for the host wiring (the error classes themselves are
/// `probe.rs`'s own unit tests).
#[test]
fn doctor_live_reports_no_connection_by_name() {
    let bin = require_bddkit!();
    let cfg = project("doctor-live-dead", MAIN_DOCTOR);
    let out = bddkit(&bin, &["doctor", "--config", path(&cfg), "--live"]);
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("main"), "{text}");
    assert!(text.contains("no connection"), "{text}");
}

/// Like `project`, but with `default_vault` set: four declared instances
/// have no default of their own to infer, and the host refuses that at the
/// `plugins` stage before `vault`'s own checks are even reached.
fn four_instance_project(section: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("bddkit-vault-live-four-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("features")).expect("mkdir");
    std::fs::write(
        dir.join("features/only.feature"),
        "Feature: only\n  Scenario: one\n    Given set variable \"x\" to \"1\"\n",
    )
    .expect("feature");
    let config = dir.join("cfg.yaml");
    std::fs::write(
        &config,
        format!(
            "default_vault: dead\npaths: [{}]\nresources:\n  vault:\n{section}",
            dir.join("features")
                .display()
                .to_string()
                .replace('\\', "/")
        ),
    )
    .expect("config");
    config
}

/// The issue's own acceptance line: "each of the four errors is told
/// apart, with the server's message after the host's masking". One
/// config, four instances, one real binary, one `--live --json` run — the
/// four classes the stub can actually produce, each checked against the
/// `detail` the host prints for it, and the `rejected` instance's
/// `role_id` (a recorded secret, `config::raw_secrets`) proven masked.
#[test]
fn doctor_live_tells_the_four_failures_apart_with_the_servers_message_masked() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let https = address.replacen("http://", "https://", 1);
    let section = [
        "    dead:".to_string(),
        "      address: \"http://127.0.0.1:1\"".to_string(),
        "      method: token".to_string(),
        "      token: dev-only-token".to_string(),
        "    tls:".to_string(),
        format!("      address: \"{https}\""),
        "      method: token".to_string(),
        "      token: dev-only-token".to_string(),
        "    sealed:".to_string(),
        format!("      address: \"{address}\""),
        "      method: approle".to_string(),
        format!("      role_id: \"{SEALED_ROLE_ID}\""),
        "      secret_id: s".to_string(),
        "    rejected:".to_string(),
        format!("      address: \"{address}\""),
        "      method: approle".to_string(),
        "      role_id: role-id-0001".to_string(),
        "      secret_id: not-the-real-one".to_string(),
        String::new(),
    ]
    .join("\n");
    let cfg = four_instance_project(&section);
    let out = bddkit(
        &bin,
        &["doctor", "--config", path(&cfg), "--live", "--json"],
    );
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    let report: Value = serde_json::from_str(&String::from_utf8_lossy(&out.stdout))
        .unwrap_or_else(|e| panic!("--json emits JSON only ({e}): {text}"));
    let checks = report["checks"].as_array().expect("checks is an array");
    let detail_of = |target: &str| {
        checks
            .iter()
            .find(|c| c["stage"] == "vault" && c["target"] == target && c["probe"] == true)
            .unwrap_or_else(|| panic!("no live check for {target}: {text}"))["detail"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };

    let dead = detail_of("dead");
    assert!(dead.contains("no connection"), "{dead}");

    let tls = detail_of("tls");
    assert!(tls.contains("a TLS error"), "{tls}");

    let sealed = detail_of("sealed");
    assert!(sealed.contains("sealed"), "{sealed}");
    assert!(
        sealed.contains("Vault is sealed"),
        "the server's own message: {sealed}"
    );

    let rejected = detail_of("rejected");
    assert!(rejected.contains("the login was rejected"), "{rejected}");
    assert!(
        rejected.contains("invalid role ID"),
        "the server's own message: {rejected}"
    );
    assert!(
        rejected.contains("***"),
        "role_id is a recorded secret and must be masked: {rejected}"
    );
    assert!(
        !rejected.contains("role-id-0001"),
        "the raw role_id must never appear once masked: {rejected}"
    );
    assert!(
        !text.contains("role-id-0001"),
        "nor anywhere else in the report: {text}"
    );
}

#[test]
fn a_shared_plugin_loads_at_concurrency_two() {
    let bin = require_bddkit!();
    let (address, revokes) = common::spawn_vault_stub();
    let cfg = project("run", &main_run(&address));
    let out = bddkit(&bin, &["run", "--config", path(&cfg), "--concurrency", "2"]);
    let text = combined(&out);
    // A `shared` plugin that exported `bddkit_reset_scenario`,
    // `bddkit_select_instance` or `bddkit_failure_context` is refused here.
    // A non-zero exit here would also mean the eager login failed.
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert_eq!(
        revokes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the login token must be revoked once bddkit_drop_instance runs, not just exit 0"
    );
}

/// A sleeping feature instead of `project`'s instant one: an interrupted run
/// needs something still in flight when the signal lands.
fn sleeping_project(address: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("bddkit-vault-sigint-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("features")).expect("mkdir");
    std::fs::write(
        dir.join("features/sleep.feature"),
        "Feature: sleep\n  Scenario: wait\n    Given I sleep 30 seconds\n",
    )
    .expect("feature");
    let config = dir.join("cfg.yaml");
    std::fs::write(
        &config,
        format!(
            "paths: [{}]\nresources:\n  vault:\n{}",
            dir.join("features").display(),
            main_run(address)
        ),
    )
    .expect("config");
    config
}

/// The issue's own acceptance line, run end to end through the real
/// binary: a 404 on a `GET` (the server actually refused the request, not
/// this plugin's own finding) is `class: input` in the JUnit report, the
/// structured `http` diagnostic the host actually accepted and rendered
/// (so a wrong shape here would have silently fallen back to `class:
/// plugin`, which no unit test inside this plugin alone could catch), and
/// the real approle token never appears unmasked anywhere in the output —
/// only the host's own `***`.
#[test]
fn a_kv_action_refusal_through_the_real_host_is_class_input_and_the_token_stays_masked() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let feature = "Feature: kv\n  Scenario: missing\n    Given I read vault secret \"secret/nope\" field \"x\" into \"y\"\n";
    let cfg = vault_project("kv-input", &main_run(&address), feature);
    let (code, stdout, junit) = run_with_junit(&bin, &cfg);
    assert_eq!(code, 1, "{stdout}");
    assert!(junit.contains("type=\"input\""), "{junit}");
    assert!(
        junit.contains("404") || junit.contains("no such secret"),
        "the server's own refusal should be quoted: {junit}"
    );
    assert!(
        junit.contains("X-Vault-Token: ***"),
        "the structured http diagnostic's own header line, masked by the host: {junit}"
    );
    assert!(
        !stdout.contains("s.approle-tok") && !junit.contains("s.approle-tok"),
        "the real token must never appear unmasked: stdout={stdout} junit={junit}"
    );
}

/// Both forms of a transit step (`… into "<name>"` and the same with
/// `with context`) must be told apart by the real host: a step the host
/// cannot match is exit 2 before any request, while these reach the plugin
/// and fail there (the stub has no transit key), exit 1 with class `input`.
#[test]
fn a_transit_step_with_and_without_context_matches_through_the_real_host() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let feature = "Feature: transit\n  Scenario: plain\n    Given I encrypt \"hello\" with vault transit key \"pii\" into \"ct\"\n  Scenario: derived\n    Given I encrypt \"hello\" with vault transit key \"pii\" into \"ct\" with context \"acme\"\n";
    let cfg = vault_project("transit-match", &main_run(&address), feature);
    let (code, stdout, junit) = run_with_junit(&bin, &cfg);
    assert_eq!(code, 1, "{stdout}");
    assert_eq!(junit.matches("type=\"input\"").count(), 2, "{junit}");
    assert!(junit.contains("I create"), "{junit}");
}

/// The seven transit assertions, in the forms the epic names, are matched by
/// the real host and reach the plugin: `should use key version` needs no
/// server and passes, the other six fail there with class `input` (the stub
/// has no transit key).
#[test]
fn the_transit_assertions_match_through_the_real_host() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let ct = "vault:v1:YWJj";
    let steps = [
        format!("vault transit key \"pii\" should decrypt \"{ct}\" to \"x\""),
        format!("vault transit key \"pii\" should decrypt \"{ct}\" to \"x\" with context \"c\""),
        format!("vault transit key \"pii\" should not decrypt \"{ct}\""),
        format!("vault transit key \"pii\" should not decrypt \"{ct}\" with context \"c\""),
        format!("vault transit ciphertext \"{ct}\" should use key version 1"),
        "vault transit key \"pii\" should have latest version 1".to_string(),
        "vault transit key \"pii\" should have min decryption version 1".to_string(),
    ];
    let mut feature = "Feature: transit assertions\n".to_string();
    for (i, step) in steps.iter().enumerate() {
        feature.push_str(&format!("  Scenario: s{i}\n    Then {step}\n"));
    }
    let cfg = vault_project("transit-assert", &main_run(&address), &feature);
    let (code, stdout, junit) = run_with_junit(&bin, &cfg);
    assert_eq!(code, 1, "{stdout}");
    assert_eq!(junit.matches("type=\"input\"").count(), 6, "{junit}");
}

/// The seven key-management steps are matched by the real host, the plain
/// and the `with:` forms apart: none needs a key to exist except rotate,
/// set and destroy, which fail `input` on the stub's missing key, while the
/// four create and ensure forms reach the plugin, which fails there (the
/// stub has no transit routes), class `input` for all seven.
#[test]
fn the_transit_key_steps_match_through_the_real_host() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let table = "      | field | value |\n      | type  | aes256-gcm96 |\n";
    let steps = [
        "I create vault transit key \"pii\"".to_string(),
        format!("I create vault transit key \"pii\" with:\n{table}"),
        "I ensure vault transit key \"pii\"".to_string(),
        format!("I ensure vault transit key \"pii\" with:\n{table}"),
        "I rotate vault transit key \"pii\"".to_string(),
        "I set vault transit key \"pii\" min decryption version to 2".to_string(),
        "I destroy vault transit key \"pii\"".to_string(),
    ];
    let mut feature = "Feature: transit keys\n".to_string();
    for (i, step) in steps.iter().enumerate() {
        feature.push_str(&format!("  Scenario: s{i}\n    Given {step}\n"));
    }
    let cfg = vault_project("transit-keys", &main_run(&address), &feature);
    let (code, stdout, junit) = run_with_junit(&bin, &cfg);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        !stdout.contains("undefined") && !stdout.contains("no step matches"),
        "{stdout}"
    );
    assert_eq!(junit.matches("<testcase").count(), 7, "{junit}");
    assert_eq!(junit.matches("type=\"input\"").count(), 7, "{junit}");
}

/// The four policy steps are matched by the real host, the doc-string forms
/// apart from the plain ones; the stub has no policy routes, so each reaches
/// the plugin and fails there, class `input` for all four.
#[test]
fn the_policy_steps_match_through_the_real_host() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let doc =
        "      \"\"\"\n      path \"secret/data/a\" { capabilities = [\"read\"] }\n      \"\"\"\n";
    let steps = [
        format!("I create vault policy \"billing\":\n{doc}"),
        format!("I ensure vault policy \"billing\":\n{doc}"),
        "I delete vault policy \"billing\"".to_string(),
        "I ensure vault policy \"billing\" is absent".to_string(),
    ];
    let mut feature = "Feature: policies\n".to_string();
    for (i, step) in steps.iter().enumerate() {
        feature.push_str(&format!("  Scenario: s{i}\n    Given {step}\n"));
    }
    let cfg = vault_project("policies", &main_run(&address), &feature);
    let (code, stdout, junit) = run_with_junit(&bin, &cfg);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        !stdout.contains("undefined") && !stdout.contains("no step matches"),
        "{stdout}"
    );
    assert_eq!(junit.matches("<testcase").count(), 4, "{junit}");
    assert_eq!(junit.matches("type=\"input\"").count(), 4, "{junit}");
}

/// `allow` and `deny` are matched by the real host with and without the
/// optional `all of ` and with one or several capabilities; the stub has no
/// mount to answer for the path, so each reaches the plugin and fails there.
#[test]
fn the_capability_steps_match_through_the_real_host() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let steps = [
        "vault should allow \"read\" on \"secret/app/x\"",
        "vault should allow all of \"read, list\" on \"secret/app/x\"",
        "vault should deny \"update\" on \"secret/app/x\"",
        "vault should deny all of \"update, delete\" on \"secret/app/x\"",
    ];
    let mut feature = "Feature: capabilities\n".to_string();
    for (i, step) in steps.iter().enumerate() {
        feature.push_str(&format!("  Scenario: s{i}\n    Then {step}\n"));
    }
    let cfg = vault_project("capability-match", &main_run(&address), &feature);
    let (code, stdout, junit) = run_with_junit(&bin, &cfg);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        !stdout.contains("undefined") && !stdout.contains("no step matches"),
        "{stdout}"
    );
    assert_eq!(junit.matches("<testcase").count(), 4, "{junit}");
}

/// A capability name nobody has is refused before the first request (exit 2),
/// naming it and the known ones: a typo would otherwise be a `deny` that
/// passes for ever.
#[test]
fn an_unknown_capability_stops_the_run_before_any_request() {
    let bin = require_bddkit!();
    let (address, _revokes) = common::spawn_vault_stub();
    let feature = "Feature: capabilities\n  Scenario: typo\n    Then vault should deny \"raed\" on \"secret/app/x\"\n";
    let cfg = vault_project("capability-typo", &main_run(&address), feature);
    let (code, stdout, stderr) = common::run(&bin, &cfg, &[]);
    assert_eq!(code, 2, "{stdout}{stderr}");
    let text = format!("{stdout}{stderr}");
    assert!(text.contains("raed"), "{text}");
    assert!(text.contains("create, read, update"), "{text}");
}

/// A `shared` instance (`eager_init`) logged in, interrupted mid-scenario:
/// `bddkit_drop_instance` runs from the host's interrupt sweep rather than
/// from the normal end-of-run drain, and the issue names this path
/// explicitly ("a login token is revoked... on an interrupted run too").
/// Unix-only: sends a real SIGINT.
#[cfg(unix)]
#[test]
fn an_interrupted_run_still_revokes_the_login_token() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let bin = require_bddkit!();
    let (address, revokes) = common::spawn_vault_stub();
    let cfg = sleeping_project(&address);
    let mut child = Command::new(&bin)
        .args(["run", "--config", path(&cfg)])
        .arg("--bddkit-dir")
        .arg(common::lock_dir())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bddkit");

    // The host registers its interrupt handler synchronously before
    // printing this line (bddkit's own CLAUDE.md, "a signal before that is
    // the OS default"), so waiting for it is what makes the SIGINT land on
    // a run that can actually react to it instead of killing the process
    // outright.
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    for line in stdout.lines() {
        let line = line.expect("read stdout");
        if line.starts_with("run ") {
            break;
        }
    }

    let pid = child.id();
    let status = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill -INT");
    assert!(status.success(), "kill -INT failed");

    let output = child.wait_with_output().expect("wait");
    let text = combined(&output);
    assert_eq!(output.status.code(), Some(130), "{text}");
    assert_eq!(
        revokes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the login token must still be revoked on an interrupted run: {text}"
    );
}

#[test]
fn resource_fields_prints_the_declared_keys_with_their_types() {
    let bin = require_bddkit!();
    let cfg = project("fields", MAIN_DOCTOR);
    // `resource fields` takes no `--bddkit-dir`; the environment says it.
    let out = std::process::Command::new(&bin)
        .args(["resource", "fields", "--config", path(&cfg)])
        .env("BDDKIT_DIR", common::lock_dir())
        .output()
        .expect("bddkit");
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    for key in ["address", "method", "timeout_secs", "tls_server_name"] {
        assert!(text.contains(key), "{key} missing: {text}");
    }
    let timeout = text
        .lines()
        .find(|l| l.contains("timeout_secs"))
        .expect("a row");
    assert!(timeout.contains("number"), "{timeout}");
}
