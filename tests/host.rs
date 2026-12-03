//! The real `bddkit` binary and this crate's `cdylib`: the host's loader
//! accepts the library, reads its manifest, and runs it shared at more than
//! one worker.

#![allow(
    clippy::expect_used,
    reason = "`allow-*-in-tests` covers only `#[test]` functions, not the helpers here"
)]

mod common;

use common::{bddkit, combined, project};

/// `doctor` never calls `bddkit_init_instance` (eager or not): it is a
/// static check, so this address is never dialed and `main` need not even
/// resolve.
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
