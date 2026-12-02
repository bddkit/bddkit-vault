//! The real `bddkit` binary and this crate's `cdylib`: the host's loader
//! accepts the library, reads its manifest, and runs it shared at more than
//! one worker.

#![allow(
    clippy::expect_used,
    reason = "`allow-*-in-tests` covers only `#[test]` functions, not the helpers here"
)]

mod common;

use common::{bddkit, combined, project};

const MAIN: &str = "    main:\n      address: \"http://127.0.0.1:1\"\n      method: token\n      token: dev-only-token\n";

fn path(p: &std::path::Path) -> &str {
    p.to_str().expect("utf-8 path")
}

#[test]
fn doctor_loads_the_library_and_lists_the_instance() {
    let bin = require_bddkit!();
    let cfg = project("doctor", MAIN);
    let out = bddkit(&bin, &["doctor", "--config", path(&cfg)]);
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("vault main"), "{text}");
}

#[test]
fn a_shared_plugin_loads_at_concurrency_two() {
    let bin = require_bddkit!();
    let cfg = project("run", MAIN);
    let out = bddkit(&bin, &["run", "--config", path(&cfg), "--concurrency", "2"]);
    let text = combined(&out);
    // A `shared` plugin that exported `bddkit_reset_scenario`,
    // `bddkit_select_instance` or `bddkit_failure_context` is refused here.
    assert_eq!(out.status.code(), Some(0), "{text}");
}

#[test]
fn resource_fields_prints_the_declared_keys_with_their_types() {
    let bin = require_bddkit!();
    let cfg = project("fields", MAIN);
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
