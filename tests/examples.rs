//! The suites in `examples/`, run by the real `bddkit` binary against a real
//! server: this is "every integration test runs through FFI as the host
//! calls it" from issue #9.
//!
//! Needs `docker compose up --wait vault smocker` (or `openbao smocker`) and
//! `examples/setup.sh <addr> <smocker-admin-addr>` run once against it; set
//! `BDDKIT_VAULT_ADDR` to point at OpenBao's port (8300) instead of Vault's
//! default (8200).
//!
//! Without a reachable server the test skips. It hard-fails instead only
//! when `BDDKIT_VAULT_ADDR` is explicitly set under `CI`: the plain `test`
//! job's `cargo test --locked` runs this file too, but sets neither, so it
//! skips quietly there; the `integration` job sets both once a server is
//! actually up, so a server that went down between steps is a failure, not
//! a silent skip.

#![allow(
    clippy::expect_used,
    reason = "`allow-*-in-tests` covers only `#[test]` functions, not the helpers here"
)]

mod common;

use std::net::TcpStream;

use common::{bddkit, combined};

fn example_addr() -> String {
    std::env::var("BDDKIT_VAULT_ADDR").unwrap_or_else(|_| "http://127.0.0.1:8200".to_string())
}

/// Whether the server the examples are configured to use answers.
fn server_is_up() -> bool {
    let addr = example_addr();
    let host_port = addr
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let up = TcpStream::connect(host_port).is_ok();
    let must_not_skip =
        std::env::var_os("CI").is_some() && std::env::var_os("BDDKIT_VAULT_ADDR").is_some();
    assert!(
        up || !must_not_skip,
        "the example server at {addr} is not up, and CI must not skip: \
         docker compose up --wait vault smocker && examples/setup.sh {addr} http://127.0.0.1:8082"
    );
    if !up {
        eprintln!("SKIP: start the server examples/vault.yaml points at ({addr})");
    }
    up
}

#[test]
fn the_examples_pass_against_the_configured_server() {
    let bin = require_bddkit!();
    if !server_is_up() {
        return;
    }
    // `BDDKIT_VAULT_ADDR`, if the environment already carries it (OpenBao's
    // port instead of Vault's default), is inherited by the spawned process
    // as-is; `${BDDKIT_VAULT_ADDR:-...}` in examples/vault.yaml reads it.
    let out = bddkit(&bin, &["run", "--config", "examples/vault.yaml"]);
    let text = combined(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("failed: 0"), "{text}");
}
