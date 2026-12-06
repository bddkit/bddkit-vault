//! `should allow` and `should deny`, against the in-memory Vault stub. Steps
//! are routed by their index in the whole table, as the host sends them.

use std::sync::atomic::Ordering;

use serde_json::Value;

use crate::reply;
use crate::steps::{self, Request};
use crate::test_stub::{Harness, Store, spawn_stub};

/// The capability checks follow the 14 KV, 13 transit, 7 transit key and 4
/// policy steps.
const ALLOW: u32 = 38;
const DENY: u32 = 39;

fn request(args: &[&str]) -> Request {
    Request {
        args: args.iter().map(ToString::to_string).collect(),
        docstring: None,
        table: None,
        ctx: reply::Ctx {
            artifacts_dir: std::env::temp_dir().display().to_string(),
            workspace_dir: std::env::temp_dir().display().to_string(),
            debug: false,
        },
    }
}

fn run(harness: &Harness, index: u32, capabilities: &str, path: &str) -> Value {
    serde_json::from_str(&steps::route(
        &harness.ctx(),
        index,
        &request(&[capabilities, path]),
    ))
    .expect("JSON reply")
}

fn asked(store: &Store) -> Vec<Vec<String>> {
    store.policies.asked()
}

fn assert_not_yet(reply: &Value, message: &str) {
    assert_eq!(reply["status"], "not_yet", "{reply}");
    // A mismatch is the default class of an assertion: no `class` key.
    assert!(reply.get("class").is_none(), "{reply}");
    assert_eq!(reply["error"], message, "{reply}");
}

fn assert_input(reply: &Value, contains: &[&str]) {
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    let error = reply["error"].as_str().expect("error");
    for part in contains {
        assert!(error.contains(part), "{part:?} not in {error}");
    }
}

#[test]
fn a_kv_v2_path_is_checked_on_the_data_path_per_capability() {
    let (address, store) = spawn_stub();
    store
        .policies
        .grant("secret/data/billing/stripe", &["read"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "read", "secret/billing/stripe");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store), [["secret/data/billing/stripe"]]);
    // `data/` and `metadata/` are added by the plugin, never taken from the path.
    let reply = run(&harness, DENY, "update, delete", "secret/billing/stripe");
    assert_eq!(reply["status"], "passed", "{reply}");
}

#[test]
fn list_goes_to_the_metadata_path_in_the_same_request() {
    let (address, store) = spawn_stub();
    store
        .policies
        .grant("secret/data/billing/stripe", &["read"]);
    store
        .policies
        .grant("secret/metadata/billing/stripe", &["list"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "read, list", "secret/billing/stripe");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(
        asked(&store),
        [[
            "secret/data/billing/stripe",
            "secret/metadata/billing/stripe"
        ]],
        "one request, both API paths"
    );
}

#[test]
fn an_allow_that_misses_a_capability_names_both_api_paths_and_what_vault_allows() {
    let (address, store) = spawn_stub();
    store
        .policies
        .grant("secret/data/billing/stripe", &["read"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "read, list", "secret/billing/stripe");
    assert_not_yet(
        &reply,
        "allow \"read, list\" on \"secret/billing/stripe\" (API paths \
         \"secret/data/billing/stripe\", \"secret/metadata/billing/stripe\"): \
         Vault allows [read] on \"secret/data/billing/stripe\", nothing on \"secret/metadata/billing/stripe\"",
    );
}

#[test]
fn a_deny_that_finds_an_allowed_capability_says_so() {
    let (address, store) = spawn_stub();
    store.policies.grant("secret/data/shop/db", &["read"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, DENY, "read, update", "secret/shop/db");
    assert_not_yet(
        &reply,
        "deny \"read, update\" on \"secret/shop/db\" (API path \"secret/data/shop/db\"): \
         Vault allows [read]",
    );
    // Both capabilities denied is the pass; one allowed is already a failure.
    let reply = run(&harness, DENY, "update, delete", "secret/shop/db");
    assert_eq!(reply["status"], "passed", "{reply}");
}

#[test]
fn root_allows_everything_and_a_token_with_nothing_is_denied_everything() {
    let (address, store) = spawn_stub();
    store.policies.grant("secret/data/admin", &["root"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "sudo", "secret/admin");
    assert_eq!(reply["status"], "passed", "{reply}");
    let reply = run(&harness, DENY, "read", "secret/admin");
    assert_not_yet(
        &reply,
        "deny \"read\" on \"secret/admin\" (API path \"secret/data/admin\"): Vault allows everything",
    );
    // No grant at all: the stub answers ["deny"], as the servers do.
    let reply = run(&harness, DENY, "read, list", "secret/other");
    assert_eq!(reply["status"], "passed", "{reply}");
    let reply = run(&harness, ALLOW, "read", "secret/other");
    assert_not_yet(
        &reply,
        "allow \"read\" on \"secret/other\" (API path \"secret/data/other\"): Vault allows nothing",
    );
}

#[test]
fn a_kv_v2_path_that_starts_with_data_or_metadata_is_refused_before_the_capabilities_request() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    for path in ["secret/data/billing/stripe", "secret/metadata/billing"] {
        let reply = run(&harness, DENY, "read", path);
        assert_input(&reply, &["vault kv", "data/"]);
    }
    assert!(asked(&store).is_empty());
    assert_eq!(
        store.mount_lookups.load(Ordering::SeqCst),
        1,
        "the guard needs the mount, so the lookup runs once"
    );
    // A KV key that is itself named `data` is no guard case: `vault kv get
    // secret/data` reads `secret/data/data`.
    let reply = run(&harness, DENY, "read", "secret/data");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store), [["secret/data/data"]]);
}

#[test]
fn a_path_on_a_kv_v1_mount_is_checked_as_written() {
    let (address, store) = spawn_stub();
    store.policies.grant("oldkv/app/x", &["read", "list"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "read, list", "oldkv/app/x");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store), [["oldkv/app/x"]]);
    // A KV v1 key that starts with `data/` is no guard case.
    let reply = run(&harness, DENY, "read", "oldkv/data/x");
    assert_eq!(reply["status"], "passed", "{reply}");
}

#[test]
fn a_mount_the_token_cannot_look_up_is_checked_as_written() {
    // The preflight answers 403 for a token with nothing under a KV mount and
    // for most transit paths; neither is an input error of the step.
    let (address, store) = spawn_stub();
    store.policies.grant("transit/keys/pii", &["read"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "read", "transit/keys/pii");
    assert_eq!(reply["status"], "passed", "{reply}");
    let reply = run(&harness, DENY, "update", "transit/keys/pii");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store)[0], ["transit/keys/pii"]);
    let reply = run(&harness, DENY, "read, list", "private/shop/db");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store)[2], ["private/shop/db"]);
}

#[test]
fn a_path_under_no_mount_is_checked_as_written() {
    // Both servers answer 403, not 404, to the lookup of an unmounted path.
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let reply = run(&harness, DENY, "read", "nowhere/x");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store), [["nowhere/x"]]);
}

#[test]
fn a_bad_name_or_an_empty_path_is_fatal_input_with_no_request() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    for capabilities in ["raed", "read, deny", "root", "<<cap>>", ""] {
        let reply = run(&harness, DENY, capabilities, "secret/shop/db");
        assert_input(&reply, &["capability"]);
    }
    let reply = run(&harness, DENY, "read", "  ");
    assert_input(&reply, &["path is empty"]);
    assert_eq!(store.mount_lookups.load(Ordering::SeqCst), 0);
    assert!(asked(&store).is_empty());
}

#[test]
fn a_path_that_changes_the_url_is_fatal_input() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let reply = run(&harness, DENY, "read", "secret/../sys/policy");
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    assert!(asked(&store).is_empty());
}

#[test]
fn a_server_that_does_not_answer_is_not_yet_transport() {
    let (address, _store) = spawn_stub();
    let mut harness = Harness::new(&address);
    harness.cfg.address = "http://127.0.0.1:1".to_string();
    for index in [ALLOW, DENY] {
        let reply = run(&harness, index, "read", "oldkv/x");
        assert_eq!(reply["status"], "not_yet", "{reply}");
        assert_eq!(reply["class"], "transport", "{reply}");
    }
}

#[test]
fn every_attempt_asks_the_server_again() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let reply = run(&harness, ALLOW, "read", "secret/shop/db");
    assert_eq!(reply["status"], "not_yet", "{reply}");
    store.policies.grant("secret/data/shop/db", &["read"]);
    let reply = run(&harness, ALLOW, "read", "secret/shop/db");
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(asked(&store).len(), 2);
}

#[test]
fn the_evidence_shows_every_exchange() {
    let (address, store) = spawn_stub();
    store.policies.grant("secret/data/shop/db", &["read"]);
    let harness = Harness::new(&address);
    let reply = run(&harness, DENY, "read", "secret/shop/db");
    let diagnostics = reply["diagnostics"].as_array().expect("diagnostics");
    // The mount lookup and the capabilities request.
    assert_eq!(diagnostics.len(), 2, "{reply}");
}

/// What `bddkit_validate_step` refuses, without a server and before the run.
#[test]
fn validate_refuses_a_name_nobody_has_and_lets_a_slot_through() {
    let args = |list: &str| vec![list.to_string(), "secret/shop/db".to_string()];
    for index in [ALLOW, DENY] {
        assert!(steps::validate(index, &args("read, list")).is_ok());
        assert!(steps::validate(index, &args("<<capability>>")).is_ok());
        let error = steps::validate(index, &args("read, raed")).unwrap_err();
        assert!(error.contains("\"raed\""), "{error}");
    }
    assert!(
        steps::validate(0, &args("raed")).is_ok(),
        "a KV step is no concern of this check"
    );
    assert!(steps::validate(DENY, &[]).is_ok());
    assert!(steps::validate(steps::step_count(), &args("raed")).is_ok());
}
