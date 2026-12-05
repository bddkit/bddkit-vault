//! Transit key management, against the in-memory Vault stub. Steps are
//! routed by their index in the whole table, as the host sends them.

use std::sync::atomic::Ordering;

use serde_json::Value;

use crate::reply;
use crate::steps::{self, Request};
use crate::test_stub::{Harness, spawn_stub};

/// The key-management steps follow the 14 KV and 13 transit steps.
const CREATE: u32 = 27;
const CREATE_WITH: u32 = 28;
const ENSURE: u32 = 29;
const ENSURE_WITH: u32 = 30;
const ROTATE: u32 = 31;
const SET_MIN: u32 = 32;
const DESTROY: u32 = 33;
/// Steps of the transit family these tests lean on.
const ENCRYPT: u32 = 14;
const ENCRYPT_CONTEXT: u32 = 15;
const SHOULD_NOT_DECRYPT: u32 = 22;
const SHOULD_HAVE_LATEST: u32 = 25;

fn run(harness: &Harness, index: u32, args: &[&str], table: &[[&str; 2]]) -> Value {
    let request = Request {
        args: args.iter().map(ToString::to_string).collect(),
        docstring: None,
        table: (!table.is_empty()).then(|| {
            std::iter::once(["field", "value"])
                .chain(table.iter().copied())
                .map(|row| row.iter().map(ToString::to_string).collect())
                .collect()
        }),
        ctx: reply::Ctx {
            artifacts_dir: std::env::temp_dir().display().to_string(),
            workspace_dir: std::env::temp_dir().display().to_string(),
            debug: false,
        },
    };
    serde_json::from_str(&steps::route(&harness.ctx(), index, &request)).expect("JSON reply")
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
fn create_makes_an_absent_key_with_the_servers_defaults() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let reply = run(&harness, CREATE, &["pii"], &[]);
    assert_eq!(reply["status"], "passed", "{reply}");
    let keys = store.transit.lock();
    let key = keys.get("pii").expect("created");
    assert_eq!(key.kind, "aes256-gcm96");
    assert!(!key.derived && !key.exportable);
}

#[test]
fn create_on_an_existing_key_fails_input_and_sends_no_write() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let reply = run(&harness, CREATE_WITH, &["pii"], &[["derived", "true"]]);
    assert_input(&reply, &["already exists", "I ensure"]);
    assert_eq!(store.transit.key_writes.load(Ordering::SeqCst), 0);
    assert!(!store.transit.lock()["pii"].derived, "left untouched");
}

#[test]
fn create_with_derived_gives_a_key_that_needs_a_context() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let created = run(
        &harness,
        CREATE_WITH,
        &["pii"],
        &[["derived", "true"], ["type", "chacha20-poly1305"]],
    );
    assert_eq!(created["status"], "passed", "{created}");
    let plain = run(&harness, ENCRYPT, &["hello", "pii", "ct"], &[]);
    assert_input(&plain, &["context"]);
    let derived = run(
        &harness,
        ENCRYPT_CONTEXT,
        &["hello", "pii", "ct", "acme"],
        &[],
    );
    assert_eq!(derived["status"], "passed", "{derived}");
}

#[test]
fn ensure_creates_an_absent_key_and_passes_on_an_equal_one_without_a_write() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let created = run(&harness, ENSURE_WITH, &["pii"], &[["type", "aes256-gcm96"]]);
    assert_eq!(created["status"], "passed", "{created}");
    assert_eq!(store.transit.key_writes.load(Ordering::SeqCst), 1);
    let again = run(
        &harness,
        ENSURE_WITH,
        &["pii"],
        &[["type", "aes256-gcm96"], ["exportable", "false"]],
    );
    assert_eq!(again["status"], "passed", "{again}");
    let bare = run(&harness, ENSURE, &["pii"], &[]);
    assert_eq!(bare["status"], "passed", "{bare}");
    assert_eq!(
        store.transit.key_writes.load(Ordering::SeqCst),
        1,
        "no second write"
    );
}

#[test]
fn ensure_names_every_differing_parameter_with_both_values() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let reply = run(
        &harness,
        ENSURE_WITH,
        &["pii"],
        &[
            ["type", "rsa-4096"],
            ["derived", "true"],
            ["exportable", "false"],
        ],
    );
    assert_input(
        &reply,
        &[
            r#"type is "aes256-gcm96" on the key, "rsa-4096" in the step"#,
            "derived is false on the key, true in the step",
        ],
    );
    assert!(
        !reply["error"]
            .as_str()
            .expect("error")
            .contains("exportable"),
        "an equal parameter is not a difference: {reply}"
    );
    assert_eq!(store.transit.key_writes.load(Ordering::SeqCst), 0);
}

#[test]
fn a_bad_table_fails_input_before_any_request() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let tables: [&[[&str; 2]]; 4] = [
        &[["colour", "red"]],
        &[["derived", "true"], ["derived", "false"]],
        &[["derived", "yes"]],
        &[["type", " "]],
    ];
    for index in [CREATE_WITH, ENSURE_WITH] {
        for table in tables {
            let reply = run(&harness, index, &["pii"], table);
            assert_input(&reply, &[]);
            assert_eq!(reply["diagnostics"], serde_json::json!([]), "{reply}");
        }
    }
    assert!(store.transit.lock().is_empty());
}

#[test]
fn a_forbidden_key_read_stops_create_instead_of_guessing() {
    let (address, store) = spawn_stub();
    store.transit.refuse_key_read.store(true, Ordering::SeqCst);
    let harness = Harness::new(&address);
    let reply = run(&harness, CREATE, &["pii"], &[]);
    assert_input(&reply, &["reading"]);
    assert_eq!(store.transit.key_writes.load(Ordering::SeqCst), 0);
}

#[test]
fn rotate_publishes_the_new_latest_version() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let first = run(&harness, ROTATE, &["pii"], &[]);
    assert_eq!(first["status"], "passed", "{first}");
    assert_eq!(first["vars"]["vault_transit_key_version"], "2");
    let second = run(&harness, ROTATE, &["pii"], &[]);
    assert_eq!(second["vars"]["vault_transit_key_version"], "3");
    let latest = run(&harness, SHOULD_HAVE_LATEST, &["pii", "3"], &[]);
    assert_eq!(latest["status"], "passed", "{latest}");
}

#[test]
fn rotate_of_a_missing_key_fails_input() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    assert_input(&run(&harness, ROTATE, &["absent"], &[]), &["rotate"]);
}

#[test]
fn raising_the_min_decryption_version_retires_an_older_ciphertext() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let encrypted = run(&harness, ENCRYPT, &["hello", "pii", "ct"], &[]);
    let old = encrypted["vars"]["ct"]
        .as_str()
        .expect("ciphertext")
        .to_string();
    assert_eq!(run(&harness, ROTATE, &["pii"], &[])["status"], "passed");
    let set = run(&harness, SET_MIN, &["pii", "2"], &[]);
    assert_eq!(set["status"], "passed", "{set}");
    let refused = run(&harness, SHOULD_NOT_DECRYPT, &["pii", &old], &[]);
    assert_eq!(refused["status"], "passed", "{refused}");
}

#[test]
fn a_min_decryption_version_above_the_latest_fails_input() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    assert_input(
        &run(&harness, SET_MIN, &["pii", "5"], &[]),
        &["min decryption"],
    );
    assert_eq!(store.transit.lock()["pii"].min_decryption, 1);
}

#[test]
fn destroy_allows_deletion_then_removes_the_key() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let reply = run(&harness, DESTROY, &["pii"], &[]);
    assert_eq!(reply["status"], "passed", "{reply}");
    assert!(store.transit.lock().is_empty());
    assert_input(&run(&harness, DESTROY, &["pii"], &[]), &["destroy"]);
}
