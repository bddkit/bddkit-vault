//! Transit steps, against the in-memory Vault stub (`test_stub_transit.rs`).
//! Steps are routed by their index in the whole table, the way the host
//! sends them, so `steps::route`'s class and evidence handling is exercised
//! too.

use std::sync::atomic::Ordering;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::reply;
use crate::steps::{self, Request};
use crate::test_stub::{Harness, spawn_stub};

/// Index of the first transit step in the whole table: after the 14 KV ones.
const FIRST: u32 = 14;
const ENCRYPT: u32 = FIRST;
const ENCRYPT_CONTEXT: u32 = FIRST + 1;
const DECRYPT: u32 = FIRST + 2;
const DECRYPT_CONTEXT: u32 = FIRST + 3;
const REWRAP: u32 = FIRST + 4;

fn request(args: &[&str], debug: bool) -> Request {
    Request {
        args: args.iter().map(ToString::to_string).collect(),
        docstring: None,
        table: None,
        ctx: reply::Ctx {
            artifacts_dir: std::env::temp_dir().display().to_string(),
            workspace_dir: std::env::temp_dir().display().to_string(),
            debug,
        },
    }
}

fn run(harness: &Harness, index: u32, args: &[&str], debug: bool) -> (String, Value) {
    let raw = steps::route(&harness.ctx(), index, &request(args, debug));
    let value = serde_json::from_str(&raw).expect("JSON reply");
    (raw, value)
}

fn ciphertext_of(reply: &Value, name: &str) -> String {
    reply["vars"][name]
        .as_str()
        .unwrap_or_else(|| panic!("no variable {name}: {reply}"))
        .to_string()
}

#[test]
fn encrypt_then_decrypt_returns_the_original_text_even_when_it_is_not_ascii() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    for text in ["jane@example.com", "Zoë — 日本語 ✓"] {
        let (_, encrypted) = run(&harness, ENCRYPT, &[text, "pii", "ct"], false);
        assert_eq!(encrypted["status"], "passed", "{encrypted}");
        let ciphertext = ciphertext_of(&encrypted, "ct");
        assert!(ciphertext.starts_with("vault:v1:"), "{ciphertext}");
        let (_, decrypted) = run(&harness, DECRYPT, &[&ciphertext, "pii", "pt"], false);
        assert_eq!(decrypted["status"], "passed", "{decrypted}");
        assert_eq!(decrypted["vars"]["pt"], text);
    }
}

#[test]
fn encrypt_into_a_missing_key_fails_input_and_creates_nothing() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let (_, reply) = run(&harness, ENCRYPT, &["secret text", "absent", "ct"], false);
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    let error = reply["error"].as_str().expect("error");
    assert!(
        error.contains("I create") && error.contains("I ensure"),
        "{error}"
    );
    assert!(!error.contains("secret text"), "{error}");
    assert_eq!(
        store.transit.encrypt_requests.load(Ordering::SeqCst),
        0,
        "the stub upserts, so a request that got through would have created the key"
    );
    assert!(store.transit.lock().is_empty());
}

#[test]
fn a_forbidden_key_read_does_not_stop_encrypt() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    store.transit.refuse_key_read.store(true, Ordering::SeqCst);
    let harness = Harness::new(&address);
    let (_, reply) = run(&harness, ENCRYPT, &["hello", "pii", "ct"], false);
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(store.transit.encrypt_requests.load(Ordering::SeqCst), 1);
}

#[test]
fn a_ciphertext_the_adapter_cannot_parse_fails_before_any_request() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    for index in [DECRYPT, REWRAP] {
        let (_, reply) = run(&harness, index, &["not a ciphertext", "pii", "pt"], false);
        assert_eq!(reply["status"], "fatal", "{reply}");
        assert_eq!(reply["class"], "input", "{reply}");
        assert_eq!(
            reply["diagnostics"],
            json!([]),
            "no request was made: {reply}"
        );
        assert!(
            !reply["error"]
                .as_str()
                .expect("error")
                .contains("not a ciphertext")
        );
    }
}

#[test]
fn a_plaintext_that_is_not_utf8_fails_input_and_is_shown_in_no_encoding() {
    let (address, store) = spawn_stub();
    store.transit.add_key("blob", false);
    let harness = Harness::new(&address);
    let bytes = STANDARD.encode([0xff_u8, 0xfe, 0xfd]);
    let ciphertext = format!("vault:v1:{}", STANDARD.encode(format!("|{bytes}")));
    let (raw, reply) = run(&harness, DECRYPT, &[&ciphertext, "blob", "pt"], true);
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    assert!(
        !raw.contains(&bytes),
        "the base64 of the bytes leaked: {raw}"
    );
}

#[test]
fn no_diagnostic_or_debug_line_carries_the_base64_of_the_plaintext() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let text = "jane@example.com";
    let encoded = STANDARD.encode(text);

    let (raw, encrypted) = run(&harness, ENCRYPT, &[text, "pii", "ct"], true);
    assert_eq!(encrypted["status"], "passed", "{encrypted}");
    let body = encrypted["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter_map(|d| d["content"]["request"]["body"].as_str())
        .find(|b| b.contains("plaintext"))
        .expect("the encrypt request is recorded")
        .to_string();
    assert!(
        body.contains(text),
        "the decoded text stands in for the base64: {body}"
    );
    assert!(!raw.contains(&encoded), "encrypt leaked the base64: {raw}");

    let ciphertext = ciphertext_of(&encrypted, "ct");
    let (raw, decrypted) = run(&harness, DECRYPT, &[&ciphertext, "pii", "pt"], true);
    assert_eq!(decrypted["status"], "passed", "{decrypted}");
    assert!(
        raw.contains(text),
        "the decoded text is the evidence: {raw}"
    );
    assert!(!raw.contains(&encoded), "decrypt leaked the base64: {raw}");

    // A refused encrypt records the same request: it must not leak either.
    store.transit.refuse_encrypt.store(true, Ordering::SeqCst);
    let (raw, refused) = run(&harness, ENCRYPT, &[text, "pii", "ct"], true);
    assert_eq!(refused["status"], "fatal", "{refused}");
    assert_eq!(refused["class"], "input", "a 400 is input: {refused}");
    assert!(raw.contains(text), "{raw}");
    assert!(
        !raw.contains(&encoded),
        "a refused encrypt leaked the base64: {raw}"
    );
}

#[test]
fn rewrap_after_a_rotation_yields_a_newer_version_that_still_decrypts() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let (_, encrypted) = run(&harness, ENCRYPT, &["hello", "pii", "ct"], false);
    let old = ciphertext_of(&encrypted, "ct");
    assert!(old.starts_with("vault:v1:"), "{old}");

    store.transit.rotate("pii");
    let (_, rewrapped) = run(&harness, REWRAP, &[&old, "pii", "new"], false);
    assert_eq!(rewrapped["status"], "passed", "{rewrapped}");
    let new = ciphertext_of(&rewrapped, "new");
    assert!(new.starts_with("vault:v2:"), "{new}");
    let (_, decrypted) = run(&harness, DECRYPT, &[&new, "pii", "pt"], false);
    assert_eq!(decrypted["vars"]["pt"], "hello");
}

#[test]
fn a_version_below_the_minimum_is_refused_as_input() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let (_, encrypted) = run(&harness, ENCRYPT, &["hello", "pii", "ct"], false);
    let old = ciphertext_of(&encrypted, "ct");
    store.transit.rotate("pii");
    store
        .transit
        .lock()
        .get_mut("pii")
        .expect("key")
        .min_decryption = 2;
    let (_, reply) = run(&harness, DECRYPT, &[&old, "pii", "pt"], false);
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
}

#[test]
fn a_derived_key_needs_its_context_on_every_action() {
    let (address, store) = spawn_stub();
    store.transit.add_key("tenant", true);
    let harness = Harness::new(&address);

    let (_, bare) = run(&harness, ENCRYPT, &["hello", "tenant", "ct"], false);
    assert_eq!(
        bare["class"], "input",
        "no context on a derived key: {bare}"
    );

    let (_, encrypted) = run(
        &harness,
        ENCRYPT_CONTEXT,
        &["hello", "tenant", "ct", "acme"],
        false,
    );
    assert_eq!(encrypted["status"], "passed", "{encrypted}");
    let ciphertext = ciphertext_of(&encrypted, "ct");

    let (_, decrypted) = run(
        &harness,
        DECRYPT_CONTEXT,
        &[&ciphertext, "tenant", "pt", "acme"],
        false,
    );
    assert_eq!(decrypted["vars"]["pt"], "hello", "{decrypted}");

    let (_, wrong) = run(
        &harness,
        DECRYPT_CONTEXT,
        &[&ciphertext, "tenant", "pt", "other"],
        false,
    );
    assert_eq!(wrong["class"], "input", "a different context: {wrong}");

    let (_, rewrapped) = run(
        &harness,
        REWRAP + 1,
        &[&ciphertext, "tenant", "new", "acme"],
        false,
    );
    assert_eq!(rewrapped["status"], "passed", "{rewrapped}");
}

#[test]
fn the_context_goes_over_the_wire_as_base64_and_is_shown_as_text() {
    let (address, store) = spawn_stub();
    store.transit.add_key("tenant", true);
    let harness = Harness::new(&address);
    let (raw, reply) = run(
        &harness,
        ENCRYPT_CONTEXT,
        &["hello", "tenant", "ct", "acme"],
        true,
    );
    assert_eq!(reply["status"], "passed", "{reply}");
    let received = store
        .transit
        .last_encrypt_body
        .lock()
        .expect("lock")
        .clone()
        .expect("the encrypt request reached the stub");
    assert_eq!(received["context"], STANDARD.encode("acme"), "{received}");
    assert!(raw.contains("acme"), "{raw}");
    assert!(!raw.contains(&STANDARD.encode("acme")), "{raw}");
}

#[test]
fn a_retry_after_a_dead_token_hides_the_base64_in_both_attempts() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new_approle(&address);
    let logins = store.logins.load(Ordering::SeqCst);
    store.token_alive.store(false, Ordering::SeqCst);
    let text = "jane@example.com";
    let (raw, reply) = run(&harness, ENCRYPT, &[text, "pii", "ct"], true);
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(store.logins.load(Ordering::SeqCst), logins + 1, "re-login");
    let attempts: Vec<&str> = reply["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter(|d| {
            d["content"]["url"]
                .as_str()
                .is_some_and(|u| u.contains("transit/encrypt/"))
        })
        .filter_map(|d| d["content"]["request"]["body"].as_str())
        .collect();
    assert_eq!(
        attempts.len(),
        2,
        "the refused attempt and the retry: {reply}"
    );
    assert!(attempts.iter().all(|b| b.contains(text)), "{attempts:?}");
    assert!(!raw.contains(&STANDARD.encode(text)), "{raw}");
}

#[test]
fn the_transit_steps_are_appended_after_the_kv_steps() {
    let table = steps::spec_json();
    let table = table.as_array().expect("array");
    let expressions: Vec<&str> = table[14..]
        .iter()
        .map(|s| s["expression"].as_str().expect("expression"))
        .collect();
    assert_eq!(expressions.len(), 6);
    assert!(expressions[0].starts_with("I encrypt"));
    assert!(expressions[2].starts_with("I decrypt"));
    assert!(expressions[4].starts_with("I rewrap"));
    for (plain, with_context) in [(0, 1), (2, 3), (4, 5)] {
        assert_eq!(
            expressions[with_context],
            format!("{} with context \"{{context}}\"", expressions[plain])
        );
    }
}
