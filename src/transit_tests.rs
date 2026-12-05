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
const SHOULD_DECRYPT: u32 = FIRST + 6;
const SHOULD_DECRYPT_CONTEXT: u32 = FIRST + 7;
const SHOULD_NOT_DECRYPT: u32 = FIRST + 8;
const SHOULD_NOT_DECRYPT_CONTEXT: u32 = FIRST + 9;
const SHOULD_USE_VERSION: u32 = FIRST + 10;
const SHOULD_HAVE_LATEST: u32 = FIRST + 11;
const SHOULD_HAVE_MIN: u32 = FIRST + 12;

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
    let expressions: Vec<&str> = table[14..20]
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

/// A ciphertext of `text` under `key`, made by the real encrypt step.
fn sealed(harness: &Harness, key: &str, text: &str) -> String {
    let (_, reply) = run(harness, ENCRYPT, &[text, key, "ct"], false);
    ciphertext_of(&reply, "ct")
}

#[test]
fn should_decrypt_passes_on_the_original_text_and_polls_on_another() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let ciphertext = sealed(&harness, "pii", "jane@example.com");
    let (_, ok) = run(
        &harness,
        SHOULD_DECRYPT,
        &["pii", &ciphertext, "jane@example.com"],
        false,
    );
    assert_eq!(ok["status"], "passed", "{ok}");
    let (_, wrong) = run(
        &harness,
        SHOULD_DECRYPT,
        &["pii", &ciphertext, "bob"],
        false,
    );
    assert_eq!(wrong["status"], "not_yet", "{wrong}");
    let error = wrong["error"].as_str().expect("error");
    assert!(
        error.contains("jane@example.com") && error.contains("bob"),
        "a mismatch shows expected and actual: {error}"
    );
}

#[test]
fn should_decrypt_and_should_not_decrypt_read_their_own_context_argument() {
    let (address, store) = spawn_stub();
    store.transit.add_key("tenant", true);
    let harness = Harness::new(&address);
    let (_, encrypted) = run(
        &harness,
        ENCRYPT_CONTEXT,
        &["hello", "tenant", "ct", "acme"],
        false,
    );
    let ciphertext = ciphertext_of(&encrypted, "ct");

    let (_, ok) = run(
        &harness,
        SHOULD_DECRYPT_CONTEXT,
        &["tenant", &ciphertext, "hello", "acme"],
        false,
    );
    assert_eq!(ok["status"], "passed", "{ok}");
    let (_, other) = run(
        &harness,
        SHOULD_DECRYPT_CONTEXT,
        &["tenant", &ciphertext, "hello", "other"],
        false,
    );
    assert_eq!(other["status"], "not_yet", "{other}");

    let (_, refused) = run(
        &harness,
        SHOULD_NOT_DECRYPT_CONTEXT,
        &["tenant", &ciphertext, "other"],
        false,
    );
    assert_eq!(refused["status"], "passed", "{refused}");
    let (_, accepted) = run(
        &harness,
        SHOULD_NOT_DECRYPT_CONTEXT,
        &["tenant", &ciphertext, "acme"],
        false,
    );
    assert_eq!(accepted["status"], "not_yet", "{accepted}");
}

#[test]
fn a_derived_key_without_a_context_fails_input_in_both_decrypt_assertions() {
    let (address, store) = spawn_stub();
    store.transit.add_key("tenant", true);
    let harness = Harness::new(&address);
    let (_, encrypted) = run(
        &harness,
        ENCRYPT_CONTEXT,
        &["hello", "tenant", "ct", "acme"],
        false,
    );
    let ciphertext = ciphertext_of(&encrypted, "ct");

    for (index, args) in [
        (SHOULD_DECRYPT, vec!["tenant", &ciphertext, "hello"]),
        (SHOULD_NOT_DECRYPT, vec!["tenant", &ciphertext]),
    ] {
        let (_, reply) = run(&harness, index, &args, false);
        assert_eq!(reply["status"], "fatal", "{reply}");
        assert_eq!(reply["class"], "input", "{reply}");
        let error = reply["error"].as_str().expect("error");
        assert!(error.contains("with context"), "points at the fix: {error}");
    }

    // The same refusal on a wrong context is still a refusal.
    let (_, wrong) = run(
        &harness,
        SHOULD_NOT_DECRYPT_CONTEXT,
        &["tenant", &ciphertext, "other"],
        false,
    );
    assert_eq!(wrong["status"], "passed", "{wrong}");
}

#[test]
fn a_context_on_a_plain_key_is_not_a_refusal() {
    // The servers ignore a context on a key that is not derived (checked on
    // Vault 2.1/2.2 and OpenBao 2.6/2.7, bddkit-vault#31), so the step is an
    // ordinary assertion, not a vacuous pass.
    let (address, store) = spawn_stub();
    store.transit.add_key("plain", false);
    let harness = Harness::new(&address);
    let (_, encrypted) = run(&harness, ENCRYPT, &["hello", "plain", "ct"], false);
    let ciphertext = ciphertext_of(&encrypted, "ct");
    let (_, reply) = run(
        &harness,
        SHOULD_NOT_DECRYPT_CONTEXT,
        &["plain", &ciphertext, "acme"],
        false,
    );
    assert_eq!(reply["status"], "not_yet", "{reply}");
}

#[test]
fn a_ciphertext_older_than_the_minimum_is_a_mismatch_and_passes_should_not_decrypt() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let old = sealed(&harness, "pii", "hello");
    store.transit.rotate("pii");
    store
        .transit
        .lock()
        .get_mut("pii")
        .expect("key")
        .min_decryption = 2;

    let (_, should) = run(&harness, SHOULD_DECRYPT, &["pii", &old, "hello"], false);
    assert_eq!(should["status"], "not_yet", "{should}");
    assert!(
        should["error"].as_str().expect("error").contains("too old"),
        "the server's own words: {should}"
    );
    let (_, should_not) = run(&harness, SHOULD_NOT_DECRYPT, &["pii", &old], false);
    assert_eq!(should_not["status"], "passed", "{should_not}");
}

#[test]
fn a_missing_key_is_input_for_both_forms_and_never_passes_should_not_decrypt() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let ciphertext = sealed(&harness, "pii", "hello");
    for (index, args) in [
        (SHOULD_DECRYPT, vec!["absent", &ciphertext, "hello"]),
        (SHOULD_NOT_DECRYPT, vec!["absent", &ciphertext]),
    ] {
        let (_, reply) = run(&harness, index, &args, false);
        assert_eq!(reply["status"], "fatal", "{reply}");
        assert_eq!(reply["class"], "input", "{reply}");
    }
}

#[test]
fn a_key_this_token_cannot_read_is_a_mismatch_for_should_decrypt_and_input_for_should_not() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let old = sealed(&harness, "pii", "hello");
    store.transit.rotate("pii");
    store
        .transit
        .lock()
        .get_mut("pii")
        .expect("key")
        .min_decryption = 2;
    store.transit.refuse_key_read.store(true, Ordering::SeqCst);

    let (_, should) = run(&harness, SHOULD_DECRYPT, &["pii", &old, "hello"], false);
    assert_eq!(should["status"], "not_yet", "{should}");
    assert!(
        should["error"].as_str().expect("error").contains("too old"),
        "{should}"
    );
    let (_, should_not) = run(&harness, SHOULD_NOT_DECRYPT, &["pii", &old], false);
    assert!(
        should_not["error"]
            .as_str()
            .expect("error")
            .contains("mistyped key name"),
        "{should_not}"
    );
    assert_eq!(should_not["status"], "fatal", "{should_not}");
    assert_eq!(should_not["class"], "input", "{should_not}");
}

#[test]
fn bytes_that_are_not_text_still_decrypt_so_should_not_decrypt_is_not_yet() {
    let (address, store) = spawn_stub();
    store.transit.add_key("blob", false);
    let harness = Harness::new(&address);
    let bytes = STANDARD.encode([0xff_u8, 0xfe]);
    let ciphertext = format!("vault:v1:{}", STANDARD.encode(format!("|{bytes}")));
    let (_, reply) = run(&harness, SHOULD_NOT_DECRYPT, &["blob", &ciphertext], false);
    assert_eq!(reply["status"], "not_yet", "{reply}");
}

#[test]
fn bytes_that_are_not_text_are_a_mismatch_for_should_decrypt_not_the_testers_input() {
    let (address, store) = spawn_stub();
    store.transit.add_key("blob", false);
    let harness = Harness::new(&address);
    let bytes = STANDARD.encode([0xff_u8, 0xfe]);
    let ciphertext = format!("vault:v1:{}", STANDARD.encode(format!("|{bytes}")));
    let (raw, reply) = run(&harness, SHOULD_DECRYPT, &["blob", &ciphertext, "x"], true);
    assert_eq!(reply["status"], "not_yet", "{reply}");
    assert!(reply.get("class").is_none(), "{reply}");
    assert!(!raw.contains(&bytes), "the bytes leaked in base64: {raw}");
}

#[test]
fn a_ciphertext_the_adapter_cannot_parse_fails_input_before_any_request_in_the_assertions() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    for (index, args) in [
        (SHOULD_DECRYPT, vec!["pii", "nope", "x"]),
        (SHOULD_NOT_DECRYPT, vec!["pii", "nope"]),
        (SHOULD_USE_VERSION, vec!["nope", "1"]),
    ] {
        let (_, reply) = run(&harness, index, &args, false);
        assert_eq!(reply["status"], "fatal", "{reply}");
        assert_eq!(reply["class"], "input", "{reply}");
        assert_eq!(reply["diagnostics"], json!([]), "{reply}");
    }
}

#[test]
fn should_use_key_version_makes_no_request_and_a_mismatch_is_a_fatal_assertion() {
    // Nothing listens at this address: any request would be a transport error.
    let (address, _store) = spawn_stub();
    let mut harness = Harness::new(&address);
    harness.cfg.address = "http://127.0.0.1:1".to_string();
    let (_, ok) = run(&harness, SHOULD_USE_VERSION, &["vault:v3:YWJj", "3"], false);
    assert_eq!(ok["status"], "passed", "{ok}");
    let (_, wrong) = run(&harness, SHOULD_USE_VERSION, &["vault:v3:YWJj", "2"], false);
    assert_eq!(wrong["status"], "fatal", "{wrong}");
    assert_eq!(wrong["class"], "assertion", "{wrong}");
    assert_eq!(wrong["diagnostics"], json!([]), "{wrong}");
}

#[test]
fn the_key_version_assertions_read_the_key_on_every_attempt() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    let (_, one) = run(&harness, SHOULD_HAVE_LATEST, &["pii", "1"], false);
    assert_eq!(one["status"], "passed", "{one}");
    let (_, early) = run(&harness, SHOULD_HAVE_LATEST, &["pii", "2"], false);
    assert_eq!(early["status"], "not_yet", "{early}");

    store.transit.rotate("pii");
    let (_, two) = run(&harness, SHOULD_HAVE_LATEST, &["pii", "2"], false);
    assert_eq!(
        two["status"], "passed",
        "a rotation between attempts is seen: {two}"
    );

    let (_, min) = run(&harness, SHOULD_HAVE_MIN, &["pii", "1"], false);
    assert_eq!(min["status"], "passed", "{min}");
    store
        .transit
        .lock()
        .get_mut("pii")
        .expect("key")
        .min_decryption = 2;
    let (_, moved) = run(&harness, SHOULD_HAVE_MIN, &["pii", "1"], false);
    assert_eq!(moved["status"], "not_yet", "{moved}");
    let (_, now) = run(&harness, SHOULD_HAVE_MIN, &["pii", "2"], false);
    assert_eq!(now["status"], "passed", "{now}");

    store.transit.refuse_key_read.store(true, Ordering::SeqCst);
    let (_, forbidden) = run(&harness, SHOULD_HAVE_LATEST, &["pii", "2"], false);
    assert_eq!(forbidden["status"], "fatal", "{forbidden}");
    assert_eq!(forbidden["class"], "input", "{forbidden}");
    store.transit.refuse_key_read.store(false, Ordering::SeqCst);

    let (_, absent) = run(&harness, SHOULD_HAVE_LATEST, &["absent", "1"], false);
    assert_eq!(absent["status"], "fatal", "{absent}");
    assert_eq!(absent["class"], "input", "{absent}");
}

#[test]
fn the_assertions_poll_on_a_server_that_is_not_there() {
    let (address, _store) = spawn_stub();
    let mut harness = Harness::new(&address);
    harness.cfg.address = "http://127.0.0.1:1".to_string();
    for (index, args) in [
        (SHOULD_DECRYPT, vec!["pii", "vault:v1:YWJj", "x"]),
        (SHOULD_NOT_DECRYPT, vec!["pii", "vault:v1:YWJj"]),
        (SHOULD_HAVE_LATEST, vec!["pii", "1"]),
    ] {
        let (_, reply) = run(&harness, index, &args, false);
        assert_eq!(reply["status"], "not_yet", "{reply}");
        assert_eq!(reply["class"], "transport", "{reply}");
    }
}
