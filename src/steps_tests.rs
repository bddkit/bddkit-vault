//! KV steps, against the in-memory Vault stub in `test_stub.rs` (same
//! pattern as `login.rs`'s axum stub): enough of `sys/internal/ui/mounts`,
//! KV v1 and KV v2 to exercise the preflight, the CRUD actions and the
//! assertions without a real server.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use crate::call::Ctx;
use crate::reply;
use crate::steps::{self, Request};
use crate::test_stub::{Harness, spawn_stub};

fn request(args: &[&str], table: Option<&[&[&str]]>, docstring: Option<&str>) -> Request {
    Request {
        args: args.iter().map(ToString::to_string).collect(),
        docstring: docstring.map(str::to_string),
        table: table.map(|rows| {
            rows.iter()
                .map(|row| row.iter().map(ToString::to_string).collect())
                .collect()
        }),
        ctx: reply::Ctx {
            artifacts_dir: std::env::temp_dir().display().to_string(),
            workspace_dir: std::env::temp_dir().display().to_string(),
            debug: false,
        },
    }
}

/// Like `request`, but with "I am in debug mode" active.
fn debug_request(args: &[&str], table: Option<&[&[&str]]>, docstring: Option<&str>) -> Request {
    let mut req = request(args, table, docstring);
    req.ctx.debug = true;
    req
}

fn status(raw: &str) -> Value {
    serde_json::from_str(raw).expect("JSON reply")
}

#[test]
fn the_preflight_caches_the_mount_and_a_v1_mount_refuses_a_version_only_step() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let write = steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/one"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    assert_eq!(status(&write)["status"], "passed");
    let write2 = steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/two"],
            Some(&[&["field", "value"], &["b", "2"]]),
            None,
        ),
    );
    assert_eq!(status(&write2)["status"], "passed");
    assert_eq!(
        store.mount_lookups.load(Ordering::SeqCst),
        1,
        "both paths are under the same mount, which the second lookup must reuse"
    );

    let reply = steps::route(&ctx, 12, &request(&["oldkv/x", "1"], None, None));
    let v = status(&reply);
    assert_eq!(v["status"], "fatal");
    assert_eq!(v["class"], "input");
    assert!(v["error"].as_str().expect("error").contains("KV v1"), "{v}");
}

#[test]
fn an_assertion_rereads_on_every_attempt_and_sees_a_value_that_changed() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/x"],
            Some(&[&["field", "value"], &["status", "pending"]]),
            None,
        ),
    );
    let first = status(&steps::route(
        &ctx,
        8,
        &request(&["secret/app/x", "status", "ready"], None, None),
    ));
    assert_eq!(first["status"], "not_yet", "{first}");

    // The service "finishes" between attempts: the assertion must re-read,
    // not reuse the first observation.
    steps::route(
        &ctx,
        1,
        &request(
            &["secret/app/x"],
            Some(&[&["field", "value"], &["status", "ready"]]),
            None,
        ),
    );
    let second = status(&steps::route(
        &ctx,
        8,
        &request(&["secret/app/x", "status", "ready"], None, None),
    ));
    assert_eq!(second["status"], "passed", "{second}");
}

#[test]
fn contains_is_loose_and_equals_is_strict() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/y"],
            Some(&[&["field", "value"], &["a", "1"], &["b", "2"]]),
            None,
        ),
    );

    let contains = status(&steps::route(
        &ctx,
        10,
        &request(&["secret/app/y"], None, Some(r#"{"a": "1"}"#)),
    ));
    assert_eq!(contains["status"], "passed", "{contains}");

    let equals = status(&steps::route(
        &ctx,
        11,
        &request(&["secret/app/y"], None, Some(r#"{"a": "1"}"#)),
    ));
    assert_eq!(
        equals["status"], "not_yet",
        "equals is strict: the secret has an extra field \"b\": {equals}"
    );
}

#[test]
fn write_publishes_the_version_patch_merges_and_a_soft_delete_counts_as_absent() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let write = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/z"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(write["status"], "passed");
    assert_eq!(write["vars"]["vault_secret_version"], "1");

    let patch = status(&steps::route(
        &ctx,
        1,
        &request(
            &["secret/app/z"],
            Some(&[&["field", "value"], &["b", "2"]]),
            None,
        ),
    ));
    assert_eq!(patch["status"], "passed");
    assert_eq!(patch["vars"]["vault_secret_version"], "2");

    let contains = status(&steps::route(
        &ctx,
        10,
        &request(&["secret/app/z"], None, Some(r#"{"a": "1", "b": "2"}"#)),
    ));
    assert_eq!(
        contains["status"], "passed",
        "the patch merged, not replaced: {contains}"
    );

    let deleted = status(&steps::route(
        &ctx,
        2,
        &request(&["secret/app/z"], None, None),
    ));
    assert_eq!(deleted["status"], "passed");
    let exists = status(&steps::route(
        &ctx,
        6,
        &request(&["secret/app/z"], None, None),
    ));
    assert_eq!(
        exists["status"], "not_yet",
        "a soft-deleted version counts as absent: {exists}"
    );
}

#[test]
fn a_kv_v1_mount_round_trips_write_read_and_delete() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let write = status(&steps::route(
        &ctx,
        0,
        &request(
            &["oldkv/app/legacy"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(write["status"], "passed");
    assert!(
        write["vars"]["vault_secret_version"].is_null(),
        "KV v1 has no versions"
    );

    let read = status(&steps::route(
        &ctx,
        4,
        &request(&["oldkv/app/legacy", "a", "v"], None, None),
    ));
    assert_eq!(read["status"], "passed");
    assert_eq!(read["vars"]["v"], "1");

    let destroy = status(&steps::route(
        &ctx,
        3,
        &request(&["oldkv/app/legacy"], None, None),
    ));
    assert_eq!(destroy["status"], "fatal");
    assert_eq!(destroy["class"], "input");

    status(&steps::route(
        &ctx,
        2,
        &request(&["oldkv/app/legacy"], None, None),
    ));
    let exists = status(&steps::route(
        &ctx,
        6,
        &request(&["oldkv/app/legacy"], None, None),
    ));
    assert_eq!(exists["status"], "not_yet");
}

#[test]
fn should_not_exist_passes_once_absent_and_not_yet_while_present() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let not_yet = status(&steps::route(
        &ctx,
        7,
        &request(&["secret/app/w"], None, None),
    ));
    assert_eq!(
        not_yet["status"], "passed",
        "nothing written yet: {not_yet}"
    );

    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/w"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    let still_there = status(&steps::route(
        &ctx,
        7,
        &request(&["secret/app/w"], None, None),
    ));
    assert_eq!(still_there["status"], "not_yet", "{still_there}");
}

#[test]
fn reading_a_field_the_secret_does_not_have_is_fatal() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/v"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    let reply = status(&steps::route(
        &ctx,
        4,
        &request(&["secret/app/v", "missing", "out"], None, None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    assert!(reply["error"].as_str().expect("error").contains("missing"));
}

#[test]
fn a_preflight_with_no_listener_on_an_assertion_is_not_yet_transport() {
    // The session logs in against a real stub, as every harness does; the
    // address is then pointed at nothing before the one call under test, so
    // the mount preflight itself fails as a transport error, not as a bad
    // path. `class: input` is reserved for an error this module finds
    // itself (a path under no mount) or a server refusal, never for
    // "nothing answered". On an assertion (step 6, `should exist`) it polls
    // again rather than failing the scenario outright: a server that comes
    // back up must still be given the chance.
    let (address, _store) = spawn_stub();
    let mut harness = Harness::new(&address);
    harness.cfg.address = "http://127.0.0.1:1".to_string();
    let ctx = harness.ctx();
    let reply = status(&steps::route(
        &ctx,
        6,
        &request(&["secret/app/unreachable"], None, None),
    ));
    assert_eq!(reply["status"], "not_yet", "{reply}");
    assert_eq!(reply["class"], "transport", "{reply}");
}

#[test]
fn a_preflight_with_no_listener_on_an_action_is_fatal_transport() {
    // The same unreachable preflight, on an action (step 0, `write`)
    // instead of an assertion: there is nothing to poll, so it is terminal
    // at once.
    let (address, _store) = spawn_stub();
    let mut harness = Harness::new(&address);
    harness.cfg.address = "http://127.0.0.1:1".to_string();
    let ctx = harness.ctx();
    let reply = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/unreachable"],
            Some(&[&["field", "value"], &["a", "b"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "transport", "{reply}");
}

#[test]
fn a_live_tokens_write_refusal_is_class_input() {
    let (address, store) = spawn_stub();
    store.refuse_write.store(true, Ordering::SeqCst);
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let reply = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/refused"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");

    // Every request made is its own diagnostic (the issue's own words):
    // the mount preflight's GET, then the write's own POST — the last
    // entry, the one the failure is actually about. Never a reconstruction:
    // the KV v2 data path actually written to, the token actually sent (so
    // `--reveal` controls it, not this plugin), and the server's own
    // response body — never the step's own formatted `error` message.
    let diagnostics = reply["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(diagnostics.len(), 2, "{reply}");
    let diag = diagnostics.last().expect("last diagnostic");
    assert_eq!(diag["kind"], "http", "{reply}");
    assert_eq!(diag["content"]["method"], "POST", "{reply}");
    assert!(
        diag["content"]["url"]
            .as_str()
            .expect("url")
            .ends_with("/v1/secret/data/app/refused"),
        "{reply}"
    );
    assert_eq!(diag["content"]["status"], 403, "{reply}");
    assert_eq!(
        diag["content"]["response"]["body"], r#"{"errors":["permission denied"]}"#,
        "{reply}"
    );
    assert_eq!(
        diag["content"]["sensitive_headers"][0], "X-Vault-Token",
        "{reply}"
    );
    let headers = diag["content"]["request"]["headers"]
        .as_array()
        .expect("headers");
    assert!(
        headers
            .iter()
            .any(|h| h[0] == "X-Vault-Token"
                && h[1] == harness.cfg.token.clone().unwrap_or_default()),
        "the real token sent on the wire, not a placeholder: {reply}"
    );
}

#[test]
fn debug_mode_prints_a_successful_writes_exchange_as_output() {
    // "I am in debug mode", a step that succeeds: `passed`/`passed_with`
    // carry no exchange of their own, so without `route`'s own recorder
    // there would be nothing to show — the issue's own debug requirement
    // would be silently empty for every step that never fails.
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let reply = status(&steps::route(
        &ctx,
        0,
        &debug_request(
            &["secret/app/seen"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "passed", "{reply}");
    let output = reply["output"].as_array().expect("output");
    assert!(!output.is_empty(), "{reply}");
    let headers_item = output
        .iter()
        .find(|item| {
            item.get("headers").is_some()
                && item["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("/v1/secret/data/app/seen"))
        })
        .unwrap_or_else(|| panic!("no headers item for the write itself: {reply}"));
    assert_eq!(
        headers_item["sensitive_headers"][0], "X-Vault-Token",
        "{reply}"
    );
}

#[test]
fn without_debug_mode_a_passed_reply_has_no_output_field() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let reply = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/quiet"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert!(reply.get("output").is_none(), "{reply}");
}

#[test]
fn a_dead_token_logs_in_again_once_and_the_write_then_succeeds() {
    let (address, store) = spawn_stub();
    let harness = Harness::new_approle(&address);
    let ctx = harness.ctx();
    assert_eq!(store.logins.load(Ordering::SeqCst), 1, "the initial login");

    store.token_alive.store(false, Ordering::SeqCst);
    let reply = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/revived"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(
        store.logins.load(Ordering::SeqCst),
        2,
        "exactly one re-login, on the dead token"
    );
}

/// The issue's own words: "a login request body carries the field names
/// without values" and "the token header and the login body values never
/// appear in a diagnostic". `Harness::new_approle`'s credentials are
/// distinctive (not "r"/"s") so a `!contains` check on them is not
/// vacuous. In debug mode, so `output` is checked too, not only
/// `diagnostics`.
#[test]
fn a_dead_tokens_relogin_never_shows_its_own_credentials() {
    let (address, store) = spawn_stub();
    let harness = Harness::new_approle(&address);
    let ctx = harness.ctx();

    store.token_alive.store(false, Ordering::SeqCst);
    let reply = steps::route(
        &ctx,
        0,
        &debug_request(
            &["secret/app/relogged"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    let parsed = status(&reply);
    assert_eq!(parsed["status"], "passed", "{parsed}");

    assert!(
        !reply.contains("role-id-visible-0001") && !reply.contains("secret-id-hidden-0001"),
        "the raw reply must never carry either credential: {reply}"
    );

    // The real request `login::request_json` made for the login, found by
    // its own URL: its body is the field names only, every value null.
    let recorded = ctx.recorded.borrow();
    let login_exchange = recorded
        .iter()
        .find(|e| e.url.ends_with("/v1/auth/approle/login"))
        .expect("the login exchange is recorded");
    let body: Value =
        serde_json::from_str(login_exchange.request_body.as_deref().expect("login body"))
            .expect("login body is JSON");
    assert_eq!(body["role_id"], Value::Null, "{body}");
    assert_eq!(body["secret_id"], Value::Null, "{body}");
}

#[test]
fn a_patch_sends_a_merge_patch_content_type() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/patched"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    steps::route(
        &ctx,
        1,
        &request(
            &["secret/app/patched"],
            Some(&[&["field", "value"], &["b", "2"]]),
            None,
        ),
    );
    assert_eq!(
        store
            .last_patch_content_type
            .lock()
            .expect("lock")
            .as_deref(),
        Some("application/merge-patch+json"),
    );
}

#[test]
fn a_table_missing_its_header_refuses_rather_than_silently_dropping_a_row() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    let reply = status(&steps::route(
        &ctx,
        0,
        // No "field", "value" header: just one data-looking row.
        &request(&["secret/app/headerless"], Some(&[&["a", "1"]]), None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
}

#[test]
fn step_count_matches_the_spec_array() {
    let specs = steps::spec_json();
    let array = specs.as_array().expect("array");
    assert_eq!(
        array.len(),
        40,
        "14 KV steps, 6 transit actions, 7 transit assertions, 7 transit key steps, 4 policy steps, 2 capability checks"
    );
}

/// The 0.1.0 step table: adapters' `unsupported_steps` and
/// `bddkit_validate_step` rely on these indices, so a later family may only
/// append (epic invariant 1).
#[test]
fn the_first_fourteen_steps_are_the_0_1_0_table_byte_for_byte() {
    let specs = steps::spec_json();
    let kv = Value::Array(specs.as_array().expect("array")[..14].to_vec());
    assert_eq!(
        kv.to_string(),
        include_str!("../tests/fixtures/kv-steps-0.1.0.json")
    );
}

/// The 0.2.0 table (KV, transit, transit keys): the policy family only
/// appends (phase 3 invariant 1).
#[test]
fn the_first_thirty_four_steps_are_the_0_2_0_table_byte_for_byte() {
    let specs = steps::spec_json();
    let table = Value::Array(specs.as_array().expect("array")[..34].to_vec());
    assert_eq!(
        table.to_string(),
        include_str!("../tests/fixtures/steps-0.2.0.json")
    );
}

/// A reply the probe family returns names the family-local index it got.
fn probe_route(_: &Ctx, local: usize, _: &Request) -> Result<String, String> {
    Err(format!("probe step {local}"))
}

fn probe_specs() -> Value {
    json!([{ "expression": "probe", "group": "vault", "kind": "action", "sets_vars": [] }])
}

#[test]
fn a_later_family_gets_its_local_index_and_no_kv_preflight() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    let families = [
        steps::KV,
        steps::Family {
            specs: probe_specs,
            route: probe_route,
            validate: |_, _| Ok(()),
        },
    ];
    let probe = steps::step_count_of(&families) - 1;
    assert_eq!(probe, 14, "the probe family follows the 14 KV steps");
    // Its first argument is no KV path: a KV preflight would fail on it.
    let reply = status(&steps::route_in(
        &families,
        &ctx,
        probe,
        &request(&["key-name-not-a-path"], None, None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    assert!(
        reply["error"].as_str().unwrap().contains("probe step 0"),
        "{reply}"
    );
    assert_eq!(store.mount_lookups.load(Ordering::SeqCst), 0);
    assert!(ctx.recorded.borrow().is_empty());
    // And the last KV step still reaches KV, with its own index.
    let kv = status(&steps::route_in(
        &families,
        &ctx,
        13,
        &request(
            &["secret/app/x", "1"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(store.mount_lookups.load(Ordering::SeqCst), 1, "{kv}");
}

#[test]
fn an_index_past_the_table_is_a_plain_fatal_with_no_call() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    let reply = status(&steps::route(
        &ctx,
        steps::step_count(),
        &request(&["secret/app/x"], None, None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert!(reply.get("class").is_none(), "{reply}");
    assert_eq!(store.mount_lookups.load(Ordering::SeqCst), 0);
    assert!(ctx.recorded.borrow().is_empty());
}
