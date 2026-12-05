//! `classify`, the one function every family turns a failed call into a
//! reply with.

use serde_json::{Value, json};

use crate::call::{self, CallError};
use crate::reply;
use crate::steps::{self, Request};
use crate::test_stub::{Harness, spawn_stub};

fn status(raw: &str) -> Value {
    serde_json::from_str(raw).expect("JSON reply")
}

/// The table the issue asks for: every `(status or transport, step kind)`
/// pair this plugin can see, mapped to the `(status, class)` it must
/// produce. `classify` is the one function every call site builds its
/// reply on, so this pins the mapping once rather than once per call site.
#[test]
fn status_and_step_kind_classify_as_the_epic_names_them() {
    let ctx = reply::Ctx {
        artifacts_dir: String::new(),
        workspace_dir: String::new(),
        debug: false,
    };
    let cases: &[(CallError, bool, &str, Option<&str>)] = &[
        // Server refusals the epic names `input`, on an action.
        (
            CallError::Status(400, "bad".into()),
            false,
            "fatal",
            Some("input"),
        ),
        (
            CallError::Status(403, "denied".into()),
            false,
            "fatal",
            Some("input"),
        ),
        (
            CallError::Status(404, "missing".into()),
            false,
            "fatal",
            Some("input"),
        ),
        (
            CallError::Status(405, "method".into()),
            false,
            "fatal",
            Some("input"),
        ),
        // The same refusals on an assertion: still terminal, never polled.
        (
            CallError::Status(403, "denied".into()),
            true,
            "fatal",
            Some("input"),
        ),
        // No connection, a TLS error, a timeout or a 503: `transport`,
        // `not_yet` on an assertion, `fatal` on an action.
        (
            CallError::Transport("no connection".into()),
            false,
            "fatal",
            Some("transport"),
        ),
        (
            CallError::Transport("the server is sealed".into()),
            true,
            "not_yet",
            Some("transport"),
        ),
        // This module's own finding (a path under no mount) is `input`
        // regardless of step kind.
        (
            CallError::Input("not under any mount".into()),
            true,
            "fatal",
            Some("input"),
        ),
        // Anything else (a malformed reply) stays the plugin default.
        (
            CallError::Other("malformed JSON reply".into()),
            false,
            "fatal",
            None,
        ),
        (
            CallError::Other("malformed JSON reply".into()),
            true,
            "fatal",
            None,
        ),
    ];
    for (error, is_assertion, want_status, want_class) in cases {
        let raw = call::classify(error, *is_assertion)("boom", None, &json!([]), &ctx);
        let reply = status(&raw);
        assert_eq!(
            reply["status"], *want_status,
            "{error:?} is_assertion={is_assertion}: {reply}"
        );
        match want_class {
            Some(class) => assert_eq!(reply["class"], *class, "{error:?}: {reply}"),
            None => assert!(reply.get("class").is_none(), "{error:?}: {reply}"),
        }
    }
}

fn step(harness: &Harness, index: u32, args: &[&str]) -> (Value, usize) {
    step_table(harness, index, args, None)
}

fn step_table(
    harness: &Harness,
    index: u32,
    args: &[&str],
    table: Option<&[&[&str]]>,
) -> (Value, usize) {
    let request = Request {
        args: args.iter().map(ToString::to_string).collect(),
        docstring: None,
        table: table.map(|rows| {
            rows.iter()
                .map(|row| row.iter().map(ToString::to_string).collect())
                .collect()
        }),
        ctx: reply::Ctx {
            artifacts_dir: String::new(),
            workspace_dir: String::new(),
            debug: false,
        },
    };
    let ctx = harness.ctx();
    let reply = status(&steps::route(&ctx, index, &request));
    let recorded = ctx.recorded.borrow().len();
    (reply, recorded)
}

/// A name the URL parser would normalize reaches another key than the one
/// written, so it is refused before any request (a transit rotate, index 31,
/// and a KV read, index 4).
#[test]
fn a_name_that_changes_the_path_is_input_and_sends_nothing() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    for name in [
        "x/../pii",
        "./pii",
        "x\\..\\pii",
        "a?b",
        "a#b",
        "x/%2e%2e/pii",
        "x/.%2E/pii",
        "x/..\t/pii",
        "a%41",
    ] {
        let (reply, recorded) = step(&harness, 31, &[name]);
        assert_eq!(reply["status"], "fatal", "{name}: {reply}");
        assert_eq!(reply["class"], "input", "{name}: {reply}");
        assert_eq!(recorded, 0, "{name}: an exchange was recorded");
        let (reply, recorded) = step(&harness, 4, &[&format!("secret/{name}"), "f", "v"]);
        assert_eq!(reply["class"], "input", "{name}: {reply}");
        assert_eq!(recorded, 0, "{name}: an exchange was recorded");
    }
    assert_eq!(
        store
            .mount_lookups
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[test]
fn a_rejected_destroy_leaves_the_other_key_alone() {
    let (address, store) = spawn_stub();
    store.transit.add_key("pii", false);
    let harness = Harness::new(&address);
    // `pii ` ends the URL here, where the parser would trim the space.
    for name in ["x/../pii", "x/%2e%2e/pii", "pii "] {
        let (reply, _) = step(&harness, 33, &[name]);
        assert_eq!(reply["class"], "input", "{name}: {reply}");
    }
    assert!(store.transit.lock().contains_key("pii"));
}

#[test]
fn a_space_a_dot_and_non_ascii_still_pass() {
    let (address, store) = spawn_stub();
    store.transit.add_key("my key.v2", false);
    store.transit.add_key("ключ", false);
    let harness = Harness::new(&address);
    for name in ["my key.v2", "ключ"] {
        let (reply, _) = step(&harness, 31, &[name]);
        assert_eq!(reply["status"], "passed", "{name}: {reply}");
    }
}

/// The versioned read puts `?version=` after the guarded path; it must reach
/// the server and return that version's data.
#[test]
fn a_versioned_kv_read_still_reaches_the_server() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    for n in ["1", "2"] {
        let (reply, _) = step_table(
            &harness,
            0,
            &["secret/app/v"],
            Some(&[&["field", "value"], &["a", n]]),
        );
        assert_eq!(reply["status"], "passed", "{reply}");
    }
    let (first, _) = step_table(
        &harness,
        13,
        &["secret/app/v", "1"],
        Some(&[&["field", "value"], &["a", "1"]]),
    );
    assert_eq!(first["status"], "passed", "{first}");
    let (wrong, _) = step_table(
        &harness,
        13,
        &["secret/app/v", "1"],
        Some(&[&["field", "value"], &["a", "2"]]),
    );
    assert_eq!(wrong["status"], "not_yet", "{wrong}");
}
