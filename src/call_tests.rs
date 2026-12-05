//! `classify`, the one function every family turns a failed call into a
//! reply with.

use serde_json::{Value, json};

use crate::call::{self, CallError};
use crate::reply;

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
