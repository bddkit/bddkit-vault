//! Every dispatch reply is built here, so the ABI 5 shape (`class`, `scan`)
//! has one author and a step function cannot forget either.

use serde_json::{Value, json};

pub struct Ctx {
    pub artifacts_dir: String,
    #[expect(
        dead_code,
        reason = "parsed from the request; no step writes into the workspace"
    )]
    pub workspace_dir: String,
    #[expect(
        dead_code,
        reason = "parsed from the request, but nothing reads it yet"
    )]
    pub debug: bool,
}

/// An HTTP exchange, for the failure dump. Vault paths carry no credential
/// of their own (unlike S3's presigned URLs), so nothing here needs
/// redaction before it is shown.
pub struct Exchange {
    pub title: String,
    pub url: String,
    pub status: u16,
    pub body: String,
}

/// A body larger than this goes to a file, as `bddkit-s3` does.
const MAX_INLINE_BODY: usize = 8 * 1024;

fn truncate_at_char_boundary(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn diagnostics_of(exchange: Option<Exchange>, ctx: &Ctx) -> Value {
    let Some(exchange) = exchange else {
        return json!([]);
    };
    let head = format!("{}\nstatus: {}", exchange.url, exchange.status);
    if exchange.body.len() <= MAX_INLINE_BODY {
        return json!([{
            "title": exchange.title,
            "kind": "http",
            "content": format!("{head}\n\n{}", exchange.body),
            "path": null
        }]);
    }
    let path = std::path::Path::new(&ctx.artifacts_dir).join("response.txt");
    let written = std::fs::create_dir_all(&ctx.artifacts_dir)
        .and_then(|()| std::fs::write(&path, &exchange.body))
        .is_ok();
    if written {
        json!([{
            "title": exchange.title,
            "kind": "http",
            "content": head,
            "path": path.display().to_string()
        }])
    } else {
        let truncated = truncate_at_char_boundary(&exchange.body, MAX_INLINE_BODY);
        json!([{
            "title": exchange.title,
            "kind": "http",
            "content": format!("{head}\n\n{truncated}\n… truncated"),
            "path": null
        }])
    }
}

/// `scan` of one JSON value: the host checks it for sensitive field names
/// and masks what it finds, wherever that value is later quoted (a `not_yet`
/// message, a stored variable). A `Value::Null` (nothing read yet) scans to
/// nothing.
pub fn scan_of(value: &Value) -> Value {
    scan_many(&[value])
}

/// `scan` of several JSON values at once: a `not_yet` mismatch can quote
/// either side of a comparison (the secret's actual data, or the step's own
/// expected table/JSON), so both must be registered, not only the one that
/// came from the server.
pub fn scan_many(values: &[&Value]) -> Value {
    Value::Array(
        values
            .iter()
            .filter(|v| !v.is_null())
            .map(|v| json!({ "kind": "json", "content": v.to_string() }))
            .collect(),
    )
}

pub fn passed() -> String {
    r#"{"status":"passed"}"#.to_string()
}

pub fn passed_with(vars: &Value, scan: &Value) -> String {
    json!({"status": "passed", "vars": vars, "scan": scan}).to_string()
}

/// One fresh observation says the condition is not met yet. Only an
/// assertion may answer this, and only an armed eventual assertion gives it
/// a second attempt. No `class`: absent defaults to `assertion` on an
/// assertion's `not_yet`, exactly what this is.
pub fn not_yet(error: &str, exchange: Option<Exchange>, scan: &Value, ctx: &Ctx) -> String {
    json!({
        "status": "not_yet",
        "error": error,
        "diagnostics": diagnostics_of(exchange, ctx),
        "scan": scan,
    })
    .to_string()
}

/// The observation itself failed; retrying cannot help. No `class`: absent
/// defaults to `plugin`.
pub fn fatal(error: &str, exchange: Option<Exchange>, scan: &Value, ctx: &Ctx) -> String {
    json!({
        "status": "fatal",
        "error": error,
        "diagnostics": diagnostics_of(exchange, ctx),
        "scan": scan,
    })
    .to_string()
}

/// A `fatal` the epic names `input`: the step cannot run as written (a
/// version-only step on a KV v1 mount, a 400/404/405, a 403 that survived
/// the dead-token check), never something a retry fixes.
pub fn fatal_input(error: &str, exchange: Option<Exchange>, scan: &Value, ctx: &Ctx) -> String {
    json!({
        "status": "fatal",
        "error": error,
        "class": "input",
        "diagnostics": diagnostics_of(exchange, ctx),
        "scan": scan,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(dir: &str) -> Ctx {
        Ctx {
            artifacts_dir: dir.to_string(),
            workspace_dir: dir.to_string(),
            debug: false,
        }
    }

    #[test]
    fn a_passed_reply_carries_vars_and_scan() {
        let raw = passed_with(
            &json!({"version": "3"}),
            &scan_of(&json!({"password": "x"})),
        );
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "passed");
        assert_eq!(v["vars"]["version"], "3");
        assert_eq!(v["scan"][0]["kind"], "json");
    }

    #[test]
    fn an_input_failure_carries_the_class() {
        let raw = fatal_input(
            "KV v1 has no versions",
            None,
            &json!([]),
            &ctx("/nonexistent"),
        );
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "fatal");
        assert_eq!(v["class"], "input");
    }

    #[test]
    fn a_not_yet_reply_has_no_class_so_it_defaults_to_assertion() {
        let raw = not_yet(
            "secret not there yet",
            None,
            &json!([]),
            &ctx("/nonexistent"),
        );
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "not_yet");
        assert!(v.get("class").is_none());
    }

    #[test]
    fn an_oversized_body_is_spilled_to_a_file() {
        let dir = std::env::temp_dir().join(format!("bddkit-vault-spill-{}", std::process::id()));
        let ex = Exchange {
            title: "GET secret/data/x".into(),
            url: "http://127.0.0.1:8200/v1/secret/data/x".into(),
            status: 500,
            body: "x".repeat(MAX_INLINE_BODY + 1),
        };
        let raw = fatal(
            "boom",
            Some(ex),
            &json!([]),
            &ctx(&dir.display().to_string()),
        );
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        let path = v["diagnostics"][0]["path"].as_str().expect("path");
        assert!(std::path::Path::new(path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
