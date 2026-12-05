//! Every dispatch reply is built here, so the ABI 5 shape (`class`, `scan`)
//! has one author and a step function cannot forget either.

use serde_json::{Value, json};

pub struct Ctx {
    #[expect(
        dead_code,
        reason = "parsed from the request; the host sizes a structured http diagnostic's bodies itself"
    )]
    pub artifacts_dir: String,
    #[expect(
        dead_code,
        reason = "parsed from the request; no step writes into the workspace"
    )]
    pub workspace_dir: String,
    pub debug: bool,
}

/// One HTTP exchange, as the structured `http` diagnostic
/// `docs/plugin-authoring.md` describes (the same shape `bddkit-api` emits):
/// `sensitive_headers` always names `X-Vault-Token`, so the host hides the
/// real value it was sent with by position, revealed only by `--reveal` —
/// never masked by this plugin itself. Response headers carry nothing
/// sensitive on a Vault reply and are not captured.
#[derive(Clone)]
pub struct Exchange {
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    /// `None` when there was no response at all (a transport failure before
    /// the server answered): a structured `http` diagnostic always names a
    /// response, so `diagnostics_of` omits one entirely rather than invent a
    /// status; `debug_output` still shows the request side.
    pub status: Option<u16>,
    pub response_body: Option<String>,
}

/// One exchange as a structured `http` diagnostic object (not wrapped in
/// an array): `None` when there is no status, a transport failure's own
/// case, since a structured `http` diagnostic always names a response and
/// the host requires `status` as a number. `in_dump: false` keeps an
/// exchange that is not the one a failure is actually about out of the
/// console dump while still registering it as evidence (`route`'s own
/// "every request is evidence", `docs/plugin-authoring.md`'s `in_dump`).
pub fn diagnostic_of(exchange: &Exchange, in_dump: bool) -> Option<Value> {
    let status = exchange.status?;
    Some(json!({
        "kind": "http",
        "in_dump": in_dump,
        "content": {
            "method": exchange.method,
            "url": exchange.url,
            "request": {"headers": exchange.request_headers, "body": exchange.request_body},
            "response": {"headers": [], "body": exchange.response_body},
            "status": status,
            "sensitive_headers": ["X-Vault-Token"],
            "request_form": "raw",
        },
    }))
}

fn diagnostics_of(exchange: Option<&Exchange>) -> Value {
    let Some(diagnostic) = exchange.and_then(|e| diagnostic_of(e, true)) else {
        return json!([]);
    };
    json!([diagnostic])
}

/// The same exchange, for `output` in debug mode: a `headers` item (title,
/// the request headers with the token masked the same way) and a `text`
/// item for the response body, shown on every status, not only a failure's
/// — including a transport failure, where there is no response body to show.
pub fn debug_output(exchange: &Exchange) -> Value {
    json!([
        {
            "title": format!("{} {}", exchange.method, exchange.url),
            "headers": exchange.request_headers,
            "sensitive_headers": ["X-Vault-Token"],
        },
        {"text": exchange.response_body.clone().unwrap_or_default(), "syntax": "json"},
    ])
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

/// Every `not_yet`/`fatal` reply, in one place: the diagnostics, the `scan`
/// and — in debug mode, on any status, whether or not there was a failure
/// worth a diagnostic — the same exchange again as `output`, so a tester
/// watching stderr sees every request, not only the ones that failed.
fn reply(
    status: &str,
    class: Option<&str>,
    error: &str,
    exchange: Option<&Exchange>,
    scan: &Value,
    ctx: &Ctx,
) -> String {
    let output = match (ctx.debug, exchange) {
        (true, Some(exchange)) => debug_output(exchange),
        _ => json!([]),
    };
    let mut reply = json!({
        "status": status,
        "error": error,
        "diagnostics": diagnostics_of(exchange),
        "scan": scan,
        "output": output,
    });
    if let Some(class) = class {
        reply["class"] = json!(class);
    }
    reply.to_string()
}

/// One fresh observation says the condition is not met yet. Only an
/// assertion may answer this, and only an armed eventual assertion gives it
/// a second attempt. No `class`: absent defaults to `assertion` on an
/// assertion's `not_yet`, exactly what this is.
pub fn not_yet(error: &str, exchange: Option<&Exchange>, scan: &Value, ctx: &Ctx) -> String {
    reply("not_yet", None, error, exchange, scan, ctx)
}

/// A `not_yet` the epic names `transport`: no connection, a TLS error, a
/// timeout or a 503 (sealed, standby) while polling — worth retrying, so the
/// step is not `fatal`, but also not the ordinary `assertion` class of a
/// mismatch, so a service that stays down is reported as what it is.
pub fn not_yet_transport(
    error: &str,
    exchange: Option<&Exchange>,
    scan: &Value,
    ctx: &Ctx,
) -> String {
    reply("not_yet", Some("transport"), error, exchange, scan, ctx)
}

/// The observation itself failed; retrying cannot help. No `class`: absent
/// defaults to `plugin`.
pub fn fatal(error: &str, exchange: Option<&Exchange>, scan: &Value, ctx: &Ctx) -> String {
    reply("fatal", None, error, exchange, scan, ctx)
}

/// A `fatal` the epic names `input`: the step cannot run as written (a
/// version-only step on a KV v1 mount, a 400/404/405, a 403 that survived
/// the dead-token check), never something a retry fixes.
pub fn fatal_input(error: &str, exchange: Option<&Exchange>, scan: &Value, ctx: &Ctx) -> String {
    reply("fatal", Some("input"), error, exchange, scan, ctx)
}

/// A `fatal` the host reports as an assertion failure: an assertion about a
/// value no later attempt can change (the version a literal ciphertext
/// names), so polling it would only wait out the deadline.
pub fn fatal_assertion(
    error: &str,
    exchange: Option<&Exchange>,
    scan: &Value,
    ctx: &Ctx,
) -> String {
    reply("fatal", Some("assertion"), error, exchange, scan, ctx)
}

/// A `fatal` the epic names `transport`: the same no-connection/TLS/timeout/
/// 503 failures as `not_yet_transport`, but on an action — there is nothing
/// to poll, so this is terminal the moment it happens.
pub fn fatal_transport(
    error: &str,
    exchange: Option<&Exchange>,
    scan: &Value,
    ctx: &Ctx,
) -> String {
    reply("fatal", Some("transport"), error, exchange, scan, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Ctx {
        Ctx {
            artifacts_dir: String::new(),
            workspace_dir: String::new(),
            debug: false,
        }
    }

    fn debug_ctx() -> Ctx {
        Ctx {
            debug: true,
            ..ctx()
        }
    }

    fn exchange() -> Exchange {
        Exchange {
            method: "GET".to_string(),
            url: "http://127.0.0.1:8200/v1/secret/data/x".to_string(),
            request_headers: vec![("X-Vault-Token".to_string(), "s.real-token".to_string())],
            request_body: None,
            status: Some(500),
            response_body: Some(r#"{"errors":["internal error"]}"#.to_string()),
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
        let raw = fatal_input("KV v1 has no versions", None, &json!([]), &ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "fatal");
        assert_eq!(v["class"], "input");
    }

    #[test]
    fn a_not_yet_reply_has_no_class_so_it_defaults_to_assertion() {
        let raw = not_yet("secret not there yet", None, &json!([]), &ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "not_yet");
        assert!(v.get("class").is_none());
    }

    #[test]
    fn a_fatal_transport_failure_carries_the_class() {
        let raw = fatal_transport("no connection", None, &json!([]), &ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "fatal");
        assert_eq!(v["class"], "transport");
    }

    #[test]
    fn a_not_yet_transport_failure_carries_the_class() {
        let raw = not_yet_transport("the server is sealed", None, &json!([]), &ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["status"], "not_yet");
        assert_eq!(v["class"], "transport");
    }

    #[test]
    fn a_structured_http_diagnostic_carries_sensitive_headers_and_no_title() {
        let raw = fatal("boom", Some(&exchange()), &json!([]), &ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        let diagnostic = &v["diagnostics"][0];
        assert_eq!(diagnostic["kind"], "http");
        assert!(diagnostic.get("title").is_none());
        assert_eq!(diagnostic["content"]["method"], "GET");
        assert_eq!(diagnostic["content"]["status"], 500);
        assert_eq!(
            diagnostic["content"]["sensitive_headers"][0],
            "X-Vault-Token"
        );
        assert_eq!(
            diagnostic["content"]["request"]["headers"][0][0],
            "X-Vault-Token"
        );
    }

    #[test]
    fn a_passing_reply_has_no_diagnostic_or_debug_output() {
        let raw = passed_with(&json!({}), &json!([]));
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert!(v.get("diagnostics").is_none());
        assert!(v.get("output").is_none());
    }

    #[test]
    fn debug_mode_prints_the_exchange_as_output_even_on_fatal() {
        let raw = fatal("boom", Some(&exchange()), &json!([]), &debug_ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        let output = v["output"].as_array().expect("output items");
        assert_eq!(output.len(), 2);
        assert_eq!(
            output[0]["headers"][0][1], "s.real-token",
            "the real token, masked only by the host"
        );
        assert_eq!(output[0]["sensitive_headers"][0], "X-Vault-Token");
    }

    #[test]
    fn no_debug_mode_means_no_output_field_is_added() {
        let raw = fatal("boom", Some(&exchange()), &json!([]), &ctx());
        let v: Value = serde_json::from_str(&raw).expect("JSON");
        assert_eq!(v["output"], json!([]));
    }
}
