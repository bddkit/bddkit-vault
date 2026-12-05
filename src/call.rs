//! What every family of steps shares: the per-dispatch context, the one
//! request path (a single retry on a dead token), the error that path
//! returns, the choice of reply class for it and the evidence every reply
//! carries. A family (`kv_steps.rs`, `transit_steps.rs`) adds no copy of any of
//! these, so `input` / `transport` / `assertion` cannot drift between them.

use std::cell::RefCell;

use serde_json::{Value, json};

use crate::clock::Clock;
use crate::config::VaultConfig;
use crate::kv::MountCache;
use crate::login::{self, RequestError, Session, SessionError};
use crate::reply::{self, Exchange};
use crate::runtime::block_on;

/// A failed request, classified enough for a step to decide `fatal` vs
/// `not_yet` and to set `class: input` or `class: transport` where the epic
/// asks for it. `Input` is for an error this module itself finds, with
/// nothing to do with the server: a path that resolves under no mount.
/// `Transport` is set at birth by `login::RequestError`'s own `transport`
/// flag (never inferred here from `status` or from the message text): no
/// connection, a TLS error, a failure to read the response body, and a 503
/// (sealed, standby) — on the KV request itself, or on a login/renewal
/// `Session::ensure`/`on_forbidden` had to perform first.
#[derive(Debug)]
pub enum CallError {
    Status(u16, String),
    Transport(String),
    Other(String),
    Input(String),
}

impl CallError {
    pub fn message(&self) -> &str {
        match self {
            CallError::Status(_, m)
            | CallError::Transport(m)
            | CallError::Other(m)
            | CallError::Input(m) => m,
        }
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, CallError::Status(404, _))
    }

    /// The request itself is wrong; no amount of waiting or retrying fixes
    /// it. Named by the epic for an action: 400, 403 (once the dead-token
    /// check has already run), 404, 405 — plus an error this module finds
    /// on its own (`Input`), such as a path under no mount.
    pub fn is_input(&self) -> bool {
        matches!(
            self,
            CallError::Status(400 | 403 | 404 | 405, _) | CallError::Input(_)
        )
    }

    /// No connection, a TLS error, a timeout or a 503 (sealed, standby):
    /// worth retrying, never a reason to fail an eventual assertion outright.
    pub fn is_transport(&self) -> bool {
        matches!(self, CallError::Transport(_))
    }
}

fn from_request(error: RequestError) -> CallError {
    if error.transport {
        return CallError::Transport(error.message);
    }
    match error.status {
        Some(status) => CallError::Status(status.as_u16(), error.message),
        None => CallError::Other(error.message),
    }
}

impl From<SessionError> for CallError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Transport(m) => CallError::Transport(m),
            SessionError::Other(m) => CallError::Other(m),
        }
    }
}

/// Everything one call to Vault needs, whatever the family of the step. Borrowed, not owned: every call in one
/// dispatch builds one of these from the `Handle`.
pub struct Ctx<'a> {
    pub cfg: &'a VaultConfig,
    pub http: &'a reqwest::Client,
    pub session: &'a Session,
    pub clock: &'a dyn Clock,
    /// KV's per-instance mount cache: the one KV-specific field, kept here
    /// because it lives on the `Handle` with the rest and no other family reads it.
    pub mounts: &'a MountCache,
    /// Every exchange `request` made during this one dispatch call, success
    /// or failure alike, in the order they happened (a 403 followed by a
    /// retry is two entries): `route` reads it once at the end to show "I
    /// am in debug mode"'s own output. Built fresh, empty, by the caller on
    /// every `bddkit_dispatch` — a `shared` plugin's `Ctx` is never cached
    /// on the `Handle` — so this carries no state across steps or scenarios.
    pub recorded: RefCell<Vec<Exchange>>,
}

/// The URL parser resolves `.` and `..` segments (also as `%2e`), reads `\\`
/// as `/`, cuts the path at `?` or `#`, drops tabs and line breaks, trims
/// trailing spaces, and Vault decodes `%`: such a name reaches another key than
/// the one written. Refused, not encoded: encoding does not protect `..`.
fn check_path(path: &str) -> Result<(), CallError> {
    let bad = if let Some(segment) = path.split('/').find(|s| matches!(*s, "." | "..")) {
        Some(format!("the segment `{segment}`"))
    } else if let Some(c) = path
        .chars()
        .find(|c| matches!(c, '\\' | '?' | '#' | '%') || c.is_control())
    {
        Some(format!("the character {c:?}"))
    } else if path.ends_with(' ') {
        Some("a trailing space".to_string())
    } else {
        None
    };
    match bad {
        Some(what) => Err(CallError::Input(format!(
            "{path:?} has {what}, which would change the request path"
        ))),
        None => Ok(()),
    }
}

/// One request under this instance's token, with exactly one retry: a 403
/// checks whether the token used is still alive (`Session::on_forbidden`)
/// and, if not, logs in again once and retries with the fresh token. A live
/// token's 403 is a real refusal and is returned as such. `login::
/// request_json` appends the real exchange of every attempt — success or
/// failure, first try or retry — to `ctx.recorded` as it happens; the one
/// this call ultimately fails or succeeds with is always `recorded`'s last
/// entry when this returns, which is what a family reads for a failure's
/// own diagnostic.
pub fn request(
    ctx: &Ctx,
    method: &reqwest::Method,
    path: &str,
    body: Option<Value>,
    content_type: &str,
) -> Result<Value, CallError> {
    request_query(ctx, method, path, "", body, content_type)
}

/// `request` with a query string the caller built from typed values only; the
/// guard checks the path alone, so a step's text can never reach the query.
pub fn request_query(
    ctx: &Ctx,
    method: &reqwest::Method,
    path: &str,
    query: &str,
    body: Option<Value>,
    content_type: &str,
) -> Result<Value, CallError> {
    check_path(path)?;
    let token = ctx
        .session
        .ensure(ctx.cfg, ctx.http, ctx.clock, Some(&ctx.recorded))
        .map_err(CallError::from)?;
    let mut url = login::url(ctx.cfg, path);
    if !query.is_empty() {
        url = format!("{url}?{query}");
    }
    let error = match block_on(login::request_json(
        ctx.http,
        login::Call {
            method: method.clone(),
            url: url.clone(),
            namespace: ctx.cfg.namespace.as_deref(),
            token: Some(&token),
            body: body.clone(),
            content_type,
            shown_body: None,
        },
        Some(&ctx.recorded),
    )) {
        Ok(value) => return Ok(value),
        Err(error) if error.status != Some(reqwest::StatusCode::FORBIDDEN) => {
            return Err(from_request(error));
        }
        Err(error) => error,
    };
    match ctx
        .session
        .on_forbidden(&token, ctx.cfg, ctx.http, ctx.clock, Some(&ctx.recorded))
    {
        Ok(Some(fresh)) => block_on(login::request_json(
            ctx.http,
            login::Call {
                method: method.clone(),
                url,
                namespace: ctx.cfg.namespace.as_deref(),
                token: Some(&fresh),
                body,
                content_type,
                shown_body: None,
            },
            Some(&ctx.recorded),
        ))
        .map_err(from_request),
        // A live token: the 403 was a real refusal, not a dead token.
        Ok(None) => Err(from_request(error)),
        Err(session_error) => Err(CallError::from(session_error)),
    }
}

/// The one `reply::` function to build with, for a failed call of this
/// step kind: `input` for the statuses the epic names (400, a 403 that
/// survived the dead-token check, 404, 405), `transport` for no connection,
/// a TLS error, a timeout or a 503 (sealed, standby) — `not_yet` on an
/// assertion, which may still see the server recover by the next poll,
/// `fatal` on an action, which has nothing to poll — and plain `fatal` for
/// anything else (a malformed reply). The call sites that turn a
/// `CallError` into a reply (`kv_steps::kv_failed`, `transit_steps::failed`, `error_reply`) all build on
/// this, so a status's class cannot drift between them. A table test pins
/// every `(status or transport, step kind) -> (status, class)` pair.
pub fn classify(error: &CallError, is_assertion: bool) -> ReplyFn {
    if error.is_input() {
        reply::fatal_input
    } else if error.is_transport() {
        if is_assertion {
            reply::not_yet_transport
        } else {
            reply::fatal_transport
        }
    } else {
        reply::fatal
    }
}

pub type ReplyFn = fn(&str, Option<&Exchange>, &Value, &reply::Ctx) -> String;

/// A failed call, outside an action's own "POST/PATCH/… failed" framing:
/// the KV preflight's own errors (a path under no mount) and anything `request`
/// returns before an action-specific message would apply. `is_assertion`
/// decides `not_yet`/`transport` vs `fatal`/`transport`: a mount lookup that
/// cannot reach a sealed or unreachable server must poll like any other
/// assertion failure, not kill the scenario before the first read even runs.
pub fn error_reply(call: &Ctx, error: &CallError, is_assertion: bool, ctx: &reply::Ctx) -> String {
    let exchange = call.recorded.borrow().last().cloned();
    classify(error, is_assertion)(error.message(), exchange.as_ref(), &json!([]), ctx)
}

/// `ctx.recorded` has every exchange `kv::request` actually made during
/// this one dispatch call — the mount preflight, a write, a 403 followed by
/// a successful retry — in order, whatever the final status. The issue's
/// own words: "every request is a structured http diagnostic" and "debug
/// mode prints the same exchanges through output" — both plural, so this
/// is the one place, on every status, that replaces whatever single
/// exchange a step function's own reply already carried (`reply::fatal`/
/// `not_yet`'s own `exchange` parameter, still the right one for a failed
/// step's console dump) with the complete set: every exchange as a
/// diagnostic (`in_dump: false` except the last, so the console dump still
/// shows only the one the failure is actually about) and, in debug mode,
/// every exchange as `output` too.
pub fn with_recorded_evidence(reply: String, ctx: &Ctx, debug: bool) -> String {
    let recorded = ctx.recorded.borrow();
    if recorded.is_empty() {
        return reply;
    }
    let Ok(mut value) = serde_json::from_str::<Value>(&reply) else {
        return reply;
    };
    let last = recorded.len() - 1;
    let diagnostics: Vec<Value> = recorded
        .iter()
        .enumerate()
        .filter_map(|(i, exchange)| reply::diagnostic_of(exchange, i == last))
        .collect();
    value["diagnostics"] = json!(diagnostics);
    if debug {
        let output: Vec<Value> = recorded
            .iter()
            .flat_map(|exchange| {
                reply::debug_output(exchange)
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        value["output"] = json!(output);
    }
    value.to_string()
}

#[cfg(test)]
#[path = "call_tests.rs"]
mod tests;
