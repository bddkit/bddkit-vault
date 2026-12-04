//! The KV steps: one function per step, dispatched by `route` on the index
//! in `spec_json`'s array, which is this plugin's own contract with itself —
//! keep the array and the `match` in `route` in one place so they cannot
//! drift.

use bddkit_crate_json::matcher;
use serde_json::{Map, Value, json};

use crate::kv::{self, Ctx, KvError, Located};
use crate::reply::{self, Exchange, scan_of};

/// The length of `spec_json`'s array: `route` checks a `step_index` against
/// it before doing anything else, so an out-of-range index (a host/ABI bug,
/// never a tester's) is a plain `fatal` with no network preflight. A test
/// pins the two together.
const STEP_COUNT: u32 = 14;

pub fn spec_json() -> Value {
    json!([
        { "expression": r#"I write vault secret "{path}" with:"#, "group": "vault", "kind": "action",
          "description": "replaces the secret's data with a field/value table; publishes vault_secret_version on KV v2",
          "sets_vars": ["vault_secret_version"] },
        { "expression": r#"I patch vault secret "{path}" with:"#, "group": "vault", "kind": "action",
          "description": "KV v2 merge-patch of a field/value table; fatal input on a KV v1 mount",
          "sets_vars": ["vault_secret_version"] },
        { "expression": r#"I delete vault secret "{path}""#, "group": "vault", "kind": "action",
          "description": "KV v1: deletes outright. KV v2: soft-deletes the latest version.",
          "sets_vars": [] },
        { "expression": r#"I destroy vault secret "{path}""#, "group": "vault", "kind": "action",
          "description": "KV v2 only: removes the metadata and every version, for cleanup; fatal input on KV v1",
          "sets_vars": [] },
        { "expression": r#"I read vault secret "{path}" field "{field}" into "{name}""#, "group": "vault", "kind": "action",
          "description": "reads one field of the secret into a scenario variable",
          "sets_vars": ["{name}"] },
        { "expression": r#"I read vault secret "{path}" into "{name}""#, "group": "vault", "kind": "action",
          "description": "reads the whole secret, as a JSON object, into a scenario variable",
          "sets_vars": ["{name}"] },
        { "expression": r#"vault secret "{path}" should exist"#, "group": "vault", "kind": "assertion",
          "description": "reads the secret again on every attempt; a soft-deleted version counts as absent",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" should not exist"#, "group": "vault", "kind": "assertion", "negative": true,
          "description": "reads the secret again on every attempt; a soft-deleted version counts as absent",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" field "{field}" should be "{value}""#, "group": "vault", "kind": "assertion",
          "description": "reads the secret again on every attempt",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" should contain:"#, "group": "vault", "kind": "assertion",
          "description": "the secret's data contains the field/value table below (loose match)",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" should contain JSON:"#, "group": "vault", "kind": "assertion",
          "description": "the secret's data contains the JSON of the doc string (loose match, matchers allowed)",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" should equal JSON:"#, "group": "vault", "kind": "assertion",
          "description": "the secret's data equals the JSON of the doc string exactly (matchers allowed)",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" should have version {n:uint}"#, "group": "vault", "kind": "assertion",
          "description": "KV v2 only: the secret's current version is this number; fatal input on KV v1",
          "sets_vars": [] },
        { "expression": r#"vault secret "{path}" version {n:uint} should contain:"#, "group": "vault", "kind": "assertion",
          "description": "KV v2 only: this version's data contains the field/value table below (loose match); fatal input on KV v1",
          "sets_vars": [] }
    ])
}

pub struct Request {
    pub args: Vec<String>,
    pub docstring: Option<String>,
    pub table: Option<Vec<Vec<String>>>,
    pub ctx: reply::Ctx,
}

impl Request {
    pub fn parse(value: &Value) -> Self {
        let args = value["args"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|v| v.as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            args,
            docstring: value["docstring"].as_str().map(str::to_string),
            table: value["table"].as_array().map(|rows| {
                rows.iter()
                    .map(|row| {
                        row.as_array()
                            .map(|cells| {
                                cells
                                    .iter()
                                    .map(|c| c.as_str().unwrap_or_default().to_string())
                                    .collect()
                            })
                            .unwrap_or_default()
                    })
                    .collect()
            }),
            ctx: reply::Ctx {
                artifacts_dir: value["artifacts_dir"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                workspace_dir: value["workspace_dir"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                debug: value["debug"].as_bool().unwrap_or(false),
            },
        }
    }

    /// A capture the expression guarantees. Absent means the host and this
    /// table disagree about the step, a bug to report, never to panic on.
    fn arg(&self, index: usize) -> Result<&str, String> {
        self.args
            .get(index)
            .map(String::as_str)
            .ok_or_else(|| format!("the step payload has no argument {index}"))
    }
}

/// A field/value table turned into a flat JSON object of strings. Shared by
/// `write`, `patch` and the table form of `should contain:`. The header row
/// must read exactly `field`, `value` — the issue's own words for this
/// table — so a table missing it does not silently drop its first data row
/// (gherkin guarantees every row is as long as row 0, which is checked
/// here, so the indexing below cannot panic).
fn table_to_object(table: Option<&[Vec<String>]>) -> Result<Value, String> {
    let rows = table.ok_or_else(|| "this step needs a table of field / value rows".to_string())?;
    let header_ok = rows
        .first()
        .is_some_and(|h| h.len() == 2 && h[0] == "field" && h[1] == "value");
    if !header_ok {
        return Err(r#"the table needs a header row "field", "value""#.to_string());
    }
    let mut obj = Map::new();
    for row in rows.iter().skip(1) {
        let field = row[0].trim();
        if field.is_empty() {
            return Err("a table row needs a non-empty field name".to_string());
        }
        if obj.contains_key(field) {
            return Err(format!("field {field:?} is repeated in the table"));
        }
        obj.insert(field.to_string(), Value::String(row[1].clone()));
    }
    if obj.is_empty() {
        return Err("the table needs at least one field".to_string());
    }
    Ok(Value::Object(obj))
}

/// The one `reply::` function to build with, for a failed KV call of this
/// step kind: `input` for the statuses the epic names (400, a 403 that
/// survived the dead-token check, 404, 405), `transport` for no connection,
/// a TLS error, a timeout or a 503 (sealed, standby) — `not_yet` on an
/// assertion, which may still see the server recover by the next poll,
/// `fatal` on an action, which has nothing to poll — and plain `fatal` for
/// anything else (a malformed reply). The three call sites that turn a
/// `KvError` into a reply (`kv_failed`,
/// `kv_error_reply`, for the mount preflight's own errors) all build on
/// this, so a status's class cannot drift between them. A table test pins
/// every `(status or transport, step kind) -> (status, class)` pair.
fn classify(error: &KvError, is_assertion: bool) -> ReplyFn {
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

type ReplyFn = fn(&str, Option<&Exchange>, &Value, &reply::Ctx) -> String;

/// A failed KV call's reply, for an action (`is_assertion: false`, `fatal`
/// on `transport`) and an assertion (`is_assertion: true`, `not_yet` on
/// `transport` instead — a sealed or unreachable server may still answer
/// by the next poll) alike. `scan` is whatever data the step sent or read
/// before the failure (the table of a write or a patch): it must be
/// registered on every status, not only on success. The exchange named
/// here is `ctx.recorded`'s last entry — the real headers, body, status
/// and response of the call that actually failed, never rebuilt
/// afterwards — the one `route`'s own `with_recorded_evidence` keeps in
/// the console dump once it replaces `diagnostics` with every exchange.
fn kv_failed(
    ctx: &Ctx,
    located: &Located,
    verb: &str,
    error: &KvError,
    is_assertion: bool,
    scan: &Value,
    reply_ctx: &reply::Ctx,
) -> String {
    let message = format!(
        "{verb} {}/{} failed: {}",
        located.mount,
        located.rest,
        error.message()
    );
    let exchange = ctx.recorded.borrow().last().cloned();
    classify(error, is_assertion)(&message, exchange.as_ref(), scan, reply_ctx)
}

fn write_secret(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let data = table_to_object(request.table.as_deref())?;
    match kv::write(ctx, located, data.clone()) {
        Ok(result) => {
            let mut vars = Map::new();
            if let Some(v) = result.version {
                vars.insert(
                    "vault_secret_version".to_string(),
                    Value::String(v.to_string()),
                );
            }
            Ok(reply::passed_with(&Value::Object(vars), &scan_of(&data)))
        }
        Err(error) => Ok(kv_failed(
            ctx,
            located,
            "POST",
            &error,
            false,
            &scan_of(&data),
            &request.ctx,
        )),
    }
}

fn patch_secret(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    if located.version == 1 {
        return Ok(reply::fatal_input(
            "KV v1 has no patch endpoint; use \"I write vault secret\" instead",
            None,
            &json!([]),
            &request.ctx,
        ));
    }
    let data = table_to_object(request.table.as_deref())?;
    match kv::patch(ctx, located, &data) {
        Ok(result) => {
            let mut vars = Map::new();
            if let Some(v) = result.version {
                vars.insert(
                    "vault_secret_version".to_string(),
                    Value::String(v.to_string()),
                );
            }
            Ok(reply::passed_with(&Value::Object(vars), &scan_of(&data)))
        }
        Err(error) => Ok(kv_failed(
            ctx,
            located,
            "PATCH",
            &error,
            false,
            &scan_of(&data),
            &request.ctx,
        )),
    }
}

fn delete_secret(ctx: &Ctx, located: &Located, request: &Request) -> String {
    match kv::delete(ctx, located) {
        Ok(()) => reply::passed(),
        Err(error) => kv_failed(
            ctx,
            located,
            "DELETE",
            &error,
            false,
            &json!([]),
            &request.ctx,
        ),
    }
}

fn destroy_secret(ctx: &Ctx, located: &Located, request: &Request) -> String {
    if located.version == 1 {
        return reply::fatal_input(
            "KV v1 has no metadata or versions to destroy; use \"I delete vault secret\" instead",
            None,
            &json!([]),
            &request.ctx,
        );
    }
    match kv::destroy(ctx, located) {
        Ok(()) => reply::passed(),
        Err(error) => kv_failed(
            ctx,
            located,
            "DELETE",
            &error,
            false,
            &json!([]),
            &request.ctx,
        ),
    }
}

/// A scalar is stored as it is, a string without its JSON quotes — the same
/// rule `bddkit-api`'s `extract_json` uses.
fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn read_field(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let (field, name) = (request.arg(1)?, request.arg(2)?);
    match kv::get(ctx, located, None) {
        Ok(result) => {
            let Some(value) = result.data.get(field) else {
                // `class: input`: the field name is the step's own text, so
                // a secret missing it is the same kind of wrong step as a
                // path under no mount (`KvError::Input`), never something a
                // retry fixes — unlike `field_should_be`'s `not_yet` below,
                // which is an eventual assertion polling for a value that
                // may still arrive.
                return Ok(reply::fatal_input(
                    &format!("the secret has no field {field:?}"),
                    None,
                    &scan_of(&result.data),
                    &request.ctx,
                ));
            };
            let scan = scan_of(&result.data);
            Ok(reply::passed_with(&json!({ name: scalar(value) }), &scan))
        }
        Err(error) => Ok(kv_failed(
            ctx,
            located,
            "GET",
            &error,
            false,
            &json!([]),
            &request.ctx,
        )),
    }
}

fn read_whole(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let name = request.arg(1)?;
    match kv::get(ctx, located, None) {
        Ok(result) => {
            let scan = scan_of(&result.data);
            Ok(reply::passed_with(
                &json!({ name: result.data.to_string() }),
                &scan,
            ))
        }
        Err(error) => Ok(kv_failed(
            ctx,
            located,
            "GET",
            &error,
            false,
            &json!([]),
            &request.ctx,
        )),
    }
}

/// What a read for an assertion found: present with its data, or the reply
/// to hand straight back because the secret is not there (yet) or the read
/// itself failed. Named variants rather than a nested `Result<Result<..>>`.
enum Found {
    Data(Value),
    Reply(String),
}

fn read_for_assertion(ctx: &Ctx, located: &Located, request: &Request) -> Found {
    match kv::get(ctx, located, None) {
        Ok(result) => Found::Data(result.data),
        Err(error) if error.is_not_found() => Found::Reply(reply::not_yet(
            &format!(
                "secret \"{}/{}\" is not there yet",
                located.mount, located.rest
            ),
            None,
            &json!([]),
            &request.ctx,
        )),
        Err(error) => Found::Reply(kv_failed(
            ctx,
            located,
            "GET",
            &error,
            true,
            &json!([]),
            &request.ctx,
        )),
    }
}

fn should_exist(ctx: &Ctx, located: &Located, request: &Request) -> String {
    match read_for_assertion(ctx, located, request) {
        Found::Data(data) => reply::passed_with(&json!({}), &scan_of(&data)),
        Found::Reply(reply) => reply,
    }
}

fn should_not_exist(ctx: &Ctx, located: &Located, request: &Request) -> String {
    match kv::get(ctx, located, None) {
        Ok(result) => reply::not_yet(
            &format!(
                "secret \"{}/{}\" is still there",
                located.mount, located.rest
            ),
            None,
            &scan_of(&result.data),
            &request.ctx,
        ),
        Err(error) if error.is_not_found() => reply::passed(),
        Err(error) => kv_failed(ctx, located, "GET", &error, true, &json!([]), &request.ctx),
    }
}

fn field_should_be(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let (field, expected) = (request.arg(1)?, request.arg(2)?);
    let data = match read_for_assertion(ctx, located, request) {
        Found::Data(data) => data,
        Found::Reply(reply) => return Ok(reply),
    };
    let scan = scan_of(&data);
    let Some(found) = data.get(field) else {
        return Ok(reply::not_yet(
            &format!("the secret has no field {field:?} yet"),
            None,
            &scan,
            &request.ctx,
        ));
    };
    let found = scalar(found);
    if found == expected {
        return Ok(reply::passed_with(&json!({}), &scan));
    }
    Ok(reply::not_yet(
        &format!("field {field:?} is {found:?}, expected {expected:?}"),
        None,
        &scan,
        &request.ctx,
    ))
}

fn should_contain_table(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let expected = table_to_object(request.table.as_deref())?;
    let data = match read_for_assertion(ctx, located, request) {
        Found::Data(data) => data,
        Found::Reply(reply) => return Ok(reply),
    };
    let scan = reply::scan_many(&[&data, &expected]);
    match matcher::contains(&data, &expected) {
        Ok(()) => Ok(reply::passed_with(&json!({}), &scan)),
        Err(mismatch) => Ok(reply::not_yet(
            &mismatch.to_string(),
            None,
            &scan,
            &request.ctx,
        )),
    }
}

fn expected_json(docstring: Option<&str>) -> Result<Value, String> {
    let source = docstring.ok_or_else(|| "this step needs a doc string with JSON".to_string())?;
    bddkit_crate_json::parse_expected(source).map_err(|e| e.to_string())
}

fn should_contain_json(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let expected = expected_json(request.docstring.as_deref())?;
    let data = match read_for_assertion(ctx, located, request) {
        Found::Data(data) => data,
        Found::Reply(reply) => return Ok(reply),
    };
    let scan = reply::scan_many(&[&data, &expected]);
    match matcher::contains(&data, &expected) {
        Ok(()) => Ok(reply::passed_with(&json!({}), &scan)),
        Err(mismatch) => Ok(reply::not_yet(
            &mismatch.to_string(),
            None,
            &scan,
            &request.ctx,
        )),
    }
}

fn should_equal_json(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    let expected = expected_json(request.docstring.as_deref())?;
    let data = match read_for_assertion(ctx, located, request) {
        Found::Data(data) => data,
        Found::Reply(reply) => return Ok(reply),
    };
    let scan = reply::scan_many(&[&data, &expected]);
    match matcher::equals(&data, &expected) {
        Ok(()) => Ok(reply::passed_with(&json!({}), &scan)),
        Err(mismatch) => Ok(reply::not_yet(
            &mismatch.to_string(),
            None,
            &scan,
            &request.ctx,
        )),
    }
}

/// The KV v1 refusal shared by every version-only assertion.
fn v2_only(located: &Located, step: &str, request: &Request) -> Option<String> {
    (located.version == 1).then(|| {
        reply::fatal_input(
            &format!(
                "{step} needs KV v2; \"{}/{}\" is a KV v1 mount",
                located.mount, located.rest
            ),
            None,
            &json!([]),
            &request.ctx,
        )
    })
}

fn should_have_version(ctx: &Ctx, located: &Located, request: &Request) -> Result<String, String> {
    if let Some(reply) = v2_only(located, "should have version", request) {
        return Ok(reply);
    }
    let raw = request.arg(1)?;
    let expected: u64 = raw
        .parse()
        .map_err(|_| format!("{raw:?} is not a version number"))?;
    match kv::get(ctx, located, None) {
        Ok(result) => {
            let found = result.version.unwrap_or_default();
            if found == expected {
                Ok(reply::passed())
            } else {
                Ok(reply::not_yet(
                    &format!("the secret is at version {found}, expected {expected}"),
                    None,
                    &json!([]),
                    &request.ctx,
                ))
            }
        }
        Err(error) if error.is_not_found() => Ok(reply::not_yet(
            &format!(
                "secret \"{}/{}\" is not there yet",
                located.mount, located.rest
            ),
            None,
            &json!([]),
            &request.ctx,
        )),
        Err(error) => Ok(kv_failed(
            ctx,
            located,
            "GET",
            &error,
            true,
            &json!([]),
            &request.ctx,
        )),
    }
}

fn version_should_contain(
    ctx: &Ctx,
    located: &Located,
    request: &Request,
) -> Result<String, String> {
    if let Some(reply) = v2_only(located, "version <n> should contain", request) {
        return Ok(reply);
    }
    let raw = request.arg(1)?;
    let version: u64 = raw
        .parse()
        .map_err(|_| format!("{raw:?} is not a version number"))?;
    let expected = table_to_object(request.table.as_deref())?;
    match kv::get(ctx, located, Some(version)) {
        Ok(result) => {
            let scan = reply::scan_many(&[&result.data, &expected]);
            match matcher::contains(&result.data, &expected) {
                Ok(()) => Ok(reply::passed_with(&json!({}), &scan)),
                Err(mismatch) => Ok(reply::not_yet(
                    &mismatch.to_string(),
                    None,
                    &scan,
                    &request.ctx,
                )),
            }
        }
        Err(error) if error.is_not_found() => Ok(reply::not_yet(
            &format!(
                "version {version} of \"{}/{}\" is not there yet",
                located.mount, located.rest
            ),
            None,
            &json!([]),
            &request.ctx,
        )),
        Err(error) => Ok(kv_failed(
            ctx,
            located,
            "GET",
            &error,
            true,
            &json!([]),
            &request.ctx,
        )),
    }
}

/// Whether `step_index` is an assertion, read straight from `spec_json`'s
/// own `kind` rather than a second table that could drift from it (the
/// dispatch `match` in `route` is the only other place step identity
/// matters, and it never needs this).
fn step_is_assertion(step_index: u32) -> bool {
    spec_json()[step_index as usize]["kind"] == "assertion"
}

/// `step_index` 0 is the first entry of `spec_json`'s array, as for every
/// plugin. Resolves the path's mount and KV version once, up front: every
/// step's first argument is the path, and every one of them needs this.
/// A failed KV call, outside an action's own "POST/PATCH/… failed" framing:
/// `locate`'s own errors (a path under no mount) and anything `request`
/// returns before an action-specific message would apply. `is_assertion`
/// decides `not_yet`/`transport` vs `fatal`/`transport`: a mount lookup that
/// cannot reach a sealed or unreachable server must poll like any other
/// assertion failure, not kill the scenario before the first read even runs.
fn kv_error_reply(kv: &Ctx, error: &KvError, is_assertion: bool, ctx: &reply::Ctx) -> String {
    let exchange = kv.recorded.borrow().last().cloned();
    classify(error, is_assertion)(error.message(), exchange.as_ref(), &json!([]), ctx)
}

pub fn route(ctx: &Ctx, step_index: u32, request: &Request) -> String {
    if step_index >= STEP_COUNT {
        return reply::fatal(
            &format!("unknown step {step_index}"),
            None,
            &json!([]),
            &request.ctx,
        );
    }
    let path = match request.arg(0) {
        Ok(p) => p,
        Err(error) => return reply::fatal(&error, None, &json!([]), &request.ctx),
    };
    let located = match kv::locate(ctx, path) {
        Ok(located) => located,
        Err(error) => {
            let reply = kv_error_reply(ctx, &error, step_is_assertion(step_index), &request.ctx);
            return with_recorded_evidence(reply, ctx, request.ctx.debug);
        }
    };
    let reply = match step_index {
        0 => write_secret(ctx, &located, request),
        1 => patch_secret(ctx, &located, request),
        2 => Ok(delete_secret(ctx, &located, request)),
        3 => Ok(destroy_secret(ctx, &located, request)),
        4 => read_field(ctx, &located, request),
        5 => read_whole(ctx, &located, request),
        6 => Ok(should_exist(ctx, &located, request)),
        7 => Ok(should_not_exist(ctx, &located, request)),
        8 => field_should_be(ctx, &located, request),
        9 => should_contain_table(ctx, &located, request),
        10 => should_contain_json(ctx, &located, request),
        11 => should_equal_json(ctx, &located, request),
        12 => should_have_version(ctx, &located, request),
        13 => version_should_contain(ctx, &located, request),
        _ => unreachable!("step_index is checked against STEP_COUNT above"),
    };
    // Everything past this point is this issue's own error (a bad table, a
    // malformed JSON doc string, a non-numeric version): the tester's input,
    // not the plugin's.
    let reply =
        reply.unwrap_or_else(|error| reply::fatal_input(&error, None, &json!([]), &request.ctx));
    with_recorded_evidence(reply, ctx, request.ctx.debug)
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
fn with_recorded_evidence(reply: String, ctx: &Ctx, debug: bool) -> String {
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
#[path = "steps_tests.rs"]
mod tests;
