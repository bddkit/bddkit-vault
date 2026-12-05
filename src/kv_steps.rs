//! The KV family of steps: one function per step, dispatched by `route` on
//! the family-local index in `specs`'s array — this family's own contract
//! with itself, so keep the array and the `match` in `route` in one place
//! and they cannot drift. Every step's first argument is a KV path, so this
//! is the one family that runs the KV preflight (`kv::locate`).

use bddkit_crate_json::matcher;
use serde_json::{Map, Value, json};

use crate::call::{CallError, Ctx, classify, error_reply};
use crate::kv::{self, Located};
use crate::reply::{self, scan_of};
use crate::steps::Request;

pub fn specs() -> Value {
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

/// A field/value table turned into a flat JSON object of strings. Shared by
/// `write`, `patch` and the table form of `should contain:`. The header row
/// must read exactly `field`, `value` — the issue's own words for this
/// table — so a table missing it does not silently drop its first data row
/// (gherkin guarantees every row is as long as row 0, which is checked
/// here, so the indexing below cannot panic).
pub(crate) fn table_to_object(table: Option<&[Vec<String>]>) -> Result<Value, String> {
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

/// A failed KV call's reply, for an action (`is_assertion: false`, `fatal`
/// on `transport`) and an assertion (`is_assertion: true`, `not_yet` on
/// `transport` instead — a sealed or unreachable server may still answer
/// by the next poll) alike. `scan` is whatever data the step sent or read
/// before the failure (the table of a write or a patch): it must be
/// registered on every status, not only on success. The exchange named
/// here is `ctx.recorded`'s last entry — the real headers, body, status
/// and response of the call that actually failed, never rebuilt
/// afterwards — the one `steps::route`'s own `with_recorded_evidence` keeps in
/// the console dump once it replaces `diagnostics` with every exchange.
fn kv_failed(
    ctx: &Ctx,
    located: &Located,
    verb: &str,
    error: &CallError,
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
                // path under no mount (`CallError::Input`), never something a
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

/// Whether the step at this KV-local index is an assertion, read straight
/// from `specs`'s own `kind` rather than a second table that could drift
/// from it.
fn step_is_assertion(local: usize) -> bool {
    specs()[local]["kind"] == "assertion"
}

/// `local` 0 is the first entry of `specs`'s array; `steps::route` has
/// already checked it is in range. Resolves the path's mount and KV version
/// once, up front: every KV step's first argument is the path, and every one
/// of them needs this. A step's own error (a bad table, a malformed JSON doc
/// string, a non-numeric version) is the tester's input and comes back as
/// `Err`; `steps::route` classes it and adds the recorded evidence.
pub fn route(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    let path = match request.arg(0) {
        Ok(p) => p,
        Err(error) => return Ok(reply::fatal(&error, None, &json!([]), &request.ctx)),
    };
    let located = match kv::locate(ctx, path) {
        Ok(located) => located,
        Err(error) => {
            return Ok(error_reply(
                ctx,
                &error,
                step_is_assertion(local),
                &request.ctx,
            ));
        }
    };
    match local {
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
        _ => unreachable!("`steps::route` checks the index against `specs`"),
    }
}

#[cfg(test)]
mod tests {
    use super::specs;

    #[test]
    fn route_covers_every_spec() {
        // `route`'s `match` ends at 13; a longer array needs another arm.
        assert_eq!(specs().as_array().map(Vec::len), Some(14));
    }
}
