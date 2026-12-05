//! The transit key-management family: create, ensure, rotate, set the
//! minimum decryption version, destroy. Appended after the transit family
//! (indices 27-33), so its local layout is: 0-1 `create` (plain, `with:`),
//! 2-3 `ensure` (plain, `with:`), 4 `rotate`, 5 `min decryption version`,
//! 6 `destroy`.
//!
//! A key is never made implicitly: `create` and `ensure` read it first, and
//! a read that fails for any reason but a 404 stops the step (a 403 there
//! means the step cannot tell an absent key from an existing one, and
//! Vault's own create of an existing key succeeds without changing it).

use serde_json::{Value, json};

use crate::call::Ctx;
use crate::kv_steps::table_to_object;
use crate::reply;
use crate::steps::Request;
use crate::transit::{self, KeyParams};
use crate::transit_steps::{failed, last_exchange, version_arg};

pub fn specs() -> Value {
    json!([
        { "expression": r#"I create vault transit key "{key}""#, "group": "vault", "kind": "action",
          "description": "creates the transit key with the server's defaults; fatal input when it already exists",
          "sets_vars": [] },
        { "expression": r#"I create vault transit key "{key}" with:"#, "group": "vault", "kind": "action",
          "description": "creates the transit key with a field/value table (type, derived, exportable); fatal input when it already exists",
          "sets_vars": [] },
        { "expression": r#"I ensure vault transit key "{key}""#, "group": "vault", "kind": "action",
          "description": "creates the transit key when it is absent; an existing key passes whatever its parameters",
          "sets_vars": [] },
        { "expression": r#"I ensure vault transit key "{key}" with:"#, "group": "vault", "kind": "action",
          "description": "creates the transit key when it is absent; an existing key passes when the table's parameters (type, derived, exportable) equal its own, otherwise fatal input naming each difference",
          "sets_vars": [] },
        { "expression": r#"I rotate vault transit key "{key}""#, "group": "vault", "kind": "action",
          "description": "adds a key version, then reads the key and publishes vault_transit_key_version; affects every file that uses the key",
          "sets_vars": ["vault_transit_key_version"] },
        { "expression": r#"I set vault transit key "{key}" min decryption version to {n:uint}"#, "group": "vault", "kind": "action",
          "description": "retires the key versions below n: their ciphertexts no longer decrypt; affects every file that uses the key",
          "sets_vars": [] },
        { "expression": r#"I destroy vault transit key "{key}""#, "group": "vault", "kind": "action",
          "description": "allows deletion, then deletes the transit key; everything encrypted under it becomes unreadable for good",
          "sets_vars": [] }
    ])
}

/// What the table of `create … with:` and `ensure … with:` may name. Parsed
/// before any request, so a typo is never half-applied.
fn key_params(request: &Request) -> Result<KeyParams, String> {
    let table = table_to_object(request.table.as_deref())?;
    let mut params = KeyParams::default();
    for (field, value) in table.as_object().into_iter().flatten() {
        let value = value.as_str().unwrap_or_default();
        let boolean = || match value {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(format!(
                "{field}: {value:?} is neither true nor false (the table's values are text)"
            )),
        };
        match field.as_str() {
            "type" if value.trim().is_empty() => return Err("type: the value is empty".into()),
            "type" => params.key_type = Some(value.to_string()),
            "derived" => params.derived = Some(boolean()?),
            "exportable" => params.exportable = Some(boolean()?),
            other => {
                return Err(format!(
                    "unknown transit key field {other:?}; the known ones are type, derived and exportable"
                ));
            }
        }
    }
    Ok(params)
}

fn create_or_ensure(
    ctx: &Ctx,
    request: &Request,
    ensure: bool,
    with_table: bool,
) -> Result<String, String> {
    let key = request.arg(0)?;
    let params = if with_table {
        key_params(request)?
    } else {
        KeyParams::default()
    };
    match transit::read_key(ctx, key) {
        Ok(_) if !ensure => {
            return Ok(reply::fatal_input(
                &format!(
                    "transit key {key:?} already exists at mount {:?}; \"I ensure\" accepts an \
                     existing key",
                    ctx.cfg.transit_mount
                ),
                last_exchange(ctx).as_ref(),
                &json!([]),
                &request.ctx,
            ));
        }
        Ok(reply) => {
            let differences = params.differences(&reply["data"]);
            return Ok(if differences.is_empty() {
                reply::passed()
            } else {
                reply::fatal_input(
                    &format!(
                        "transit key {key:?} exists with other parameters than the step names: {}",
                        differences.join("; ")
                    ),
                    last_exchange(ctx).as_ref(),
                    &json!([]),
                    &request.ctx,
                )
            });
        }
        Err(error) if error.is_not_found() => {}
        Err(error) => return Ok(failed(ctx, "reading", key, &error, false, &request.ctx)),
    }
    Ok(match transit::create_key(ctx, key, params.body()) {
        Ok(()) => reply::passed(),
        Err(error) => failed(ctx, "create", key, &error, false, &request.ctx),
    })
}

fn rotate(ctx: &Ctx, request: &Request) -> Result<String, String> {
    let key = request.arg(0)?;
    if let Err(error) = transit::rotate_key(ctx, key) {
        return Ok(failed(ctx, "rotate", key, &error, false, &request.ctx));
    }
    Ok(match transit::read_key_info(ctx, key) {
        Ok(info) => reply::passed_with(
            &json!({ "vault_transit_key_version": info.latest.to_string() }),
            &json!([]),
        ),
        Err(error) => failed(ctx, "reading", key, &error, false, &request.ctx),
    })
}

fn set_min_decryption_version(ctx: &Ctx, request: &Request) -> Result<String, String> {
    let (key, version) = (request.arg(0)?, version_arg(request, 1)?);
    Ok(
        match transit::set_min_decryption_version(ctx, key, version) {
            Ok(()) => reply::passed(),
            Err(error) => failed(
                ctx,
                "set min decryption version",
                key,
                &error,
                false,
                &request.ctx,
            ),
        },
    )
}

fn destroy(ctx: &Ctx, request: &Request) -> Result<String, String> {
    let key = request.arg(0)?;
    Ok(match transit::delete_key(ctx, key) {
        Ok(()) => reply::passed(),
        Err(error) => failed(ctx, "destroy", key, &error, false, &request.ctx),
    })
}

/// `local` is the index inside `specs`; `steps::route` has checked it.
pub fn route(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    match local {
        0..=3 => create_or_ensure(ctx, request, local >= 2, local % 2 == 1),
        4 => rotate(ctx, request),
        5 => set_min_decryption_version(ctx, request),
        6 => destroy(ctx, request),
        _ => unreachable!("`steps::route` checks the index against `specs`"),
    }
}

#[cfg(test)]
#[path = "transit_key_tests.rs"]
mod behaviour;
