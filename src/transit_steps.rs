//! The transit family of steps: encrypt, decrypt and rewrap, each in a plain
//! and a `with context` form. `specs` and `route` live together so the array
//! and the `match` cannot drift. Appended after the KV family: these steps
//! take no KV path, so they never run the KV preflight.
//!
//! Local layout: `local / 2` picks the action (0 encrypt, 1 decrypt, 2
//! rewrap) and `local % 2` says whether the step carries a context.
//!
//! No message here quotes the plaintext, the context or a ciphertext: error
//! text that quotes input is a leak (the host masks by value, but only what
//! it was told about).

use serde_json::{Value, json};

use crate::call::{CallError, Ctx, classify};
use crate::provider::adapter;
use crate::reply::{self, Exchange};
use crate::steps::Request;
use crate::transit;

pub fn specs() -> Value {
    json!([
        { "expression": r#"I encrypt "{text}" with vault transit key "{key}" into "{name}""#, "group": "vault", "kind": "action",
          "description": "encrypts the text with the transit key (the key must exist) and stores the ciphertext in a scenario variable",
          "sets_vars": ["{name}"] },
        { "expression": r#"I encrypt "{text}" with vault transit key "{key}" into "{name}" with context "{context}""#, "group": "vault", "kind": "action",
          "description": "encrypts the text with a derived transit key under this context (the key must exist)",
          "sets_vars": ["{name}"] },
        { "expression": r#"I decrypt "{ciphertext}" with vault transit key "{key}" into "{name}""#, "group": "vault", "kind": "action",
          "description": "decrypts the ciphertext with the transit key and stores the plaintext, which must be UTF-8 text, in a scenario variable",
          "sets_vars": ["{name}"] },
        { "expression": r#"I decrypt "{ciphertext}" with vault transit key "{key}" into "{name}" with context "{context}""#, "group": "vault", "kind": "action",
          "description": "decrypts with a derived transit key under this context",
          "sets_vars": ["{name}"] },
        { "expression": r#"I rewrap "{ciphertext}" with vault transit key "{key}" into "{name}""#, "group": "vault", "kind": "action",
          "description": "re-encrypts the ciphertext with the latest version of the transit key, without exposing the plaintext",
          "sets_vars": ["{name}"] },
        { "expression": r#"I rewrap "{ciphertext}" with vault transit key "{key}" into "{name}" with context "{context}""#, "group": "vault", "kind": "action",
          "description": "rewraps with a derived transit key under this context",
          "sets_vars": ["{name}"] }
    ])
}

/// A failed call's reply. An action, so a transport failure is `fatal`; the
/// message names the step and the key, never the input.
fn failed(ctx: &Ctx, what: &str, key: &str, error: &CallError, reply_ctx: &reply::Ctx) -> String {
    let message = format!(
        "{what} with transit key {key:?} failed: {}",
        error.message()
    );
    let exchange: Option<Exchange> = ctx.recorded.borrow().last().cloned();
    classify(error, false)(&message, exchange.as_ref(), &json!([]), reply_ctx)
}

/// `encrypt` creates a missing key when the token may (Vault's own upsert),
/// which no step is allowed to do implicitly (epic invariant 4): read the key
/// first. A 404 is the step's own `input`; a 403 means this token may not
/// read keys, which says nothing about encrypting, so it goes ahead.
fn encrypt(ctx: &Ctx, request: &Request, context: Option<&str>) -> Result<String, String> {
    let (text, key, name) = (request.arg(0)?, request.arg(1)?, request.arg(2)?);
    match transit::read_key(ctx, key) {
        Ok(()) | Err(CallError::Status(403, _)) => {}
        Err(error) if error.is_not_found() => {
            let exchange: Option<Exchange> = ctx.recorded.borrow().last().cloned();
            return Ok(reply::fatal_input(
                &format!(
                    "transit key {key:?} does not exist at mount {:?}; create it first with \
                     \"I create\" or \"I ensure\" vault transit key",
                    ctx.cfg.transit_mount
                ),
                exchange.as_ref(),
                &json!([]),
                &request.ctx,
            ));
        }
        Err(error) => return Ok(failed(ctx, "reading", key, &error, &request.ctx)),
    }
    Ok(match transit::encrypt(ctx, key, text, context) {
        Ok(ciphertext) => reply::passed_with(&json!({ name: ciphertext }), &json!([])),
        Err(error) => failed(ctx, "encrypt", key, &error, &request.ctx),
    })
}

fn decrypt(ctx: &Ctx, request: &Request, context: Option<&str>) -> Result<String, String> {
    let (ciphertext, key, name) = (request.arg(0)?, request.arg(1)?, request.arg(2)?);
    adapter(ctx.cfg.provider).ciphertext_version(ciphertext)?;
    Ok(match transit::decrypt(ctx, key, ciphertext, context) {
        Ok(plaintext) => reply::passed_with(&json!({ name: plaintext }), &json!([])),
        Err(error) => failed(ctx, "decrypt", key, &error, &request.ctx),
    })
}

fn rewrap(ctx: &Ctx, request: &Request, context: Option<&str>) -> Result<String, String> {
    let (ciphertext, key, name) = (request.arg(0)?, request.arg(1)?, request.arg(2)?);
    adapter(ctx.cfg.provider).ciphertext_version(ciphertext)?;
    Ok(match transit::rewrap(ctx, key, ciphertext, context) {
        Ok(rewrapped) => reply::passed_with(&json!({ name: rewrapped }), &json!([])),
        Err(error) => failed(ctx, "rewrap", key, &error, &request.ctx),
    })
}

/// `local` is the index inside `specs`; `steps::route` has checked it. An
/// `Err` is the tester's own input (`fatal` `input`).
pub fn route(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    let context = if local % 2 == 1 {
        Some(request.arg(3)?)
    } else {
        None
    };
    match local / 2 {
        0 => encrypt(ctx, request, context),
        1 => decrypt(ctx, request, context),
        2 => rewrap(ctx, request, context),
        _ => unreachable!("`steps::route` checks the index against `specs`"),
    }
}

#[cfg(test)]
#[path = "transit_tests.rs"]
mod behaviour;
