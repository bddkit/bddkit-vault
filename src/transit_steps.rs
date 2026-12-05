//! The transit family of steps: encrypt, decrypt and rewrap, each in a plain
//! and a `with context` form, then the assertions about what a service did
//! with a key. `specs` and `route` live together so the array
//! and the `match` cannot drift. Appended after the KV family: these steps
//! take no KV path, so they never run the KV preflight.
//!
//! Local layout: 0-5 are the actions (`local / 2` picks encrypt, decrypt or
//! rewrap, `local % 2` says whether the step carries a context); 6-9 are
//! `should decrypt` and `should not decrypt`, plain and with context; 10-12
//! are the version assertions. Each assertion reads its own arguments: the
//! key comes first there, and the context is the last argument.
//!
//! No message here quotes the plaintext, the context or a ciphertext: error
//! text that quotes input is a leak (the host masks by value, but only what
//! it was told about). The one exception is the `should decrypt` mismatch,
//! which shows the expected and the actual text on purpose (decision
//! 2026-12-02) and relies on that masking.

use serde_json::{Value, json};

use crate::call::{CallError, Ctx, classify};
use crate::provider::adapter;
use crate::reply::{self, Exchange};
use crate::steps::Request;
use crate::transit::{self, Decrypted, KeyInfo};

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
          "sets_vars": ["{name}"] },
        { "expression": r#"vault transit key "{key}" should decrypt "{ciphertext}" to "{text}""#, "group": "vault", "kind": "assertion",
          "description": "the transit key decrypts the ciphertext to this text; asks the server again on every attempt; a derived key needs the `with context` form, or the step fails input",
          "sets_vars": [] },
        { "expression": r#"vault transit key "{key}" should decrypt "{ciphertext}" to "{text}" with context "{context}""#, "group": "vault", "kind": "assertion",
          "description": "the derived transit key decrypts the ciphertext to this text under this context",
          "sets_vars": [] },
        { "expression": r#"vault transit key "{key}" should not decrypt "{ciphertext}""#, "group": "vault", "kind": "assertion", "negative": true,
          "description": "the transit key refuses the ciphertext (for instance, its version is below min_decryption_version); a missing key, a key this token may not read, or a derived key with no context fails input instead",
          "sets_vars": [] },
        { "expression": r#"vault transit key "{key}" should not decrypt "{ciphertext}" with context "{context}""#, "group": "vault", "kind": "assertion", "negative": true,
          "description": "the derived transit key refuses the ciphertext under this context",
          "sets_vars": [] },
        { "expression": r#"vault transit ciphertext "{ciphertext}" should use key version {n:uint}"#, "group": "vault", "kind": "assertion",
          "description": "the key version the ciphertext names; read from its text, no request; fatal input when it is not a transit ciphertext",
          "sets_vars": [] },
        { "expression": r#"vault transit key "{key}" should have latest version {n:uint}"#, "group": "vault", "kind": "assertion",
          "description": "reads the key again on every attempt, so a rotation by another step is seen",
          "sets_vars": [] },
        { "expression": r#"vault transit key "{key}" should have min decryption version {n:uint}"#, "group": "vault", "kind": "assertion",
          "description": "reads the key again on every attempt",
          "sets_vars": [] }
    ])
}

pub(crate) fn last_exchange(ctx: &Ctx) -> Option<Exchange> {
    ctx.recorded.borrow().last().cloned()
}

/// A failed call's reply. On an action a transport failure is `fatal`, on an
/// assertion `not_yet`; the message names the step and the key, never the
/// input.
pub(crate) fn failed(
    ctx: &Ctx,
    what: &str,
    key: &str,
    error: &CallError,
    is_assertion: bool,
    reply_ctx: &reply::Ctx,
) -> String {
    let message = format!(
        "{what} with transit key {key:?} failed: {}",
        error.message()
    );
    classify(error, is_assertion)(&message, last_exchange(ctx).as_ref(), &json!([]), reply_ctx)
}

/// `encrypt` creates a missing key when the token may (Vault's own upsert),
/// which no step is allowed to do implicitly (epic invariant 4): read the key
/// first. A 404 is the step's own `input`; a 403 means this token may not
/// read keys, which says nothing about encrypting, so it goes ahead.
fn encrypt(ctx: &Ctx, request: &Request, context: Option<&str>) -> Result<String, String> {
    let (text, key, name) = (request.arg(0)?, request.arg(1)?, request.arg(2)?);
    match transit::read_key(ctx, key) {
        Ok(_) | Err(CallError::Status(403, _)) => {}
        Err(error) if error.is_not_found() => {
            return Ok(reply::fatal_input(
                &format!(
                    "transit key {key:?} does not exist at mount {:?}; create it first with \
                     \"I create\" or \"I ensure\" vault transit key",
                    ctx.cfg.transit_mount
                ),
                last_exchange(ctx).as_ref(),
                &json!([]),
                &request.ctx,
            ));
        }
        Err(error) => return Ok(failed(ctx, "reading", key, &error, false, &request.ctx)),
    }
    Ok(match transit::encrypt(ctx, key, text, context) {
        Ok(ciphertext) => reply::passed_with(&json!({ name: ciphertext }), &json!([])),
        Err(error) => failed(ctx, "encrypt", key, &error, false, &request.ctx),
    })
}

fn decrypt(ctx: &Ctx, request: &Request, context: Option<&str>) -> Result<String, String> {
    let (ciphertext, key, name) = (request.arg(0)?, request.arg(1)?, request.arg(2)?);
    adapter(ctx.cfg.provider).ciphertext_version(ciphertext)?;
    Ok(match transit::decrypt(ctx, key, ciphertext, context) {
        Ok(plaintext) => reply::passed_with(&json!({ name: plaintext }), &json!([])),
        Err(error) => failed(ctx, "decrypt", key, &error, false, &request.ctx),
    })
}

fn rewrap(ctx: &Ctx, request: &Request, context: Option<&str>) -> Result<String, String> {
    let (ciphertext, key, name) = (request.arg(0)?, request.arg(1)?, request.arg(2)?);
    adapter(ctx.cfg.provider).ciphertext_version(ciphertext)?;
    Ok(match transit::rewrap(ctx, key, ciphertext, context) {
        Ok(rewrapped) => reply::passed_with(&json!({ name: rewrapped }), &json!([])),
        Err(error) => failed(ctx, "rewrap", key, &error, false, &request.ctx),
    })
}

/// Why a decrypt attempt did not give text. A 400 is not enough to tell a
/// ciphertext the key refuses from a key that is not there, so it is
/// followed by a read of the key.
enum Refusal {
    /// The key is there and refused the ciphertext: the server's own words.
    Refused(String),
    /// The key read was forbidden: this token cannot tell a refused
    /// ciphertext from a mistyped key name. Same payload as `Refused`.
    Unreadable(String),
    /// The key is derived and the step carries no context: the server's 400
    /// says nothing about the ciphertext, so it is neither a refusal nor a
    /// mismatch. Told by the key read, never by the 400's text.
    NeedsContext,
    Missing,
    Failed(CallError),
}

fn decrypt_or_refusal(
    ctx: &Ctx,
    key: &str,
    ciphertext: &str,
    context: Option<&str>,
) -> Result<Decrypted, Refusal> {
    match transit::decrypt_outcome(ctx, key, ciphertext, context) {
        Ok(decrypted) => Ok(decrypted),
        Err(CallError::Status(400, refused)) => match transit::read_key(ctx, key) {
            Ok(reply) if context.is_none() && reply["data"]["derived"] == true => {
                Err(Refusal::NeedsContext)
            }
            Ok(_) => Err(Refusal::Refused(refused)),
            Err(error) if error.is_not_found() => Err(Refusal::Missing),
            Err(CallError::Status(403, _)) => Err(Refusal::Unreadable(refused)),
            Err(error) => Err(Refusal::Failed(error)),
        },
        Err(error) => Err(Refusal::Failed(error)),
    }
}

pub(crate) fn missing_key(ctx: &Ctx, key: &str, request: &Request) -> String {
    reply::fatal_input(
        &format!(
            "transit key {key:?} does not exist at mount {:?}",
            ctx.cfg.transit_mount
        ),
        last_exchange(ctx).as_ref(),
        &json!([]),
        &request.ctx,
    )
}

fn needs_context(ctx: &Ctx, key: &str, request: &Request) -> String {
    reply::fatal_input(
        &format!(
            "transit key {key:?} is derived, so decrypting needs a context: use the \
             `with context` form of the step"
        ),
        last_exchange(ctx).as_ref(),
        &json!([]),
        &request.ctx,
    )
}

/// The arguments of `should (not) decrypt`: key, ciphertext, then (only
/// `should decrypt`) the expected text, then the context when there is one.
fn decrypt_args(
    request: &Request,
    expects_text: bool,
    with_context: bool,
) -> Result<(&str, &str, Option<&str>), String> {
    let (key, ciphertext) = (request.arg(0)?, request.arg(1)?);
    let context_at = if expects_text { 3 } else { 2 };
    let context = with_context.then(|| request.arg(context_at)).transpose()?;
    Ok((key, ciphertext, context))
}

fn should_decrypt(ctx: &Ctx, request: &Request, with_context: bool) -> Result<String, String> {
    let (key, ciphertext, context) = decrypt_args(request, true, with_context)?;
    let expected = request.arg(2)?;
    adapter(ctx.cfg.provider).ciphertext_version(ciphertext)?;
    Ok(match decrypt_or_refusal(ctx, key, ciphertext, context) {
        Ok(Decrypted::Text(actual)) if actual == expected => reply::passed(),
        Ok(Decrypted::Text(actual)) => reply::not_yet(
            // Display, not Debug: the host masks the value as written.
            &format!("transit key {key:?} decrypts it to \"{actual}\", expected \"{expected}\""),
            last_exchange(ctx).as_ref(),
            &json!([]),
            &request.ctx,
        ),
        Ok(Decrypted::NotText) => reply::not_yet(
            &format!("transit key {key:?} decrypts it to bytes that are not UTF-8 text"),
            last_exchange(ctx).as_ref(),
            &json!([]),
            &request.ctx,
        ),
        // The decrypt exchange is not picked here: `with_recorded_evidence`
        // shows every exchange and dumps the last one.
        Err(Refusal::Refused(reason) | Refusal::Unreadable(reason)) => reply::not_yet(
            &format!("transit key {key:?} does not decrypt it: {reason}"),
            last_exchange(ctx).as_ref(),
            &json!([]),
            &request.ctx,
        ),
        Err(Refusal::NeedsContext) => needs_context(ctx, key, request),
        Err(Refusal::Missing) => missing_key(ctx, key, request),
        Err(Refusal::Failed(error)) => failed(ctx, "decrypt", key, &error, true, &request.ctx),
    })
}

fn should_not_decrypt(ctx: &Ctx, request: &Request, with_context: bool) -> Result<String, String> {
    let (key, ciphertext, context) = decrypt_args(request, false, with_context)?;
    adapter(ctx.cfg.provider).ciphertext_version(ciphertext)?;
    Ok(match decrypt_or_refusal(ctx, key, ciphertext, context) {
        Err(Refusal::Refused(_)) => reply::passed(),
        // It decrypted, even if to bytes that are not text: still a
        // ciphertext the key accepts. The plaintext is never quoted.
        Ok(_) => reply::not_yet(
            &format!("transit key {key:?} still decrypts it"),
            last_exchange(ctx).as_ref(),
            &json!([]),
            &request.ctx,
        ),
        // A refusal this token cannot tell from a mistyped key name must
        // never pass the step.
        Err(Refusal::Unreadable(reason)) => reply::fatal_input(
            &format!(
                "transit key {key:?} cannot be read by this identity, so a refusal cannot be \
                 told from a mistyped key name (the server refused the ciphertext: {reason})"
            ),
            last_exchange(ctx).as_ref(),
            &json!([]),
            &request.ctx,
        ),
        Err(Refusal::NeedsContext) => needs_context(ctx, key, request),
        Err(Refusal::Missing) => missing_key(ctx, key, request),
        Err(Refusal::Failed(error)) => failed(ctx, "decrypt", key, &error, true, &request.ctx),
    })
}

/// A version number a step carries.
pub(crate) fn version_arg(request: &Request, index: usize) -> Result<u64, String> {
    let raw = request.arg(index)?;
    raw.parse()
        .map_err(|_| format!("{raw:?} is not a version number"))
}

/// No request, and no later attempt can change a ciphertext's own text, so a
/// mismatch is `fatal`.
fn should_use_version(ctx: &Ctx, request: &Request) -> Result<String, String> {
    let found = adapter(ctx.cfg.provider).ciphertext_version(request.arg(0)?)?;
    let expected = version_arg(request, 1)?;
    Ok(if u64::from(found) == expected {
        reply::passed()
    } else {
        reply::fatal_assertion(
            &format!("the ciphertext uses key version {found}, expected {expected}"),
            None,
            &json!([]),
            &request.ctx,
        )
    })
}

/// `should have latest version` and `should have min decryption version`:
/// the key is read again on every attempt, never cached.
fn key_should_have(
    ctx: &Ctx,
    request: &Request,
    what: &str,
    pick: fn(&KeyInfo) -> u64,
) -> Result<String, String> {
    let (key, expected) = (request.arg(0)?, version_arg(request, 1)?);
    Ok(match transit::read_key_info(ctx, key) {
        Ok(info) if pick(&info) == expected => reply::passed(),
        Ok(info) => reply::not_yet(
            &format!(
                "transit key {key:?} has {what} version {}, expected {expected}",
                pick(&info)
            ),
            last_exchange(ctx).as_ref(),
            &json!([]),
            &request.ctx,
        ),
        Err(error) if error.is_not_found() => missing_key(ctx, key, request),
        Err(error) => failed(ctx, "reading", key, &error, true, &request.ctx),
    })
}

/// An action: `local / 2` picks it, `local % 2` says the context is the
/// fourth argument.
fn action(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    let context = if local % 2 == 1 {
        Some(request.arg(3)?)
    } else {
        None
    };
    match local / 2 {
        0 => encrypt(ctx, request, context),
        1 => decrypt(ctx, request, context),
        2 => rewrap(ctx, request, context),
        _ => unreachable!("`route` sends only the actions here"),
    }
}

/// `local` is the index inside `specs`; `steps::route` has checked it. An
/// `Err` is the tester's own input (`fatal` `input`).
pub fn route(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    match local {
        0..=5 => action(ctx, local, request),
        6 | 7 => should_decrypt(ctx, request, local == 7),
        8 | 9 => should_not_decrypt(ctx, request, local == 9),
        10 => should_use_version(ctx, request),
        11 => key_should_have(ctx, request, "latest", |info| info.latest),
        12 => key_should_have(ctx, request, "min decryption", |info| info.min_decryption),
        _ => unreachable!("`steps::route` checks the index against `specs`"),
    }
}

#[cfg(test)]
#[path = "transit_tests.rs"]
mod behaviour;
