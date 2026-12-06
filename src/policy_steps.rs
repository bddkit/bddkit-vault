//! The ACL policy family: create, ensure, delete, ensure absent (indices
//! 34-37). Local layout: 0 `create`, 1 `ensure`, 2 `delete`, 3 `ensure
//! absent`. A policy is never touched blindly: `create`, `ensure` and a
//! strict `delete` read it first, and a read that fails for any reason but a
//! 404 stops the step (a 403 there cannot tell an absent policy from an
//! existing one, and Vault answers 204 to deleting a missing one).

use serde_json::{Value, json};

use crate::call::{CallError, Ctx, classify};
use crate::policy;
use crate::reply;
use crate::steps::Request;
use crate::transit_steps::last_exchange;

pub fn specs() -> Value {
    json!([
        { "expression": r#"I create vault policy "{name}":"#, "group": "vault", "kind": "action",
          "description": "creates the ACL policy from the doc string (HCL); fatal input when it already exists",
          "sets_vars": [] },
        { "expression": r#"I ensure vault policy "{name}":"#, "group": "vault", "kind": "action",
          "description": "creates the ACL policy when absent; the same text (whitespace runs count as one space) passes, a different text is fatal input naming both",
          "sets_vars": [] },
        { "expression": r#"I delete vault policy "{name}""#, "group": "vault", "kind": "action",
          "description": "deletes the ACL policy; fatal input when it does not exist",
          "sets_vars": [] },
        { "expression": r#"I ensure vault policy "{name}" is absent"#, "group": "vault", "kind": "action",
          "description": "deletes the ACL policy; one that is not there passes",
          "sets_vars": [] }
    ])
}

/// A failed call's reply; the message names the step and the policy, never
/// the policy's text.
fn failed(ctx: &Ctx, what: &str, name: &str, error: &CallError, reply_ctx: &reply::Ctx) -> String {
    let message = format!("{what} vault policy {name:?} failed: {}", error.message());
    classify(error, false)(&message, last_exchange(ctx).as_ref(), &json!([]), reply_ctx)
}

fn input(ctx: &Ctx, request: &Request, message: &str) -> String {
    reply::fatal_input(
        message,
        last_exchange(ctx).as_ref(),
        &json!([]),
        &request.ctx,
    )
}

fn create_or_ensure(ctx: &Ctx, request: &Request, ensure: bool) -> Result<String, String> {
    let name = request.arg(0)?;
    let text = request
        .docstring
        .as_deref()
        .ok_or_else(|| "this step needs a doc string with the policy's HCL".to_string())?;
    match policy::read(ctx, name) {
        Ok(_) if !ensure => {
            return Ok(input(
                ctx,
                request,
                &format!(
                    "vault policy {name:?} already exists; \"I ensure\" accepts an existing policy"
                ),
            ));
        }
        Ok(existing) => {
            let (have, want) = (policy::normalize(&existing), policy::normalize(text));
            return Ok(if have == want {
                reply::passed()
            } else {
                input(
                    ctx,
                    request,
                    &format!(
                        "vault policy {name:?} exists with another text than the step's; \
                         the server has {have:?}, the step has {want:?}"
                    ),
                )
            });
        }
        Err(error) if error.is_not_found() => {}
        Err(error) => return Ok(failed(ctx, "reading", name, &error, &request.ctx)),
    }
    Ok(match policy::write(ctx, name, text) {
        Ok(()) => reply::passed(),
        Err(error) => failed(ctx, "create", name, &error, &request.ctx),
    })
}

fn delete(ctx: &Ctx, request: &Request, strict: bool) -> Result<String, String> {
    let name = request.arg(0)?;
    if strict {
        match policy::read(ctx, name) {
            Ok(_) => {}
            Err(error) if error.is_not_found() => {
                return Ok(input(
                    ctx,
                    request,
                    &format!("vault policy {name:?} does not exist"),
                ));
            }
            Err(error) => return Ok(failed(ctx, "reading", name, &error, &request.ctx)),
        }
    }
    Ok(match policy::delete(ctx, name) {
        Ok(()) => reply::passed(),
        Err(error) => failed(ctx, "delete", name, &error, &request.ctx),
    })
}

/// `local` is the index inside `specs`; `steps::route` has checked it.
pub fn route(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    match local {
        0 | 1 => create_or_ensure(ctx, request, local == 1),
        2 | 3 => delete(ctx, request, local == 2),
        _ => unreachable!("`steps::route` checks the index against `specs`"),
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod behaviour;
