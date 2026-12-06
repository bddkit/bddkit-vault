//! The capability family: `should allow` and `should deny`, what the
//! selected instance's token may do on a path (indices 38-39). Local layout:
//! 0 `allow`, 1 `deny`. Nothing is cached: every attempt asks Vault again, so
//! a policy another step changes is seen on the next poll.

use serde_json::{Value, json};

use crate::call::{Ctx, error_reply};
use crate::capability::{self, Target};
use crate::provider::adapter;
use crate::reply;
use crate::steps::Request;
use crate::transit_steps::last_exchange;

pub fn specs() -> Value {
    json!([
        { "expression": r#"vault should allow (all of )"{capabilities}" on "{path}""#, "group": "vault", "kind": "assertion",
          "description": "the selected instance's token may do every listed capability (comma-separated) on the path, written as in `vault kv`; asks the server again on every attempt",
          "sets_vars": [] },
        { "expression": r#"vault should deny (all of )"{capabilities}" on "{path}""#, "group": "vault", "kind": "assertion", "negative": true,
          "description": "the selected instance's token may do none of the listed capabilities (comma-separated) on the path, written as in `vault kv`; asks the server again on every attempt",
          "sets_vars": [] }
    ])
}

/// `bddkit_validate_step`: a capability name nobody has is refused before the
/// run. Only the first argument is read; a missing one is not this check's
/// business.
pub fn validate(_local: usize, args: &[String]) -> Result<(), String> {
    args.first()
        .map_or(Ok(()), |list| capability::parse(list, true).map(drop))
}

/// One API path and what Vault answered for it.
type Answer = (String, Vec<String>);

/// `deny "read, update" on "secret/shop/db" (API path "secret/data/shop/db"):
/// Vault allows [read]`. With two API paths (`read, list` on KV v2) each is
/// named with its own answer.
fn mismatch(
    verb: &str,
    list: &[String],
    written: &str,
    server: &str,
    answers: &[Answer],
) -> String {
    let named = answers.len() == 1 && answers[0].0 == written;
    let via = match answers {
        _ if named => String::new(),
        [(path, _)] => format!(" (API path {path:?})"),
        _ => format!(
            " (API paths {})",
            answers
                .iter()
                .map(|(path, _)| format!("{path:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let allows = match answers {
        [(_, answer)] => capability::describe(answer),
        _ => answers
            .iter()
            .map(|(path, answer)| format!("{} on {path:?}", capability::describe(answer)))
            .collect::<Vec<_>>()
            .join(", "),
    };
    format!(
        "{verb} \"{}\" on {written:?}{via}: {server} allows {allows}",
        list.join(", ")
    )
}

/// `allow` wants every capability allowed, `deny` none of them.
fn check(ctx: &Ctx, request: &Request, allow: bool) -> Result<String, String> {
    let list = capability::parse(request.arg(0)?, false)?;
    let path = request.arg(1)?;
    let targets = match capability::targets(ctx, path, &list) {
        Ok(targets) => targets,
        Err(error) => return Ok(error_reply(ctx, &error, true, &request.ctx)),
    };
    let paths = capability::api_paths(&targets);
    let answers = match capability::fetch(ctx, &paths) {
        Ok(answers) => answers,
        Err(error) => return Ok(error_reply(ctx, &error, true, &request.ctx)),
    };
    let allowed = |target: &Target| {
        answers.iter().any(|(path, answer)| {
            *path == target.api_path && capability::allows(answer, &target.capability)
        })
    };
    let holds = if allow {
        targets.iter().all(allowed)
    } else {
        !targets.iter().any(allowed)
    };
    if holds {
        return Ok(reply::passed());
    }
    let message = mismatch(
        if allow { "allow" } else { "deny" },
        &list,
        path,
        adapter(ctx.cfg.provider).server_name(),
        &answers,
    );
    Ok(reply::not_yet(
        &message,
        last_exchange(ctx).as_ref(),
        &json!([]),
        &request.ctx,
    ))
}

/// `local` is the index inside `specs`; `steps::route` has checked it.
pub fn route(ctx: &Ctx, local: usize, request: &Request) -> Result<String, String> {
    match local {
        0 | 1 => check(ctx, request, local == 0),
        _ => unreachable!("`steps::route` checks the index against `specs`"),
    }
}

#[cfg(test)]
#[path = "capability_tests.rs"]
mod behaviour;
