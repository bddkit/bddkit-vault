//! What a token may do on a path: the capability names a step accepts, the
//! translation of a path written as in `vault kv` to the API path Vault's
//! policy matches, and the one `sys/capabilities-self` request that asks.

use serde_json::{Value, json};

use crate::call::{CallError, Ctx, request};
use crate::kv;

const JSON: &str = "application/json";

/// The names a policy accepts, as the union of Vault 2.2 and OpenBao 2.7
/// (checked against both servers: `subscribe` and `recover` are Vault's,
/// `scan` is OpenBao's). One list for both: a server that does not know a
/// capability never returns it, so a `deny` on it passes honestly.
pub const KNOWN: &[&str] = &[
    "create",
    "read",
    "update",
    "patch",
    "delete",
    "list",
    "sudo",
    "subscribe",
    "recover",
    "scan",
];

/// The capabilities Vault checks on a KV v2 secret's metadata, not on its
/// data: listing is `list` there, and OpenBao's recursive listing is `scan`.
const METADATA: &[&str] = &["list", "scan"];

/// The capabilities of a step's first argument, a comma-separated list.
/// With `allow_slots`, an element that holds a `<<variable>>` is accepted
/// unread (it is only known at run time, where it is checked again).
pub fn parse(list: &str, allow_slots: bool) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for raw in list.split(',') {
        let name = raw.trim();
        if allow_slots && name.contains("<<") {
            continue;
        }
        if name.is_empty() {
            return Err(format!(
                "empty capability in {list:?}: write a comma-separated list such as \"read, list\""
            ));
        }
        if name == "deny" || name == "root" {
            return Err(format!(
                "{name:?} is a reply of the server, not a capability a step can ask about"
            ));
        }
        if !KNOWN.contains(&name) {
            return Err(format!(
                "unknown capability {name:?}; the known ones are {}",
                KNOWN.join(", ")
            ));
        }
        if !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

/// One capability and the API path Vault checks it on.
pub struct Target {
    pub capability: String,
    pub api_path: String,
}

/// `path` is written as in `vault kv`. On a KV v2 mount every capability
/// but `list` and `scan` is checked on `<mount>/data/<rest>`, those two on
/// `<mount>/metadata/<rest>`; anywhere else the path is checked as written.
/// A 403 from the mount lookup means the token has nothing under the mount
/// (or the mount is not a KV one), so the path is checked as written too: a
/// token with no access to a KV v2 mount has none on any of its API paths.
pub fn targets(ctx: &Ctx, path: &str, capabilities: &[String]) -> Result<Vec<Target>, CallError> {
    if path.trim().is_empty() {
        return Err(CallError::Input("the path is empty".to_string()));
    }
    let located = match kv::locate(ctx, path) {
        Ok(located) if located.version == 2 => located,
        Ok(_) | Err(CallError::Status(403, _)) => return Ok(as_written(path, capabilities)),
        Err(error) => return Err(error),
    };
    let rest = &located.rest;
    for prefix in ["data", "metadata"] {
        if rest.starts_with(&format!("{prefix}/")) {
            return Err(CallError::Input(format!(
                "{path:?} is a KV v2 path that starts with \"{prefix}/\" after the mount: write it as \
                 in `vault kv`, without \"data/\" or \"metadata/\" (the plugin adds it)"
            )));
        }
    }
    Ok(capabilities
        .iter()
        .map(|capability| {
            let part = if METADATA.contains(&capability.as_str()) {
                "metadata"
            } else {
                "data"
            };
            Target {
                capability: capability.clone(),
                api_path: format!("{}/{part}/{rest}", located.mount),
            }
        })
        .collect())
}

fn as_written(path: &str, capabilities: &[String]) -> Vec<Target> {
    capabilities
        .iter()
        .map(|capability| Target {
            capability: capability.clone(),
            api_path: path.to_string(),
        })
        .collect()
}

/// The distinct API paths of the targets, in order.
pub fn api_paths(targets: &[Target]) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for target in targets {
        if !paths.contains(&target.api_path) {
            paths.push(target.api_path.clone());
        }
    }
    paths
}

/// `sys/capabilities-self` for these paths, in one request: what the
/// selected instance's token may do on each, as Vault names it.
pub fn fetch(ctx: &Ctx, paths: &[String]) -> Result<Vec<(String, Vec<String>)>, CallError> {
    let reply = request(
        ctx,
        &reqwest::Method::POST,
        "sys/capabilities-self",
        Some(json!({ "paths": paths })),
        JSON,
    )?;
    paths
        .iter()
        .map(|path| {
            let answer: Option<Vec<String>> = reply["data"][path.as_str()].as_array().map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            });
            answer.map(|list| (path.clone(), list)).ok_or_else(|| {
                CallError::Other(format!("the reply has no capabilities for {path:?}"))
            })
        })
        .collect()
}

/// Whether the server's answer for one path allows a capability: `root`
/// allows everything, `deny` nothing, anything else the names it lists.
pub fn allows(answer: &[String], capability: &str) -> bool {
    answer
        .iter()
        .any(|name| name == "root" || name == capability)
}

/// The answer as a sentence part: `[read, list]`, `nothing` or `everything`.
pub fn describe(answer: &[String]) -> String {
    if answer.iter().any(|name| name == "root") {
        "everything".to_string()
    } else if answer.iter().all(|name| name == "deny") {
        "nothing".to_string()
    } else {
        format!("[{}]", answer.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_list_is_split_on_commas_trimmed_and_deduplicated() {
        assert_eq!(
            parse(" read ,list,read", false).unwrap(),
            names(&["read", "list"])
        );
        assert_eq!(parse("scan", false).unwrap(), names(&["scan"]));
    }

    #[test]
    fn an_unknown_name_is_refused_with_the_known_ones() {
        let error = parse("read, raed", false).unwrap_err();
        assert!(error.contains("\"raed\""), "{error}");
        assert!(error.contains("create, read, update, patch"), "{error}");
    }

    #[test]
    fn deny_and_root_are_replies_not_capabilities() {
        for name in ["deny", "root"] {
            let error = parse(name, false).unwrap_err();
            assert!(error.contains("reply of the server"), "{error}");
        }
    }

    #[test]
    fn an_empty_element_is_refused() {
        assert!(parse("", false).is_err());
        assert!(parse("read,", false).is_err());
        assert!(parse("read,,list", false).is_err());
    }

    #[test]
    fn a_slot_is_left_for_the_run_and_the_rest_is_still_checked() {
        assert_eq!(parse("<<cap>>", true).unwrap(), Vec::<String>::new());
        assert_eq!(parse("read, <<cap>>", true).unwrap(), names(&["read"]));
        assert!(parse("raed, <<cap>>", true).is_err());
        // At dispatch the slot is gone: a leftover is not a capability.
        assert!(parse("<<cap>>", false).is_err());
    }

    #[test]
    fn root_allows_everything_and_deny_nothing() {
        assert!(allows(&names(&["root"]), "sudo"));
        assert!(!allows(&names(&["deny"]), "read"));
        assert!(allows(&names(&["list", "read"]), "read"));
        assert!(!allows(&names(&["list"]), "read"));
        assert_eq!(describe(&names(&["root"])), "everything");
        assert_eq!(describe(&names(&["deny"])), "nothing");
        assert_eq!(describe(&names(&["list", "read"])), "[list, read]");
    }
}
