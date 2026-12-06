//! The raw ACL policy requests the policy steps build on. Every request goes
//! through `call::request`, so the name guard, the token's life and the
//! recorded evidence are the call layer's. The endpoint is
//! `sys/policies/acl/<name>` on Vault and on OpenBao.

use serde_json::json;

use crate::call::{CallError, Ctx, request};

const JSON: &str = "application/json";

/// An empty name would turn the request into `sys/policies/acl/`, a different
/// endpoint; the other characters that change a path are refused by
/// `call::request`.
fn path(name: &str) -> Result<String, CallError> {
    if name.trim().is_empty() {
        return Err(CallError::Input("the policy name is empty".to_string()));
    }
    Ok(format!("sys/policies/acl/{name}"))
}

/// Every run of whitespace is one space and the ends are trimmed. HCL is not
/// parsed, so this is the whole of "the same text".
pub fn normalize(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The policy's text as the server stores it. `Err` keeps the status, so a
/// step can tell a 404 (no policy) from a 403 (read forbidden).
pub fn read(ctx: &Ctx, name: &str) -> Result<String, CallError> {
    let reply = request(ctx, &reqwest::Method::GET, &path(name)?, None, JSON)?;
    reply["data"]["policy"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| CallError::Other("the policy reply has no data.policy".to_string()))
}

/// `PUT`: creates the policy or replaces its text, so a step reads first.
pub fn write(ctx: &Ctx, name: &str, text: &str) -> Result<(), CallError> {
    request(
        ctx,
        &reqwest::Method::PUT,
        &path(name)?,
        Some(json!({ "policy": text })),
        JSON,
    )
    .map(drop)
}

/// `DELETE` answers 204 for a policy that is not there too, so a strict
/// step reads first.
pub fn delete(ctx: &Ctx, name: &str) -> Result<(), CallError> {
    request(ctx, &reqwest::Method::DELETE, &path(name)?, None, JSON).map(drop)
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn whitespace_runs_become_one_space_and_the_ends_are_trimmed() {
        assert_eq!(
            normalize("\n  path \"a\" {\n\tcapabilities = [\"read\"]\n}\n"),
            "path \"a\" { capabilities = [\"read\"] }"
        );
        assert_eq!(normalize(" \n "), "");
    }

    #[test]
    fn a_difference_in_the_text_survives() {
        assert_ne!(normalize("path \"a\" {}"), normalize("path \"b\" {}"));
    }
}
