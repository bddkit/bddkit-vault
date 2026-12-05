//! The raw transit requests the transit steps build on: encrypt, decrypt,
//! rewrap and the key read that guards `encrypt`. Every request goes through
//! `call::request`, so the token's life, the retry on a dead token and the
//! recorded evidence are the call layer's, not this module's.
//!
//! The server only speaks base64, so this module encodes plaintext and
//! context on the way in and decodes plaintext on the way out. The same
//! value must never reach the evidence as base64: `showing_plaintext`
//! rewrites every exchange a transit call recorded, on success and failure
//! alike, so the host's masking by value applies to what the tester wrote.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::call::{CallError, Ctx, request};
use crate::reply::Exchange;

const JSON: &str = "application/json";

/// What the evidence shows for a plaintext that is not UTF-8 text: the bytes
/// are never shown, in any encoding.
const NOT_TEXT: &str = "<not UTF-8 text>";

fn path(ctx: &Ctx, action: &str, key: &str) -> String {
    format!("{}/{action}/{key}", ctx.cfg.transit_mount)
}

/// `transit/keys/<key>`: whether the key is there. `Err` keeps the status,
/// so a step can tell a 404 (no key) from a 403 (read forbidden).
pub fn read_key(ctx: &Ctx, key: &str) -> Result<Value, CallError> {
    request(
        ctx,
        &reqwest::Method::GET,
        &path(ctx, "keys", key),
        None,
        JSON,
    )
}

/// What `transit/keys/<key>` says about the key's versions.
pub struct KeyInfo {
    pub latest: u64,
    pub min_decryption: u64,
}

/// The key's latest version, the highest number of the `keys` map (both
/// servers return it), and its minimum decryption version. Read afresh on
/// every call: another file may rotate the key between two attempts.
pub fn read_key_info(ctx: &Ctx, key: &str) -> Result<KeyInfo, CallError> {
    let reply = read_key(ctx, key)?;
    let data = &reply["data"];
    let latest = data["keys"]
        .as_object()
        .and_then(|keys| keys.keys().filter_map(|k| k.parse::<u64>().ok()).max())
        .ok_or_else(|| {
            CallError::Other("the key reply has no versions in data.keys".to_string())
        })?;
    let min_decryption = data["min_decryption_version"].as_u64().ok_or_else(|| {
        CallError::Other("the key reply has no data.min_decryption_version".to_string())
    })?;
    Ok(KeyInfo {
        latest,
        min_decryption,
    })
}

fn body(field: &str, value: &str, context: Option<&str>) -> Value {
    let mut body = json!({ field: value });
    if let Some(context) = context {
        body["context"] = json!(STANDARD.encode(context));
    }
    body
}

/// One transit POST; the field `data.<field>` of the reply, as a string.
fn post(ctx: &Ctx, action: &str, key: &str, body: Value, field: &str) -> Result<String, CallError> {
    let start = ctx.recorded.borrow().len();
    let reply = request(
        ctx,
        &reqwest::Method::POST,
        &path(ctx, action, key),
        Some(body),
        JSON,
    );
    showing_plaintext(&mut ctx.recorded.borrow_mut()[start..]);
    reply?["data"][field]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| CallError::Other(format!("the {action} reply has no data.{field}")))
}

pub fn encrypt(
    ctx: &Ctx,
    key: &str,
    plaintext: &str,
    context: Option<&str>,
) -> Result<String, CallError> {
    let body = body("plaintext", &STANDARD.encode(plaintext), context);
    post(ctx, "encrypt", key, body, "ciphertext")
}

/// What a decrypt gave: the plaintext, or bytes that are not UTF-8 text
/// (never shown, in any encoding).
pub enum Decrypted {
    Text(String),
    NotText,
}

/// The decrypt request itself; an assertion tells `NotText` from a refusal.
pub fn decrypt_outcome(
    ctx: &Ctx,
    key: &str,
    ciphertext: &str,
    context: Option<&str>,
) -> Result<Decrypted, CallError> {
    let body = body("ciphertext", ciphertext, context);
    let encoded = post(ctx, "decrypt", key, body, "plaintext")?;
    let bytes = STANDARD
        .decode(&encoded)
        .map_err(|_| CallError::Other("the decrypt reply is not base64".to_string()))?;
    Ok(String::from_utf8(bytes).map_or(Decrypted::NotText, Decrypted::Text))
}

/// The plaintext, decoded, for the `decrypt` action: a reply that is not
/// UTF-8 text cannot go into a variable, so it is `CallError::Input`.
pub fn decrypt(
    ctx: &Ctx,
    key: &str,
    ciphertext: &str,
    context: Option<&str>,
) -> Result<String, CallError> {
    match decrypt_outcome(ctx, key, ciphertext, context)? {
        Decrypted::Text(text) => Ok(text),
        Decrypted::NotText => Err(CallError::Input(
            "the decrypted plaintext is not UTF-8 text".to_string(),
        )),
    }
}

pub fn rewrap(
    ctx: &Ctx,
    key: &str,
    ciphertext: &str,
    context: Option<&str>,
) -> Result<String, CallError> {
    let body = body("ciphertext", ciphertext, context);
    post(ctx, "rewrap", key, body, "ciphertext")
}

/// The base64 `plaintext` of a transit body, shown as the text it encodes.
/// A body with no such field, or no JSON at all, is left as it is.
fn show_decoded(text: &mut Option<String>, locate: impl Fn(&mut Value) -> Option<&mut Value>) {
    let Some(mut value) = text.as_deref().and_then(|t| serde_json::from_str(t).ok()) else {
        return;
    };
    let Some(field) = locate(&mut value) else {
        return;
    };
    let Some(encoded) = field.as_str() else {
        return;
    };
    let shown = STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| NOT_TEXT.to_string());
    *field = json!(shown);
    *text = Some(value.to_string());
}

/// Rewrites, in place, the plaintext of every given exchange from its
/// base64 to the text it encodes: the `encrypt` request's and the `decrypt`
/// reply's `plaintext`, and the request's `context` (masking by value cannot
/// catch a value that is only there encoded). Applied to every exchange a transit call recorded,
/// whatever its status, so a failed request does not show it either.
fn showing_plaintext(exchanges: &mut [Exchange]) {
    for exchange in exchanges {
        show_decoded(&mut exchange.request_body, |v| v.get_mut("plaintext"));
        show_decoded(&mut exchange.request_body, |v| v.get_mut("context"));
        show_decoded(&mut exchange.response_body, |v| {
            v.get_mut("data")?.get_mut("plaintext")
        });
    }
}
