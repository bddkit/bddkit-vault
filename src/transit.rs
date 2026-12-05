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

/// `POST transit/keys/<key>`: creates the key, or does nothing to an
/// existing one (Vault answers success either way), so a step reads first.
pub fn create_key(ctx: &Ctx, key: &str, params: Value) -> Result<(), CallError> {
    request(
        ctx,
        &reqwest::Method::POST,
        &path(ctx, "keys", key),
        Some(params),
        JSON,
    )
    .map(drop)
}

/// A key-management POST under `transit/keys/<key>/<action>`; the reply is
/// empty (204), so nothing is read from it.
fn key_action(ctx: &Ctx, key: &str, action: &str, body: Option<Value>) -> Result<(), CallError> {
    request(
        ctx,
        &reqwest::Method::POST,
        &format!("{}/{action}", path(ctx, "keys", key)),
        body,
        JSON,
    )
    .map(drop)
}

pub fn rotate_key(ctx: &Ctx, key: &str) -> Result<(), CallError> {
    key_action(ctx, key, "rotate", None)
}

pub fn set_min_decryption_version(ctx: &Ctx, key: &str, version: u64) -> Result<(), CallError> {
    key_action(
        ctx,
        key,
        "config",
        Some(json!({ "min_decryption_version": version })),
    )
}

/// `deletion_allowed` first, then the `DELETE` itself: Vault refuses to
/// delete a key until the flag is set.
pub fn delete_key(ctx: &Ctx, key: &str) -> Result<(), CallError> {
    key_action(
        ctx,
        key,
        "config",
        Some(json!({ "deletion_allowed": true })),
    )?;
    request(
        ctx,
        &reqwest::Method::DELETE,
        &path(ctx, "keys", key),
        None,
        JSON,
    )
    .map(drop)
}

/// A parameter's value as a difference shows it.
fn shown(value: &Value) -> String {
    if value.is_null() {
        "not reported".to_string()
    } else {
        value.to_string()
    }
}

/// The parameters a transit key is created with, and the ones `ensure`
/// compares: only what the step names, anything else is the server's.
#[derive(Default)]
pub struct KeyParams {
    pub key_type: Option<String>,
    pub derived: Option<bool>,
    pub exportable: Option<bool>,
}

impl KeyParams {
    /// The create request's body: `derived` and `exportable` as JSON booleans.
    pub fn body(&self) -> Value {
        let mut body = json!({});
        if let Some(key_type) = &self.key_type {
            body["type"] = json!(key_type);
        }
        if let Some(derived) = self.derived {
            body["derived"] = json!(derived);
        }
        if let Some(exportable) = self.exportable {
            body["exportable"] = json!(exportable);
        }
        body
    }

    /// One line per named parameter the existing key (`data` of the key
    /// read) does not have, with both values. Empty means equal.
    pub fn differences(&self, data: &Value) -> Vec<String> {
        let wanted = self.body();
        wanted
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, value)| data[name.as_str()] != **value)
            .map(|(name, value)| {
                format!(
                    "{name} is {} on the key, {value} in the step",
                    shown(&data[name.as_str()])
                )
            })
            .collect()
    }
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
