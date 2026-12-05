//! The transit half of the in-memory Vault stub: keys with versions, a
//! minimum decryption version, derived keys that need a context, and
//! Vault's own upsert on `encrypt` (a missing key is created, which is why
//! the plugin reads the key first). The "ciphertext" is not encryption: it
//! carries the context and the base64 plaintext under `vault:v<N>:`, which
//! is all the tests need to tell a round trip from a refusal.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::test_stub::Store;

#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) latest: u32,
    pub(crate) min_decryption: u32,
    pub(crate) derived: bool,
    pub(crate) kind: String,
    pub(crate) exportable: bool,
    pub(crate) deletion_allowed: bool,
}

impl Key {
    pub(crate) fn new(derived: bool, exportable: bool, key_type: &str) -> Self {
        Self {
            latest: 1,
            min_decryption: 1,
            derived,
            kind: key_type.to_string(),
            exportable,
            deletion_allowed: false,
        }
    }
}

#[derive(Default)]
pub(crate) struct TransitState {
    pub(crate) keys: Mutex<HashMap<String, Key>>,
    /// Every request that reached an `encrypt` route, refused or not.
    pub(crate) encrypt_requests: AtomicU32,
    /// A live token's own refusal to read `keys/<key>`: 403, token alive.
    pub(crate) refuse_key_read: AtomicBool,
    /// 400 on every `encrypt`, whatever the body.
    pub(crate) refuse_encrypt: AtomicBool,
    /// The JSON body of the last request that reached `encrypt`, as received.
    pub(crate) last_encrypt_body: Mutex<Option<Value>>,
    /// Every request that reached a key-management route (create, rotate,
    /// config, delete), whatever came of it: "without a write" is a count of
    /// zero, not a comparison of state.
    pub(crate) key_writes: AtomicU32,
}

impl TransitState {
    pub(crate) fn lock(&self) -> MutexGuard<'_, HashMap<String, Key>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add_key(&self, name: &str, derived: bool) {
        self.lock()
            .insert(name.to_string(), Key::new(derived, false, "aes256-gcm96"));
    }

    /// What `I rotate vault transit key` will do (#25): a new latest version.
    pub(crate) fn rotate(&self, name: &str) {
        if let Some(key) = self.lock().get_mut(name) {
            key.latest += 1;
        }
    }
}

type Reply = (StatusCode, Json<Value>);

fn refuse(status: StatusCode, error: &str) -> Reply {
    (status, Json(json!({"errors": [error]})))
}

fn seal(version: u32, context: &str, plaintext_b64: &str) -> String {
    format!(
        "vault:v{version}:{}",
        STANDARD.encode(format!("{context}|{plaintext_b64}"))
    )
}

/// `(version, context, plaintext_b64)` of a stub ciphertext.
fn open(ciphertext: &str) -> Option<(u32, String, String)> {
    let mut parts = ciphertext.splitn(3, ':');
    let (Some("vault"), Some(version), Some(payload)) = (parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let version = version.strip_prefix('v')?.parse().ok()?;
    let inner = String::from_utf8(STANDARD.decode(payload).ok()?).ok()?;
    let (context, plaintext) = inner.split_once('|')?;
    Some((version, context.to_string(), plaintext.to_string()))
}

/// The context a request carries, base64 as sent; empty when absent.
fn context_of(body: &Value) -> String {
    body["context"].as_str().unwrap_or_default().to_string()
}

async fn read_key(Path(name): Path<String>, State(store): State<Arc<Store>>) -> Reply {
    if store.transit.refuse_key_read.load(Ordering::SeqCst) {
        return refuse(StatusCode::FORBIDDEN, "permission denied");
    }
    match store.transit.lock().get(&name) {
        Some(key) => (
            StatusCode::OK,
            Json(json!({"data": {
                "name": name,
                // No `latest_version`: the plugin must read the `keys` map.
                "keys": (1..=key.latest)
                    .map(|v| (v.to_string(), json!(1_700_000_000 + v)))
                    .collect::<serde_json::Map<_, _>>(),
                "min_decryption_version": key.min_decryption,
                "type": key.kind,
                "derived": key.derived,
                "exportable": key.exportable,
                "deletion_allowed": key.deletion_allowed,
            }})),
        ),
        None => refuse(StatusCode::NOT_FOUND, "no such key"),
    }
}

async fn encrypt(
    Path(name): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> Reply {
    if !store.token_alive.load(Ordering::SeqCst) {
        return refuse(StatusCode::FORBIDDEN, "permission denied");
    }
    store
        .transit
        .encrypt_requests
        .fetch_add(1, Ordering::SeqCst);
    *store
        .transit
        .last_encrypt_body
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(body.clone());
    if store.transit.refuse_encrypt.load(Ordering::SeqCst) {
        return refuse(StatusCode::BAD_REQUEST, "refused on purpose");
    }
    let Some(plaintext) = body["plaintext"].as_str() else {
        return refuse(StatusCode::BAD_REQUEST, "missing plaintext");
    };
    let mut keys = store.transit.lock();
    let key = keys
        .entry(name)
        .or_insert_with(|| Key::new(false, false, "aes256-gcm96"));
    if key.derived && body["context"].is_null() {
        return refuse(
            StatusCode::BAD_REQUEST,
            "missing 'context' for key derivation",
        );
    }
    let ciphertext = seal(key.latest, &context_of(&body), plaintext);
    (
        StatusCode::OK,
        Json(json!({"data": {"ciphertext": ciphertext}})),
    )
}

/// The plaintext of a ciphertext this key may still read, or the refusal.
fn read(key: Option<&Key>, body: &Value) -> Result<(String, String), Reply> {
    let Some(key) = key else {
        return Err(refuse(StatusCode::BAD_REQUEST, "encryption key not found"));
    };
    let Some((version, context, plaintext)) = body["ciphertext"].as_str().and_then(open) else {
        return Err(refuse(StatusCode::BAD_REQUEST, "invalid ciphertext"));
    };
    if version < key.min_decryption {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "ciphertext or signature version is disallowed by policy (too old)",
        ));
    }
    if key.derived && body["context"].is_null() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "missing 'context' for key derivation",
        ));
    }
    // A key that is not derived ignores the context, as Vault and OpenBao
    // do (bddkit-vault#31).
    if key.derived && context != context_of(body) {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "cipher: message authentication failed",
        ));
    }
    Ok((context, plaintext))
}

async fn decrypt(
    Path(name): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> Reply {
    if !store.token_alive.load(Ordering::SeqCst) {
        return refuse(StatusCode::FORBIDDEN, "permission denied");
    }
    match read(store.transit.lock().get(&name), &body) {
        Ok((_, plaintext)) => (
            StatusCode::OK,
            Json(json!({"data": {"plaintext": plaintext}})),
        ),
        Err(refusal) => refusal,
    }
}

async fn rewrap(
    Path(name): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> Reply {
    if !store.token_alive.load(Ordering::SeqCst) {
        return refuse(StatusCode::FORBIDDEN, "permission denied");
    }
    let keys = store.transit.lock();
    match read(keys.get(&name), &body) {
        Ok((context, plaintext)) => {
            let latest = keys.get(&name).map_or(1, |key| key.latest);
            (
                StatusCode::OK,
                Json(json!({"data": {"ciphertext": seal(latest, &context, &plaintext)}})),
            )
        }
        Err(refusal) => refusal,
    }
}

/// Counts the request as a key write and refuses it when the token is dead.
fn start_write(store: &Store) -> Option<Response> {
    store.transit.key_writes.fetch_add(1, Ordering::SeqCst);
    (!store.token_alive.load(Ordering::SeqCst))
        .then(|| refuse(StatusCode::FORBIDDEN, "permission denied").into_response())
}

/// Vault answers a create of an existing key with success and changes
/// nothing: the plugin must read first, or it would not notice.
async fn create_key(
    Path(name): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> Response {
    if let Some(refused) = start_write(&store) {
        return refused;
    }
    store.transit.lock().entry(name).or_insert_with(|| {
        Key::new(
            body["derived"].as_bool().unwrap_or(false),
            body["exportable"].as_bool().unwrap_or(false),
            body["type"].as_str().unwrap_or("aes256-gcm96"),
        )
    });
    StatusCode::NO_CONTENT.into_response()
}

async fn rotate_key(Path(name): Path<String>, State(store): State<Arc<Store>>) -> Response {
    if let Some(refused) = start_write(&store) {
        return refused;
    }
    match store.transit.lock().get_mut(&name) {
        Some(key) => {
            key.latest += 1;
            StatusCode::NO_CONTENT.into_response()
        }
        None => refuse(
            StatusCode::BAD_REQUEST,
            "no existing key named could be found",
        )
        .into_response(),
    }
}

async fn configure_key(
    Path(name): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> Response {
    if let Some(refused) = start_write(&store) {
        return refused;
    }
    let mut keys = store.transit.lock();
    let Some(key) = keys.get_mut(&name) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "no existing key named could be found",
        )
        .into_response();
    };
    if let Some(min) = body["min_decryption_version"].as_u64() {
        if min > u64::from(key.latest) {
            return refuse(
                StatusCode::BAD_REQUEST,
                "min decryption version cannot be greater than the latest version",
            )
            .into_response();
        }
        key.min_decryption = u32::try_from(min).unwrap_or(1).max(1);
    }
    if let Some(allowed) = body["deletion_allowed"].as_bool() {
        key.deletion_allowed = allowed;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn delete_key(Path(name): Path<String>, State(store): State<Arc<Store>>) -> Response {
    if let Some(refused) = start_write(&store) {
        return refused;
    }
    let mut keys = store.transit.lock();
    match keys.get(&name) {
        None => refuse(
            StatusCode::BAD_REQUEST,
            "no existing key named could be found",
        )
        .into_response(),
        Some(key) if !key.deletion_allowed => refuse(
            StatusCode::BAD_REQUEST,
            "deletion is not allowed for this key",
        )
        .into_response(),
        Some(_) => {
            keys.remove(&name);
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

pub(crate) fn routes() -> Router<Arc<Store>> {
    Router::new()
        .route(
            "/v1/transit/keys/{name}",
            get(read_key).post(create_key).delete(delete_key),
        )
        .route("/v1/transit/keys/{name}/rotate", post(rotate_key))
        .route("/v1/transit/keys/{name}/config", post(configure_key))
        .route("/v1/transit/encrypt/{name}", post(encrypt))
        .route("/v1/transit/decrypt/{name}", post(decrypt))
        .route("/v1/transit/rewrap/{name}", post(rewrap))
}
