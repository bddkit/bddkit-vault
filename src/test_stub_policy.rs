//! The ACL policy half of the in-memory Vault stub: `sys/policies/acl/<name>`
//! with Vault's own answers, checked against Vault 2.2 and OpenBao 2.7:
//! `default` and `root` are readable from the start and the server refuses to
//! delete either (400); deleting a missing policy is a 204.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use crate::test_stub::Store;

pub(crate) struct PolicyState {
    policies: Mutex<HashMap<String, String>>,
    /// Requests that change a policy (`PUT`, `DELETE`), so a test can tell a
    /// step that sent none from one that sent them.
    pub(crate) writes: AtomicU32,
    /// Answers every read with a live token's own 403.
    pub(crate) refuse_read: AtomicBool,
    /// What the token may do per API path, for `sys/capabilities-self`; a
    /// path not in here is `["deny"]`, as on the real servers.
    capabilities: Mutex<HashMap<String, Vec<String>>>,
    /// The `paths` of every `sys/capabilities-self` request, in order.
    asked: Mutex<Vec<Vec<String>>>,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            policies: Mutex::new(HashMap::from([
                (
                    "default".to_string(),
                    "path \"auth/token/lookup-self\" { capabilities = [\"read\"] }".to_string(),
                ),
                ("root".to_string(), String::new()),
            ])),
            writes: AtomicU32::new(0),
            refuse_read: AtomicBool::new(false),
            capabilities: Mutex::default(),
            asked: Mutex::default(),
        }
    }
}

impl PolicyState {
    pub(crate) fn lock(&self) -> MutexGuard<'_, HashMap<String, String>> {
        self.policies.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add(&self, name: &str, text: &str) {
        self.lock().insert(name.to_string(), text.to_string());
    }

    /// The `paths` of every `sys/capabilities-self` request so far.
    pub(crate) fn asked(&self) -> Vec<Vec<String>> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The token's capabilities on one API path.
    pub(crate) fn grant(&self, api_path: &str, capabilities: &[&str]) {
        self.capabilities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                api_path.to_string(),
                capabilities.iter().map(ToString::to_string).collect(),
            );
    }
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "errors": ["permission denied"] })),
    )
        .into_response()
}

async fn read_policy(Path(name): Path<String>, State(store): State<Arc<Store>>) -> Response {
    if store.policies.refuse_read.load(Ordering::SeqCst) {
        return forbidden();
    }
    match store.policies.lock().get(&name) {
        Some(text) => Json(json!({ "data": { "name": name, "policy": text } })).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn write_policy(
    Path(name): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> Response {
    store.policies.writes.fetch_add(1, Ordering::SeqCst);
    if store.refuse_write.load(Ordering::SeqCst) {
        return forbidden();
    }
    let Some(text) = body["policy"].as_str() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "errors": ["unable to parse policy"] })),
        )
            .into_response();
    };
    store.policies.lock().insert(name, text.to_string());
    StatusCode::NO_CONTENT.into_response()
}

async fn delete_policy(Path(name): Path<String>, State(store): State<Arc<Store>>) -> Response {
    store.policies.writes.fetch_add(1, Ordering::SeqCst);
    if name == "default" || name == "root" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "errors": [format!("cannot delete \"{name}\" policy")] })),
        )
            .into_response();
    }
    store.policies.lock().remove(&name);
    StatusCode::NO_CONTENT.into_response()
}

async fn capabilities_self(State(store): State<Arc<Store>>, Json(body): Json<Value>) -> Response {
    let paths: Vec<String> = body["paths"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "errors": ["paths must be supplied"] })),
        )
            .into_response();
    }
    let granted = store
        .policies
        .capabilities
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let data: serde_json::Map<String, Value> = paths
        .iter()
        .map(|path| {
            let answer = granted
                .get(path)
                .cloned()
                .unwrap_or_else(|| vec!["deny".to_string()]);
            (path.clone(), json!(answer))
        })
        .collect();
    drop(granted);
    store
        .policies
        .asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(paths);
    Json(json!({ "data": data })).into_response()
}

pub(crate) fn routes() -> Router<Arc<Store>> {
    Router::new()
        .route("/v1/sys/capabilities-self", post(capabilities_self))
        .route(
            "/v1/sys/policies/acl/{name}",
            get(read_policy).put(write_policy).delete(delete_policy),
        )
}
