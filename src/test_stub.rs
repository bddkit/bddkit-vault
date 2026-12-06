//! The tiny in-memory Vault stub `steps_tests.rs` runs its tests against
//! (same pattern as `login.rs`'s own axum stub): enough of
//! `sys/internal/ui/mounts`, KV v1 and KV v2 to exercise the preflight, the
//! CRUD actions and the assertions without a real server. Split out of
//! `steps_tests.rs` so that file stays under the repo's 1,000-line budget.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::call::Ctx;
use crate::clock::FakeClock;
use crate::config::VaultConfig;
use crate::kv::MountCache;
use crate::login::{Session, build_client};
use crate::test_stub_policy::{self, PolicyState};
use crate::test_stub_transit::{self, TransitState};

pub(crate) struct Store {
    /// KV v2 "secret" mount: `rest -> versions`, `None` a soft-deleted one.
    pub(crate) secret: Mutex<HashMap<String, Vec<Option<Value>>>>,
    /// KV v1 "oldkv" mount: `rest -> data`.
    oldkv: Mutex<HashMap<String, Value>>,
    pub(crate) mount_lookups: AtomicU32,
    /// Whether the token this instance currently holds is still good
    /// (`lookup-self` and every KV route answer by it), as in `login.rs`'s
    /// stub: a test flips it to simulate a revoked token.
    pub(crate) token_alive: AtomicBool,
    /// Unconditional 403 on every KV or policy write, independent of
    /// `token_alive`: a live token's own real refusal.
    pub(crate) refuse_write: AtomicBool,
    pub(crate) logins: AtomicU32,
    /// The content-type header `patch_v2` last received, so a test can
    /// prove the KV layer sends a merge-patch, not a plain JSON PATCH.
    pub(crate) last_patch_content_type: Mutex<Option<String>>,
    pub(crate) transit: TransitState,
    pub(crate) policies: PolicyState,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            secret: Mutex::default(),
            oldkv: Mutex::default(),
            mount_lookups: AtomicU32::new(0),
            token_alive: AtomicBool::new(true),
            refuse_write: AtomicBool::new(false),
            logins: AtomicU32::new(0),
            last_patch_content_type: Mutex::new(None),
            transit: TransitState::default(),
            policies: PolicyState::default(),
        }
    }
}

pub(crate) fn spawn_stub() -> (String, Arc<Store>) {
    let store = Arc::new(Store::default());
    let app_store = Arc::clone(&store);
    let app = Router::new()
        .route("/v1/auth/token/lookup-self", get(lookup_self))
        .route("/v1/auth/approle/login", post(approle_login))
        .route("/v1/sys/internal/ui/mounts/{*path}", get(mounts))
        .route(
            "/v1/secret/data/{*rest}",
            get(read_v2)
                .post(write_v2)
                .patch(patch_v2)
                .delete(delete_v2),
        )
        .route("/v1/secret/metadata/{*rest}", delete(destroy_v2))
        .route(
            "/v1/oldkv/{*rest}",
            get(read_v1).post(write_v1).delete(delete_v1),
        )
        .merge(test_stub_transit::routes())
        .merge(test_stub_policy::routes())
        .with_state(app_store);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            tx.send(listener.local_addr().expect("addr"))
                .expect("send addr");
            axum::serve(listener, app).await.expect("serve");
        });
    });
    let addr: std::net::SocketAddr = rx.recv().expect("addr");
    (format!("http://{addr}"), store)
}

async fn lookup_self(State(store): State<Arc<Store>>) -> (StatusCode, Json<Value>) {
    if store.token_alive.load(Ordering::SeqCst) {
        (
            StatusCode::OK,
            Json(json!({"data": {"ttl": 30, "renewable": false}})),
        )
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"errors": ["permission denied"]})),
        )
    }
}

/// A fresh login always revives the token (as `login.rs`'s stub): the
/// dead-token check that follows a 403 must find a live one again.
async fn approle_login(State(store): State<Arc<Store>>) -> Json<Value> {
    let n = store.logins.fetch_add(1, Ordering::SeqCst) + 1;
    store.token_alive.store(true, Ordering::SeqCst);
    Json(json!({
        "auth": {"client_token": format!("s.tok-{n}"), "lease_duration": 30, "renewable": true},
    }))
}

async fn mounts(
    Path(path): Path<String>,
    State(store): State<Arc<Store>>,
) -> (StatusCode, Json<Value>) {
    store.mount_lookups.fetch_add(1, Ordering::SeqCst);
    if path == "secret" || path.starts_with("secret/") {
        (
            StatusCode::OK,
            Json(json!({"data": {"path": "secret/", "options": {"version": "2"}}})),
        )
    } else if path == "oldkv" || path.starts_with("oldkv/") {
        (
            StatusCode::OK,
            Json(json!({"data": {"path": "oldkv/", "options": {"version": "1"}}})),
        )
    } else if path == "private"
        || path.starts_with("private/")
        || path.starts_with("transit/")
        || path.starts_with("nowhere/")
    {
        // A token with nothing under the mount, or a mount that is not KV:
        // the real servers answer 403 to the preflight.
        (
            StatusCode::FORBIDDEN,
            Json(json!({"errors": ["preflight capability check returned 403"]})),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"errors": ["no matching mount"]})),
        )
    }
}

fn lock(
    m: &Mutex<HashMap<String, Vec<Option<Value>>>>,
) -> std::sync::MutexGuard<'_, HashMap<String, Vec<Option<Value>>>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn write_v2(
    Path(rest): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if store.refuse_write.load(Ordering::SeqCst) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"errors": ["permission denied"]})),
        );
    }
    if !store.token_alive.load(Ordering::SeqCst) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"errors": ["permission denied"]})),
        );
    }
    let mut map = lock(&store.secret);
    let versions = map.entry(rest).or_default();
    versions.push(Some(body["data"].clone()));
    (
        StatusCode::OK,
        Json(json!({"data": {"version": versions.len()}})),
    )
}

async fn patch_v2(
    Path(rest): Path<String>,
    State(store): State<Arc<Store>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    *store
        .last_patch_content_type
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut map = lock(&store.secret);
    let versions = map.entry(rest).or_default();
    let Some(Value::Object(mut merged)) = versions.last().cloned().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"errors": ["nothing to patch"]})),
        );
    };
    if let Value::Object(patch) = &body["data"] {
        for (k, v) in patch {
            merged.insert(k.clone(), v.clone());
        }
    }
    versions.push(Some(Value::Object(merged)));
    (
        StatusCode::OK,
        Json(json!({"data": {"version": versions.len()}})),
    )
}

async fn read_v2(
    Path(rest): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    State(store): State<Arc<Store>>,
) -> (StatusCode, Json<Value>) {
    let map = lock(&store.secret);
    let Some(versions) = map.get(&rest) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"errors": ["no such secret"]})),
        );
    };
    let index = q
        .get("version")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(versions.len());
    // Vault answers 404 for a version that was never written, soft-deleted
    // or destroyed alike; this is the behaviour `kv::get` relies on.
    let Some(Some(data)) = index.checked_sub(1).and_then(|i| versions.get(i)) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"errors": ["version deleted or missing"]})),
        );
    };
    (
        StatusCode::OK,
        Json(json!({"data": {"data": data, "metadata": {"version": index}}})),
    )
}

async fn delete_v2(Path(rest): Path<String>, State(store): State<Arc<Store>>) -> StatusCode {
    if let Some(versions) = lock(&store.secret).get_mut(&rest)
        && let Some(last) = versions.last_mut()
    {
        *last = None;
    }
    StatusCode::NO_CONTENT
}

async fn destroy_v2(Path(rest): Path<String>, State(store): State<Arc<Store>>) -> StatusCode {
    lock(&store.secret).remove(&rest);
    StatusCode::NO_CONTENT
}

async fn write_v1(
    Path(rest): Path<String>,
    State(store): State<Arc<Store>>,
    Json(body): Json<Value>,
) -> StatusCode {
    store
        .oldkv
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(rest, body);
    StatusCode::NO_CONTENT
}

async fn read_v1(
    Path(rest): Path<String>,
    State(store): State<Arc<Store>>,
) -> (StatusCode, Json<Value>) {
    match store
        .oldkv
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&rest)
    {
        Some(data) => (StatusCode::OK, Json(json!({"data": data}))),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"errors": ["no such secret"]})),
        ),
    }
}

async fn delete_v1(Path(rest): Path<String>, State(store): State<Arc<Store>>) -> StatusCode {
    store
        .oldkv
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&rest);
    StatusCode::NO_CONTENT
}

pub(crate) struct Harness {
    pub(crate) cfg: VaultConfig,
    pub(crate) http: reqwest::Client,
    session: Session,
    clock: FakeClock,
    mounts: MountCache,
}

impl Harness {
    pub(crate) fn new(address: &str) -> Self {
        Self::with_config(&json!({
            "address": address,
            "method": "token",
            "token": "dev-only-token",
        }))
    }

    /// A role-based login, the one case where a dead token can be replaced
    /// by a fresh login (`method: token` cannot, per `login.rs`). The
    /// credentials are distinctive (not "r"/"s") so a test can assert on
    /// their absence from a diagnostic without the check being vacuous.
    pub(crate) fn new_approle(address: &str) -> Self {
        Self::with_config(&json!({
            "address": address,
            "method": "approle",
            "role_id": "role-id-visible-0001",
            "secret_id": "secret-id-hidden-0001",
        }))
    }

    fn with_config(config: &Value) -> Self {
        let cfg = VaultConfig::parse(config).expect("valid config");
        let http = build_client(&cfg).expect("http client");
        let session = Session::new();
        let clock = FakeClock::new(Duration::ZERO);
        session.init(&cfg, &http, &clock).expect("login");
        Self {
            cfg,
            http,
            session,
            clock,
            mounts: MountCache::new(),
        }
    }

    pub(crate) fn ctx(&self) -> Ctx<'_> {
        Ctx {
            cfg: &self.cfg,
            http: &self.http,
            session: &self.session,
            clock: &self.clock,
            mounts: &self.mounts,
            recorded: std::cell::RefCell::new(Vec::new()),
        }
    }
}
