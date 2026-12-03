//! KV steps, against a tiny in-memory Vault stub (same pattern as
//! `login.rs`'s axum stub): enough of `sys/internal/ui/mounts`, KV v1 and
//! KV v2 to exercise the preflight, the CRUD actions and the assertions
//! without a real server.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::clock::FakeClock;
use crate::config::VaultConfig;
use crate::kv::{Ctx, MountCache};
use crate::login::{Session, build_client};
use crate::reply;
use crate::steps::{self, Request};

struct Store {
    /// KV v2 "secret" mount: `rest -> versions`, `None` a soft-deleted one.
    secret: Mutex<HashMap<String, Vec<Option<Value>>>>,
    /// KV v1 "oldkv" mount: `rest -> data`.
    oldkv: Mutex<HashMap<String, Value>>,
    mount_lookups: AtomicU32,
    /// Whether the token this instance currently holds is still good
    /// (`lookup-self` and every KV route answer by it), as in `login.rs`'s
    /// stub: a test flips it to simulate a revoked token.
    token_alive: AtomicBool,
    /// Unconditional 403 on the next KV write, independent of
    /// `token_alive`: a live token's own real refusal.
    refuse_write: AtomicBool,
    logins: AtomicU32,
    /// The content-type header `patch_v2` last received, so a test can
    /// prove the KV layer sends a merge-patch, not a plain JSON PATCH.
    last_patch_content_type: Mutex<Option<String>>,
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
        }
    }
}

fn spawn_stub() -> (String, Arc<Store>) {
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

struct Harness {
    cfg: VaultConfig,
    http: reqwest::Client,
    session: Session,
    clock: FakeClock,
    mounts: MountCache,
}

impl Harness {
    fn new(address: &str) -> Self {
        Self::with_config(&json!({
            "address": address,
            "method": "token",
            "token": "dev-only-token",
        }))
    }

    /// A role-based login, the one case where a dead token can be replaced
    /// by a fresh login (`method: token` cannot, per `login.rs`).
    fn new_approle(address: &str) -> Self {
        Self::with_config(&json!({
            "address": address,
            "method": "approle",
            "role_id": "r",
            "secret_id": "s",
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

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            cfg: &self.cfg,
            http: &self.http,
            session: &self.session,
            clock: &self.clock,
            mounts: &self.mounts,
        }
    }
}

fn request(args: &[&str], table: Option<&[&[&str]]>, docstring: Option<&str>) -> Request {
    Request {
        args: args.iter().map(ToString::to_string).collect(),
        docstring: docstring.map(str::to_string),
        table: table.map(|rows| {
            rows.iter()
                .map(|row| row.iter().map(ToString::to_string).collect())
                .collect()
        }),
        ctx: reply::Ctx {
            artifacts_dir: std::env::temp_dir().display().to_string(),
            workspace_dir: std::env::temp_dir().display().to_string(),
            debug: false,
        },
    }
}

fn status(raw: &str) -> Value {
    serde_json::from_str(raw).expect("JSON reply")
}

#[test]
fn the_preflight_caches_the_mount_and_a_v1_mount_refuses_a_version_only_step() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let write = steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/one"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    assert_eq!(status(&write)["status"], "passed");
    let write2 = steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/two"],
            Some(&[&["field", "value"], &["b", "2"]]),
            None,
        ),
    );
    assert_eq!(status(&write2)["status"], "passed");
    assert_eq!(
        store.mount_lookups.load(Ordering::SeqCst),
        1,
        "both paths are under the same mount, which the second lookup must reuse"
    );

    let reply = steps::route(&ctx, 12, &request(&["oldkv/x", "1"], None, None));
    let v = status(&reply);
    assert_eq!(v["status"], "fatal");
    assert_eq!(v["class"], "input");
    assert!(v["error"].as_str().expect("error").contains("KV v1"), "{v}");
}

#[test]
fn an_assertion_rereads_on_every_attempt_and_sees_a_value_that_changed() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/x"],
            Some(&[&["field", "value"], &["status", "pending"]]),
            None,
        ),
    );
    let first = status(&steps::route(
        &ctx,
        8,
        &request(&["secret/app/x", "status", "ready"], None, None),
    ));
    assert_eq!(first["status"], "not_yet", "{first}");

    // The service "finishes" between attempts: the assertion must re-read,
    // not reuse the first observation.
    steps::route(
        &ctx,
        1,
        &request(
            &["secret/app/x"],
            Some(&[&["field", "value"], &["status", "ready"]]),
            None,
        ),
    );
    let second = status(&steps::route(
        &ctx,
        8,
        &request(&["secret/app/x", "status", "ready"], None, None),
    ));
    assert_eq!(second["status"], "passed", "{second}");
}

#[test]
fn contains_is_loose_and_equals_is_strict() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/y"],
            Some(&[&["field", "value"], &["a", "1"], &["b", "2"]]),
            None,
        ),
    );

    let contains = status(&steps::route(
        &ctx,
        10,
        &request(&["secret/app/y"], None, Some(r#"{"a": "1"}"#)),
    ));
    assert_eq!(contains["status"], "passed", "{contains}");

    let equals = status(&steps::route(
        &ctx,
        11,
        &request(&["secret/app/y"], None, Some(r#"{"a": "1"}"#)),
    ));
    assert_eq!(
        equals["status"], "not_yet",
        "equals is strict: the secret has an extra field \"b\": {equals}"
    );
}

#[test]
fn write_publishes_the_version_patch_merges_and_a_soft_delete_counts_as_absent() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let write = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/z"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(write["status"], "passed");
    assert_eq!(write["vars"]["vault_secret_version"], "1");

    let patch = status(&steps::route(
        &ctx,
        1,
        &request(
            &["secret/app/z"],
            Some(&[&["field", "value"], &["b", "2"]]),
            None,
        ),
    ));
    assert_eq!(patch["status"], "passed");
    assert_eq!(patch["vars"]["vault_secret_version"], "2");

    let contains = status(&steps::route(
        &ctx,
        10,
        &request(&["secret/app/z"], None, Some(r#"{"a": "1", "b": "2"}"#)),
    ));
    assert_eq!(
        contains["status"], "passed",
        "the patch merged, not replaced: {contains}"
    );

    let deleted = status(&steps::route(
        &ctx,
        2,
        &request(&["secret/app/z"], None, None),
    ));
    assert_eq!(deleted["status"], "passed");
    let exists = status(&steps::route(
        &ctx,
        6,
        &request(&["secret/app/z"], None, None),
    ));
    assert_eq!(
        exists["status"], "not_yet",
        "a soft-deleted version counts as absent: {exists}"
    );
}

#[test]
fn a_kv_v1_mount_round_trips_write_read_and_delete() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let write = status(&steps::route(
        &ctx,
        0,
        &request(
            &["oldkv/app/legacy"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(write["status"], "passed");
    assert!(
        write["vars"]["vault_secret_version"].is_null(),
        "KV v1 has no versions"
    );

    let read = status(&steps::route(
        &ctx,
        4,
        &request(&["oldkv/app/legacy", "a", "v"], None, None),
    ));
    assert_eq!(read["status"], "passed");
    assert_eq!(read["vars"]["v"], "1");

    let destroy = status(&steps::route(
        &ctx,
        3,
        &request(&["oldkv/app/legacy"], None, None),
    ));
    assert_eq!(destroy["status"], "fatal");
    assert_eq!(destroy["class"], "input");

    status(&steps::route(
        &ctx,
        2,
        &request(&["oldkv/app/legacy"], None, None),
    ));
    let exists = status(&steps::route(
        &ctx,
        6,
        &request(&["oldkv/app/legacy"], None, None),
    ));
    assert_eq!(exists["status"], "not_yet");
}

#[test]
fn should_not_exist_passes_once_absent_and_not_yet_while_present() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let not_yet = status(&steps::route(
        &ctx,
        7,
        &request(&["secret/app/w"], None, None),
    ));
    assert_eq!(
        not_yet["status"], "passed",
        "nothing written yet: {not_yet}"
    );

    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/w"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    let still_there = status(&steps::route(
        &ctx,
        7,
        &request(&["secret/app/w"], None, None),
    ));
    assert_eq!(still_there["status"], "not_yet", "{still_there}");
}

#[test]
fn reading_a_field_the_secret_does_not_have_is_fatal() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/v"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    let reply = status(&steps::route(
        &ctx,
        4,
        &request(&["secret/app/v", "missing", "out"], None, None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert!(reply["error"].as_str().expect("error").contains("missing"));
}

#[test]
fn a_preflight_with_no_listener_is_not_classed_as_input() {
    // The session logs in against a real stub, as every harness does; the
    // address is then pointed at nothing before the one call under test, so
    // the mount preflight itself fails as a transport error, not as a bad
    // path. `class: input` is reserved for an error this module finds
    // itself (a path under no mount) or a server refusal, never for
    // "nothing answered".
    let (address, _store) = spawn_stub();
    let mut harness = Harness::new(&address);
    harness.cfg.address = "http://127.0.0.1:1".to_string();
    let ctx = harness.ctx();
    let reply = status(&steps::route(
        &ctx,
        6,
        &request(&["secret/app/unreachable"], None, None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_ne!(reply["class"], "input", "{reply}");
}

#[test]
fn a_live_tokens_write_refusal_is_class_input() {
    let (address, store) = spawn_stub();
    store.refuse_write.store(true, Ordering::SeqCst);
    let harness = Harness::new(&address);
    let ctx = harness.ctx();

    let reply = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/refused"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
}

#[test]
fn a_dead_token_logs_in_again_once_and_the_write_then_succeeds() {
    let (address, store) = spawn_stub();
    let harness = Harness::new_approle(&address);
    let ctx = harness.ctx();
    assert_eq!(store.logins.load(Ordering::SeqCst), 1, "the initial login");

    store.token_alive.store(false, Ordering::SeqCst);
    let reply = status(&steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/revived"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    ));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(
        store.logins.load(Ordering::SeqCst),
        2,
        "exactly one re-login, on the dead token"
    );
}

#[test]
fn a_patch_sends_a_merge_patch_content_type() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    steps::route(
        &ctx,
        0,
        &request(
            &["secret/app/patched"],
            Some(&[&["field", "value"], &["a", "1"]]),
            None,
        ),
    );
    steps::route(
        &ctx,
        1,
        &request(
            &["secret/app/patched"],
            Some(&[&["field", "value"], &["b", "2"]]),
            None,
        ),
    );
    assert_eq!(
        store
            .last_patch_content_type
            .lock()
            .expect("lock")
            .as_deref(),
        Some("application/merge-patch+json"),
    );
}

#[test]
fn a_table_missing_its_header_refuses_rather_than_silently_dropping_a_row() {
    let (address, _store) = spawn_stub();
    let harness = Harness::new(&address);
    let ctx = harness.ctx();
    let reply = status(&steps::route(
        &ctx,
        0,
        // No "field", "value" header: just one data-looking row.
        &request(&["secret/app/headerless"], Some(&[&["a", "1"]]), None),
    ));
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
}

#[test]
fn step_count_matches_the_spec_array() {
    let specs = steps::spec_json();
    let array = specs.as_array().expect("array");
    assert_eq!(array.len(), 14, "steps::STEP_COUNT must track this");
}
