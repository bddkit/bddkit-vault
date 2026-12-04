//! What every test shares: the exports driven in-process, and the real host
//! with the plugin built for it. `BDDKIT_BIN` names a `bddkit` host. Without it
//! the host tests skip, except under `CI`, where a missing host is a failure:
//! a skipped suite must never look green there.

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "each test binary uses a part of this module; `allow-*-in-tests` covers only `#[test]` functions, not the helpers here"
)]

use std::ffi::{CStr, CString, c_char};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use serde_json::Value;

pub fn bddkit_bin() -> Option<PathBuf> {
    std::env::var("BDDKIT_BIN")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

/// Returns from the test, with a note, when there is no host to run it on.
#[macro_export]
macro_rules! require_bddkit {
    () => {
        match $crate::common::bddkit_bin() {
            Some(bin) => bin,
            None if std::env::var_os("CI").is_some() => {
                panic!("BDDKIT_BIN does not name a bddkit binary, and CI must not skip")
            }
            None => {
                eprintln!("SKIP: set BDDKIT_BIN to a bddkit binary");
                return;
            }
        }
    };
}

pub fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Builds the plugin once and writes a lock file for it into a directory
/// handed to `--bddkit-dir`.
pub fn lock_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let out = Command::new(env!("CARGO"))
            .arg("build")
            .current_dir(root())
            .output()
            .expect("cargo build");
        assert!(
            out.status.success(),
            "plugin build failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let library = root().join("target/debug").join(format!(
            "{}bddkit_vault{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        ));
        let dir = std::env::temp_dir().join(format!("bddkit-vault-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("plugins.yaml"),
            format!(
                "plugin:\n  - name: vault\n    path: {}\n",
                library.display()
            ),
        )
        .expect("lock");
        dir
    })
}

pub fn bddkit(bin: &Path, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .arg("--bddkit-dir")
        .arg(lock_dir())
        .output()
        .expect("bddkit")
}

/// A config declaring `resources.vault` as `section`, over a feature that
/// needs no resource, so every outcome comes from the instances.
pub fn project(name: &str, section: &str) -> PathBuf {
    vault_project(
        name,
        section,
        "Feature: only\n  Scenario: one\n    Given set variable \"x\" to \"1\"\n",
    )
}

/// Like `project`, but with the feature's own text instead of the trivial
/// `only.feature` — for a scenario that actually dispatches a KV step.
pub fn vault_project(name: &str, section: &str, feature: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bddkit-vault-{name}-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("features")).expect("mkdir");
    std::fs::write(dir.join("features/only.feature"), feature).expect("feature");
    let config = dir.join("cfg.yaml");
    std::fs::write(
        &config,
        format!(
            "paths: [{}]\nresources:\n  vault:\n{section}",
            dir.join("features")
                .display()
                .to_string()
                .replace('\\', "/")
        ),
    )
    .expect("config");
    config
}

/// `bddkit run --config <config> …args`: exit code, stdout and stderr.
pub fn run(bin: &Path, config: &Path, args: &[&str]) -> (i32, String, String) {
    let config = config.to_str().expect("UTF-8 path");
    let mut all = vec!["run", "--config", config];
    all.extend_from_slice(args);
    let out = bddkit(bin, &all);
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The run with `--junit`: exit code, stdout and the report's text.
pub fn run_with_junit(bin: &Path, config: &Path) -> (i32, String, String) {
    let junit = config.with_file_name("junit.xml");
    let (code, stdout, _) = run(
        bin,
        config,
        &["--junit", junit.to_str().expect("UTF-8 path")],
    );
    (
        code,
        stdout,
        std::fs::read_to_string(&junit).expect("junit report"),
    )
}

/// Standard output and standard error as one string.
pub fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// A reply of an export, parsed and handed back to `bddkit_free_string`.
pub fn call(reply: *mut c_char) -> Value {
    assert!(!reply.is_null(), "an export returned NULL");
    // SAFETY: not null (asserted above), and every reply of this library comes
    // from `CString::into_raw`, so it is NUL-terminated and lives until it is
    // freed below.
    let text = unsafe { CStr::from_ptr(reply) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: an export returned it, and this is the one place it is freed.
    unsafe { bddkit_vault::bddkit_free_string(reply) };
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
}

pub fn cstr(text: &str) -> CString {
    CString::new(text).expect("no NUL")
}

/// A sentinel `role_id` the login stub answers 503 "sealed" for, regardless
/// of `secret_id` — one of the four live-check classes `doctor --live` must
/// tell apart, and the only one a per-request body value can select.
pub const SEALED_ROLE_ID: &str = "sealed-role-0001";

type KvStore =
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>;

/// A single KV v2 mount `secret/` (one version, no patch/delete) is enough
/// to prove a KV step dispatches end to end through the real exports.
mod kv_stub {
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use std::sync::PoisonError;

    use super::KvStore;

    async fn mounts(Path(_path): Path<String>) -> Json<Value> {
        Json(json!({"data": {"path": "secret/", "options": {"version": "2"}}}))
    }

    async fn write_kv(
        Path(rest): Path<String>,
        State(store): State<KvStore>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(rest, body["data"].clone());
        Json(json!({"data": {"version": 1}}))
    }

    async fn read_kv(
        Path(rest): Path<String>,
        State(store): State<KvStore>,
    ) -> (StatusCode, Json<Value>) {
        match store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&rest)
        {
            Some(data) => (
                StatusCode::OK,
                Json(json!({"data": {"data": data, "metadata": {"version": 1}}})),
            ),
            None => (
                StatusCode::NOT_FOUND,
                Json(json!({"errors": ["no such secret"]})),
            ),
        }
    }

    pub fn routes() -> Router<()> {
        let store: KvStore = KvStore::default();
        Router::new()
            .route("/v1/sys/internal/ui/mounts/{*path}", get(mounts))
            .route(
                "/v1/secret/data/{*rest}",
                get(read_kv).post(write_kv).with_state(store),
            )
    }
}

/// A minimal Vault server: `lookup-self` accepts `dev-only-token`,
/// `auth/approle/login` accepts `role_id`/`secret_id` `r`/`s`, any other
/// pair is a 400 that echoes the `role_id` it was given (never the
/// `secret_id`, so `a_refused_eager_login_answers_ok_false_with_vaults_own_error`
/// stays about that), a sealed `role_id` (`SEALED_ROLE_ID`) a 503,
/// `revoke-self` answers 204 and counts the call (the returned `Arc`), so a
/// caller can prove revoke-on-drop actually happened rather than just that
/// the exit code stayed 0, `sys/health` for `doctor --live`'s version/sealed
/// check, and `kv_stub`'s KV v2 mount. Runs on its own thread for the life
/// of the test process, so a real `bddkit_init_instance` (and, for the host
/// subprocess tests, a real `bddkit run`) has something to log in against.
pub fn spawn_vault_stub() -> (String, std::sync::Arc<std::sync::atomic::AtomicU32>) {
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    async fn lookup(headers: HeaderMap) -> (StatusCode, Json<Value>) {
        let token = headers
            .get("x-vault-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if token == "dev-only-token" || token == "s.approle-tok" {
            (
                StatusCode::OK,
                Json(json!({"data": {"ttl": 3600, "renewable": false}})),
            )
        } else {
            (
                StatusCode::FORBIDDEN,
                Json(json!({"errors": ["permission denied"]})),
            )
        }
    }

    async fn login(body: String) -> (StatusCode, Json<Value>) {
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let role_id = parsed["role_id"].as_str().unwrap_or_default();
        if role_id == SEALED_ROLE_ID {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"errors": ["Vault is sealed"]})),
            );
        }
        if role_id == "r" && parsed["secret_id"] == "s" {
            (
                StatusCode::OK,
                Json(json!({"auth": {
                    "client_token": "s.approle-tok",
                    "lease_duration": 3600,
                    "renewable": false,
                }})),
            )
        } else {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"errors": [format!("invalid role ID \"{role_id}\"")]})),
            )
        }
    }

    async fn revoke(State(revokes): State<Arc<AtomicU32>>) -> StatusCode {
        revokes.fetch_add(1, Ordering::SeqCst);
        StatusCode::NO_CONTENT
    }

    async fn health() -> Json<Value> {
        Json(json!({"version": "2.2.2", "sealed": false}))
    }

    let revokes = Arc::new(AtomicU32::new(0));
    let app = Router::new()
        .route("/v1/auth/token/lookup-self", get(lookup))
        .route("/v1/auth/approle/login", post(login))
        .route(
            "/v1/auth/token/revoke-self",
            post(revoke).with_state(Arc::clone(&revokes)),
        )
        .route("/v1/sys/health", get(health))
        .merge(kv_stub::routes());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            tx.send(listener.local_addr().expect("local_addr"))
                .expect("send addr");
            axum::serve(listener, app).await.expect("serve");
        });
    });
    let addr: std::net::SocketAddr = rx.recv().expect("addr");
    (format!("http://{addr}"), revokes)
}
