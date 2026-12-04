//! `login.rs`'s own tests, split out to stay under the file-size budget
//! (`.github/workflows/ci.yml`'s 1000-line check), the same way
//! `steps_tests.rs` splits out of `steps.rs`.

use super::*;
use crate::clock::FakeClock;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Default)]
struct Counts {
    login: AtomicU32,
    lookup: AtomicU32,
    renew: AtomicU32,
    revoke: AtomicU32,
}

/// Whether the current token answers `lookup-self` as alive, whether
/// `renew-self` succeeds for it, and — for the "any failure but a dead
/// token" case — whether `lookup-self` answers with a plain server
/// error instead of 403.
struct Stub {
    counts: Counts,
    token_alive: std::sync::atomic::AtomicBool,
    renewable: std::sync::atomic::AtomicBool,
    lookup_down: std::sync::atomic::AtomicBool,
    /// The `jwt` field `auth/jwt/login` last received, so a test can
    /// prove `jwt_file` was re-read rather than cached.
    last_jwt: Mutex<Option<String>>,
}

fn spawn_stub() -> (String, Arc<Stub>) {
    let stub = Arc::new(Stub {
        counts: Counts::default(),
        token_alive: std::sync::atomic::AtomicBool::new(true),
        renewable: std::sync::atomic::AtomicBool::new(true),
        lookup_down: std::sync::atomic::AtomicBool::new(false),
        last_jwt: Mutex::new(None),
    });
    let app_stub = Arc::clone(&stub);
    let app = Router::new()
        .route("/v1/auth/approle/login", post(login))
        .route("/v1/auth/jwt/login", post(jwt_login))
        .route("/v1/auth/token/lookup-self", get(lookup))
        .route("/v1/auth/token/renew-self", post(renew))
        .route("/v1/auth/token/revoke-self", post(revoke))
        .with_state(app_stub);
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
    (format!("http://{addr}"), stub)
}

/// Each login issues a new token (`s.tok-1`, `s.tok-2`, …), so a test can
/// tell which login a caller is still holding.
fn issue(stub: &Stub) -> String {
    let n = stub.counts.login.fetch_add(1, Ordering::SeqCst) + 1;
    stub.token_alive.store(true, Ordering::SeqCst);
    format!("s.tok-{n}")
}

async fn login(State(stub): State<Arc<Stub>>) -> Json<Value> {
    let token = issue(&stub);
    Json(json!({"auth": {"client_token": token, "lease_duration": 30, "renewable": true}}))
}

async fn jwt_login(State(stub): State<Arc<Stub>>, body: String) -> Json<Value> {
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    *stub.last_jwt.lock().unwrap_or_else(PoisonError::into_inner) =
        parsed["jwt"].as_str().map(str::to_string);
    let token = issue(&stub);
    Json(json!({"auth": {"client_token": token, "lease_duration": 30, "renewable": true}}))
}

async fn lookup(State(stub): State<Arc<Stub>>) -> (StatusCode, Json<Value>) {
    stub.counts.lookup.fetch_add(1, Ordering::SeqCst);
    if stub.lookup_down.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"errors": ["sealed"]})),
        );
    }
    if stub.token_alive.load(Ordering::SeqCst) {
        (
            StatusCode::OK,
            Json(json!({
                "data": {"ttl": 30, "renewable": stub.renewable.load(Ordering::SeqCst)},
            })),
        )
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"errors": ["permission denied"]})),
        )
    }
}

async fn renew(State(stub): State<Arc<Stub>>) -> (StatusCode, Json<Value>) {
    stub.counts.renew.fetch_add(1, Ordering::SeqCst);
    if stub.renewable.load(Ordering::SeqCst) {
        (
            StatusCode::OK,
            Json(json!({"auth": {"renewable": true, "lease_duration": 30}})),
        )
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"errors": ["lease is not renewable"]})),
        )
    }
}

async fn revoke(State(stub): State<Arc<Stub>>) -> StatusCode {
    stub.counts.revoke.fetch_add(1, Ordering::SeqCst);
    StatusCode::NO_CONTENT
}

fn approle_config(address: &str) -> VaultConfig {
    VaultConfig::parse(&json!({
        "address": address,
        "method": "approle",
        "role_id": "r",
        "secret_id": "s",
    }))
    .expect("valid")
}

fn token_config(address: &str) -> VaultConfig {
    VaultConfig::parse(&json!({
        "address": address,
        "method": "token",
        "token": "dev-only-token",
    }))
    .expect("valid")
}

/// `jwt_file` must exist for `VaultConfig::parse` to accept it, so this
/// writes a real file under the test's own temp directory.
fn jwt_config(address: &str, jwt_file: &std::path::Path) -> VaultConfig {
    VaultConfig::parse(&json!({
        "address": address,
        "method": "jwt",
        "role": "r",
        "jwt_file": jwt_file.to_str().expect("utf-8 path"),
    }))
    .expect("valid")
}

#[test]
fn init_logs_in_then_looks_up_self_for_a_role_based_method() {
    let (address, stub) = spawn_stub();
    let http = build_client(&approle_config(&address)).expect("client");
    let session = Session::new();
    session
        .init(
            &approle_config(&address),
            &http,
            &FakeClock::new(Duration::ZERO),
        )
        .expect("login");
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 1);
    assert_eq!(stub.counts.lookup.load(Ordering::SeqCst), 1);
}

#[test]
fn init_for_method_token_only_looks_up_self() {
    let (address, stub) = spawn_stub();
    let http = build_client(&token_config(&address)).expect("client");
    let session = Session::new();
    session
        .init(
            &token_config(&address),
            &http,
            &FakeClock::new(Duration::ZERO),
        )
        .expect("lookup");
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 0);
    assert_eq!(stub.counts.lookup.load(Ordering::SeqCst), 1);
}

#[test]
fn ensure_renews_once_the_lease_drops_below_a_third() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    clock.set(Duration::from_secs(21)); // 30s lease, 2/3 gone
    let token = session.ensure(&cfg, &http, &clock, None).expect("ensure");
    assert_eq!(token, "s.tok-1", "renew keeps the same token");
    assert_eq!(stub.counts.renew.load(Ordering::SeqCst), 1);
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 1, "no re-login");
}

#[test]
fn ensure_does_not_renew_before_two_thirds_of_the_lease_are_gone() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    clock.set(Duration::from_secs(11)); // 30s lease, well under 2/3 gone
    let token = session.ensure(&cfg, &http, &clock, None).expect("ensure");
    assert_eq!(token, "s.tok-1");
    assert_eq!(stub.counts.renew.load(Ordering::SeqCst), 0, "too early");
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 1);
}

#[test]
fn eight_workers_on_an_expiring_token_cause_one_new_login() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Arc::new(Session::new());
    session.init(&cfg, &http, &clock).expect("login");
    // Still believed renewable from the init lookup, so every caller
    // tries `renew-self` first; the server now refuses it (lease is
    // not renewable), so each falls through to a fresh login instead —
    // this proves single-flight on the login path, not the cheaper
    // renew path. `ensure_logs_in_again_when_the_lease_is_not_renewable`
    // covers the other case, where `current.renewable` is already
    // false and `renew-self` is never even tried.
    stub.renewable.store(false, Ordering::SeqCst);
    clock.set(Duration::from_secs(21));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let session = Arc::clone(&session);
            let cfg = cfg.clone();
            let http = http.clone();
            let barrier = Arc::clone(&barrier);
            let clock = FakeClock::new(Duration::from_secs(21));
            std::thread::spawn(move || {
                barrier.wait();
                session.ensure(&cfg, &http, &clock, None).expect("ensure")
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread");
    }
    assert_eq!(
        stub.counts.login.load(Ordering::SeqCst),
        2,
        "1 setup + 1 shared"
    );
}

#[test]
fn a_403_of_a_live_token_causes_no_new_login() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    let result = session
        .on_forbidden("s.tok-1", &cfg, &http, &clock, None)
        .expect("checked");
    assert_eq!(result, None, "a real refusal, not a dead token");
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 1);
}

#[test]
fn a_403_of_a_dead_token_causes_exactly_one_new_login() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    stub.token_alive.store(false, Ordering::SeqCst);
    let result = session
        .on_forbidden("s.tok-1", &cfg, &http, &clock, None)
        .expect("checked");
    assert_eq!(
        result,
        Some("s.tok-2".to_string()),
        "a fresh, different token"
    );
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 2);
}

#[test]
fn two_403s_of_the_same_already_replaced_token_cause_only_one_login() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login"); // s.tok-1
    stub.token_alive.store(false, Ordering::SeqCst);
    let first = session
        .on_forbidden("s.tok-1", &cfg, &http, &clock, None)
        .expect("checked");
    assert_eq!(first, Some("s.tok-2".to_string()));
    // A second caller that also used the now-stale "s.tok-1": the
    // session already moved on, so this must not cost a second login.
    let second = session
        .on_forbidden("s.tok-1", &cfg, &http, &clock, None)
        .expect("checked");
    assert_eq!(second, Some("s.tok-2".to_string()));
    assert_eq!(
        stub.counts.login.load(Ordering::SeqCst),
        2,
        "1 setup + 1 shared"
    );
}

#[test]
fn a_403_caused_by_a_server_error_is_not_treated_as_a_dead_token() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    stub.lookup_down.store(true, Ordering::SeqCst);
    let error = session
        .on_forbidden("s.tok-1", &cfg, &http, &clock, None)
        .unwrap_err();
    assert!(
        error.message().contains("sealed") || error.message().contains("503"),
        "{}",
        error.message()
    );
    assert!(
        matches!(error, SessionError::Transport(_)),
        "a 503 is a transport failure"
    );
    assert_eq!(
        stub.counts.login.load(Ordering::SeqCst),
        1,
        "a lookup-self outage must not be mistaken for a dead token"
    );
}

#[test]
fn ensure_logs_in_again_when_the_lease_is_not_renewable() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    // Not renewable from the very first `lookup-self`, so `ensure` must
    // skip `renew-self` entirely rather than try it and fail.
    stub.renewable.store(false, Ordering::SeqCst);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login"); // s.tok-1
    clock.set(Duration::from_secs(21)); // 2/3 of a 30s lease gone
    let token = session.ensure(&cfg, &http, &clock, None).expect("ensure");
    assert_eq!(token, "s.tok-2", "logged in again, not renewed");
    assert_eq!(stub.counts.renew.load(Ordering::SeqCst), 0, "never tried");
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 2);
}

#[test]
fn jwt_file_is_re_read_on_every_login() {
    let (address, stub) = spawn_stub();
    let dir = std::env::temp_dir().join(format!(
        "bddkit-vault-jwt-{}-{}",
        std::process::id(),
        std::line!()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let jwt_file = dir.join("token");
    std::fs::write(&jwt_file, "first-jwt\n").expect("write");
    let cfg = jwt_config(&address, &jwt_file);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    assert_eq!(
        *stub.last_jwt.lock().unwrap(),
        Some("first-jwt".to_string())
    );
    // The service-account token rotated: a new login must pick up the
    // new content, never a cached copy of the old one.
    std::fs::write(&jwt_file, "second-jwt\n").expect("rewrite");
    stub.token_alive.store(false, Ordering::SeqCst);
    session
        .on_forbidden("s.tok-1", &cfg, &http, &clock, None)
        .expect("re-login");
    assert_eq!(
        *stub.last_jwt.lock().unwrap(),
        Some("second-jwt".to_string())
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_dead_method_token_token_fails_with_no_new_login_possible() {
    let (address, stub) = spawn_stub();
    let cfg = token_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("lookup");
    stub.token_alive.store(false, Ordering::SeqCst);
    let error = session
        .on_forbidden("dev-only-token", &cfg, &http, &clock, None)
        .unwrap_err();
    assert!(
        error.message().contains("expired or was revoked"),
        "{}",
        error.message()
    );
    assert!(!matches!(error, SessionError::Transport(_)));
    assert_eq!(stub.counts.login.load(Ordering::SeqCst), 0);
}

#[test]
fn revoke_fires_for_a_login_token_but_not_for_method_token() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    session.revoke(&cfg, &http).expect("revoke");
    assert_eq!(stub.counts.revoke.load(Ordering::SeqCst), 1);

    let (address2, stub2) = spawn_stub();
    let cfg2 = token_config(&address2);
    let http2 = build_client(&cfg2).expect("client");
    let session2 = Session::new();
    session2.init(&cfg2, &http2, &clock).expect("lookup");
    session2.revoke(&cfg2, &http2).expect("no-op revoke");
    assert_eq!(stub2.counts.revoke.load(Ordering::SeqCst), 0);
}

#[test]
fn ensure_after_revoke_errors_instead_of_logging_in_on_a_closed_session() {
    let (address, stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let session = Session::new();
    session.init(&cfg, &http, &clock).expect("login");
    session.revoke(&cfg, &http).expect("revoke");
    let error = session.ensure(&cfg, &http, &clock, None).unwrap_err();
    assert!(error.message().contains("closed"), "{}", error.message());
    assert_eq!(
        stub.counts.login.load(Ordering::SeqCst),
        1,
        "a closed session must not log in again behind no one's back"
    );
}

#[test]
fn a_short_renewal_against_max_ttl_triggers_a_fresh_login_instead() {
    // The same stub answers `renew-self` with the fixed 30s this test's
    // config never changes; a renewal that comes back shorter than the
    // lease's own duration must be rejected even when it still succeeds.
    // Exercised through `renew_or_relogin` directly: its only caller
    // under test, `ensure`, already covers the "renews when enough" and
    // "logs in again when told" paths above.
    let (address, _stub) = spawn_stub();
    let cfg = approle_config(&address);
    let http = build_client(&cfg).expect("client");
    let clock = FakeClock::new(Duration::ZERO);
    let current = Lease {
        token: "old".to_string(),
        renewable: true,
        duration: Duration::from_mins(1), // longer than the stub's fixed 30s renewal
        obtained: Duration::ZERO,
        from_login: true,
    };
    let lease = renew_or_relogin(&cfg, &http, &clock, &current, None).expect("fresh login");
    assert_eq!(lease.token, "s.tok-1", "logged in again, not renewed");
}

#[test]
fn tls_server_name_is_sent_as_sni_to_the_address_it_is_pinned_to() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    // A regression must fail, not hang: the accept gives up after 5 s.
    listener.set_nonblocking(true).expect("nonblocking");
    let hello = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut conn = loop {
            match listener.accept() {
                Ok((conn, _)) => break conn,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("nothing connected: {error}"),
            }
        };
        conn.set_nonblocking(false).expect("blocking");
        conn.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut buf = [0u8; 2048];
        let n = conn.read(&mut buf).expect("read");
        buf[..n].to_vec()
    });
    let cfg = VaultConfig::parse(&serde_json::json!({
        "address": format!("https://127.0.0.1:{port}"),
        "method": "token",
        "token": "t",
        "tls_server_name": "Vault.SNI.test",
    }))
    .expect("valid");
    let http = build_client(&cfg).expect("client");
    // The handshake never completes (the peer is not a TLS server); only
    // where it went and what it announced matter.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _ = rt.block_on(async { http.get(url(&cfg, "sys/health")).send().await });
    let hello = hello.join().expect("thread");
    let name = b"vault.sni.test";
    assert!(
        hello.windows(name.len()).any(|w| w == name),
        "no SNI in the ClientHello"
    );
}
