//! The token's life for one run: log in once, keep it alive, log in again
//! when it dies, revoke it at the end. One `Session` per handle, shared by
//! every worker (the manifest's `concurrency: "shared"`).
//!
//! Single-flight by construction: `ensure` and `on_forbidden` hold the one
//! mutex for the whole decision AND any network call it makes, so a waiter
//! that gets the lock afterwards re-reads the lease the first caller already
//! refreshed, instead of racing it. No separate generation counter is
//! needed for that reason.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

use crate::clock::Clock;
use crate::config::{Method, VaultConfig};
use crate::runtime::block_on;

/// What one login (or `lookup-self`, for `method: token`) told us. Not
/// `Debug`: it holds the token, and a later `{:?}` must not be able to
/// print it.
#[derive(Clone)]
struct Lease {
    token: String,
    renewable: bool,
    /// The lease's own granted duration; 0 means it does not expire (a Vault
    /// root token reports `ttl: 0, renewable: false` this way).
    duration: Duration,
    obtained: Duration,
    /// Revoked at drop. `false` for `method: token`: that token was never
    /// obtained by a login, so it is not this plugin's to revoke.
    from_login: bool,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by `ensure`, wired in by the KV preflight (#7) and transit (#9); this issue's own tests call `ensure` directly"
    )
)]
fn expired(lease: &Lease, clock: &dyn Clock) -> bool {
    if lease.duration.is_zero() {
        return false;
    }
    let elapsed = clock.now().saturating_sub(lease.obtained);
    // Renew once less than a third of the lease is left, i.e. once two
    // thirds of it have elapsed: `elapsed >= duration * 2/3`, rearranged to
    // avoid dividing a `Duration` by a non-multiple.
    elapsed.saturating_mul(3) >= lease.duration.saturating_mul(2)
}

pub struct Session {
    lease: Mutex<Option<Lease>>,
}

impl Session {
    pub fn new() -> Self {
        Session {
            lease: Mutex::new(None),
        }
    }

    /// `bddkit_init_instance`: the eager login. For every method but
    /// `token` this logs in first; every method then calls `lookup-self`,
    /// which is what gives `duration` and `renewable` their real values.
    pub fn init(
        &self,
        cfg: &VaultConfig,
        http: &reqwest::Client,
        clock: &dyn Clock,
    ) -> Result<(), String> {
        let lease = fresh_login(cfg, http, clock)?;
        *self.lease.lock().unwrap_or_else(PoisonError::into_inner) = Some(lease);
        Ok(())
    }

    /// Before a request (wired in by #7/#9): the token to send, renewing or
    /// re-logging in first when under a third of the lease is left.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired in by the KV preflight (#7) and transit (#9); this issue's own tests call it directly"
        )
    )]
    pub fn ensure(
        &self,
        cfg: &VaultConfig,
        http: &reqwest::Client,
        clock: &dyn Clock,
    ) -> Result<String, String> {
        let mut guard = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
        // `None` only ever means "revoked": `init` always fills the lease
        // before the handle is given out, so a session this call finds
        // empty was closed by `revoke` while a dispatch still held it — the
        // host allows drop to run concurrently with one. Logging in again
        // here would hand back a token nothing will ever revoke.
        let Some(current) = guard.clone() else {
            return Err("the vault session is closed".to_string());
        };
        if !expired(&current, clock) {
            return Ok(current.token);
        }
        let lease = renew_or_relogin(cfg, http, clock, &current)?;
        let token = lease.token.clone();
        *guard = Some(lease);
        Ok(token)
    }

    /// On a 403 from a request that used `used_token`: a live token means a
    /// real refusal (`Ok(None)`); a dead one gets exactly one new login,
    /// with the fresh token to retry with (`Ok(Some(token))`). If another
    /// caller already replaced the token behind this one's back, no new
    /// login happens here — the fresh token is simply handed back.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired in by the KV preflight (#7) and transit (#9); this issue's own tests call it directly"
        )
    )]
    pub fn on_forbidden(
        &self,
        used_token: &str,
        cfg: &VaultConfig,
        http: &reqwest::Client,
        clock: &dyn Clock,
    ) -> Result<Option<String>, String> {
        let mut guard = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(current) = guard.clone() else {
            return Err("no active vault session".to_string());
        };
        if current.token != used_token {
            return Ok(Some(current.token));
        }
        match lookup_self(http, cfg, used_token) {
            // A live token: a real refusal, not a dead one.
            Ok(_) => return Ok(None),
            // 401/403 is Vault's own "this token is no good"; anything
            // else (a timeout, a 5xx, a sealed server) is not evidence the
            // token is dead, and must not cost it a login or a revoke.
            Err(error)
                if !matches!(
                    error.status,
                    Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN)
                ) =>
            {
                return Err(error.message);
            }
            Err(_) => {}
        }
        if cfg.method == Method::Token {
            return Err(
                "the token expired or was revoked; a role-based login method is the way for CI"
                    .to_string(),
            );
        }
        let lease = fresh_login(cfg, http, clock)?;
        let token = lease.token.clone();
        *guard = Some(lease);
        Ok(Some(token))
    }

    /// `bddkit_drop_instance`: revokes a token this plugin obtained by a
    /// login. A token given by `method: token` is left alone. The network
    /// call happens outside the lock: a drop can run concurrently with a
    /// dispatch still using the session (the host's own guarantee), and
    /// holding the lock across it would only block that dispatch for no
    /// reason, since the handle is going away either way.
    pub fn revoke(&self, cfg: &VaultConfig, http: &reqwest::Client) -> Result<(), String> {
        let lease = self
            .lease
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match lease {
            Some(lease) if lease.from_login => revoke_self(http, cfg, &lease.token),
            _ => Ok(()),
        }
    }
}

/// Renews when the lease allows it and the renewal is not shorter than what
/// was requested (the `max_ttl` case); logs in again otherwise.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "called only by `ensure`, see its own reason")
)]
fn renew_or_relogin(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    clock: &dyn Clock,
    current: &Lease,
) -> Result<Lease, String> {
    if current.renewable
        && let Ok(renewed) = renew_self(cfg, http, clock, current)
        && renewed.duration >= current.duration
    {
        return Ok(renewed);
    }
    fresh_login(cfg, http, clock)
}

pub(crate) fn url(cfg: &VaultConfig, path: &str) -> String {
    format!("{}/v1/{path}", cfg.address.trim_end_matches('/'))
}

/// A failed request, with the HTTP status when the server is the one who
/// answered (as opposed to a connection error, a timeout, or a malformed
/// body). `on_forbidden` is the one caller that reads `status`: it needs to
/// tell "the token is dead" (401/403) from any other failure, which is not
/// safe to treat as a dead token. `probe.rs` reads both fields to tell its
/// four live-check failures apart.
pub(crate) struct RequestError {
    pub(crate) status: Option<reqwest::StatusCode>,
    pub(crate) message: String,
}

impl From<RequestError> for String {
    fn from(error: RequestError) -> String {
        error.message
    }
}

impl From<String> for RequestError {
    fn from(message: String) -> RequestError {
        RequestError {
            status: None,
            message,
        }
    }
}

/// Whether this failure, or anything behind it, carries a `rustls::Error`.
/// Never by matching text in the error's `Display`, which also contains the
/// URL — a server whose hostname happens to say "tls" would misfire a text
/// match. Two different chains both lead down from a connect-time failure:
/// the ordinary `source()` chain, and — because reqwest wraps a TLS failure
/// in a plain `io::Error` (kind `Other`) whose own `source()` is empty — the
/// `get_ref()` of that `io::Error`, which is itself another `io::Error` the
/// handshake failed with. This walks both, so it is correct to call on
/// either kind of node without knowing in advance which one it is looking at.
fn carries_tls_error(error: &(dyn std::error::Error + 'static)) -> bool {
    error.downcast_ref::<rustls::Error>().is_some()
        || error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .is_some_and(|inner| carries_tls_error(inner))
        || error.source().is_some_and(carries_tls_error)
}

/// The last, most specific error in the chain — "Connection refused (os
/// error 111)", "received corrupt message of type InvalidContentType" —
/// rather than reqwest's own top-level `Display`, which only ever says
/// "error sending request for url (...)" and would otherwise be the whole
/// of what `plugin-authoring.md` calls "the entire value of this call".
fn deepest_cause(error: &(dyn std::error::Error + 'static)) -> String {
    let mut current = error;
    while let Some(next) = current.source() {
        current = next;
    }
    current.to_string()
}

/// Told apart by the failed request's own error type, not by its wording:
/// "no connection" (refused, unreachable, DNS, timeout, …) from "a TLS
/// error" (a certificate or handshake problem). Used for every connect-time
/// failure, in the ordinary login path and in `probe.rs`'s live check alike.
pub(crate) fn classify_connect_error(
    method: &reqwest::Method,
    url: &str,
    error: &reqwest::Error,
) -> String {
    let cause = deepest_cause(error);
    if std::error::Error::source(error).is_some_and(carries_tls_error) {
        format!("{method} {url}: a TLS error: {cause}")
    } else {
        format!("{method} {url}: no connection: {cause}")
    }
}

/// One request, with the namespace header on every call as the config
/// requires, and the token header when there is one to send.
pub(crate) async fn request_json(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: String,
    namespace: Option<&str>,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<Value, RequestError> {
    let no_status = |message: String| RequestError {
        status: None,
        message,
    };
    let mut request = http.request(method.clone(), &url);
    if let Some(namespace) = namespace {
        request = request.header("X-Vault-Namespace", namespace);
    }
    if let Some(token) = token {
        request = request.header("X-Vault-Token", token);
    }
    if let Some(body) = &body {
        request = request
            .header("content-type", "application/json")
            .body(serde_json::to_string(body).unwrap_or_default());
    }
    let response = request
        .send()
        .await
        .map_err(|error| no_status(classify_connect_error(&method, &url, &error)))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(RequestError {
            status: Some(status),
            message: format!("{method} {url}: {}", vault_errors(&text, status)),
        });
    }
    if text.trim().is_empty() {
        // `revoke-self` (and any other call) answers 204 No Content.
        return Ok(Value::Null);
    }
    serde_json::from_str(&text)
        .map_err(|error| no_status(format!("{method} {url}: malformed JSON reply ({error})")))
}

/// Vault's error body is `{"errors": ["..."]}`; falls back to the bare
/// status when the body is not that shape (or is not even JSON).
fn vault_errors(text: &str, status: reqwest::StatusCode) -> String {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("errors").and_then(Value::as_array).cloned())
        .map(|errors| {
            errors
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("; ")
        })
        .filter(|joined| !joined.is_empty())
        .unwrap_or_else(|| status.to_string())
}

fn lookup_self(
    http: &reqwest::Client,
    cfg: &VaultConfig,
    token: &str,
) -> Result<Value, RequestError> {
    block_on(request_json(
        http,
        reqwest::Method::GET,
        url(cfg, "auth/token/lookup-self"),
        cfg.namespace.as_deref(),
        Some(token),
        None,
    ))
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called only by `renew_or_relogin`, see its own reason"
    )
)]
fn renew_self(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    clock: &dyn Clock,
    current: &Lease,
) -> Result<Lease, String> {
    let body = json!({ "increment": current.duration.as_secs() });
    let reply = block_on(request_json(
        http,
        reqwest::Method::POST,
        url(cfg, "auth/token/renew-self"),
        cfg.namespace.as_deref(),
        Some(&current.token),
        Some(body),
    ))?;
    let Some(lease_duration) = reply["auth"]["lease_duration"].as_u64() else {
        return Err("renew-self reply has no auth.lease_duration".to_string());
    };
    Ok(Lease {
        token: current.token.clone(),
        renewable: reply["auth"]["renewable"].as_bool().unwrap_or(false),
        duration: Duration::from_secs(lease_duration),
        obtained: clock.now(),
        from_login: current.from_login,
    })
}

fn revoke_self(http: &reqwest::Client, cfg: &VaultConfig, token: &str) -> Result<(), String> {
    block_on(request_json(
        http,
        reqwest::Method::POST,
        url(cfg, "auth/token/revoke-self"),
        cfg.namespace.as_deref(),
        Some(token),
        None,
    ))?;
    Ok(())
}

/// The body of `POST auth/<mount>/login` for every method but `token`,
/// which has no login of its own. `jwt_file` is read here, fresh on every
/// call, because a kubernetes service-account token rotates.
pub(crate) fn login_body(cfg: &VaultConfig) -> Result<Value, String> {
    match cfg.method {
        Method::Token => Err("method token has no login".to_string()),
        Method::Approle => Ok(json!({ "role_id": cfg.role_id, "secret_id": cfg.secret_id })),
        Method::Jwt | Method::Kubernetes => Ok(json!({ "role": cfg.role, "jwt": jwt_value(cfg)? })),
    }
}

fn jwt_value(cfg: &VaultConfig) -> Result<String, String> {
    if let Some(jwt) = &cfg.jwt {
        return Ok(jwt.clone());
    }
    let path = cfg
        .jwt_file
        .as_deref()
        .ok_or_else(|| "jwt or jwt_file: required".to_string())?;
    std::fs::read_to_string(path)
        .map(|text| text.trim().to_string())
        .map_err(|error| format!("jwt_file: {error}"))
}

/// `POST auth/<mount>/login` for every method but `token`.
fn log_in(cfg: &VaultConfig, http: &reqwest::Client) -> Result<String, String> {
    let reply = block_on(request_json(
        http,
        reqwest::Method::POST,
        url(cfg, &format!("auth/{}/login", cfg.auth_mount)),
        cfg.namespace.as_deref(),
        None,
        Some(login_body(cfg)?),
    ))?;
    reply["auth"]["client_token"]
        .as_str()
        .ok_or_else(|| "login reply has no auth.client_token".to_string())
        .map(str::to_string)
}

/// The eager login (and every re-login after it): the method-specific login
/// for everything but `token`, then always `lookup-self`, which is the one
/// source of truth for `duration` and `renewable`.
fn fresh_login(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    clock: &dyn Clock,
) -> Result<Lease, String> {
    let (token, from_login) = if cfg.method == Method::Token {
        (cfg.token.clone().unwrap_or_default(), false)
    } else {
        (log_in(cfg, http)?, true)
    };
    let data = lookup_self(http, cfg, &token)?;
    let Some(ttl) = data["data"]["ttl"].as_u64() else {
        return Err("lookup-self reply has no data.ttl".to_string());
    };
    Ok(Lease {
        token,
        renewable: data["data"]["renewable"].as_bool().unwrap_or(false),
        duration: Duration::from_secs(ttl),
        obtained: clock.now(),
        from_login,
    })
}

/// A plain `reqwest::Client`, honoring `timeout_secs` and the mTLS keys.
/// `tls_server_name` is not wired here: reqwest has no direct knob for an
/// SNI/certificate-name override independent of the connection address, and
/// no test in this issue needs it.
pub fn build_client(cfg: &VaultConfig) -> Result<reqwest::Client, String> {
    let timeout = Duration::try_from_secs_f64(cfg.timeout_secs)
        .map_err(|error| format!("timeout_secs: {error}"))?;
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if let Some(ca) = &cfg.tls_ca {
        let pem = std::fs::read(ca).map_err(|error| format!("tls_ca: {error}"))?;
        let cert =
            reqwest::Certificate::from_pem(&pem).map_err(|error| format!("tls_ca: {error}"))?;
        builder = builder.add_root_certificate(cert);
    }
    if let (Some(cert_path), Some(key_path)) = (&cfg.tls_cert, &cfg.tls_key) {
        let mut pem = std::fs::read(cert_path).map_err(|error| format!("tls_cert: {error}"))?;
        pem.push(b'\n');
        pem.extend(std::fs::read(key_path).map_err(|error| format!("tls_key: {error}"))?);
        let identity = reqwest::Identity::from_pem(&pem)
            .map_err(|error| format!("tls_cert/tls_key: {error}"))?;
        builder = builder.identity(identity);
    }
    builder
        .build()
        .map_err(|error| format!("cannot build the HTTP client: {error}"))
}

#[cfg(test)]
mod tests {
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
        let token = session.ensure(&cfg, &http, &clock).expect("ensure");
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
        let token = session.ensure(&cfg, &http, &clock).expect("ensure");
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
                    session.ensure(&cfg, &http, &clock).expect("ensure")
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
            .on_forbidden("s.tok-1", &cfg, &http, &clock)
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
            .on_forbidden("s.tok-1", &cfg, &http, &clock)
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
            .on_forbidden("s.tok-1", &cfg, &http, &clock)
            .expect("checked");
        assert_eq!(first, Some("s.tok-2".to_string()));
        // A second caller that also used the now-stale "s.tok-1": the
        // session already moved on, so this must not cost a second login.
        let second = session
            .on_forbidden("s.tok-1", &cfg, &http, &clock)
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
            .on_forbidden("s.tok-1", &cfg, &http, &clock)
            .unwrap_err();
        assert!(error.contains("sealed") || error.contains("503"), "{error}");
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
        let token = session.ensure(&cfg, &http, &clock).expect("ensure");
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
            .on_forbidden("s.tok-1", &cfg, &http, &clock)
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
            .on_forbidden("dev-only-token", &cfg, &http, &clock)
            .unwrap_err();
        assert!(error.contains("expired or was revoked"), "{error}");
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
        let error = session.ensure(&cfg, &http, &clock).unwrap_err();
        assert!(error.contains("closed"), "{error}");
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
        let lease = renew_or_relogin(&cfg, &http, &clock, &current).expect("fresh login");
        assert_eq!(lease.token, "s.tok-1", "logged in again, not renewed");
    }
}
