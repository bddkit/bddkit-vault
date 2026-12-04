//! `bddkit_probe_config`: the live, stateless check behind `bddkit doctor
//! --live`. No handle, no `init_instance`/`drop_instance`: log in (skipped
//! for `method: token`, which has none), confirm the token with
//! `lookup-self`, read `sys/health` for the server's name, version and seal
//! state, then revoke whatever the probe itself obtained — never a token
//! `method: token` supplied, which this plugin did not obtain and is not
//! this plugin's to revoke.

use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::config::{Method as LoginMethod, VaultConfig};
use crate::login::{Call, RequestError, classify_connect_error, login_body, request_json, url};
use crate::provider::adapter;
use crate::runtime::block_on;

/// `auth/token/lookup-self`'s `data.meta.role_name` (AppRole) or
/// `data.meta.role` (jwt/kubernetes) names the role the token was issued
/// for. `role_id` must never surface here: it is a login secret
/// (`config::raw_secrets`), so AppRole falls back to nothing, never to it.
fn role_identity(cfg: &VaultConfig, meta: &Value) -> Option<String> {
    match cfg.method {
        LoginMethod::Token => None,
        LoginMethod::Approle => meta
            .get("role_name")
            .and_then(Value::as_str)
            .map(str::to_string),
        LoginMethod::Jwt | LoginMethod::Kubernetes => meta
            .get("role")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| cfg.role.clone()),
    }
}

/// `"approle/app"`, `"jwt/bddkit-acceptance"`, or just the bare method name
/// when there is no role to show (`method: token`, or an AppRole token
/// whose `lookup-self` reply carries no `role_name`).
fn method_identity(cfg: &VaultConfig, meta: &Value) -> String {
    match role_identity(cfg, meta) {
        Some(role) => format!("{}/{role}", cfg.method.as_str()),
        None => cfg.method.as_str().to_string(),
    }
}

/// `"1h"`, `"30m"`, `"45s"`, or `"none"` for a token that does not expire (a
/// root token, or any `ttl: 0` reply).
fn ttl_human(ttl: u64) -> String {
    if ttl == 0 {
        "none".to_string()
    } else if ttl.is_multiple_of(3600) {
        format!("{}h", ttl / 3600)
    } else if ttl.is_multiple_of(60) {
        format!("{}m", ttl / 60)
    } else {
        format!("{ttl}s")
    }
}

/// Status-based classification once the server actually answered;
/// `request_json` already classifies a connect-time failure (no connection
/// vs a TLS error) before this is ever reached. A 503 is Vault's and
/// OpenBao's own code for "sealed", on the login call and on `lookup-self`
/// alike (both are stub-tested). 400/401/403 are the credential-refusal
/// codes a login or a dead token's `lookup-self` answers with; anything
/// else (404 for a wrong mount, 429, 500, 502, …) is neither of this
/// issue's four classes and must not be mislabelled as one — it is reported
/// by its own status instead.
// ponytail: a 503 from an ingress or load balancer with no live backend
// (common in front of a k8s Vault) reads as "the server is sealed" too,
// since this never re-checks against `sys/health`'s own `sealed` field.
// Upgrade: on a 503 here, call `sys_health` and trust its answer instead of
// the status code alone.
fn classify_response_error(error: RequestError) -> String {
    match error.status {
        Some(StatusCode::SERVICE_UNAVAILABLE) => {
            format!("the server is sealed: {}", error.message)
        }
        Some(StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
            format!("the login was rejected: {}", error.message)
        }
        Some(status) => format!("the server answered {status}: {}", error.message),
        None => error.message,
    }
}

/// `method: token` has no login of its own: the configured token is used
/// as-is and is never this plugin's to revoke. Every other method logs in
/// first. Returns the token and whether this probe obtained it.
async fn obtain_token(cfg: &VaultConfig, http: &reqwest::Client) -> Result<(String, bool), String> {
    if cfg.method == LoginMethod::Token {
        // `VaultConfig::parse` refuses `method: token` without a `token`,
        // so `unwrap_or_default` here never actually substitutes "".
        return Ok((cfg.token.clone().unwrap_or_default(), false));
    }
    let body = login_body(cfg)?;
    let reply = request_json(
        http,
        Call {
            method: Method::POST,
            url: url(cfg, &format!("auth/{}/login", cfg.auth_mount)),
            namespace: cfg.namespace.as_deref(),
            token: None,
            body: Some(body),
            content_type: "application/json",
            shown_body: None,
        },
        None,
    )
    .await
    .map_err(classify_response_error)?;
    let token = reply["auth"]["client_token"]
        .as_str()
        .ok_or_else(|| "login reply has no auth.client_token".to_string())?
        .to_string();
    Ok((token, true))
}

/// `lookup-self`, confirming the token and giving its `ttl` and `meta`.
async fn lookup_self(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    token: &str,
) -> Result<(u64, Value), String> {
    let reply = request_json(
        http,
        Call {
            method: Method::GET,
            url: url(cfg, "auth/token/lookup-self"),
            namespace: cfg.namespace.as_deref(),
            token: Some(token),
            body: None,
            content_type: "application/json",
            shown_body: None,
        },
        None,
    )
    .await
    .map_err(classify_response_error)?;
    let ttl = reply["data"]["ttl"]
        .as_u64()
        .ok_or_else(|| "lookup-self reply has no data.ttl".to_string())?;
    Ok((ttl, reply["data"]["meta"].clone()))
}

/// `sys/health`, unauthenticated, with no `X-Vault-Namespace` (the endpoint
/// is root-only on a namespaced server) and its body read on every status:
/// it answers non-200 for several ordinary server states (standby, a
/// performance secondary, not yet initialized, sealed), all carrying the
/// same JSON shape `request_json`'s "parse the `errors` array" would miss.
/// A connect-time failure is classified exactly as every other request's
/// (`request_json`'s own), since the method, the URL and the failure mode
/// are identical to any other call this plugin makes.
async fn sys_health(cfg: &VaultConfig, http: &reqwest::Client) -> Result<(String, bool), String> {
    let request_url = url(cfg, "sys/health");
    let response = http
        .request(Method::GET, &request_url)
        .send()
        .await
        .map_err(|error| classify_connect_error(&Method::GET, &request_url, &error))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    let health: Value = serde_json::from_str(&text)
        .map_err(|error| format!("GET {request_url}: malformed JSON reply ({error})"))?;
    let version = health["version"].as_str().unwrap_or("?").to_string();
    let sealed = health["sealed"]
        .as_bool()
        .unwrap_or(status == StatusCode::SERVICE_UNAVAILABLE);
    Ok((version, sealed))
}

/// Best-effort: the probe already has its own result by the time this
/// runs, and a token `method: token` gave is never revoked.
async fn revoke(cfg: &VaultConfig, http: &reqwest::Client, token: &str) -> Result<(), String> {
    request_json(
        http,
        Call {
            method: Method::POST,
            url: url(cfg, "auth/token/revoke-self"),
            namespace: cfg.namespace.as_deref(),
            token: Some(token),
            body: None,
            content_type: "application/json",
            shown_body: None,
        },
        None,
    )
    .await
    .map(|_| ())
    .map_err(|error| error.message)
}

/// Logs in, confirms, reads health, and — regardless of what the first two
/// steps found — revokes a token this probe itself obtained before
/// returning. A login that never produced a token has nothing to revoke;
/// everything after that always runs the revoke, so the probe's own
/// failure is never the reason a token it obtained is left alive.
async fn run(cfg: &VaultConfig, http: &reqwest::Client) -> Result<String, String> {
    let (token, from_login) = obtain_token(cfg, http).await?;
    let result = async {
        let (ttl, meta) = lookup_self(cfg, http, &token).await?;
        let (version, sealed) = sys_health(cfg, http).await?;
        let seal_state = if sealed { "sealed" } else { "unsealed" };
        Ok(format!(
            "{} {version} ({seal_state}) as {}, ttl {}",
            adapter(cfg.provider).server_name(),
            method_identity(cfg, &meta),
            ttl_human(ttl),
        ))
    }
    .await;
    let revoked = if from_login {
        revoke(cfg, http, &token).await
    } else {
        Ok(())
    };
    match (result, revoked) {
        (Ok(detail), Ok(())) => Ok(detail),
        (Ok(_), Err(revoke_error)) => Err(format!(
            "logged in but could not revoke the probe's own token: {revoke_error}"
        )),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(revoke_error)) => Err(format!(
            "{error}; the probe's own token was also not revoked: {revoke_error}"
        )),
    }
}

/// Parses the config and runs the probe. `value` is the whole decoded
/// request (identical in shape to `bddkit_validate_config`'s); building the
/// client is the one step that can fail before any network call.
pub fn probe(value: &Value) -> Result<String, String> {
    let cfg = VaultConfig::parse(&value["config"])?;
    let http = crate::login::build_client(&cfg)?;
    block_on(run(&cfg, &http))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode as AxumStatus};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Default)]
    struct Stub {
        revokes: AtomicU32,
        logins: AtomicU32,
        login_status: Mutex<Option<AxumStatus>>,
        lookup_status: Mutex<Option<AxumStatus>>,
        revoke_status: Mutex<Option<AxumStatus>>,
        health: Mutex<Value>,
    }

    async fn stub_login(State(stub): State<Arc<Stub>>, body: String) -> (AxumStatus, Json<Value>) {
        stub.logins.fetch_add(1, Ordering::SeqCst);
        if let Some(status) = *stub
            .login_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return (status, Json(json!({"errors": ["rejected"]})));
        }
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        assert_eq!(parsed["role_id"], "r", "the probe must send the real body");
        (
            AxumStatus::OK,
            Json(json!({"auth": {"client_token": "s.probe-tok"}})),
        )
    }

    async fn stub_lookup(
        State(stub): State<Arc<Stub>>,
        headers: HeaderMap,
    ) -> (AxumStatus, Json<Value>) {
        if let Some(status) = *stub
            .lookup_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return (status, Json(json!({"errors": ["rejected"]})));
        }
        let token = headers
            .get("x-vault-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        (
            AxumStatus::OK,
            Json(json!({
                "data": {"ttl": 3600, "meta": {"role_name": "app"}, "token_used": token},
            })),
        )
    }

    async fn stub_revoke(State(stub): State<Arc<Stub>>) -> AxumStatus {
        stub.revokes.fetch_add(1, Ordering::SeqCst);
        stub.revoke_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unwrap_or(AxumStatus::NO_CONTENT)
    }

    async fn stub_health(State(stub): State<Arc<Stub>>) -> Json<Value> {
        Json(
            stub.health
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }

    fn spawn_stub(stub: &Arc<Stub>) -> String {
        let login_stub = Arc::clone(stub);
        let lookup_stub = Arc::clone(stub);
        let revoke_stub = Arc::clone(stub);
        let health_stub = Arc::clone(stub);

        *stub.health.lock().unwrap_or_else(PoisonError::into_inner) =
            json!({"version": "2.2.2", "sealed": false});

        let app = Router::new()
            .route(
                "/v1/auth/approle/login",
                post(stub_login).with_state(login_stub),
            )
            .route(
                "/v1/auth/token/lookup-self",
                get(stub_lookup).with_state(lookup_stub),
            )
            .route(
                "/v1/auth/token/revoke-self",
                post(stub_revoke).with_state(revoke_stub),
            )
            .route("/v1/sys/health", get(stub_health).with_state(health_stub));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind");
                tx.send(listener.local_addr().expect("addr")).expect("send");
                axum::serve(listener, app).await.expect("serve");
            });
        });
        let addr: std::net::SocketAddr = rx.recv().expect("addr");
        format!("http://{addr}")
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

    #[test]
    fn a_successful_probe_reports_server_version_seal_state_identity_and_ttl() {
        let stub = Arc::new(Stub::default());
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let detail = block_on(run(&cfg, &http)).expect("probe ok");
        assert_eq!(detail, "Vault 2.2.2 (unsealed) as approle/app, ttl 1h");
        assert_eq!(
            stub.revokes.load(Ordering::SeqCst),
            1,
            "leaves no token behind"
        );
    }

    #[test]
    fn method_token_is_never_revoked() {
        let stub = Arc::new(Stub::default());
        let address = spawn_stub(&stub);
        let cfg = token_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        block_on(run(&cfg, &http)).expect("probe ok");
        assert_eq!(
            stub.logins.load(Ordering::SeqCst),
            0,
            "no login call for method token"
        );
        assert_eq!(stub.revokes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn no_connection_is_told_apart_from_a_rejected_login() {
        let cfg = approle_config("http://127.0.0.1:1");
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("no connection"), "{error}");
        assert!(
            error.contains("Connection refused") || error.contains("refused"),
            "the real cause, not just reqwest's own wrapper text: {error}"
        );
    }

    #[test]
    fn a_tls_error_is_told_apart_from_no_connection() {
        // An `https://` address against a plain HTTP stub: the handshake
        // itself fails, which is what a real certificate mismatch looks
        // like from the client's side, with no certificate authoring needed.
        let stub = Arc::new(Stub::default());
        let address = spawn_stub(&stub);
        let https = address.replacen("http://", "https://", 1);
        let cfg = approle_config(&https);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("a TLS error"), "{error}");
        assert!(
            error.contains("corrupt message") || error.contains("InvalidContentType"),
            "the real cause, not just reqwest's own wrapper text: {error}"
        );
    }

    #[test]
    fn a_sealed_server_is_told_apart_from_a_rejected_login() {
        let stub = Arc::new(Stub::default());
        *stub.login_status.lock().unwrap() = Some(AxumStatus::SERVICE_UNAVAILABLE);
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("sealed"), "{error}");
        assert_eq!(
            stub.revokes.load(Ordering::SeqCst),
            0,
            "nothing was ever logged in"
        );
    }

    /// `method: token` skips the login call entirely, so this is the only
    /// way a sealed server is ever seen through `lookup-self` instead of
    /// through the login call `a_sealed_server_is_told_apart_from_a_rejected_login`
    /// already covers.
    #[test]
    fn a_sealed_server_is_detected_through_lookup_self_too() {
        let stub = Arc::new(Stub::default());
        *stub.lookup_status.lock().unwrap() = Some(AxumStatus::SERVICE_UNAVAILABLE);
        let address = spawn_stub(&stub);
        let cfg = token_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("sealed"), "{error}");
    }

    /// A status this probe never sees from a real server in normal use, but
    /// one that must not be mislabelled as "rejected" (it isn't a credential
    /// refusal) or "sealed" (it isn't 503).
    #[test]
    fn an_unrelated_status_is_reported_by_its_own_code() {
        let stub = Arc::new(Stub::default());
        *stub.login_status.lock().unwrap() = Some(AxumStatus::TOO_MANY_REQUESTS);
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(!error.contains("the login was rejected"), "{error}");
        assert!(!error.contains("sealed"), "{error}");
        assert!(error.contains("429"), "{error}");
    }

    #[test]
    fn a_rejected_login_is_reported_as_such() {
        let stub = Arc::new(Stub::default());
        *stub.login_status.lock().unwrap() = Some(AxumStatus::BAD_REQUEST);
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("the login was rejected"), "{error}");
    }

    #[test]
    fn a_dead_method_token_token_is_reported_as_a_rejected_login() {
        let stub = Arc::new(Stub::default());
        *stub.lookup_status.lock().unwrap() = Some(AxumStatus::FORBIDDEN);
        let address = spawn_stub(&stub);
        let cfg = token_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("the login was rejected"), "{error}");
        assert_eq!(
            stub.revokes.load(Ordering::SeqCst),
            0,
            "method token is never revoked"
        );
    }

    #[test]
    fn a_login_that_succeeds_but_then_fails_still_revokes_the_token() {
        let stub = Arc::new(Stub::default());
        *stub.lookup_status.lock().unwrap() = Some(AxumStatus::FORBIDDEN);
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("the login was rejected"), "{error}");
        assert_eq!(
            stub.revokes.load(Ordering::SeqCst),
            1,
            "a token this probe obtained must not be left alive by its own later failure"
        );
    }

    /// If the token failed AND the revoke that was supposed to clean it up
    /// also failed, the token is genuinely left alive — that must still be
    /// said, not swallowed by the probe's own (unrelated) failure.
    #[test]
    fn a_revoke_failure_is_reported_alongside_a_probe_failure_not_instead_of_it() {
        let stub = Arc::new(Stub::default());
        *stub.lookup_status.lock().unwrap() = Some(AxumStatus::FORBIDDEN);
        *stub.revoke_status.lock().unwrap() = Some(AxumStatus::INTERNAL_SERVER_ERROR);
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(error.contains("the login was rejected"), "{error}");
        assert!(error.contains("not revoked"), "{error}");
    }

    /// A successful probe whose own revoke then fails: a live token really
    /// was left behind, and that is the failure reported — never silently
    /// folded into a success.
    #[test]
    fn a_successful_probe_whose_revoke_fails_is_reported_as_a_failure() {
        let stub = Arc::new(Stub::default());
        *stub.revoke_status.lock().unwrap() = Some(AxumStatus::INTERNAL_SERVER_ERROR);
        let address = spawn_stub(&stub);
        let cfg = approle_config(&address);
        let http = crate::login::build_client(&cfg).expect("client");
        let error = block_on(run(&cfg, &http)).unwrap_err();
        assert!(
            error.contains("could not revoke"),
            "a logged-in-but-not-revoked token must not read as success: {error}"
        );
    }

    #[test]
    fn ttl_renders_hours_minutes_and_seconds() {
        assert_eq!(ttl_human(3600), "1h");
        assert_eq!(ttl_human(120), "2m");
        assert_eq!(ttl_human(45), "45s");
        assert_eq!(ttl_human(0), "none");
    }

    /// `role_identity`/`method_identity` directly, with no network: the one
    /// place `role_id` (a login secret) could leak into the live `detail`
    /// text is this formatting, so the AppRole branch is checked for both
    /// "has a role name" and "has none" without ever touching `role_id`.
    #[test]
    fn method_identity_never_shows_role_id_and_falls_back_correctly() {
        let approle = approle_config("http://unused");
        assert_eq!(
            method_identity(&approle, &json!({"role_name": "app"})),
            "approle/app"
        );
        assert_eq!(
            method_identity(&approle, &json!({})),
            "approle",
            "no role_name in meta: no role suffix, and never role_id"
        );

        let jwt = VaultConfig::parse(&json!({
            "address": "http://unused",
            "method": "jwt",
            "role": "cfg-role",
            "jwt": "j",
        }))
        .expect("valid");
        assert_eq!(
            method_identity(&jwt, &json!({"role": "meta-role"})),
            "jwt/meta-role",
            "lookup-self's own meta.role wins over the config's"
        );
        assert_eq!(
            method_identity(&jwt, &json!({})),
            "jwt/cfg-role",
            "falls back to the config's role when meta has none"
        );

        let token = token_config("http://unused");
        assert_eq!(method_identity(&token, &json!({"role_name": "x"})), "token");
    }
}
