//! The token's life for one run: log in once, keep it alive, log in again
//! when it dies, revoke it at the end. One `Session` per handle, shared by
//! every worker (the manifest's `concurrency: "shared"`).
//!
//! Single-flight by construction: `ensure` and `on_forbidden` hold the one
//! mutex for the whole decision AND any network call it makes, so a waiter
//! that gets the lock afterwards re-reads the lease the first caller already
//! refreshed, instead of racing it. No separate generation counter is
//! needed for that reason.

use std::cell::RefCell;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

use crate::clock::Clock;
use crate::config::{Method, VaultConfig};
use crate::reply::Exchange;
use crate::runtime::block_on;

/// Where `request_json` appends the exchange it just made, when there is
/// one to append to: `None` for `probe.rs`, `init` and a revoke — none of
/// these is part of a KV dispatch's own `Ctx.recorded`.
pub(crate) type Record<'a> = Option<&'a RefCell<Vec<Exchange>>>;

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
    ) -> Result<(), SessionError> {
        let lease = fresh_login(cfg, http, clock, None)?;
        *self.lease.lock().unwrap_or_else(PoisonError::into_inner) = Some(lease);
        Ok(())
    }

    /// Before a request: the token to send, renewing or re-logging in first
    /// when under a third of the lease is left. Wired in by the KV preflight
    /// (`kv::request`); transit (#9) will call it the same way. `record`
    /// (the caller's `Ctx.recorded`, or `None` outside a KV dispatch) gets
    /// any renewal or login exchange this makes.
    pub fn ensure(
        &self,
        cfg: &VaultConfig,
        http: &reqwest::Client,
        clock: &dyn Clock,
        record: Record<'_>,
    ) -> Result<String, SessionError> {
        let mut guard = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
        // `None` only ever means "revoked": `init` always fills the lease
        // before the handle is given out, so a session this call finds
        // empty was closed by `revoke` while a dispatch still held it — the
        // host allows drop to run concurrently with one. Logging in again
        // here would hand back a token nothing will ever revoke.
        let Some(current) = guard.clone() else {
            return Err(SessionError::other("the vault session is closed"));
        };
        if !expired(&current, clock) {
            return Ok(current.token);
        }
        let lease = renew_or_relogin(cfg, http, clock, &current, record)?;
        let token = lease.token.clone();
        *guard = Some(lease);
        Ok(token)
    }

    /// On a 403 from a request that used `used_token`: a live token means a
    /// real refusal (`Ok(None)`); a dead one gets exactly one new login,
    /// with the fresh token to retry with (`Ok(Some(token))`). If another
    /// caller already replaced the token behind this one's back, no new
    /// login happens here — the fresh token is simply handed back.
    pub fn on_forbidden(
        &self,
        used_token: &str,
        cfg: &VaultConfig,
        http: &reqwest::Client,
        clock: &dyn Clock,
        record: Record<'_>,
    ) -> Result<Option<String>, SessionError> {
        let mut guard = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(current) = guard.clone() else {
            return Err(SessionError::other("no active vault session"));
        };
        if current.token != used_token {
            return Ok(Some(current.token));
        }
        match lookup_self(http, cfg, used_token) {
            // A live token: a real refusal, not a dead one.
            Ok(_) => return Ok(None),
            // 401/403 is Vault's own "this token is no good"; anything
            // else (a timeout, a 5xx, a sealed server) is not evidence the
            // token is dead, and must not cost it a login or a revoke. Its
            // own `transport` (a 503 reads the same way here as everywhere
            // else) survives into the `SessionError` this hands back.
            Err(error)
                if !matches!(
                    error.status,
                    Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN)
                ) =>
            {
                return Err(SessionError::from(error));
            }
            Err(_) => {}
        }
        if cfg.method == Method::Token {
            return Err(SessionError::other(
                "the token expired or was revoked; a role-based login method is the way for CI",
            ));
        }
        let lease = fresh_login(cfg, http, clock, record)?;
        let token = lease.token.clone();
        *guard = Some(lease);
        Ok(Some(token))
    }

    /// `bddkit_drop_instance`: revokes a token this plugin obtained by a
    /// login. A token given by `method: token` is left alone. The network
    /// call happens outside the lock: a drop can run concurrently with a
    /// dispatch still using the session (the host's own guarantee), and
    /// holding the lock across it would only block that dispatch for no
    /// reason, since the handle is going away either way. Not part of any
    /// dispatch's own `Ctx.recorded`, so `record: None`.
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
fn renew_or_relogin(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    clock: &dyn Clock,
    current: &Lease,
    record: Record<'_>,
) -> Result<Lease, SessionError> {
    if current.renewable
        && let Ok(renewed) = renew_self(cfg, http, clock, current)
        && renewed.duration >= current.duration
    {
        return Ok(renewed);
    }
    fresh_login(cfg, http, clock, record)
}

/// `v1/<path>` under the instance's address; the KV preflight and the KV
/// requests build on it too, so it is `pub(crate)` rather than duplicated.
pub(crate) fn url(cfg: &VaultConfig, path: &str) -> String {
    format!("{}/v1/{path}", cfg.base_url().trim_end_matches('/'))
}

/// A failed request, with the HTTP status when the server is the one who
/// answered (as opposed to a connection error, a timeout, or a malformed
/// body). `on_forbidden` is the one caller that reads `status`: it needs to
/// tell "the token is dead" (401/403) from any other failure, which is not
/// safe to treat as a dead token. `probe.rs` reads both fields to tell its
/// four live-check failures apart; `pub(crate)` so the KV layer can tell a
/// server refusal from a transport failure the same way.
///
/// `transport` is set at birth, at the one site that knows which kind of
/// failure this is (never inferred later from `status` or from the message
/// text): a connect-time failure (no connection, a TLS error), a failure to
/// read the response body, and a 503 (Vault's and OpenBao's own code for
/// "sealed" or "standby") are `transport`; a malformed JSON reply and every
/// other status are not.
pub(crate) struct RequestError {
    pub(crate) status: Option<reqwest::StatusCode>,
    pub(crate) transport: bool,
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
            transport: false,
            message,
        }
    }
}

/// What `Session::ensure`/`on_forbidden` propagate: whether the login,
/// renewal or `lookup-self` behind a request failed at the transport level
/// (never reached the server, or the server answered sealed/standby) or for
/// any other reason. Carries no `status`: by the time a failure reaches this
/// type the only decision left is `not_yet`/`transport` vs the plugin
/// default, which the variant alone answers (`kv.rs`'s `From<SessionError>
/// for KvError` matches it directly).
#[derive(Debug)]
pub(crate) enum SessionError {
    Transport(String),
    Other(String),
}

impl SessionError {
    pub(crate) fn message(&self) -> &str {
        match self {
            SessionError::Transport(m) | SessionError::Other(m) => m,
        }
    }

    fn other(message: impl Into<String>) -> Self {
        SessionError::Other(message.into())
    }
}

impl From<RequestError> for SessionError {
    fn from(error: RequestError) -> Self {
        if error.transport {
            SessionError::Transport(error.message)
        } else {
            SessionError::Other(error.message)
        }
    }
}

/// Every other error a login/renewal can fail with (a malformed reply, a
/// missing `jwt_file`, `method: token` having no login) is this plugin's own
/// finding, not a transport failure: the plugin default (`plugin`) is
/// exactly right for it, so a plain `String` becomes `Other`, never
/// `Transport`, with no inference involved.
impl From<String> for SessionError {
    fn from(message: String) -> Self {
        SessionError::Other(message)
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

/// Everything one `request_json` call needs, bundled against
/// `clippy::too_many_arguments` now that a recorded exchange needs even
/// more of it. `content_type` is a field rather than a literal because the
/// KV patch step needs `application/merge-patch+json`; every other caller
/// passes the plain JSON one.
pub(crate) struct Call<'a> {
    pub(crate) method: reqwest::Method,
    pub(crate) url: String,
    pub(crate) namespace: Option<&'a str>,
    pub(crate) token: Option<&'a str>,
    pub(crate) body: Option<Value>,
    pub(crate) content_type: &'a str,
    /// What a recorded exchange shows as the request body, when it must
    /// differ from `body` itself: the login body's field names with every
    /// value blanked, never the real `role_id`/`secret_id`/`jwt` (the
    /// issue's own rule). `None` means show `body` itself, which is every
    /// KV call's own table or JSON — already registered in `scan`, not a
    /// secret by default.
    pub(crate) shown_body: Option<Value>,
}

/// One request, with the namespace header on every call as the config
/// requires, and the token header when there is one to send. The real
/// exchange — status and response text included, on every exit path, not
/// only a failing one — is appended to `record` as it happens, never
/// reconstructed afterwards: `kv.rs`'s `Failure`/`Ctx.recorded` and the
/// login/renewal path (`Session::ensure`/`on_forbidden`) share this one
/// site. `pub(crate)`: the KV layer (`kv.rs`) and `probe.rs` build on it
/// too (the latter always with `record: None`).
pub(crate) async fn request_json(
    http: &reqwest::Client,
    call: Call<'_>,
    record: Record<'_>,
) -> Result<Value, RequestError> {
    let Call {
        method,
        url,
        namespace,
        token,
        body,
        content_type,
        shown_body,
    } = call;
    let no_status = |message: String| RequestError {
        status: None,
        transport: false,
        message,
    };
    let mut headers = Vec::new();
    if let Some(namespace) = namespace {
        headers.push(("X-Vault-Namespace".to_string(), namespace.to_string()));
    }
    if let Some(token) = token {
        headers.push(("X-Vault-Token".to_string(), token.to_string()));
    }
    let request_body = shown_body
        .as_ref()
        .or(body.as_ref())
        .map(ToString::to_string);
    let push = |status: Option<reqwest::StatusCode>, response_body: Option<String>| {
        let Some(record) = record else {
            return;
        };
        record.borrow_mut().push(Exchange {
            method: method.to_string(),
            url: url.clone(),
            request_headers: headers.clone(),
            request_body: request_body.clone(),
            status: status.map(|s| s.as_u16()),
            response_body,
        });
    };
    let mut request = http.request(method.clone(), &url);
    for (name, value) in &headers {
        request = request.header(name, value);
    }
    if let Some(body) = &body {
        request = request
            .header("content-type", content_type)
            .body(serde_json::to_string(body).unwrap_or_default());
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            push(None, None);
            return Err(RequestError {
                status: None,
                transport: true,
                message: classify_connect_error(&method, &url, &error),
            });
        }
    };
    let status = response.status();
    let text = match response.text().await {
        Ok(text) => text,
        Err(error) => {
            push(Some(status), None);
            return Err(RequestError {
                status: Some(status),
                transport: true,
                message: format!("{method} {url}: reading the response body failed: {error}"),
            });
        }
    };
    push(Some(status), Some(text.clone()));
    if !status.is_success() {
        return Err(RequestError {
            status: Some(status),
            // Vault's and OpenBao's own code for "sealed" or "standby", on
            // every endpoint alike (`probe.rs`'s `classify_response_error`
            // reads the same status the same way).
            transport: status == reqwest::StatusCode::SERVICE_UNAVAILABLE,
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

// Never recorded, even inside a dispatch call that does record: a real
// Vault's lookup-self body carries the token under `data.id`, a field name
// the host's own by-name JSON masking does not recognise as sensitive
// (unlike `auth.client_token`, whose name contains "token"). Showing the
// KV request itself is what a tester needs; this internal liveness check
// is not worth the risk.
fn lookup_self(
    http: &reqwest::Client,
    cfg: &VaultConfig,
    token: &str,
) -> Result<Value, RequestError> {
    block_on(request_json(
        http,
        Call {
            method: reqwest::Method::GET,
            url: url(cfg, "auth/token/lookup-self"),
            namespace: cfg.namespace.as_deref(),
            token: Some(token),
            body: None,
            content_type: "application/json",
            shown_body: None,
        },
        None,
    ))
}

// Not recorded either, for the same reason as `lookup_self`: its own
// reply has no token-shaped field, but it is one more unreviewed body a
// future server version could add one to.
fn renew_self(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    clock: &dyn Clock,
    current: &Lease,
) -> Result<Lease, String> {
    let body = json!({ "increment": current.duration.as_secs() });
    let reply = block_on(request_json(
        http,
        Call {
            method: reqwest::Method::POST,
            url: url(cfg, "auth/token/renew-self"),
            namespace: cfg.namespace.as_deref(),
            token: Some(&current.token),
            body: Some(body),
            content_type: "application/json",
            shown_body: None,
        },
        None,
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
        Call {
            method: reqwest::Method::POST,
            url: url(cfg, "auth/token/revoke-self"),
            namespace: cfg.namespace.as_deref(),
            token: Some(token),
            body: None,
            content_type: "application/json",
            shown_body: None,
        },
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

/// The field names of a login body, every value blanked: the issue's own
/// rule ("a login request body carries the field names without values"),
/// so `role_id`/`secret_id`/`jwt` never reach a diagnostic or debug output
/// even though the real body is still what is actually sent.
fn shown_login_body(body: &Value) -> Value {
    match body {
        Value::Object(fields) => {
            Value::Object(fields.keys().map(|k| (k.clone(), Value::Null)).collect())
        }
        other => other.clone(),
    }
}

/// `POST auth/<mount>/login` for every method but `token`.
fn log_in(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    record: Record<'_>,
) -> Result<String, SessionError> {
    let body = login_body(cfg)?;
    let shown_body = shown_login_body(&body);
    let reply = block_on(request_json(
        http,
        Call {
            method: reqwest::Method::POST,
            url: url(cfg, &format!("auth/{}/login", cfg.auth_mount)),
            namespace: cfg.namespace.as_deref(),
            token: None,
            body: Some(body),
            content_type: "application/json",
            shown_body: Some(shown_body),
        },
        record,
    ))?;
    reply["auth"]["client_token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| SessionError::other("login reply has no auth.client_token"))
}

/// The eager login (and every re-login after it): the method-specific login
/// for everything but `token`, then always `lookup-self`, which is the one
/// source of truth for `duration` and `renewable`.
fn fresh_login(
    cfg: &VaultConfig,
    http: &reqwest::Client,
    clock: &dyn Clock,
    record: Record<'_>,
) -> Result<Lease, SessionError> {
    let (token, from_login) = if cfg.method == Method::Token {
        (cfg.token.clone().unwrap_or_default(), false)
    } else {
        (log_in(cfg, http, record)?, true)
    };
    let data = lookup_self(http, cfg, &token)?;
    let Some(ttl) = data["data"]["ttl"].as_u64() else {
        return Err(SessionError::other("lookup-self reply has no data.ttl"));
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
/// With `tls_server_name`, requests go to that name (`VaultConfig::base_url`)
/// and the name is pinned to the addresses `address` resolves to, here, once.
/// ponytail: resolved once per client, so a later DNS change needs a new run.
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
    if let Some(name) = &cfg.tls_server_name {
        let (named, target) = crate::config::sni_override(&cfg.address, name)?;
        let addrs = target
            .socket_addrs(|| None)
            .map_err(|error| format!("address: {error}"))?;
        // Keyed on the URL's own (lowercased) host, which is what reqwest looks up.
        builder = builder.resolve_to_addrs(named.host_str().unwrap_or(name), &addrs);
    }
    builder
        .build()
        .map_err(|error| format!("cannot build the HTTP client: {error}"))
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
