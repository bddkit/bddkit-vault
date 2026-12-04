//! The KV preflight (mount + version detection, cached per mount) and the
//! raw KV requests the steps build on. Written against the `vault kv` CLI's
//! own behaviour: before the first access to a path, call
//! `sys/internal/ui/mounts/<path>`, learn the mount and its version (1 or
//! 2), and cache both — every later path under the same mount skips the
//! call. Paths are written CLI-style: the mount included, no `data/`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use serde_json::{Value, json};

use crate::clock::Clock;
use crate::config::VaultConfig;
use crate::login::{self, RequestError, Session, SessionError};
use crate::reply::Exchange;
use crate::runtime::block_on;

const JSON: &str = "application/json";
const MERGE_PATCH: &str = "application/merge-patch+json";

/// One instance's "mount -> kv version" cache. Lives behind an `Arc` on the
/// `Handle` so every clone `bddkit_dispatch` makes shares the same table
/// instead of starting empty on each call.
#[derive(Default)]
pub struct MountCache(Mutex<HashMap<String, u32>>);

impl MountCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The cached mount a path falls under, if any path under that mount has
    /// already been resolved.
    fn find(&self, path: &str) -> Option<(String, u32)> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(mount, _)| path == mount.as_str() || path.starts_with(&format!("{mount}/")))
            .map(|(mount, version)| (mount.clone(), *version))
    }

    fn insert(&self, mount: String, version: u32) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(mount, version);
    }
}

/// A secret path split at its mount: `secret/app/webhook` under mount
/// `secret` is `rest: "app/webhook"`.
pub struct Located {
    pub mount: String,
    pub version: u32,
    pub rest: String,
}

/// A failed KV request, classified enough for a step to decide `fatal` vs
/// `not_yet` and to set `class: input` or `class: transport` where the epic
/// asks for it. `Input` is for an error this module itself finds, with
/// nothing to do with the server: a path that resolves under no mount.
/// `Transport` is set at birth by `login::RequestError`'s own `transport`
/// flag (never inferred here from `status` or from the message text): no
/// connection, a TLS error, a failure to read the response body, and a 503
/// (sealed, standby) — on the KV request itself, or on a login/renewal
/// `Session::ensure`/`on_forbidden` had to perform first.
#[derive(Debug)]
pub enum KvError {
    Status(u16, String),
    Transport(String),
    Other(String),
    Input(String),
}

impl KvError {
    pub fn message(&self) -> &str {
        match self {
            KvError::Status(_, m)
            | KvError::Transport(m)
            | KvError::Other(m)
            | KvError::Input(m) => m,
        }
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, KvError::Status(404, _))
    }

    /// The request itself is wrong; no amount of waiting or retrying fixes
    /// it. Named by the epic for an action: 400, 403 (once the dead-token
    /// check has already run), 404, 405 — plus an error this module finds
    /// on its own (`Input`), such as a path under no mount.
    pub fn is_input(&self) -> bool {
        matches!(
            self,
            KvError::Status(400 | 403 | 404 | 405, _) | KvError::Input(_)
        )
    }

    /// No connection, a TLS error, a timeout or a 503 (sealed, standby):
    /// worth retrying, never a reason to fail an eventual assertion outright.
    pub fn is_transport(&self) -> bool {
        matches!(self, KvError::Transport(_))
    }
}

fn to_kv_error(error: RequestError) -> KvError {
    if error.transport {
        return KvError::Transport(error.message);
    }
    match error.status {
        Some(status) => KvError::Status(status.as_u16(), error.message),
        None => KvError::Other(error.message),
    }
}

impl From<SessionError> for KvError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Transport(m) => KvError::Transport(m),
            SessionError::Other(m) => KvError::Other(m),
        }
    }
}

/// Everything one KV call needs. Borrowed, not owned: every call in one
/// dispatch builds one of these from the `Handle`.
pub struct Ctx<'a> {
    pub cfg: &'a VaultConfig,
    pub http: &'a reqwest::Client,
    pub session: &'a Session,
    pub clock: &'a dyn Clock,
    pub mounts: &'a MountCache,
    /// Every exchange `request` made during this one dispatch call, success
    /// or failure alike, in the order they happened (a 403 followed by a
    /// retry is two entries): `route` reads it once at the end to show "I
    /// am in debug mode"'s own output. Built fresh, empty, by the caller on
    /// every `bddkit_dispatch` — a `shared` plugin's `Ctx` is never cached
    /// on the `Handle` — so this carries no state across steps or scenarios.
    pub recorded: RefCell<Vec<Exchange>>,
}

/// One request under this instance's token, with exactly one retry: a 403
/// checks whether the token used is still alive (`Session::on_forbidden`)
/// and, if not, logs in again once and retries with the fresh token. A live
/// token's 403 is a real refusal and is returned as such. `login::
/// request_json` appends the real exchange of every attempt — success or
/// failure, first try or retry — to `ctx.recorded` as it happens; the one
/// this call ultimately fails or succeeds with is always `recorded`'s last
/// entry when this returns, which is what `steps.rs` reads for a failure's
/// own diagnostic.
fn request(
    ctx: &Ctx,
    method: &reqwest::Method,
    path: &str,
    body: Option<Value>,
    content_type: &str,
) -> Result<Value, KvError> {
    let token = ctx
        .session
        .ensure(ctx.cfg, ctx.http, ctx.clock, Some(&ctx.recorded))
        .map_err(KvError::from)?;
    let url = login::url(ctx.cfg, path);
    let error = match block_on(login::request_json(
        ctx.http,
        login::Call {
            method: method.clone(),
            url: url.clone(),
            namespace: ctx.cfg.namespace.as_deref(),
            token: Some(&token),
            body: body.clone(),
            content_type,
            shown_body: None,
        },
        Some(&ctx.recorded),
    )) {
        Ok(value) => return Ok(value),
        Err(error) if error.status != Some(reqwest::StatusCode::FORBIDDEN) => {
            return Err(to_kv_error(error));
        }
        Err(error) => error,
    };
    match ctx
        .session
        .on_forbidden(&token, ctx.cfg, ctx.http, ctx.clock, Some(&ctx.recorded))
    {
        Ok(Some(fresh)) => block_on(login::request_json(
            ctx.http,
            login::Call {
                method: method.clone(),
                url,
                namespace: ctx.cfg.namespace.as_deref(),
                token: Some(&fresh),
                body,
                content_type,
                shown_body: None,
            },
            Some(&ctx.recorded),
        ))
        .map_err(to_kv_error),
        // A live token: the 403 was a real refusal, not a dead token.
        Ok(None) => Err(to_kv_error(error)),
        Err(session_error) => Err(KvError::from(session_error)),
    }
}

fn rest_of(path: &str, mount: &str) -> Result<String, KvError> {
    if path == mount {
        return Ok(String::new());
    }
    path.strip_prefix(&format!("{mount}/"))
        .map(str::to_string)
        .ok_or_else(|| KvError::Input(format!("{path:?} is not under mount {mount:?}")))
}

/// `sys/internal/ui/mounts/<path>`, cached per mount: the first path under a
/// mount pays for the lookup, every later one under the same mount does not.
pub fn locate(ctx: &Ctx, path: &str) -> Result<Located, KvError> {
    if let Some((mount, version)) = ctx.mounts.find(path) {
        let rest = rest_of(path, &mount)?;
        return Ok(Located {
            mount,
            version,
            rest,
        });
    }
    let reply = request(
        ctx,
        &reqwest::Method::GET,
        &format!("sys/internal/ui/mounts/{path}"),
        None,
        JSON,
    )
    .map_err(|error| match error {
        KvError::Status(status, m) => KvError::Status(
            status,
            format!("cannot determine the mount of {path:?}: {m}"),
        ),
        KvError::Transport(m) => {
            KvError::Transport(format!("cannot determine the mount of {path:?}: {m}"))
        }
        KvError::Other(m) => KvError::Other(format!("cannot determine the mount of {path:?}: {m}")),
        KvError::Input(m) => KvError::Input(m),
    })?;
    let mount = reply["data"]["path"]
        .as_str()
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_string();
    if mount.is_empty() {
        return Err(KvError::Input(format!("{path:?} is not under any mount")));
    }
    let version: u32 = reply["data"]["options"]["version"]
        .as_str()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    ctx.mounts.insert(mount.clone(), version);
    let rest = rest_of(path, &mount)?;
    Ok(Located {
        mount,
        version,
        rest,
    })
}

/// What a write or a patch reports back: the new version, on KV v2 only.
pub struct WriteResult {
    pub version: Option<u64>,
}

/// Replaces the secret (KV v1: the one and only version; KV v2: creates a
/// new version).
pub fn write(ctx: &Ctx, located: &Located, data: Value) -> Result<WriteResult, KvError> {
    if located.version == 1 {
        request(
            ctx,
            &reqwest::Method::POST,
            &format!("{}/{}", located.mount, located.rest),
            Some(data),
            JSON,
        )?;
        return Ok(WriteResult { version: None });
    }
    let reply = request(
        ctx,
        &reqwest::Method::POST,
        &format!("{}/data/{}", located.mount, located.rest),
        Some(json!({ "data": data })),
        JSON,
    )?;
    Ok(WriteResult {
        version: reply["data"]["version"].as_u64(),
    })
}

/// KV v2 merge-patch. The caller checks `located.version == 2` first: KV v1
/// has no patch endpoint at all.
pub fn patch(ctx: &Ctx, located: &Located, data: &Value) -> Result<WriteResult, KvError> {
    let reply = request(
        ctx,
        &reqwest::Method::PATCH,
        &format!("{}/data/{}", located.mount, located.rest),
        Some(json!({ "data": data })),
        MERGE_PATCH,
    )?;
    Ok(WriteResult {
        version: reply["data"]["version"].as_u64(),
    })
}

/// KV v1: deletes outright. KV v2: soft-deletes the latest version.
pub fn delete(ctx: &Ctx, located: &Located) -> Result<(), KvError> {
    let path = match located.version {
        1 => format!("{}/{}", located.mount, located.rest),
        _ => format!("{}/data/{}", located.mount, located.rest),
    };
    request(ctx, &reqwest::Method::DELETE, &path, None, JSON)?;
    Ok(())
}

/// KV v2 only: removes the metadata and every version, for cleanup. The
/// caller checks `located.version == 2` first.
pub fn destroy(ctx: &Ctx, located: &Located) -> Result<(), KvError> {
    request(
        ctx,
        &reqwest::Method::DELETE,
        &format!("{}/metadata/{}", located.mount, located.rest),
        None,
        JSON,
    )?;
    Ok(())
}

/// What a read reports: the secret's data (the field map; `null` fields
/// dropped by nothing, as Vault sent them) and, on KV v2, the version read.
pub struct GetResult {
    pub data: Value,
    pub version: Option<u64>,
}

/// Reads the secret. Vault answers 404 for a path that never existed and
/// for a soft-deleted or destroyed KV v2 version alike — the preflight's own
/// "a soft-deleted version counts as absent" rule, so the caller needs no
/// separate check for it.
pub fn get(ctx: &Ctx, located: &Located, at_version: Option<u64>) -> Result<GetResult, KvError> {
    let path = match located.version {
        1 => format!("{}/{}", located.mount, located.rest),
        _ => match at_version {
            Some(v) => format!("{}/data/{}?version={v}", located.mount, located.rest),
            None => format!("{}/data/{}", located.mount, located.rest),
        },
    };
    let reply = request(ctx, &reqwest::Method::GET, &path, None, JSON)?;
    let (data, version) = match located.version {
        1 => (reply["data"].clone(), None),
        _ => (
            reply["data"]["data"].clone(),
            reply["data"]["metadata"]["version"].as_u64(),
        ),
    };
    Ok(GetResult { data, version })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_under_an_already_cached_mount_needs_no_second_lookup() {
        let cache = MountCache::new();
        cache.insert("secret".to_string(), 2);
        assert_eq!(
            cache.find("secret/app/webhook"),
            Some(("secret".to_string(), 2))
        );
        assert_eq!(cache.find("secret"), Some(("secret".to_string(), 2)));
        assert_eq!(cache.find("other/app"), None);
    }

    #[test]
    fn rest_of_a_path_strips_exactly_the_mount_prefix() {
        assert_eq!(
            rest_of("secret/app/webhook", "secret").unwrap(),
            "app/webhook"
        );
        assert_eq!(rest_of("secret", "secret").unwrap(), "");
        assert!(rest_of("secret2/app", "secret").is_err());
    }
}
