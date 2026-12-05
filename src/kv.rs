//! The KV preflight (mount + version detection, cached per mount) and the
//! raw KV requests the steps build on. Written against the `vault kv` CLI's
//! own behaviour: before the first access to a path, call
//! `sys/internal/ui/mounts/<path>`, learn the mount and its version (1 or
//! 2), and cache both — every later path under the same mount skips the
//! call. Paths are written CLI-style: the mount included, no `data/`.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use serde_json::{Value, json};

use crate::call::{CallError, Ctx, request, request_query};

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

fn rest_of(path: &str, mount: &str) -> Result<String, CallError> {
    if path == mount {
        return Ok(String::new());
    }
    path.strip_prefix(&format!("{mount}/"))
        .map(str::to_string)
        .ok_or_else(|| CallError::Input(format!("{path:?} is not under mount {mount:?}")))
}

/// `sys/internal/ui/mounts/<path>`, cached per mount: the first path under a
/// mount pays for the lookup, every later one under the same mount does not.
pub fn locate(ctx: &Ctx, path: &str) -> Result<Located, CallError> {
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
        CallError::Status(status, m) => CallError::Status(
            status,
            format!("cannot determine the mount of {path:?}: {m}"),
        ),
        CallError::Transport(m) => {
            CallError::Transport(format!("cannot determine the mount of {path:?}: {m}"))
        }
        CallError::Other(m) => {
            CallError::Other(format!("cannot determine the mount of {path:?}: {m}"))
        }
        CallError::Input(m) => CallError::Input(m),
    })?;
    let mount = reply["data"]["path"]
        .as_str()
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_string();
    if mount.is_empty() {
        return Err(CallError::Input(format!("{path:?} is not under any mount")));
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
pub fn write(ctx: &Ctx, located: &Located, data: Value) -> Result<WriteResult, CallError> {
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
pub fn patch(ctx: &Ctx, located: &Located, data: &Value) -> Result<WriteResult, CallError> {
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
pub fn delete(ctx: &Ctx, located: &Located) -> Result<(), CallError> {
    let path = match located.version {
        1 => format!("{}/{}", located.mount, located.rest),
        _ => format!("{}/data/{}", located.mount, located.rest),
    };
    request(ctx, &reqwest::Method::DELETE, &path, None, JSON)?;
    Ok(())
}

/// KV v2 only: removes the metadata and every version, for cleanup. The
/// caller checks `located.version == 2` first.
pub fn destroy(ctx: &Ctx, located: &Located) -> Result<(), CallError> {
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
pub fn get(ctx: &Ctx, located: &Located, at_version: Option<u64>) -> Result<GetResult, CallError> {
    let path = match located.version {
        1 => format!("{}/{}", located.mount, located.rest),
        _ => format!("{}/data/{}", located.mount, located.rest),
    };
    let query = at_version
        .filter(|_| located.version != 1)
        .map_or(String::new(), |v| format!("version={v}"));
    let reply = request_query(ctx, &reqwest::Method::GET, &path, &query, None, JSON)?;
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
