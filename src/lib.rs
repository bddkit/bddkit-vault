//! bddkit plugin serving the `vault` resource group: HashiCorp Vault and
//! OpenBao. Written against docs/plugin-authoring.md; it must never need the
//! host's source.
//!
//! The steps come in families (`steps.rs` routes by index; `kv_steps.rs` is
//! the first, phase 2 adds transit), sharing one call layer (`call.rs`);
//! `init` and `drop` do the token's login lifecycle (`login.rs`), and the KV
//! preflight (`kv.rs`) resolves a path's mount and version once, caching it
//! on the `Handle`. `bddkit_probe_config` (`probe.rs`) is the live,
//! stateless check behind `bddkit doctor --live`. The plugin holds no
//! scenario state, so it exports none of `bddkit_reset_scenario`,
//! `bddkit_select_instance` and `bddkit_failure_context`: the host refuses a
//! `shared` plugin that does when the run has more than one worker.

mod call;
mod capability;
mod capability_steps;
mod clock;
mod config;
mod kv;
mod kv_steps;
mod login;
mod policy;
mod policy_steps;
mod probe;
mod provider;
mod reply;
mod runtime;
mod steps;
#[cfg(test)]
mod test_stub;
#[cfg(test)]
mod test_stub_policy;
#[cfg(test)]
mod test_stub_transit;
mod transit;
mod transit_key_steps;
mod transit_steps;

use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};

use clock::SystemClock;
use config::VaultConfig;
use login::Session;
use provider::Provider;

/// The plugin ABI this library is built for.
const ABI: u32 = 5;

/// Outside `guard`, and safe there only because it provably cannot panic:
/// `CString::new` returns a `Result` and the fallback is a C string literal.
/// Anything added here must keep that property.
fn out(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| c"{\"ok\":false,\"error\":\"NUL in reply\"}".to_owned())
        .into_raw()
}

/// Inside `guard` at every call site.
fn input(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: `p` is not null. The host builds a request from a `CString` and
    // keeps it valid for the duration of the call, which encloses this one;
    // it is copied before returning.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// A panic must never unwind across the FFI boundary. Every export is
/// guarded, including the trivial ones, so "every export is guarded" is an
/// invariant a reader checks in one pass.
fn guard(envelope_kind: &str, body: impl FnOnce() -> String) -> *mut c_char {
    out(guarded(envelope_kind, body))
}

fn guarded(envelope_kind: &str, body: impl FnOnce() -> String) -> String {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| match envelope_kind {
        "dispatch" => r#"{"status":"fatal","error":"the plugin panicked"}"#.to_string(),
        _ => r#"{"ok":false,"error":"the plugin panicked"}"#.to_string(),
    })
}

fn ok() -> String {
    r#"{"ok":true}"#.to_string()
}

fn err(error: &str) -> String {
    json!({"ok": false, "error": error}).to_string()
}

fn manifest_json() -> String {
    json!({
        "name": "vault",
        "version": env!("CARGO_PKG_VERSION"),
        "groups": ["vault"],
        // One login per run, shared by every worker. The plugin keeps no
        // scenario state, which is what allows `shared` with `concurrency > 1`.
        "concurrency": "shared",
        // The login happens at startup, so an unreachable server or a refused
        // role is exit 2 before any scenario.
        "eager_init": ["vault"],
        // No `implicit_instance`: a server has no default address.
        "fields": { "vault": config::fields_json() },
    })
    .to_string()
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_abi_version() -> u32 {
    catch_unwind(|| ABI).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_manifest() -> *mut c_char {
    guard("envelope", manifest_json)
}

/// The index of a step is its identity, so the array grows by appending.
/// `steps::spec_json` concatenates each family's own array and `steps::route`
/// picks the family by the same index ranges, so the two cannot drift apart.
#[unsafe(no_mangle)]
pub extern "C" fn bddkit_list_steps() -> *mut c_char {
    guard("envelope", || steps::spec_json().to_string())
}

/// Every provider at least one declared instance named, across every call to
/// `bddkit_validate_config` of this run — even an instance whose config is
/// otherwise refused, so layer 1 sees exactly what the config declared, not
/// only what happened to validate. Sorted so the layer-1 error names them in
/// a fixed order. `bddkit_validate_step` checks a step against this set; the
/// run loads exactly one config per process, so the set never mixes two runs.
static DECLARED_PROVIDERS: LazyLock<Mutex<BTreeSet<Provider>>> = LazyLock::new(Mutex::default);

fn declared_providers() -> MutexGuard<'static, BTreeSet<Provider>> {
    DECLARED_PROVIDERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The `provider` key, read on its own and independently of whether the
/// rest of the config is valid: `vault` when the key is absent, the parsed
/// provider when it names one, `None` when it names neither (that config is
/// refused anyway, for a reason this plugin cannot attribute to a provider).
fn declared_provider(config: &Value) -> Option<Provider> {
    match config.get("provider").and_then(Value::as_str) {
        None => Some(Provider::Vault),
        Some(name) => Provider::parse(name).ok(),
    }
}

/// Parsed and checked without a network; the shape rules live in
/// `config::VaultConfig::parse`. `secrets` is always read from the raw
/// config, straight from the JSON, so an `ok` and a refused reply mask the
/// same values the same way.
fn validate(request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(error) => return err(&format!("malformed request: {error}")),
    };
    if let Some(provider) = declared_provider(&value["config"]) {
        declared_providers().insert(provider);
    }
    let secrets = config::raw_secrets(&value["config"]);
    match config::VaultConfig::parse(&value["config"]) {
        Ok(cfg) => {
            let detail = provider::adapter(cfg.provider).detail(&cfg);
            json!({"ok": true, "detail": detail, "secrets": secrets}).to_string()
        }
        Err(error) => json!({"ok": false, "error": error, "secrets": secrets}).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_validate_config(request: *const c_char) -> *mut c_char {
    guard("envelope", move || validate(&input(request)))
}

/// The live counterpart of `validate`: stateless, no handle, allowed to open
/// a connection. Called by `doctor --live` (once per declared instance) and
/// by `resource add` (which prints the probe's own detail); never during a
/// run. `secrets` is read from the raw config exactly as `validate` does, so an
/// `ok` and a refused probe mask the same values the same way.
fn probe(request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(error) => return err(&format!("malformed request: {error}")),
    };
    let secrets = config::raw_secrets(&value["config"]);
    match probe::probe(&value) {
        Ok(detail) => json!({"ok": true, "detail": detail, "secrets": secrets}).to_string(),
        Err(error) => json!({"ok": false, "error": error, "secrets": secrets}).to_string(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_probe_config(request: *const c_char) -> *mut c_char {
    guard("envelope", move || probe(&input(request)))
}

/// Layer 1: a step no declared provider supports is rejected before the run.
/// That question is answered entirely by which providers
/// `bddkit_validate_config` has already seen, never by this step's own
/// arguments. Layer 1b: what the step's own family can refuse from its
/// arguments alone (a capability name nobody has), slots left alone.
#[unsafe(no_mangle)]
pub extern "C" fn bddkit_validate_step(index: u32, request: *const c_char) -> *mut c_char {
    guard("envelope", move || {
        let raw = input(request);
        let declared = declared_providers();
        let adapters: Vec<&dyn provider::Adapter> =
            declared.iter().copied().map(provider::adapter).collect();
        let value: Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => return err(&format!("malformed request: {error}")),
        };
        let args = steps::Request::parse(&value).args;
        match provider::check_step(index, &adapters).and_then(|()| steps::validate(index, &args)) {
            Ok(()) => ok(),
            Err(error) => err(&error),
        }
    })
}

/// A handle is an index into this table, never a pointer. It carries the
/// instance's name and provider so dispatch can name them in a layer-2
/// refusal without a separate lookup, the login session that owns the token
/// this handle logged in with, and the KV mount cache: `Arc` so every clone
/// `bddkit_dispatch` makes out of `HANDLES` shares the one table instead of
/// each starting empty.
#[derive(Clone)]
struct Handle {
    instance: String,
    session: Arc<Session>,
    http: reqwest::Client,
    cfg: VaultConfig,
    mounts: Arc<kv::MountCache>,
}

static HANDLES: LazyLock<Mutex<HashMap<u64, Handle>>> = LazyLock::new(Mutex::default);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Nothing can panic under this lock (a lookup, an insert, a remove), and
/// the table holds no half-updated state if it ever did.
fn handles() -> MutexGuard<'static, HashMap<u64, Handle>> {
    HANDLES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The eager login (manifest `eager_init`): the method-specific login, then
/// `auth/token/lookup-self`, which is what `login::Session::init` does. The
/// config is parsed again here, exactly as `validate_config` already
/// checked it, so the handle always carries a real provider.
fn init(request: &str) -> String {
    let value: Value = match serde_json::from_str(request) {
        Ok(v) => v,
        Err(error) => return err(&format!("malformed request: {error}")),
    };
    let instance = value["instance"].as_str().unwrap_or_default().to_string();
    let cfg = match config::VaultConfig::parse(&value["config"]) {
        Ok(cfg) => cfg,
        Err(error) => return err(&error),
    };
    let http = match login::build_client(&cfg) {
        Ok(http) => http,
        Err(error) => return err(&error),
    };
    let session = Session::new();
    if let Err(error) = session.init(&cfg, &http, &SystemClock) {
        return err(error.message());
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    handles().insert(
        handle,
        Handle {
            instance,
            session: Arc::new(session),
            http,
            cfg,
            mounts: Arc::new(kv::MountCache::new()),
        },
    );
    json!({"ok": true, "handle": handle}).to_string()
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_init_instance(request: *const c_char) -> *mut c_char {
    guard("envelope", move || init(&input(request)))
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_dispatch(
    handle: u64,
    step_index: u32,
    request: *const c_char,
) -> *mut c_char {
    guard("dispatch", move || {
        // Decoded inside the guard, like every request.
        let raw = input(request);
        let Some(h) = handles().get(&handle).cloned() else {
            return r#"{"status":"fatal","error":"unknown handle"}"#.to_string();
        };
        // Layer 2: the selected instance's own provider does not support
        // this step.
        let adapter = provider::adapter(h.cfg.provider);
        if let Err(error) = provider::check_dispatch_with(step_index, &h.instance, adapter) {
            return json!({"status": "fatal", "error": error, "class": "input"}).to_string();
        }
        let value: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(error) => {
                return json!({"status": "fatal", "error": format!("malformed request: {error}")})
                    .to_string();
            }
        };
        let request = steps::Request::parse(&value);
        let kv_ctx = call::Ctx {
            cfg: &h.cfg,
            http: &h.http,
            session: &h.session,
            clock: &SystemClock,
            mounts: &h.mounts,
            recorded: std::cell::RefCell::new(Vec::new()),
        };
        steps::route(&kv_ctx, step_index, &request)
    })
}

/// Revokes the token this handle's session logged in with (never one given
/// by `method: token`). A failed revoke is reported with `err`, which the
/// host prints as a warning without changing the exit code; the handle is
/// removed either way, since it is going away regardless.
#[unsafe(no_mangle)]
pub extern "C" fn bddkit_drop_instance(handle: u64) -> *mut c_char {
    guard("envelope", move || {
        let Some(h) = handles().remove(&handle) else {
            return err("unknown handle");
        };
        match h.session.revoke(&h.cfg, &h.http) {
            Ok(()) => ok(),
            Err(error) => err(&error),
        }
    })
}

/// # Safety
/// `s` must be a pointer this library returned and has not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bddkit_free_string(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    // SAFETY: by this function's contract `s` came from `out`'s
    // `CString::into_raw` in this library and has not been freed yet.
    let owned = unsafe { CString::from_raw(s) };
    // Dropping a `CString` cannot panic; the guard keeps "every export is
    // guarded" true without a reader having to know that.
    let _ = catch_unwind(AssertUnwindSafe(|| drop(owned)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bddkit_plugin_json_matches_the_library_and_the_manifest() {
        let declared: Value =
            serde_json::from_str(include_str!("../bddkit-plugin.json")).expect("valid JSON");
        assert_eq!(declared["abi"], bddkit_abi_version());
        let manifest: Value = serde_json::from_str(&manifest_json()).expect("JSON");
        assert_eq!(declared["groups"], manifest["groups"]);
    }

    #[test]
    fn a_panic_in_an_export_answers_an_envelope() {
        let dispatch: Value =
            serde_json::from_str(&guarded("dispatch", || panic!("boom"))).expect("JSON");
        assert_eq!(dispatch["status"], "fatal");
        let other: Value =
            serde_json::from_str(&guarded("envelope", || panic!("boom"))).expect("JSON");
        assert_eq!(other["ok"], false);
    }
}
