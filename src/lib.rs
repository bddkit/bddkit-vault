//! bddkit plugin serving the `vault` resource group: HashiCorp Vault and
//! OpenBao. Written against docs/plugin-authoring.md; it must never need the
//! host's source.
//!
//! This is the skeleton: the exports, the manifest and the panic guard. There
//! is no step yet, and the plugin holds no scenario state, so it exports none
//! of `bddkit_reset_scenario`, `bddkit_select_instance` and
//! `bddkit_failure_context`: the host refuses a `shared` plugin that does when
//! the run has more than one worker.

mod config;
mod provider;

use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};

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
#[unsafe(no_mangle)]
pub extern "C" fn bddkit_list_steps() -> *mut c_char {
    guard("envelope", || "[]".to_string())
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

/// Layer 1: a step no declared provider supports is rejected before the run.
/// The decoded request is unused past this point — the question is answered
/// entirely by which providers `bddkit_validate_config` has already seen,
/// never by this particular step's own arguments — but it is still decoded
/// inside the guard, like every request.
#[unsafe(no_mangle)]
pub extern "C" fn bddkit_validate_step(index: u32, request: *const c_char) -> *mut c_char {
    guard("envelope", move || {
        let _ = input(request);
        let declared = declared_providers();
        let adapters: Vec<&dyn provider::Adapter> =
            declared.iter().copied().map(provider::adapter).collect();
        match provider::check_step(index, &adapters) {
            Ok(()) => ok(),
            Err(error) => err(&error),
        }
    })
}

/// A handle is an index into this table, never a pointer; it carries the
/// instance's name and provider so dispatch can name them in a layer-2
/// refusal without a separate lookup.
static HANDLES: LazyLock<Mutex<HashMap<u64, (String, Provider)>>> = LazyLock::new(Mutex::default);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Nothing can panic under this lock (a lookup, an insert, a remove), and
/// the table holds no half-updated state if it ever did.
fn handles() -> MutexGuard<'static, HashMap<u64, (String, Provider)>> {
    HANDLES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Opens no connection yet: the login arrives with the login task (#5). The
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
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    handles().insert(handle, (instance, cfg.provider));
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
        let _ = input(request);
        let Some((instance, provider)) = handles().get(&handle).cloned() else {
            return r#"{"status":"fatal","error":"unknown handle"}"#.to_string();
        };
        // Layer 2: the selected instance's own provider does not support
        // this step.
        let adapter = provider::adapter(provider);
        if let Err(error) = provider::check_dispatch_with(step_index, &instance, adapter) {
            return json!({"status": "fatal", "error": error, "class": "input"}).to_string();
        }
        json!({"status": "fatal", "error": format!("unknown step {step_index}")}).to_string()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bddkit_drop_instance(handle: u64) -> *mut c_char {
    guard("envelope", move || {
        if handles().remove(&handle).is_some() {
            ok()
        } else {
            err("unknown handle")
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
