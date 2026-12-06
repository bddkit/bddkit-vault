//! The C exports driven in-process, the way the host drives them: JSON in,
//! JSON out, every returned string handed back to `bddkit_free_string`. Needs
//! no `bddkit` binary and no server.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "`allow-*-in-tests` covers only `#[test]` functions, not the helpers here"
)]

mod common;

use std::ffi::c_char;
use std::ptr::null;

use bddkit_vault::*;
use common::{call, cstr};
use serde_json::json;

#[test]
fn the_manifest_is_what_the_host_loads() {
    assert_eq!(bddkit_abi_version(), 5);
    let manifest = call(bddkit_manifest());
    assert_eq!(manifest["name"], "vault");
    assert_eq!(manifest["groups"], json!(["vault"]));
    assert_eq!(manifest["concurrency"], "shared");
    assert_eq!(manifest["eager_init"], json!(["vault"]));
    assert!(
        manifest.get("handle_scope").is_none(),
        "one handle per instance"
    );
    let fields = manifest["fields"]["vault"].as_array().expect("an array");
    let timeout = fields
        .iter()
        .find(|f| f["name"] == "timeout_secs")
        .expect("timeout_secs");
    assert_eq!(timeout["type"], "number");
    assert!(
        fields.iter().all(|f| f["example"].is_string()
            && ["string", "boolean", "number", "nonscalar"].contains(&f["type"].as_str().unwrap())),
        "the host refuses a non-string example and a type outside its four"
    );
    let steps = call(bddkit_list_steps());
    let steps = steps.as_array().expect("an array");
    assert_eq!(steps.len(), 40, "{steps:?}");
    assert!(
        steps
            .iter()
            .all(|s| s["expression"].is_string() && s["group"] == "vault"),
        "{steps:?}"
    );
}

fn token_instance_request(address: &str) -> std::ffi::CString {
    cstr(&format!(
        r#"{{"group":"vault","instance":"a","config":{{"address":"{address}","method":"token","token":"dev-only-token"}},"options":{{}}}}"#,
    ))
}

#[test]
fn an_instance_gets_a_distinct_handle_that_drops_once() {
    let (address, revokes) = common::spawn_vault_stub();
    let request = token_instance_request(&address);
    let first = call(bddkit_init_instance(request.as_ptr()));
    let second = call(bddkit_init_instance(request.as_ptr()));
    assert_eq!(first["ok"], true, "{first}");
    assert_ne!(first["handle"], second["handle"]);
    let handle = first["handle"].as_u64().expect("handle");
    assert_eq!(call(bddkit_drop_instance(handle))["ok"], true);
    assert_eq!(call(bddkit_drop_instance(handle))["ok"], false);
    let step = call(bddkit_dispatch(handle, 0, request.as_ptr()));
    assert_eq!(step["status"], "fatal", "{step}");
    assert_eq!(
        revokes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "method: token is never revoked"
    );
}

#[test]
fn a_kv_write_and_read_dispatch_through_the_real_exports() {
    let (address, _revokes) = common::spawn_vault_stub();
    let request = token_instance_request(&address);
    let handle = call(bddkit_init_instance(request.as_ptr()))["handle"]
        .as_u64()
        .expect("handle");

    let write = cstr(
        r#"{"args":["secret/app/webhook"],"docstring":null,"table":[["field","value"],["a","1"]],"artifacts_dir":"/tmp","workspace_dir":"/tmp","debug":false,"options":{},"evidence":false,"vars":{},"instance":"a","attempt":1,"source_dir":"/x"}"#,
    );
    let reply = call(bddkit_dispatch(handle, 0, write.as_ptr()));
    assert_eq!(reply["status"], "passed", "{reply}");

    let read = cstr(
        r#"{"args":["secret/app/webhook","out"],"docstring":null,"table":null,"artifacts_dir":"/tmp","workspace_dir":"/tmp","debug":false,"options":{},"evidence":false,"vars":{},"instance":"a","attempt":1,"source_dir":"/x"}"#,
    );
    let reply = call(bddkit_dispatch(handle, 5, read.as_ptr()));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(reply["vars"]["out"], r#"{"a":"1"}"#, "{reply}");
}

fn approle_instance_request(address: &str) -> std::ffi::CString {
    cstr(&format!(
        r#"{{"group":"vault","instance":"a","config":{{"address":"{address}","method":"approle","role_id":"r","secret_id":"s"}},"options":{{}}}}"#,
    ))
}

#[test]
fn drop_instance_revokes_a_token_a_login_obtained() {
    let (address, revokes) = common::spawn_vault_stub();
    let request = approle_instance_request(&address);
    let reply = call(bddkit_init_instance(request.as_ptr()));
    assert_eq!(reply["ok"], true, "{reply}");
    let handle = reply["handle"].as_u64().expect("handle");
    assert_eq!(call(bddkit_drop_instance(handle))["ok"], true);
    assert_eq!(revokes.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn a_refused_eager_login_answers_ok_false_with_vaults_own_error() {
    let (address, _revokes) = common::spawn_vault_stub();
    let request = cstr(&format!(
        r#"{{"group":"vault","instance":"a","config":{{"address":"{address}","method":"approle","role_id":"r","secret_id":"wrong"}},"options":{{}}}}"#,
    ));
    let reply = call(bddkit_init_instance(request.as_ptr()));
    assert_eq!(reply["ok"], false, "{reply}");
    let error = reply["error"].as_str().unwrap_or_default();
    assert!(error.contains("invalid role ID \"r\""), "{error}");
    assert!(
        !error.contains("wrong"),
        "the secret_id itself must never be quoted: {error}"
    );
}

#[test]
fn init_instance_refuses_a_config_validate_config_would_refuse() {
    let request = cstr(
        r#"{"group":"vault","instance":"a","config":{"address":"http://127.0.0.1:8200","method":"token"},"options":{}}"#,
    );
    let reply = call(bddkit_init_instance(request.as_ptr()));
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"]
            .as_str()
            .unwrap_or_default()
            .contains("token"),
        "{reply}"
    );
}

#[test]
fn validate_config_masks_the_token_even_on_a_refusal() {
    let request = cstr(
        r#"{"group":"vault","instance":"a","config":{"address":"http://127.0.0.1:8200","method":"token","token":"s3cr3t-value","bucket":"x"},"options":{}}"#,
    );
    let reply = call(bddkit_validate_config(request.as_ptr()));
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["secrets"], json!(["s3cr3t-value"]));
}

#[test]
fn validate_config_reports_the_secrets_and_the_detail_on_success() {
    let request = cstr(
        r#"{"group":"vault","instance":"a","config":{"address":"http://127.0.0.1:8200","method":"token","token":"s3cr3t-value"},"options":{}}"#,
    );
    let reply = call(bddkit_validate_config(request.as_ptr()));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["secrets"], json!(["s3cr3t-value"]));
    assert!(
        reply["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("token"),
        "{reply}"
    );
}

#[test]
fn probe_config_logs_in_and_reports_a_live_detail_leaving_no_token_behind() {
    let (address, revokes) = common::spawn_vault_stub();
    let request = cstr(&format!(
        r#"{{"group":"vault","instance":"a","config":{{"address":"{address}","method":"approle","role_id":"r","secret_id":"s"}},"options":{{}}}}"#,
    ));
    let reply = call(bddkit_probe_config(request.as_ptr()));
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(
        reply["detail"]
            .as_str()
            .unwrap_or_default()
            .starts_with("Vault"),
        "{reply}"
    );
    assert_eq!(
        revokes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a successful probe must leave no live login token behind"
    );
}

#[test]
fn probe_config_masks_the_secret_id_even_on_a_refusal() {
    let request = cstr(
        r#"{"group":"vault","instance":"a","config":{"address":"http://127.0.0.1:1","method":"approle","role_id":"r","secret_id":"s3cr3t-value"},"options":{}}"#,
    );
    let reply = call(bddkit_probe_config(request.as_ptr()));
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["secrets"], json!(["r", "s3cr3t-value"]));
    let error = reply["error"].as_str().unwrap_or_default();
    assert!(!error.contains("s3cr3t-value"), "{error}");
}

#[test]
fn probe_config_for_method_token_never_revokes() {
    let (address, revokes) = common::spawn_vault_stub();
    let request = token_instance_request(&address);
    let reply = call(bddkit_probe_config(request.as_ptr()));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        revokes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "method: token is never revoked"
    );
}

#[test]
fn validate_step_accepts_every_step_once_a_provider_is_declared() {
    let config_request = cstr(
        r#"{"group":"vault","instance":"a","config":{"address":"http://127.0.0.1:8200","method":"token","token":"t"},"options":{}}"#,
    );
    assert_eq!(
        call(bddkit_validate_config(config_request.as_ptr()))["ok"],
        true
    );
    let step_request = cstr(r#"{"args":[],"docstring":null,"table":null,"source_dir":"/x"}"#);
    let reply = call(bddkit_validate_step(0, step_request.as_ptr()));
    assert_eq!(reply["ok"], true, "{reply}");
}

#[test]
fn every_export_that_takes_text_answers_json_for_null_and_for_garbage() {
    let garbage = cstr("{not json");
    let exports: [extern "C" fn(*const c_char) -> *mut c_char; 2] =
        [bddkit_validate_config, bddkit_init_instance];
    for export in exports {
        for argument in [null(), garbage.as_ptr()] {
            let reply = call(export(argument));
            assert_eq!(reply["ok"], false, "{reply}");
            assert!(reply["error"].is_string(), "{reply}");
        }
    }
    for argument in [null(), garbage.as_ptr()] {
        let reply = call(bddkit_dispatch(1, 0, argument));
        assert_eq!(reply["status"], "fatal", "{reply}");
    }
}

#[test]
fn free_string_frees_what_the_plugin_allocated_and_accepts_null() {
    let reply = bddkit_manifest();
    assert!(!reply.is_null());
    // SAFETY: `reply` came from this library's `bddkit_manifest` and is freed
    // exactly once, here.
    unsafe { bddkit_free_string(reply) };
    // SAFETY: a null pointer is the documented no-op.
    unsafe { bddkit_free_string(std::ptr::null_mut()) };
}
