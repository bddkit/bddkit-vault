//! ACL policy steps, against the in-memory Vault stub. Steps are routed by
//! their index in the whole table, as the host sends them.

use std::sync::atomic::Ordering;

use serde_json::Value;

use crate::reply;
use crate::steps::{self, Request};
use crate::test_stub::{Harness, spawn_stub};

/// The policy steps follow the 14 KV, 13 transit and 7 transit key steps.
const CREATE: u32 = 34;
const ENSURE: u32 = 35;
const DELETE: u32 = 36;
const ENSURE_ABSENT: u32 = 37;

const HCL: &str = "path \"secret/data/billing/*\" { capabilities = [\"read\"] }";

fn run(harness: &Harness, index: u32, name: &str, docstring: Option<&str>) -> Value {
    let request = Request {
        args: vec![name.to_string()],
        docstring: docstring.map(str::to_string),
        table: None,
        ctx: reply::Ctx {
            artifacts_dir: std::env::temp_dir().display().to_string(),
            workspace_dir: std::env::temp_dir().display().to_string(),
            debug: false,
        },
    };
    serde_json::from_str(&steps::route(&harness.ctx(), index, &request)).expect("JSON reply")
}

fn assert_input(reply: &Value, contains: &[&str]) {
    assert_eq!(reply["status"], "fatal", "{reply}");
    assert_eq!(reply["class"], "input", "{reply}");
    let error = reply["error"].as_str().expect("error");
    for part in contains {
        assert!(error.contains(part), "{part:?} not in {error}");
    }
}

#[test]
fn create_writes_an_absent_policy() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let reply = run(&harness, CREATE, "billing", Some(HCL));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(store.policies.lock()["billing"], HCL);
}

#[test]
fn create_on_an_existing_policy_fails_input_and_sends_no_write() {
    let (address, store) = spawn_stub();
    store.policies.add("billing", "path \"a\" {}");
    let harness = Harness::new(&address);
    let reply = run(&harness, CREATE, "billing", Some(HCL));
    assert_input(&reply, &["already exists", "I ensure"]);
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
    assert_eq!(
        store.policies.lock()["billing"],
        "path \"a\" {}",
        "untouched"
    );
}

#[test]
fn a_step_without_a_doc_string_fails_input_before_any_request() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    for index in [CREATE, ENSURE] {
        assert_input(&run(&harness, index, "billing", None), &["doc string"]);
    }
    assert!(!store.policies.lock().contains_key("billing"));
}

#[test]
fn an_empty_name_fails_input_before_any_request() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    for index in [CREATE, ENSURE] {
        assert_input(&run(&harness, index, " ", Some(HCL)), &["name is empty"]);
    }
    for index in [DELETE, ENSURE_ABSENT] {
        assert_input(&run(&harness, index, "", None), &["name is empty"]);
    }
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
}

#[test]
fn ensure_creates_an_absent_policy() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    let reply = run(&harness, ENSURE, "billing", Some(HCL));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(store.policies.lock()["billing"], HCL);
}

#[test]
fn ensure_passes_on_the_same_text_after_whitespace_normalization() {
    let (address, store) = spawn_stub();
    store.policies.add("billing", HCL);
    let harness = Harness::new(&address);
    let spread = "\n    path \"secret/data/billing/*\" {\n      capabilities = [\"read\"]\n    }\n";
    let reply = run(&harness, ENSURE, "billing", Some(spread));
    assert_eq!(reply["status"], "passed", "{reply}");
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
}

#[test]
fn ensure_with_another_text_fails_input_naming_both_and_changes_nothing() {
    let (address, store) = spawn_stub();
    store.policies.add("billing", HCL);
    let harness = Harness::new(&address);
    let other = "path \"secret/data/shop/*\"   {}";
    let reply = run(&harness, ENSURE, "billing", Some(other));
    assert_input(
        &reply,
        &[
            "exists with another text",
            "secret/data/billing/*",
            "shop/*\\\" {}",
        ],
    );
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
    assert_eq!(store.policies.lock()["billing"], HCL);
}

#[test]
fn delete_removes_an_existing_policy() {
    let (address, store) = spawn_stub();
    store.policies.add("billing", HCL);
    let harness = Harness::new(&address);
    let reply = run(&harness, DELETE, "billing", None);
    assert_eq!(reply["status"], "passed", "{reply}");
    assert!(!store.policies.lock().contains_key("billing"));
}

#[test]
fn delete_of_a_missing_policy_fails_input_and_sends_no_delete() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    assert_input(&run(&harness, DELETE, "billing", None), &["does not exist"]);
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
}

#[test]
fn the_servers_refusal_to_delete_default_is_input_without_a_special_case() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    assert_input(&run(&harness, DELETE, "default", None), &["cannot delete"]);
    assert_input(
        &run(&harness, ENSURE_ABSENT, "default", None),
        &["cannot delete"],
    );
    assert!(store.policies.lock().contains_key("default"));
}

#[test]
fn ensure_absent_deletes_a_policy_and_passes_when_it_is_not_there() {
    let (address, store) = spawn_stub();
    store.policies.add("billing", HCL);
    let harness = Harness::new(&address);
    for _ in 0..2 {
        let reply = run(&harness, ENSURE_ABSENT, "billing", None);
        assert_eq!(reply["status"], "passed", "{reply}");
    }
    assert!(!store.policies.lock().contains_key("billing"));
}

#[test]
fn a_name_that_would_change_the_path_is_refused_by_the_call_layer() {
    let (address, store) = spawn_stub();
    let harness = Harness::new(&address);
    for index in [CREATE, ENSURE] {
        assert_input(
            &run(&harness, index, "../auth/x", Some(HCL)),
            &["would change the request path"],
        );
    }
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
}

#[test]
fn a_forbidden_read_stops_create_ensure_and_delete_instead_of_guessing() {
    let (address, store) = spawn_stub();
    store.policies.add("billing", HCL);
    store.policies.refuse_read.store(true, Ordering::SeqCst);
    let harness = Harness::new(&address);
    for (index, docstring) in [(CREATE, Some(HCL)), (ENSURE, Some(HCL)), (DELETE, None)] {
        assert_input(
            &run(&harness, index, "billing", docstring),
            &["reading", "permission denied"],
        );
    }
    assert_eq!(store.policies.writes.load(Ordering::SeqCst), 0);
    assert!(store.policies.lock().contains_key("billing"));
}

#[test]
fn a_refused_write_is_input_and_names_the_step() {
    let (address, store) = spawn_stub();
    store.refuse_write.store(true, Ordering::SeqCst);
    let harness = Harness::new(&address);
    for index in [CREATE, ENSURE] {
        assert_input(
            &run(&harness, index, "billing", Some(HCL)),
            &["create vault policy"],
        );
    }
    assert_input(
        &run(&harness, ENSURE_ABSENT, "default", None),
        &["delete vault policy"],
    );
    assert!(!store.policies.lock().contains_key("billing"));
}
