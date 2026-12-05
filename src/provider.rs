//! Provider adapters: everything server-specific. The login path and body
//! (`login.rs`) and the call layer (`call.rs`) are already shared by both
//! providers; the transit ciphertext format arrives with phase 2. `vault`
//! and `openbao` delegate to one shared implementation, so a new provider is
//! a new adapter, never an `if` in a step. This module is the adapter,
//! `detail`, and the two-layer "a step no provider supports" check that
//! later steps plug into without any change here.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::config::VaultConfig;

/// Selected by the `provider` config key, `vault` the default. `Ord` gives a
/// fixed, sorted order for the set of providers a config declares, so a
/// layer-1 error names them the same way on every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Provider {
    Vault,
    OpenBao,
}

impl Provider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Provider::Vault => "vault",
            Provider::OpenBao => "openbao",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "vault" => Ok(Provider::Vault),
            "openbao" => Ok(Provider::OpenBao),
            other => Err(format!(
                "provider: \"{other}\" is neither vault nor openbao"
            )),
        }
    }
}

/// Everything server-specific lives behind this trait. `detail` and
/// `unsupported_steps` are all this issue needs; login, the KV preflight and
/// the transit format are added as methods when the issues that call them
/// land.
pub trait Adapter: Send + Sync {
    fn provider(&self) -> Provider;

    /// The server's product name, first word of the live `detail` text
    /// `bddkit_probe_config` reports: "Vault" or "OpenBao".
    fn server_name(&self) -> &'static str;

    /// One line for the config's `detail`, shown in `bddkit doctor`.
    fn detail(&self, config: &VaultConfig) -> String {
        format!(
            "{} ({}, {}s timeout)",
            config.address,
            config.method.as_str(),
            config.timeout_secs
        )
    }

    /// `bddkit_list_steps` indices this provider cannot serve. Empty for
    /// both adapters today: no step exists yet (#7, phase 2 add the first
    /// ones that can differ).
    fn unsupported_steps(&self) -> &'static [u32] {
        &[]
    }

    /// The key version a transit ciphertext names, read before any request:
    /// the one place that knows the ciphertext format. `Err` is the
    /// tester's own input (`fatal` `input`) and never quotes the text.
    fn ciphertext_version(&self, ciphertext: &str) -> Result<u32, String>;
}

pub struct VaultAdapter;
pub struct OpenBaoAdapter;

/// `vault:v<N>:<base64>`, the one format both servers use today. Each
/// adapter delegates here, so a server that diverges overrides its own
/// method and nothing else. `N` is a positive number (key versions start at
/// 1) and the payload is non-empty standard base64.
fn vault_ciphertext_version(ciphertext: &str) -> Result<u32, String> {
    let not_ciphertext = || "the ciphertext is not of the form vault:v<N>:<base64>".to_string();
    let mut parts = ciphertext.splitn(3, ':');
    let (Some("vault"), Some(version), Some(payload)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(not_ciphertext());
    };
    let version = version
        .strip_prefix('v')
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| *n >= 1)
        .ok_or_else(not_ciphertext)?;
    if payload.is_empty() || STANDARD.decode(payload).is_err() {
        return Err(not_ciphertext());
    }
    Ok(version)
}

impl Adapter for VaultAdapter {
    fn provider(&self) -> Provider {
        Provider::Vault
    }

    fn server_name(&self) -> &'static str {
        "Vault"
    }

    fn ciphertext_version(&self, ciphertext: &str) -> Result<u32, String> {
        vault_ciphertext_version(ciphertext)
    }
}

impl Adapter for OpenBaoAdapter {
    fn provider(&self) -> Provider {
        Provider::OpenBao
    }

    fn server_name(&self) -> &'static str {
        "OpenBao"
    }

    fn ciphertext_version(&self, ciphertext: &str) -> Result<u32, String> {
        vault_ciphertext_version(ciphertext)
    }
}

/// The one adapter for a provider. A `&'static dyn Adapter` needs no
/// allocation: both adapters are zero-sized.
pub fn adapter(provider: Provider) -> &'static dyn Adapter {
    static VAULT: VaultAdapter = VaultAdapter;
    static OPENBAO: OpenBaoAdapter = OpenBaoAdapter;
    match provider {
        Provider::Vault => &VAULT,
        Provider::OpenBao => &OPENBAO,
    }
}

/// Layer 1, at load: a step no DECLARED provider supports is rejected before
/// the run, naming every declared provider. `declared` is empty when the
/// config has no `vault` instance at all, or when `doctor` is still asking
/// after every declared instance was itself refused; either way, with
/// nothing to check against, this accepts rather than reject on nothing.
pub fn check_step(index: u32, declared: &[&dyn Adapter]) -> Result<(), String> {
    if declared.is_empty()
        || !declared
            .iter()
            .all(|a| a.unsupported_steps().contains(&index))
    {
        return Ok(());
    }
    let names: Vec<&str> = declared.iter().map(|a| a.provider().as_str()).collect();
    Err(format!(
        "no declared provider ({}) supports this step",
        names.join(", ")
    ))
}

/// Layer 2, at dispatch: the SELECTED instance's own provider does not
/// support this step. Takes the adapter directly so a fake can exercise the
/// rejection in a unit test without a real step ever existing.
pub fn check_dispatch_with(
    index: u32,
    instance: &str,
    adapter: &dyn Adapter,
) -> Result<(), String> {
    if adapter.unsupported_steps().contains(&index) {
        return Err(format!(
            "instance \"{instance}\" ({}) does not support this step",
            adapter.provider().as_str()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Provider, &'static [u32]);
    impl Adapter for Fake {
        fn server_name(&self) -> &'static str {
            "Fake"
        }

        fn provider(&self) -> Provider {
            self.0
        }
        fn unsupported_steps(&self) -> &'static [u32] {
            self.1
        }
        fn ciphertext_version(&self, _: &str) -> Result<u32, String> {
            Err("fake".to_string())
        }
    }

    #[test]
    fn both_adapters_read_the_version_of_a_vault_ciphertext() {
        for provider in [Provider::Vault, Provider::OpenBao] {
            let adapter = adapter(provider);
            assert_eq!(adapter.ciphertext_version("vault:v1:AAEC"), Ok(1));
            assert_eq!(adapter.ciphertext_version("vault:v12:AAEC"), Ok(12));
        }
    }

    #[test]
    fn a_string_that_is_not_a_ciphertext_is_refused_without_quoting_it() {
        for bad in [
            "",
            "plain",
            "vault:v1:",
            "vault:v0:AAEC",
            "vault:vx:AAEC",
            "vault:v:AAEC",
            "vault:v+1:AAEC",
            "vault:1:AAEC",
            "vault:v1:not base64!",
            "vault:v99999999999:AAEC",
            "other:v1:AAEC",
        ] {
            let error = adapter(Provider::Vault)
                .ciphertext_version(bad)
                .expect_err(bad);
            assert!(bad.is_empty() || !error.contains(bad), "{error}");
        }
    }

    #[test]
    fn adapter_selection_is_by_name_with_vault_the_default() {
        assert_eq!(Provider::parse("vault").unwrap(), Provider::Vault);
        assert_eq!(Provider::parse("openbao").unwrap(), Provider::OpenBao);
        assert!(Provider::parse("awsvault").is_err());
        assert_eq!(adapter(Provider::Vault).provider(), Provider::Vault);
        assert_eq!(adapter(Provider::OpenBao).provider(), Provider::OpenBao);
    }

    #[test]
    fn check_step_rejects_a_step_no_declared_provider_supports() {
        let vault = Fake(Provider::Vault, &[7]);
        let openbao = Fake(Provider::OpenBao, &[7]);
        let declared: Vec<&dyn Adapter> = vec![&vault, &openbao];
        let error = check_step(7, &declared).unwrap_err();
        assert!(error.contains("vault"), "{error}");
        assert!(error.contains("openbao"), "{error}");
    }

    #[test]
    fn check_step_accepts_a_step_at_least_one_declared_provider_supports() {
        let vault = Fake(Provider::Vault, &[7]);
        let openbao = Fake(Provider::OpenBao, &[]);
        let declared: Vec<&dyn Adapter> = vec![&vault, &openbao];
        check_step(7, &declared).expect("openbao supports it");
    }

    #[test]
    fn check_step_accepts_with_nothing_declared() {
        check_step(7, &[]).expect("nothing to check against");
    }

    #[test]
    fn check_dispatch_names_the_instance_and_the_provider() {
        let openbao = Fake(Provider::OpenBao, &[3]);
        let error = check_dispatch_with(3, "main", &openbao).unwrap_err();
        assert!(error.contains("main"), "{error}");
        assert!(error.contains("openbao"), "{error}");
    }

    #[test]
    fn check_dispatch_accepts_a_step_the_instance_provider_supports() {
        let vault = Fake(Provider::Vault, &[3]);
        check_dispatch_with(4, "main", &vault).expect("index 4 is not in the unsupported list");
    }

    #[test]
    fn real_adapters_support_every_step_today() {
        check_dispatch_with(0, "main", adapter(Provider::Vault)).expect("nothing unsupported yet");
        check_dispatch_with(0, "main", adapter(Provider::OpenBao))
            .expect("nothing unsupported yet");
    }

    #[test]
    fn declared_providers_sort_before_vault_and_openbao_are_joined() {
        let mut set = std::collections::BTreeSet::new();
        set.insert(Provider::OpenBao);
        set.insert(Provider::Vault);
        assert_eq!(
            set.into_iter().collect::<Vec<_>>(),
            [Provider::Vault, Provider::OpenBao]
        );
    }
}
