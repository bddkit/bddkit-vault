//! The keys of a `resources.vault.<instance>` body, in one list. The manifest
//! prints it and, from the config task on, the validator derives its known
//! keys from it, so a key cannot be added to one and missed in the other.

use std::path::Path;

use serde_json::{Value, json};

use crate::provider::Provider;

/// One key of the body. `kind` is one of the four types the host knows
/// (`string`, `boolean`, `number`, `nonscalar`); `example` is always a string,
/// even for a number.
struct Field {
    name: &'static str,
    kind: &'static str,
    required: bool,
    description: &'static str,
    example: &'static str,
}

const fn field(
    name: &'static str,
    kind: &'static str,
    required: bool,
    description: &'static str,
    example: &'static str,
) -> Field {
    Field {
        name,
        kind,
        required,
        description,
        example,
    }
}

const FIELDS: &[Field] = &[
    field(
        "address",
        "string",
        true,
        "server address; the scheme http or https selects TLS",
        "http://127.0.0.1:8200",
    ),
    field(
        "provider",
        "string",
        false,
        "vault or openbao; default vault",
        "openbao",
    ),
    field(
        "namespace",
        "string",
        false,
        "sent as X-Vault-Namespace on every request, the login included",
        "team-a",
    ),
    field(
        "method",
        "string",
        true,
        "login method: token, approle, jwt or kubernetes",
        "approle",
    ),
    field(
        "auth_mount",
        "string",
        false,
        "where the login method is mounted; default the method's name",
        "gitlab",
    ),
    field(
        "token",
        "string",
        false,
        "a ready token; for method token",
        "${VAULT_DEV_ROOT_TOKEN}",
    ),
    field(
        "role_id",
        "string",
        false,
        "for method approle, together with secret_id",
        "${APP_ROLE_ID}",
    ),
    field(
        "secret_id",
        "string",
        false,
        "for method approle, together with role_id",
        "${APP_SECRET_ID}",
    ),
    field(
        "role",
        "string",
        false,
        "the role of method jwt or kubernetes",
        "bddkit-acceptance",
    ),
    field(
        "jwt",
        "string",
        false,
        "for method jwt: the token itself; exactly one of jwt and jwt_file",
        "${BDDKIT_ID_TOKEN}",
    ),
    field(
        "jwt_file",
        "string",
        false,
        "a file holding the token, read at every login; the default for method kubernetes is the service account token",
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
    ),
    field(
        "tls_ca",
        "string",
        false,
        "a CA certificate file; default the system roots",
        "certs/ca.pem",
    ),
    field(
        "tls_cert",
        "string",
        false,
        "a client certificate file, together with tls_key",
        "certs/client.pem",
    ),
    field(
        "tls_key",
        "string",
        false,
        "the client certificate's key file, together with tls_cert",
        "certs/client.key",
    ),
    field(
        "tls_server_name",
        "string",
        false,
        "the host name the server's certificate is verified against and sent as SNI, while address is still where the connection goes; needs an https address",
        "vault.example.com",
    ),
    field(
        "timeout_secs",
        "number",
        false,
        "limit on one HTTP request; default 10",
        "10",
    ),
    field(
        "transit_mount",
        "string",
        false,
        "where transit is mounted; default transit",
        "transit",
    ),
];

pub fn fields_json() -> Value {
    FIELDS
        .iter()
        .map(|f| {
            json!({
                "name": f.name,
                "type": f.kind,
                "required": f.required,
                "description": f.description,
                "example": f.example,
            })
        })
        .collect()
}

/// The four login methods of the `method` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Token,
    Approle,
    Jwt,
    Kubernetes,
}

impl Method {
    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Token => "token",
            Method::Approle => "approle",
            Method::Jwt => "jwt",
            Method::Kubernetes => "kubernetes",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "token" => Ok(Method::Token),
            "approle" => Ok(Method::Approle),
            "jwt" => Ok(Method::Jwt),
            "kubernetes" => Ok(Method::Kubernetes),
            other => Err(format!(
                "method: \"{other}\" is none of token, approle, jwt, kubernetes"
            )),
        }
    }
}

/// The default `jwt_file` for `method: kubernetes`, when the config gives
/// none.
const KUBERNETES_SERVICE_ACCOUNT_TOKEN: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// A `resources.vault.<instance>` body, parsed and checked without a
/// network. Everything a later step or the login (#5) needs lives here.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub address: String,
    pub provider: Provider,
    pub namespace: Option<String>,
    pub method: Method,
    pub auth_mount: String,
    pub token: Option<String>,
    pub role_id: Option<String>,
    pub secret_id: Option<String>,
    pub role: Option<String>,
    pub jwt: Option<String>,
    pub jwt_file: Option<String>,
    pub tls_ca: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub tls_server_name: Option<String>,
    pub timeout_secs: f64,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the transit steps, phase 2, not by this issue"
        )
    )]
    pub transit_mount: String,
}

/// `None` when `key` is absent; an error when present but not a string.
/// Treats an empty string as absent too, the same as `address`: an unset
/// `${VAULT_TOKEN}` most likely expands to `""`, and a credential that is
/// really empty must fail the same way a missing one does.
fn get_str(value: &Value, key: &str) -> Result<Option<String>, String> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok((!s.is_empty()).then(|| s.clone())),
        Some(_) => Err(format!("{key}: must be a string")),
    }
}

/// Every key read as a plain string (or number, for `timeout_secs`), before
/// any cross-key rule is checked. Splitting this out of `parse` is what
/// keeps that function under the 100-line function limit.
struct Raw {
    address: Option<String>,
    provider: Option<String>,
    namespace: Option<String>,
    method: Option<String>,
    auth_mount: Option<String>,
    token: Option<String>,
    role_id: Option<String>,
    secret_id: Option<String>,
    role: Option<String>,
    jwt: Option<String>,
    jwt_file: Option<String>,
    tls_ca: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    tls_server_name: Option<String>,
    timeout_secs: f64,
    transit_mount: Option<String>,
}

impl Raw {
    fn read(value: &Value) -> Result<Self, String> {
        let Some(object) = value.as_object() else {
            return Err("must be a JSON object".to_string());
        };
        if let Some(key) = object
            .keys()
            .find(|k| !FIELDS.iter().any(|f| f.name == k.as_str()))
        {
            return Err(format!("unknown key \"{key}\""));
        }
        let timeout_secs = match value.get("timeout_secs") {
            None | Some(Value::Null) => 10.0,
            Some(n) => n
                .as_f64()
                .ok_or_else(|| "timeout_secs: must be a number".to_string())?,
        };
        if timeout_secs <= 0.0 {
            return Err("timeout_secs: must be a positive number".to_string());
        }
        Ok(Raw {
            address: get_str(value, "address")?,
            provider: get_str(value, "provider")?,
            namespace: get_str(value, "namespace")?,
            method: get_str(value, "method")?,
            auth_mount: get_str(value, "auth_mount")?,
            token: get_str(value, "token")?,
            role_id: get_str(value, "role_id")?,
            secret_id: get_str(value, "secret_id")?,
            role: get_str(value, "role")?,
            jwt: get_str(value, "jwt")?,
            jwt_file: get_str(value, "jwt_file")?,
            tls_ca: get_str(value, "tls_ca")?,
            tls_cert: get_str(value, "tls_cert")?,
            tls_key: get_str(value, "tls_key")?,
            tls_server_name: get_str(value, "tls_server_name")?,
            timeout_secs,
            transit_mount: get_str(value, "transit_mount")?,
        })
    }
}

/// The three key pairs that must be given both or neither, independent of
/// `method`.
fn check_pairs(raw: &Raw) -> Result<(), String> {
    if raw.role_id.is_some() != raw.secret_id.is_some() {
        return Err("role_id and secret_id: give both or neither".to_string());
    }
    if raw.jwt.is_some() && raw.jwt_file.is_some() {
        return Err("jwt and jwt_file: give at most one".to_string());
    }
    if raw.tls_cert.is_some() != raw.tls_key.is_some() {
        return Err("tls_cert and tls_key: give both or neither".to_string());
    }
    Ok(())
}

/// What each login method requires, beyond the pairs `check_pairs` already
/// checked.
fn check_method(method: Method, raw: &Raw) -> Result<(), String> {
    match method {
        Method::Token if raw.token.is_none() => Err("token: required for method token".to_string()),
        Method::Approle if raw.role_id.is_none() || raw.secret_id.is_none() => {
            Err("role_id and secret_id: required for method approle".to_string())
        }
        Method::Jwt if raw.role.is_none() => Err("role: required for method jwt".to_string()),
        Method::Jwt if raw.jwt.is_none() && raw.jwt_file.is_none() => {
            Err("jwt or jwt_file: required for method jwt".to_string())
        }
        Method::Kubernetes if raw.role.is_none() => {
            Err("role: required for method kubernetes".to_string())
        }
        // `jwt` is for method jwt only (FIELDS says so); without this,
        // kubernetes with a literal `jwt` and no `jwt_file` would end up
        // with both set, once `check_files` fills in the default.
        Method::Kubernetes if raw.jwt.is_some() => Err(
            "jwt: not valid for method kubernetes (jwt is for method jwt; kubernetes uses jwt_file)"
                .to_string(),
        ),
        Method::Token | Method::Approle | Method::Jwt | Method::Kubernetes => Ok(()),
    }
}

/// `jwt_file`'s default and existence check, and the plain existence checks
/// of the three TLS file keys.
fn check_files(method: Method, raw: &Raw) -> Result<Option<String>, String> {
    // The implicit kubernetes default is never checked for existence:
    // off-cluster `doctor` must stay clean, and a service account token
    // that is really missing surfaces at the eager login (#5) instead.
    let jwt_file = match &raw.jwt_file {
        Some(path) => {
            check_file_exists("jwt_file", path)?;
            Some(path.clone())
        }
        None if method == Method::Kubernetes => Some(KUBERNETES_SERVICE_ACCOUNT_TOKEN.to_string()),
        None => None,
    };
    for (key, path) in [
        ("tls_ca", &raw.tls_ca),
        ("tls_cert", &raw.tls_cert),
        ("tls_key", &raw.tls_key),
    ] {
        if let Some(path) = path {
            check_file_exists(key, path)?;
        }
    }
    Ok(jwt_file)
}

/// What `tls_server_name` does to an `address`: the same URL with its host
/// replaced by `name` (so TLS sends and verifies `name`), and the original
/// host and port to connect to instead (see `login::build_client`).
pub(crate) fn sni_override(
    address: &str,
    name: &str,
) -> Result<(reqwest::Url, reqwest::Url), String> {
    let bare = reqwest::Url::parse(&format!("https://{name}"))
        .ok()
        .filter(|u| {
            u.host_str().is_some_and(|h| h.eq_ignore_ascii_case(name))
                && u.port().is_none()
                && u.path() == "/"
                && u.domain().is_some()
        });
    if bare.is_none() {
        return Err("tls_server_name: must be a bare host name".to_string());
    }
    let target = reqwest::Url::parse(address).map_err(|error| format!("address: {error}"))?;
    if target.scheme() != "https" {
        return Err("tls_server_name: needs an https address".to_string());
    }
    let mut named = target.clone();
    named
        .set_host(Some(name))
        .map_err(|error| format!("tls_server_name: {error}"))?;
    Ok((named, target))
}

impl VaultConfig {
    /// The address requests are built on: `address`, its host swapped for
    /// `tls_server_name` when that is set (validated by `parse`).
    pub(crate) fn base_url(&self) -> String {
        self.tls_server_name
            .as_deref()
            .and_then(|name| sni_override(&self.address, name).ok())
            .map_or_else(|| self.address.clone(), |(named, _)| named.to_string())
    }

    /// Shape only, no network and no read beyond `fs::exists` on the file
    /// keys. `value` is the instance's `config` object, as the host sends it
    /// to `bddkit_validate_config` and `bddkit_init_instance`.
    pub fn parse(value: &Value) -> Result<Self, String> {
        let raw = Raw::read(value)?;

        if raw.address.as_deref().is_none_or(str::is_empty) {
            return Err("address: required".to_string());
        }
        if let Some(name) = &raw.tls_server_name {
            sni_override(raw.address.as_deref().unwrap_or_default(), name)?;
        }
        let provider = match &raw.provider {
            None => Provider::Vault,
            Some(s) => Provider::parse(s)?,
        };
        let Some(method) = raw.method.as_deref().map(Method::parse).transpose()? else {
            return Err("method: required (token, approle, jwt or kubernetes)".to_string());
        };

        check_pairs(&raw)?;
        check_method(method, &raw)?;
        let jwt_file = check_files(method, &raw)?;

        let auth_mount = raw
            .auth_mount
            .unwrap_or_else(|| method.as_str().to_string());
        let transit_mount = raw.transit_mount.unwrap_or_else(|| "transit".to_string());
        let address = raw.address.unwrap_or_default();

        Ok(VaultConfig {
            address,
            provider,
            namespace: raw.namespace,
            method,
            auth_mount,
            token: raw.token,
            role_id: raw.role_id,
            secret_id: raw.secret_id,
            role: raw.role,
            jwt: raw.jwt,
            jwt_file,
            tls_ca: raw.tls_ca,
            tls_cert: raw.tls_cert,
            tls_key: raw.tls_key,
            tls_server_name: raw.tls_server_name,
            timeout_secs: raw.timeout_secs,
            transit_mount,
        })
    }
}

/// The secret-bearing keys' values, straight from the JSON the host handed
/// `bddkit_validate_config`, read before — and regardless of — whether
/// `VaultConfig::parse` accepts the rest of it, so a refused instance's
/// `error` is still masked.
pub fn raw_secrets(config: &Value) -> Vec<String> {
    ["token", "role_id", "secret_id", "jwt"]
        .into_iter()
        .filter_map(|key| config.get(key).and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

/// `is_file` rather than `exists`: a directory given where a file is wanted
/// must fail here, not at the login. It still follows symlinks, so the
/// kubernetes service-account mount (itself a symlink) passes.
fn check_file_exists(key: &str, path: &str) -> Result<(), String> {
    if Path::new(path).is_file() {
        Ok(())
    } else {
        Err(format!("{key}: no such file \"{path}\""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn token_config() -> Value {
        json!({
            "address": "http://127.0.0.1:8200",
            "method": "token",
            "token": "dev-only-token",
        })
    }

    #[test]
    fn a_minimal_token_config_parses_with_its_defaults() {
        let config = VaultConfig::parse(&token_config()).expect("valid");
        assert_eq!(config.provider, Provider::Vault);
        assert_eq!(config.auth_mount, "token");
        assert_eq!(config.transit_mount, "transit");
        assert!((config.timeout_secs - 10.0).abs() < f64::EPSILON);
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("bucket".to_string(), json!("x"));
        let error = VaultConfig::parse(&body).unwrap_err();
        assert_eq!(error, "unknown key \"bucket\"");
    }

    #[test]
    fn address_is_required() {
        let mut body = token_config();
        body.as_object_mut().expect("object").remove("address");
        assert_eq!(VaultConfig::parse(&body).unwrap_err(), "address: required");
    }

    #[test]
    fn an_unknown_provider_is_refused() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("provider".to_string(), json!("awsvault"));
        let error = VaultConfig::parse(&body).unwrap_err();
        assert!(error.contains("awsvault"), "{error}");
    }

    #[test]
    fn the_default_provider_is_vault() {
        assert_eq!(
            VaultConfig::parse(&token_config()).unwrap().provider,
            Provider::Vault
        );
    }

    #[test]
    fn openbao_is_selected_by_name() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("provider".to_string(), json!("openbao"));
        assert_eq!(
            VaultConfig::parse(&body).unwrap().provider,
            Provider::OpenBao
        );
    }

    #[test]
    fn method_token_requires_token() {
        let mut body = token_config();
        body.as_object_mut().expect("object").remove("token");
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "token: required for method token"
        );
    }

    #[test]
    fn method_approle_requires_role_id_and_secret_id() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "approle",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "role_id and secret_id: required for method approle"
        );
    }

    #[test]
    fn role_id_without_secret_id_is_refused() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "approle",
            "role_id": "r",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "role_id and secret_id: give both or neither"
        );
    }

    #[test]
    fn method_approle_parses_with_both_role_id_and_secret_id() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "approle",
            "role_id": "r",
            "secret_id": "s",
        });
        VaultConfig::parse(&body).expect("valid");
        assert_eq!(raw_secrets(&body), vec!["r".to_string(), "s".to_string()]);
    }

    #[test]
    fn jwt_together_with_jwt_file_is_refused() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "jwt",
            "role": "r",
            "jwt": "j",
            "jwt_file": "/tmp/does-not-matter",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "jwt and jwt_file: give at most one"
        );
    }

    #[test]
    fn method_jwt_requires_role_and_one_of_jwt_or_jwt_file() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "jwt",
            "role": "r",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "jwt or jwt_file: required for method jwt"
        );
    }

    #[test]
    fn method_jwt_with_a_literal_jwt_parses() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "jwt",
            "role": "r",
            "jwt": "j",
        });
        VaultConfig::parse(&body).expect("valid");
        assert_eq!(raw_secrets(&body), vec!["j".to_string()]);
    }

    #[test]
    fn method_jwt_with_a_missing_jwt_file_is_refused() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "jwt",
            "role": "r",
            "jwt_file": "/this/path/does/not/exist/for/sure",
        });
        let error = VaultConfig::parse(&body).unwrap_err();
        assert!(error.starts_with("jwt_file: no such file"), "{error}");
    }

    #[test]
    fn method_kubernetes_defaults_jwt_file_and_does_not_check_it() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "kubernetes",
            "role": "r",
        });
        let config = VaultConfig::parse(&body).expect("valid, the default path is not checked");
        assert_eq!(
            config.jwt_file.as_deref(),
            Some("/var/run/secrets/kubernetes.io/serviceaccount/token")
        );
    }

    #[test]
    fn method_kubernetes_requires_role() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "kubernetes",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "role: required for method kubernetes"
        );
    }

    #[test]
    fn tls_server_name_needs_an_https_address_and_a_bare_name() {
        let with = |address: &str, name: &str| {
            let mut body = token_config();
            body["address"] = json!(address);
            body["tls_server_name"] = json!(name);
            VaultConfig::parse(&body)
        };
        assert_eq!(
            with("http://127.0.0.1:8200", "vault.example.com").unwrap_err(),
            "tls_server_name: needs an https address"
        );
        for bad in ["vault.example.com:8200", "a/b", "https://x", "10.0.0.9"] {
            assert_eq!(
                with("https://10.0.0.5:8200", bad).unwrap_err(),
                "tls_server_name: must be a bare host name",
                "{bad}"
            );
        }
        let cfg = with("https://10.0.0.5:8200", "vault.example.com").expect("valid");
        assert_eq!(cfg.base_url(), "https://vault.example.com:8200/");
    }

    #[test]
    fn a_missing_tls_ca_file_is_refused() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("tls_ca".to_string(), json!("/no/such/ca.pem"));
        let error = VaultConfig::parse(&body).unwrap_err();
        assert!(error.starts_with("tls_ca: no such file"), "{error}");
    }

    #[test]
    fn an_existing_tls_ca_file_is_accepted() {
        let file = std::env::temp_dir().join(format!(
            "bddkit-vault-ca-{}-{}.pem",
            std::process::id(),
            std::line!()
        ));
        std::fs::write(&file, "ca").expect("write");
        let mut body = token_config();
        body.as_object_mut().expect("object").insert(
            "tls_ca".to_string(),
            json!(file.to_str().expect("utf-8 path")),
        );
        let result = VaultConfig::parse(&body);
        std::fs::remove_file(&file).ok();
        result.expect("valid");
    }

    #[test]
    fn tls_cert_without_tls_key_is_refused() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("tls_cert".to_string(), json!("/no/such/client.pem"));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "tls_cert and tls_key: give both or neither"
        );
    }

    #[test]
    fn timeout_secs_must_be_a_number() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("timeout_secs".to_string(), json!("10"));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "timeout_secs: must be a number"
        );
    }

    #[test]
    fn only_the_login_credentials_reach_secrets() {
        let body = token_config();
        VaultConfig::parse(&body).expect("valid");
        assert_eq!(raw_secrets(&body), vec!["dev-only-token".to_string()]);
    }

    #[test]
    fn address_and_namespace_never_reach_secrets() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("namespace".to_string(), json!("team-a"));
        VaultConfig::parse(&body).expect("valid");
        let secrets = raw_secrets(&body);
        assert!(!secrets.contains(&"team-a".to_string()));
        assert!(!secrets.iter().any(|s| s.contains("127.0.0.1")));
    }

    // --- error texts not yet covered above, each pinned to its exact wording ---

    #[test]
    fn method_is_required() {
        let body = json!({ "address": "http://127.0.0.1:8200" });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "method: required (token, approle, jwt or kubernetes)"
        );
    }

    #[test]
    fn an_unknown_method_is_refused_by_name() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("method".to_string(), json!("basic"));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "method: \"basic\" is none of token, approle, jwt, kubernetes"
        );
    }

    #[test]
    fn a_non_string_value_is_refused_by_key() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("auth_mount".to_string(), json!(7));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "auth_mount: must be a string"
        );
    }

    #[test]
    fn a_non_object_config_is_refused() {
        assert_eq!(
            VaultConfig::parse(&json!("not an object")).unwrap_err(),
            "must be a JSON object"
        );
    }

    #[test]
    fn secret_id_without_role_id_is_refused() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "approle",
            "secret_id": "s",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "role_id and secret_id: give both or neither"
        );
    }

    #[test]
    fn tls_key_without_tls_cert_is_refused() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("tls_key".to_string(), json!("/no/such/client.key"));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "tls_cert and tls_key: give both or neither"
        );
    }

    #[test]
    fn method_jwt_requires_role_before_jwt_or_jwt_file() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "jwt",
            "jwt": "j",
        });
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "role: required for method jwt"
        );
    }

    #[test]
    fn method_kubernetes_refuses_a_literal_jwt() {
        let body = json!({
            "address": "http://127.0.0.1:8200",
            "method": "kubernetes",
            "role": "r",
            "jwt": "j",
        });
        let error = VaultConfig::parse(&body).unwrap_err();
        assert!(
            error.starts_with("jwt: not valid for method kubernetes"),
            "{error}"
        );
    }

    #[test]
    fn timeout_secs_must_be_positive() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("timeout_secs".to_string(), json!(0));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "timeout_secs: must be a positive number"
        );
    }

    #[test]
    fn an_empty_token_is_refused_like_a_missing_one() {
        let mut body = token_config();
        body.as_object_mut()
            .expect("object")
            .insert("token".to_string(), json!(""));
        assert_eq!(
            VaultConfig::parse(&body).unwrap_err(),
            "token: required for method token"
        );
    }

    #[test]
    fn a_directory_is_refused_as_a_tls_ca_file() {
        let dir = std::env::temp_dir().join(format!(
            "bddkit-vault-ca-dir-{}-{}",
            std::process::id(),
            std::line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut body = token_config();
        body.as_object_mut().expect("object").insert(
            "tls_ca".to_string(),
            json!(dir.to_str().expect("utf-8 path")),
        );
        let error = VaultConfig::parse(&body).unwrap_err();
        std::fs::remove_dir(&dir).ok();
        assert!(error.starts_with("tls_ca: no such file"), "{error}");
    }
}
