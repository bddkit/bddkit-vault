//! The keys of a `resources.vault.<instance>` body, in one list. The manifest
//! prints it and, from the config task on, the validator derives its known
//! keys from it, so a key cannot be added to one and missed in the other.

use serde_json::{Value, json};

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
        "the name the server certificate is checked against",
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
