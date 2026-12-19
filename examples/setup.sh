#!/usr/bin/env bash
# Configures a fresh dev-mode Vault or OpenBao (started by docker-compose.yml)
# with every auth method the examples and the integration tests exercise:
# AppRole (a wide role and a narrow `billing` one), JWT (static public key) and Kubernetes (TokenReview against the
# Smocker mock, no real cluster), and with the transit secrets engine. KV v2
# at `secret/` is already there in dev mode, so this script does not touch it.
#
# Idempotent: every call is a PUT/POST that overwrites its own target, so
# running it twice against the same server is harmless.
#
# Usage: examples/setup.sh <vault-addr> [smocker-admin-addr]
# The second argument is only needed once per Smocker instance; omit it to
# skip the Kubernetes mock (already configured by an earlier call).
set -euo pipefail

ADDR="${1:?usage: setup.sh <vault-addr> [smocker-admin-addr]}"
SMOCKER_ADMIN="${2:-}"
ROOT_TOKEN="${BDDKIT_VAULT_ROOT_TOKEN:-dev-only-token}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

api() {
  local method="$1" path="$2" body="${3:-}" response status
  response="$(curl -sS -w '\n%{http_code}' -X "$method" -H "X-Vault-Token: $ROOT_TOKEN" \
    ${body:+-d "$body"} "$ADDR/v1/$path")"
  status="${response##*$'\n'}"
  if [[ "$status" -ge 400 ]]; then
    echo "setup.sh: $method $ADDR/v1/$path -> $status: ${response%$'\n'*}" >&2
    exit 1
  fi
  printf '%s' "${response%$'\n'*}"
}

enable_if_absent() {
  local mount_type="$1" path="$2" mounts
  # Capture first, then test: a pipe into `grep -q` can make `grep` exit
  # (and close its end of the pipe) before `curl` finishes writing, which
  # under `pipefail` fails this whole check rather than just saying "absent".
  mounts="$(curl -fsS -H "X-Vault-Token: $ROOT_TOKEN" "$ADDR/v1/sys/auth")"
  if [[ "$mounts" != *"\"$path/\""* ]]; then
    api POST "sys/auth/$path" "{\"type\":\"$mount_type\"}" >/dev/null
  fi
}

# Same shape as `enable_if_absent`, for a secrets engine: `sys/mounts`, not
# `sys/auth`. Dev mode mounts KV v2 at `secret/` but not transit.
enable_engine_if_absent() {
  local engine_type="$1" path="$2" mounts
  mounts="$(curl -fsS -H "X-Vault-Token: $ROOT_TOKEN" "$ADDR/v1/sys/mounts")"
  if [[ "$mounts" != *"\"$path/\""* ]]; then
    api POST "sys/mounts/$path" "{\"type\":\"$engine_type\"}" >/dev/null
  fi
}

# One policy, shared by every non-root method: read/write the examples'
# secrets and the transit keys (every key operation, encrypt, decrypt, rewrap
# included, lives under `transit/`), and the mount lookup the KV preflight
# needs on every path.
api PUT "sys/policies/acl/examples" '{
  "policy": "path \"secret/*\" { capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }\npath \"transit/*\" { capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }\npath \"sys/internal/ui/mounts/*\" { capabilities = [\"read\"] }"
}' >/dev/null

# --- Transit -----------------------------------------------------------
enable_engine_if_absent transit transit

# --- AppRole -------------------------------------------------------------
# A custom role_id and secret_id, so examples/vault.yaml can hold a literal
# value instead of reading what a random generator just produced.
enable_if_absent approle approle
api POST "auth/approle/role/examples" '{
  "token_policies": "examples",
  "token_ttl": "60s",
  "token_max_ttl": "120s"
}' >/dev/null
api POST "auth/approle/role/examples/role-id" '{
  "role_id": "bddkit-vault-examples-role"
}' >/dev/null
# Unlike role-id, custom-secret-id errors ("SecretID is already
# registered") on a second call with the same value instead of
# overwriting it; destroying it first (itself idempotent: a secret_id
# that was never registered still answers 204) keeps the whole script
# idempotent without tolerating an error by its wording.
api POST "auth/approle/role/examples/secret-id/destroy" '{
  "secret_id": "bddkit-vault-examples-secret"
}' >/dev/null
api POST "auth/approle/role/examples/custom-secret-id" '{
  "secret_id": "bddkit-vault-examples-secret"
}' >/dev/null

# --- A narrow role, for the capability checks ---------------------------
# What a real service holds: its own paths and nothing else, with no mount
# lookup grant. `examples/features/policy.feature` asks what this role may do
# (`vault should allow` / `should deny`). A policy attached to a role is seen
# only by a token issued after it, and the plugin logs in when the run starts (and renews only late in a
# lease), so the policy is made here and not by a scenario.
api PUT "sys/policies/acl/examples-billing" '{
  "policy": "path \"secret/data/billing/*\" { capabilities = [\"read\"] }\npath \"secret/metadata/billing/*\" { capabilities = [\"list\"] }\npath \"transit/encrypt/billing\" { capabilities = [\"update\"] }"
}' >/dev/null
api POST "auth/approle/role/billing" '{
  "token_policies": "examples-billing",
  "token_ttl": "60s",
  "token_max_ttl": "120s"
}' >/dev/null
api POST "auth/approle/role/billing/role-id" '{
  "role_id": "bddkit-vault-billing-role"
}' >/dev/null
api POST "auth/approle/role/billing/secret-id/destroy" '{
  "secret_id": "bddkit-vault-billing-secret"
}' >/dev/null
api POST "auth/approle/role/billing/custom-secret-id" '{
  "secret_id": "bddkit-vault-billing-secret"
}' >/dev/null

# --- JWT (static public key, no external IdP) --------------------------
enable_if_absent jwt jwt
pubkey="$(cat "$SCRIPT_DIR/fixtures/jwt_public.pem")"
pubkey_json="$(printf '%s' "$pubkey" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
api PUT "auth/jwt/config" "{
  \"jwt_validation_pubkeys\": [$pubkey_json],
  \"bound_issuer\": \"bddkit-vault-examples\"
}" >/dev/null
api PUT "auth/jwt/role/examples" '{
  "role_type": "jwt",
  "bound_audiences": ["bddkit-vault-examples"],
  "bound_subject": "bddkit-vault-examples-user",
  "user_claim": "sub",
  "token_policies": "examples",
  "token_ttl": "60s"
}' >/dev/null

# --- Kubernetes (TokenReview against the Smocker mock) -----------------
# kubernetes_ca_cert is a throwaway self-signed cert (examples/fixtures/,
# no matching key committed): without it, the auth plugin falls back to
# reading /var/run/secrets/kubernetes.io/serviceaccount/ca.crt, which does
# not exist in this container, and the config write fails. The TokenReview
# call itself goes to http://smocker:8080, so the cert's content never gets
# validated against anything live.
ca_cert_json="$(printf '%s' "$(cat "$SCRIPT_DIR/fixtures/kubernetes_ca.pem")" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
enable_if_absent kubernetes kubernetes
api PUT "auth/kubernetes/config" "{
  \"kubernetes_host\": \"http://smocker:8080\",
  \"kubernetes_ca_cert\": $ca_cert_json,
  \"token_reviewer_jwt\": \"bddkit-vault-examples-reviewer\",
  \"disable_iss_validation\": true
}" >/dev/null
api PUT "auth/kubernetes/role/examples" '{
  "bound_service_account_names": ["bddkit"],
  "bound_service_account_namespaces": ["default"],
  "token_policies": "examples",
  "token_ttl": "60s"
}' >/dev/null

if [ -n "$SMOCKER_ADMIN" ]; then
  curl -fsS -X POST "$SMOCKER_ADMIN/mocks" -H 'Content-Type: application/x-yaml' --data-binary @- <<'YAML' >/dev/null
- request:
    method: POST
    path: /apis/authentication.k8s.io/v1/tokenreviews
  response:
    status: 201
    headers:
      Content-Type: [application/json]
    body: >
      {"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview",
      "status":{"authenticated":true,
      "audiences":["https://kubernetes.default.svc"],
      "user":{"username":"system:serviceaccount:default:bddkit",
      "uid":"bddkit-vault-examples",
      "groups":["system:serviceaccounts","system:serviceaccounts:default","system:authenticated"]}}}
YAML
fi

echo "setup.sh: $ADDR configured (transit, approle, billing role, jwt, kubernetes)"
