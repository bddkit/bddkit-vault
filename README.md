# bddkit-vault

A bddkit plugin for HashiCorp Vault and OpenBao: KV secrets (write, patch, delete, destroy, read and assertions) and transit (encrypt, decrypt, rewrap, the assertions a service's encryption needs and key management), and role-based login (token, AppRole, JWT, Kubernetes).

It speaks the Vault HTTP API, so it works unchanged against OpenBao too: set `provider: openbao`. `provider` selects which server's adapter this plugin uses — today that is the name in `doctor --live`'s detail (`Vault 2.2.2 (unsealed) as …` / `OpenBao 2.7.3 (unsealed) as …`) and the (currently empty, for both) list of steps a future phase's adapter may not support on one server — but it is never detected from the server itself, so set it to match whichever one `address` actually points at.

## Install

```sh
bddkit plugin install bddkit/bddkit-vault
```

Written against plugin ABI 5, so it needs bddkit 0.6.1 or later, the first release that loads that generation (CI's `HOST_TAG` names the exact version tested against).

## Config

```yaml
resources:
  vault:
    main:
      address: http://127.0.0.1:8200
      method: token
      token: ${VAULT_DEV_ROOT_TOKEN}
    ci:
      address: https://vault.internal:8200
      method: jwt
      role: bddkit-acceptance
      jwt_file: ${BDDKIT_ID_TOKEN_FILE}
default_vault: main
```

| Key | Meaning |
|---|---|
| `address` | required; server address, `http://` or `https://` |
| `provider` | `vault` or `openbao`; default `vault` |
| `namespace` | sent as `X-Vault-Namespace` on every authenticated request, the login included; not sent on the unauthenticated `sys/health` probe `doctor --live` makes, which is root-only on a namespaced server |
| `method` | required; `token`, `approle`, `jwt` or `kubernetes` |
| `auth_mount` | where the login method is mounted; default the method's own name |
| `token` | a ready token; for `method: token` |
| `role_id`, `secret_id` | for `method: approle`, together |
| `role` | the role of `method: jwt` or `method: kubernetes` |
| `jwt` | for `method: jwt`: the token itself; exactly one of `jwt` and `jwt_file` |
| `jwt_file` | a file holding the token, read fresh at every login; defaults to the Kubernetes service account token path for `method: kubernetes` |
| `tls_ca`, `tls_cert`, `tls_key` | TLS material; `tls_cert` and `tls_key` go together |
| `tls_server_name` | the host name the server's certificate is verified against and sent as SNI, while `address` stays where the connection goes; needs an `https` address and a bare host name |
| `timeout_secs` | limit on one HTTP request; default 10 |
| `transit_mount` | where transit is mounted; default `transit` |

`tls_server_name` serves a server reachable only by IP, or behind a load balancer whose certificate carries another name: requests are sent to that name (so the `Host` header carries it too) and it is pinned to the addresses `address` resolves to, once, when the instance starts. A proxy in the environment (`HTTPS_PROXY`, `ALL_PROXY`) resolves `tls_server_name` itself, so the pin does not apply, and a `NO_PROXY` entry written for the `address` host no longer matches: list `tls_server_name` there instead.

### `eager_init`: every declared instance logs in at startup

The host initialises every instance a config declares when the run starts, whether or not a scenario ends up using it — that is what lets the login's own failure show up before the first scenario, not buried inside one. `examples/vault.yaml`'s four instances therefore log in on every run: three real logins to keep alive and revoke at the end (`approle`, `jwt`, `kubernetes`), and `main`'s ready `token`, which never logs in or gets revoked at all.

A project that only ever needs one method, but a different address or credential per environment, is better served by one instance and a `.env.<name>` layer (`--env <name>` / `APP_ENV`, see the host's README) than by declaring an instance per environment: the layer swaps `address` and the credential fields under the same instance name, so nothing un-needed logs in.

### Masking by field name, and its consequence

`token`, `role_id`, `secret_id` and `jwt` in the config are always masked: this plugin reports them to the host as its own secrets (the ABI's `secrets` reply), which is exactly what that mechanism is for — `role_id` and `jwt`, for instance, carry no word the host's generic filters would otherwise recognise on their own.

A secret's own *data* goes through the host's two generic, and separate, by-name rules instead — this plugin cannot know which of your fields are sensitive, so it tells the host nothing about them:

- **`privacy.fields`** (default `password`, `secret`, `token`) catches a key in the secret's data by its own name. A field named `api_key` is *not* caught by the default list: `key` (or `api_key`) has to be added to `privacy.fields` first. Once a long-enough value (`privacy.min_length`, default 7 characters — a shorter one is never added) is caught this way, it joins that file's masked set and stays `***` wherever it reappears in that file's output, whatever it is later called: `I write vault secret "<path>" with:` a `password` field, then `I read vault secret "<path>" field "password" into "p"`, and `p` still shows `***` — the *value*, not the name `p`, is what was caught. A short value (`ab12`) is never caught this way at all, and prints as written.
- **`privacy.words`** (default `secret`) catches a *scenario variable's own name*, regardless of where its value came from: `I read vault secret "<path>" field "api_key" into "my_secret"` masks `my_secret`, because `secret` is in the variable's name, even though `api_key` is not a `privacy.fields` word. The same `api_key` read into `k` is masked by neither rule.

The two lists share only the word `secret`; otherwise they do not overlap, and neither one's word masks what only the other list's word would catch: naming a destination variable `db_password` does nothing on its own (`password` is a `privacy.fields` word, not a `privacy.words` one), and reading an uncaught field into a variable with no `privacy.words` word in its name leaves it as plain text. Add the real word to whichever list actually covers your case — `privacy.fields` for the data's own field names, `privacy.words` for how you choose to name scenario variables.

## Steps

`bddkit steps list vault` prints them, in a project whose config loads the plugin. A field/value table's header must read exactly `field`, `value`.

| Step | Effect |
|---|---|
| `I write vault secret "<path>" with:` | replaces the secret's data with a field/value table; sets `vault_secret_version` on a KV v2 mount |
| `I patch vault secret "<path>" with:` | KV v2 merge-patch of a field/value table; fatal `input` on KV v1 |
| `I delete vault secret "<path>"` | KV v1: deletes outright. KV v2: soft-deletes the latest version |
| `I destroy vault secret "<path>"` | KV v2 only: removes the metadata and every version; fatal `input` on KV v1 |
| `I read vault secret "<path>" field "<field>" into "<name>"` | reads one field into a scenario variable |
| `I read vault secret "<path>" into "<name>"` | reads the whole secret, as a JSON object, into a scenario variable |
| `vault secret "<path>" should exist` / `should not exist` | a soft-deleted version counts as absent |
| `vault secret "<path>" field "<field>" should be "<value>"` | reads the secret again on every attempt |
| `vault secret "<path>" should contain:` | the data contains the field/value table (loose match) |
| `vault secret "<path>" should contain JSON:` / `should equal JSON:` | the data contains / equals the JSON of the doc string; matchers such as `@variableType` work |
| `vault secret "<path>" should have version <n>` | KV v2 only; fatal `input` on KV v1 |
| `vault secret "<path>" version <n> should contain:` | KV v2 only, this version's data (loose match); fatal `input` on KV v1 |

Every assertion reads the server again on each attempt, so `I expect the next assertion to pass within 5 seconds` waits for a value someone else writes.

### Transit

The key must exist: no step creates one implicitly, only `I create` / `I ensure` below do, and `I encrypt` on a missing key is fatal `input`. A derived key takes the `with context "<context>"` form of every step here; without a context a derived key's decrypt is fatal `input` rather than a refusal. A context given to a key that is not derived is ignored by the server: the step passes, with no failure class. The plaintext is text (UTF-8); the plugin sends it base64-encoded and decodes the answer, so a variable always holds the text. A ciphertext is the server's `vault:v<N>:…` string; only the provider adapter parses it.

| Step | Effect |
|---|---|
| `I encrypt "<text>" with vault transit key "<key>" into "<name>"` | stores the ciphertext in a scenario variable; the key is read first |
| `I decrypt "<ciphertext>" with vault transit key "<key>" into "<name>"` | stores the plaintext in a scenario variable |
| `I rewrap "<ciphertext>" with vault transit key "<key>" into "<name>"` | re-encrypts under the key's latest version without exposing the plaintext |
| `vault transit key "<key>" should decrypt "<ciphertext>" to "<text>"` | reads again on every attempt; a mismatch shows the expected and the actual text |
| `vault transit key "<key>" should not decrypt "<ciphertext>"` | the server refuses the ciphertext (a version below the key's minimum, another key, a wrong context); a key that does not exist, or a derived key asked without a context, is fatal `input` instead |
| `vault transit ciphertext "<ciphertext>" should use key version <n>` | reads the version off the ciphertext, no request |
| `vault transit key "<key>" should have latest version <n>` / `should have min decryption version <n>` | reads the key on every attempt |

Each of the encrypt, decrypt, rewrap and `should (not) decrypt` steps also exists with `with context "<context>"` at the end.

### Transit keys

| Step | Effect |
|---|---|
| `I create vault transit key "<key>"` / `… with:` | creates the key; fatal `input` when it already exists. The table's `field`, `value` rows may name `type` (as the server spells it; its default is `aes256-gcm96`), `derived` and `exportable` (`true` or `false`) |
| `I ensure vault transit key "<key>"` / `… with:` | creates the key when absent; an existing key passes when the table's parameters equal its own (without a table any existing key passes), otherwise fatal `input` naming each differing parameter with both values |
| `I rotate vault transit key "<key>"` | adds a key version, then sets `vault_transit_key_version` to the key's latest version |
| `I set vault transit key "<key>" min decryption version to <n>` | ciphertexts of versions below `n` stop decrypting |
| `I destroy vault transit key "<key>"` | allows deletion, then deletes the key; **everything encrypted under it becomes unreadable for good** |

A key or secret path with a `.` or `..` segment (also as `%2e`), a `\`, `?`, `#` or `%`, a control character, or a trailing space is fatal `input` before any request: the URL would reach another key than the one written.

An unknown field, a repeated field or a value that is not `true` or `false` is fatal `input` before any request. `create` reads the key first and is not race-free across parallel files: two files that create the same key can both see it absent. Rotation and `min decryption version` change the key for every file that uses it, so files of one run that share a key belong in a `@serial` chain; a key per run (`I create vault transit key "orders-<<run_id>>"`) only keeps separate runs that share one Vault apart. `create` and `ensure` need read permission on `transit/keys/<key>`: a forbidden read stops them with class `input` rather than guessing whether the key exists.

### Policies

| Step | Effect |
|---|---|
| `I create vault policy "<name>":` + doc string | creates the ACL policy from the HCL in the doc string; fatal `input` when it already exists |
| `I ensure vault policy "<name>":` + doc string | creates the policy when absent; the same text passes (every run of whitespace counts as one space, HCL is not parsed), a different text is fatal `input` naming both |
| `I delete vault policy "<name>"` | reads the policy first, then deletes it; fatal `input` when it does not exist (the server itself answers 204 to deleting a missing one) |
| `I ensure vault policy "<name>" is absent` | deletes the policy; one that is not there passes |

The server refuses to delete `root` and `default`: that is fatal `input` too. Policies are global to the server, and `create` and `ensure` read first, so they are not race-free across parallel files: two that both see the policy absent both write it, and the last text wins. Name a policy with `<<run_id>>` or put the files in one `@serial` chain.

### Capability checks

| Step | Effect |
|---|---|
| `vault should allow (all of )"<capabilities>" on "<path>"` | the selected instance's token may do every listed capability on the path |
| `vault should deny (all of )"<capabilities>" on "<path>"` | the token may do none of them; marked negative |

`<capabilities>` is a comma-separated list (`"read, list"`); `all of ` is optional and changes nothing. The names are `create`, `read`, `update`, `patch`, `delete`, `list`, `sudo`, `subscribe`, `recover` and `scan`, the union of what Vault and OpenBao accept (`subscribe` and `recover` are Vault's, `scan` is OpenBao's; a server that does not know one never returns it, so a `deny` on it passes). A name nobody has, or `deny` or `root`, which are replies of the server and not capabilities, stops the run before the first request (exit 2) and lists the known names; a name that comes from a `<<variable>>` is checked when the step runs, as fatal `input`.

The check is of the token of the instance the scenario selected, so to check what a service's role may do, declare an instance that logs in as that role and select it with `I use "<name>" vault`. One request to `sys/capabilities-self` answers every capability, and it asks the server again on every attempt, so a mismatch waits under polling like the other assertions. A failure names the API path Vault checked and what it allows (`deny "read, update" on "secret/shop/db" (API path "secret/data/shop/db"): Vault allows [read]`).

Write the path as in `vault kv` (`secret/billing/stripe`), not `secret/data/billing/stripe`. On a KV v2 mount the plugin checks the API path a policy matches: `list` and `scan` on `<mount>/metadata/<path>`, every other capability on `<mount>/data/<path>`. A KV v2 path that already starts with `data/` or `metadata/` after the mount is refused as fatal `input`, since it would be checked as `secret/data/data/…` and a `deny` would pass for the wrong reason. Any other path is checked as written. So is a path whose mount the token cannot look up: the server answers 403 to that lookup both for a token with nothing under a KV mount, where every API path is denied anyway, and for most paths outside KV. The one gap is a policy that reaches a KV v2 mount only through a `+` or glob mount segment, which a `deny` could then pass wrongly. A path under no mount at all is checked as written too, so a `deny` on it passes.

The server answers `root` for a root token and `deny` for a token with nothing on the path. The plugin reads `root` as every capability, so every `allow` passes and every `deny` fails for it, and `deny` as none. A policy attached to a role is seen only by a token issued after the attachment, and the plugin logs in when the run starts and again only when the lease is two thirds gone (see Logins), so a scenario cannot make a policy and then check what a role gets from it: the policy and the role belong in the stand's setup (`examples/setup.sh`), the scenario checks them.

### Transit and masking

The host masks by value, and only values it already knows are sensitive (see the previous section). The plugin never quotes a plaintext, a context or a ciphertext in an error, and its evidence shows a decrypted value as text, never as base64, so the host's masking applies to it. The consequences for what a scenario writes:

- A plaintext written in a step (`I encrypt "ada@example.com" …`) is step text, printed as written. Take it from a variable instead when it is sensitive.
- A decrypted plaintext lands in the variable you name. It is masked when that name carries a `privacy.words` word (`I decrypt "<<stored>>" with vault transit key "app-pii" into "customer_secret"`), and from then on, as a value, wherever it reappears in that file's output; otherwise it prints as written.
- The one place the plugin shows plaintext on purpose is the mismatch of `should decrypt`: the expected and the actual text, so a failure is readable. A scenario that must not print them does not use that step on real personal data.

### Parallel files and cleanup

- **Names.** A key name with `<<run_id>>` (`app-pii-<<run_id>>`) keeps separate runs that share one server apart. It does not separate the files of one run: they all see the same run id.
- **Shared keys.** Rotation and `min decryption version` change a key for every file that uses it. Files of one run that share a key take one tag, `@serial(pii)`, and run one after another; a key a single file owns needs nothing.
- **Cleanup.** Keys, like KV secrets, stay on the server until a step removes them: end a scenario with `I destroy vault transit key "<key>"` (and `I destroy vault secret …`). A failed scenario stops before its cleanup, so name everything with `<<run_id>>`: what a failed run left behind is recognisable by its old run id.
- **Dev servers.** `examples/setup.sh` is where a stand enables `transit/` and gives the roles a policy for it; a scenario can rely on neither being absent.

### Logins

The login itself has no step: it happens when the host initialises the instance (`eager_init`) and again, lazily, before a request once the lease is two thirds elapsed. `I use "<name>" vault` switches which already-live instance the next steps use; the KV steps above are what actually exercise whichever method that instance is configured with.

- **`token`**: a ready token, never obtained by a login, so never revoked. Simplest for a server you fully control, but the token itself is a long-lived secret that has to be minted, stored and rotated by hand.
- **`approle`**: `role_id` and `secret_id`. `secret_id` is also a stored secret, though a narrower-lived one than a raw token.
- **`jwt`**: a JWT, validated against a static public key or an external issuer the method's role is configured for. **Use this one for CI**: `jwt_file` is read fresh on every login, so a CI provider's own workload-identity/OIDC token (fetched into a file, for example GitHub Actions' `ACTIONS_ID_TOKEN_REQUEST_URL` call, or GitLab's `id_tokens`, which arrives as an environment variable and fits `jwt: ${...}` just as well) needs no long-lived secret stored anywhere, and a token that rotates keeps working without a restart.
- **`kubernetes`**: a service account token (`jwt_file`, defaulting to the in-cluster path), validated by the server's own call to the Kubernetes API (`TokenReview`) against `bound_service_account_names` / `_namespaces` of the role. This plugin never talks to Kubernetes itself.

On a 403 from a KV request, past an already-successful login, the session confirms with `lookup-self` (which treats either a 401 or a 403 there as "dead") whether the token itself died or the request was simply refused; a dead token under `approle`, `jwt` or `kubernetes` gets exactly one fresh login and the request is retried once. `method: token` has nothing to re-obtain: the same check still runs, but it fails the request outright instead of retrying, naming a role-based method as the way out. That failure is class `plugin`, since the reply names none. When the token is alive, the 403 is a real refusal (a policy gap) and is class `input`, under every method.

## Examples

`examples/vault.yaml` declares one instance per login method, and a narrow `billing` role, against the same server — `docker-compose.yml` starts Vault and OpenBao in dev mode plus a Smocker mock for the Kubernetes `TokenReview` call, and `examples/setup.sh` enables the transit engine, makes the `billing` role and its policy, and configures AppRole, JWT and Kubernetes on a freshly started server. Run every command below from the repository root: `jwt_file` in `examples/vault.yaml` is a path relative to the working directory, not to the config file.

```sh
docker compose up --wait vault smocker
./examples/setup.sh http://127.0.0.1:8200 http://127.0.0.1:8082
bddkit run --config examples/vault.yaml
```

Against OpenBao instead (same examples, same `bddkit run` invocation, a different address):

```sh
docker compose up --wait openbao smocker
./examples/setup.sh http://127.0.0.1:8300 http://127.0.0.1:8082
BDDKIT_VAULT_ADDR=http://127.0.0.1:8300 BDDKIT_VAULT_PROVIDER=openbao \
  bddkit run --config examples/vault.yaml
```

`examples/features/kv.feature` runs every KV step and assertion; `examples/features/login.feature` runs one write and one read under each of `approle`, `jwt` and `kubernetes`, proving the login itself produced a token the server accepted; `examples/features/policy.feature` creates, ensures, deletes and ensures the absence of ACL policies on the root-token instance, and checks with `allow` and `deny` what the narrow `billing` role (read under `secret/billing`, encrypt with one transit key) may and may not do; `examples/features/transit.feature` is the personal-data case end to end (create a key, encrypt, store the ciphertext in KV, read it back and decrypt it, rotate, see the new version prefix and the old ciphertext still decrypt, rewrap, raise the minimum version) as the `approle` instance, then a derived key and its context, and the key-management steps. CI runs every file against the latest and the previous minor of each server.
