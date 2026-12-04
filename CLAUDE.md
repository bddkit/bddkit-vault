# CLAUDE.md — bddkit-vault

Agent orientation for this plugin repository.

`bddkit-vault` is a plugin for `bddkit`, a Gherkin-based acceptance-testing tool in Rust: it gives scenarios steps against HashiCorp Vault and OpenBao. It is a `cdylib` loaded by the host at run time; resource group: `vault`; plugin ABI 5 (`bddkit-plugin.json`). `README.md` is the tester-facing description.

## Where the contract lives

The authoring contract is `docs/plugin-authoring.md` in the `bddkit/bddkit` repository (https://github.com/bddkit/bddkit/blob/main/docs/plugin-authoring.md). If your memory has no entry saying where a local checkout of the host is, do not guess a path: ask the operator for a folder or a URL and save the answer as a `reference` memory. A change to the ABI is made in the host first and then followed here.

## Rules only the plugin can keep (host cannot check them)

- **Every `extern "C"` export runs inside `catch_unwind`, argument decoding included** (`guard` in `lib.rs`). Unwinding across the FFI boundary is undefined behaviour. A panic becomes `{"status":"fatal","error":"the plugin panicked"}` for dispatch and `{"ok":false,"error":"…"}` for the rest.
- **Only JSON strings cross the boundary** — never a Rust type, never a borrowed slice.
- **Never print to stdout.** The host composes a file's output atomically; evidence goes back as `diagnostics` in the reply.
- **The plugin is `shared` and keeps no scenario state, so it never exports `bddkit_reset_scenario`, `bddkit_select_instance` or `bddkit_failure_context`**: the host refuses a `shared` plugin that does when a run has more than one worker (`tests/host.rs` runs with `--concurrency 2` for this).
- **`bddkit_free_string` is the plugin's own**: every returned string comes from `CString::into_raw` here and goes back here.
- **The list of config keys is `config.rs` `FIELDS`, in one place**: the manifest prints it, and the validator must derive its known keys from it. A manifest `example` is always a string, and a `type` is one of `string`, `boolean`, `number`, `nonscalar`, or the host refuses the whole manifest.
- **The plugin is written against `docs/plugin-authoring.md` and must never need the host's source.**

## Layout

`src/lib.rs` exports, manifest, guard, handle table · `src/config.rs` the instance config's keys and shape validation · `src/provider.rs` the `vault`/`openbao` adapter trait and the two-layer unsupported-step check · `src/login.rs` (tests in `src/login_tests.rs`) the token's life for one run: login, lazy renewal, 403 handling, revoke, all single-flight under one mutex, every failure classed `transport` or not at birth (`RequestError`, `SessionError`) · `src/kv.rs` the KV preflight (mount + version, cached per mount), the raw KV requests, and `KvError`'s classes (`input`, `transport`, or the plugin default) — `kv::request` threads `Ctx.recorded` straight into `login::request_json` (its `Record<'_>` parameter), which is what actually appends the real `Exchange` of every attempt, success or failure, retry included; `kv.rs` itself keeps no copy · `src/login.rs` (tests in `src/login_tests.rs`) the token's life for one run: login, lazy renewal, 403 handling, revoke, all single-flight under one mutex, every failure classed `transport` or not at birth (`RequestError`, `SessionError`); `request_json`'s `Call`/`Record` parameters are the one place every HTTP attempt this plugin makes is appended to a dispatch's `Ctx.recorded` — except `lookup_self` and `renew_self`, deliberately never recorded, since their own replies could carry the token under a field name (`data.id`) the host's by-name JSON masking does not recognise · `src/steps.rs` (tests in `src/steps_tests.rs`) the KV step list, one function per step dispatched by index, `classify` — the one function turning a `KvError` and a step's kind into a reply, so `input`/`transport`/the default cannot drift between an action and an assertion — and `route`'s own `with_recorded_evidence`, the single point, on every status, that replaces a reply's `diagnostics` with every exchange `Ctx.recorded` holds (`in_dump: false` except the last) and, in debug mode, adds the same exchanges as `output` · `src/reply.rs` every dispatch reply (`passed`/`not_yet`/`fatal`, `class`, `scan`, the structured `http` diagnostic with `sensitive_headers`, the same exchange again as debug-mode `output`) · `src/clock.rs` the injectable clock `login.rs` reads · `src/runtime.rs` the one tokio runtime a synchronous FFI export drives · `src/test_stub.rs` (test-only) the in-memory Vault stub and `Harness` both `steps_tests.rs` and the doc comments above build on · `tests/exports.rs` the exports in-process · `tests/host.rs` the real `bddkit` binary and this crate's `cdylib` · `tests/common/` what they share, including the in-process Vault stub (`kv_stub` inside it for the KV v2 mount).

## Dev workflow

- Edition 2024, `rust-version` 1.97 (CI pins the toolchain). Dependency versions are not bumped without being asked.
- `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` must be clean.
- Code health limits, enforced in CI: a function has at most 100 lines as Clippy counts them, blocks nest at most 5 levels, and a Rust, `.feature` or YAML file (workflows aside) has at most 1,000 lines. The policy is `[lints.clippy]` in `Cargo.toml` and `clippy.toml`; the reasoning is bddkit/bddkit#200. An exception is `#[expect(..., reason = "...")]`, with a link to a tracking issue when it is a function over the limit.
- `cargo test --locked` runs everything. `tests/host.rs` needs `BDDKIT_BIN`, a `bddkit` binary of a release that speaks ABI 5 (CI installs `HOST_TAG`); without one the tests skip, except under `CI`.
- Everything in the repository is English: code, comments, error messages, documentation. Conversational replies follow the operator's language.
- Markdown: never soft-wrap prose; one paragraph or list item is one physical line.
- `CHANGELOG.md` (where present) is generated by release-plz from commit messages — never hand-edit it. Use Conventional Commits.
