# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/bddkit/bddkit-vault/releases/tag/v0.1.0) - 2026-12-04

### Added

- dev-mode Vault and OpenBao for the integration matrix
- failure classes, structured diagnostics and debug evidence for KV steps
- classify a login/renewal request's failure as transport or not, at birth
- KV steps (write, patch, delete, destroy, read, assertions)
- add bddkit_probe_config for doctor --live
- real HTTP login for all four methods, with lazy renewal and revoke
- validate the instance config and add the provider adapters
- skeleton of the vault plugin under ABI 5

### Fixed

- supply a kubernetes_ca_cert so auth/kubernetes/config succeeds outside a cluster
- report the status code and body of a failing setup.sh call

### Other

- config, steps, logins and examples
- run the examples against a real server (every step, every login method)
- let request_json take an explicit content type
- depend on bddkit-crate-json for contains/equals matching
- add rustls as a direct dependency
- add reqwest and tokio for the real Vault login
- build and publish the plugin for five platforms
- minimal README
- Initial commit
