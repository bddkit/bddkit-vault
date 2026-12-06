# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/bddkit/bddkit-vault/compare/v0.1.1...v0.2.0) - 2026-12-06

### Added

- *(transit)* key management steps ([#25](https://github.com/bddkit/bddkit-vault/pull/25))
- *(transit)* decrypt, key version and rotation assertions ([#24](https://github.com/bddkit/bddkit-vault/pull/24))
- *(transit)* encrypt, decrypt and rewrap steps ([#23](https://github.com/bddkit/bddkit-vault/pull/23))

### Fixed

- *(call)* [**breaking**] reject path-changing characters in names before any request
- *(transit)* a derived key asked without a context fails input in the decrypt assertions ([#31](https://github.com/bddkit/bddkit-vault/pull/31))

### Other

- transit steps, masking, @serial and cleanup recipes in the README ([#26](https://github.com/bddkit/bddkit-vault/pull/26))
- *(examples)* transit scenarios on every server, transit mount and policy in setup.sh ([#26](https://github.com/bddkit/bddkit-vault/pull/26))
- route steps by family, share one call layer ([#22](https://github.com/bddkit/bddkit-vault/pull/22))

## [0.1.1](https://github.com/bddkit/bddkit-vault/compare/v0.1.0...v0.1.1) - 2026-12-05

### Added

- *(config)* wire tls_server_name as a real SNI and certificate-name override
