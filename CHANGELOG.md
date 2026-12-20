# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2](https://github.com/bddkit/bddkit-vault/compare/v0.2.1...v0.2.2) - 2026-12-20

### Fixed

- *(deps)* update crates with RustSec advisories or yanked versions

### Other

- *(deps)* bump bddkit-crate-json to 0.2
- state the minimum bddkit, one login story, failure classes of a 403 and a stray context ([#44](https://github.com/bddkit/bddkit-vault/pull/44))
- check dependencies with cargo deny

## [0.2.1](https://github.com/bddkit/bddkit-vault/compare/v0.2.0...v0.2.1) - 2026-12-06

### Added

- *(capability)* vault should allow and should deny check a token's capabilities on a path ([#38](https://github.com/bddkit/bddkit-vault/pull/38))
- *(policy)* create, ensure, delete and ensure-absent ACL policy steps ([#37](https://github.com/bddkit/bddkit-vault/pull/37))

### Other

- root and deny replies, role policy needs a new login, examples ([#39](https://github.com/bddkit/bddkit-vault/pull/39))
- *(examples)* a narrow role and capability checks on both servers ([#39](https://github.com/bddkit/bddkit-vault/pull/39))
- capability checks in the README and the layout ([#38](https://github.com/bddkit/bddkit-vault/pull/38))
- policy steps in the README and the module layout ([#37](https://github.com/bddkit/bddkit-vault/pull/37))
- *(examples)* policy scenarios, run on every server ([#37](https://github.com/bddkit/bddkit-vault/pull/37))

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
