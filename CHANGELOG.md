# Changelog

All notable changes to this project are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Removed

- `docs/prior-art.md`. The comparison with other tools is in `README.md`.
- References to an internal build spec, in `docs/spec-mapping.md`, the test catalogue and code
  comments. In the catalogue and in results, ADV-06 and ADV-10 drop those `refs`, ADV-14 now cites
  RFC 9110, and AUD-03 cites RFC 8693 and RFC 9068.

## [0.1.0]

The first version.

### Added

- The `adc` command line: usage text, the `run`, `matrix` and `catalog` command names and the
  documented exit codes.
- Licence, README, contributing guide, security policy, lint configuration and the pull-request
  workflow.
- The `core`, `delegation`, `adversarial` and `audit` profiles (30 tests), the `adc-fixture`
  reference servers and their broken variants, and the Keycloak target example.
- Code of conduct, AI policy, issue and pull request templates, Security Insights file and
  `CITATION.cff`.
