# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-10

### Security

- Release binaries are now built with the latest supported Go release. v0.1.0 was built with Go 1.25.14, which no longer receives security fixes, and includes four standard-library vulnerabilities reachable from this tool: GO-2026-6809 (`crypto/x509`, compromised intermediates not distrusted), GO-2026-6607 (`crypto/tls`), and GO-2026-6599 / GO-2026-6600 (`html/template`). **Upgrade from v0.1.0.**
- The Markdown report now escapes text that can come from scanned servers or the command line, so certificate names cannot add links, images or HTML to a client report.
- Releases now carry a signed build provenance attestation (`gh attestation verify`).

### Fixed

- Servers that only support legacy cipher suites (RSA key exchange or 3DES, no longer offered by Go's defaults) were reported as `unreachable`. They are now measured and reported as `legacy_tls`.
- The HTML report showed a literal `&middot;` between compliance frameworks.

### Changed

- Minimum Go version for building from source is now 1.26.
- Report output directories are created with `0750` permissions instead of `0755`.

## [0.1.0] - 2026-12-10

### Added

- Initial release: two-handshake PQC cascade (`X25519MLKEM768`, then classical fallback), middlebox intolerance detection, X.509 inspection, and table, JSON, CycloneDX 1.6 CBOM, Markdown and HTML reports.

[Unreleased]: https://github.com/justmaaarco/postquantumtestio/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/justmaaarco/postquantumtestio/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/justmaaarco/postquantumtestio/releases/tag/v0.1.0
