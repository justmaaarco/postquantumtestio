# Security Policy

## Supported Versions

Security fixes are released for the latest version only. Please upgrade before reporting an issue.

| Version | Supported |
| ------- | --------- |
| Latest release | Yes |
| Older releases | No |

Release binaries are built with a currently supported Go release, so they pick up Go's own `crypto/tls` and `crypto/x509` security fixes. If you build from source, use a supported Go version (see [go.dev/doc/devel/release](https://go.dev/doc/devel/release)).

## Reporting a Vulnerability

If you find a security vulnerability in `postquantumtestio` itself (for example, injection into generated client reports, denial of service while parsing certificates, or a wrong security verdict), please do **not** open a public issue.

Report it privately instead:

- **Preferred:** [open a private security advisory](https://github.com/justmaaarco/postquantumtestio/security/advisories/new) on this repository.
- **Email:** hello@postquantumtest.io with "Security" in the subject line.

Please include:

- A clear description of the issue and its impact
- Steps to reproduce (a minimal target configuration or test case helps)
- The version (`postquantumtestio version`) and your OS
- Any suggested remediation

We aim to acknowledge reports within 48 hours and to agree on a disclosure date with you once a fix is ready. We are happy to credit reporters in the advisory.

## Verifying Release Binaries

Each release includes `checksums.txt`. Releases from v0.1.1 onward also carry a signed [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) that proves an archive was built by this repository's release workflow:

```bash
gh attestation verify postquantumtestio_<version>_<os>_<arch>.tar.gz --repo justmaaarco/postquantumtestio
```

## Responsible Scanning

`postquantumtestio` performs standard TLS handshakes against the hosts you specify. **Only scan infrastructure you own or have explicit written authorization to assess.**
