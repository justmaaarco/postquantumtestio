# postquantumtestio

**Fast, zero-dependency Post-Quantum Cryptography (PQC) & TLS readiness CLI with CycloneDX 1.6 CBOM and white-label executive reporting.**

Official open-source CLI from **[postquantumtest.io](https://postquantumtest.io)** — built in pure Go (`crypto/tls`, Go 1.26+) for **vCISOs, security consultancies, and infrastructure teams** preparing for **NIST IR 8547, CNSA 2.0, EU DORA, and NIS2**.

<p align="left">
  <a href="https://postquantumtest.io"><strong>🌐 Run an instant check online at postquantumtest.io</strong></a>
</p>

<p align="left">
  <a href="https://buymeacoffee.com/postquantumtest" target="_blank" rel="noopener noreferrer">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="45">
  </a>
</p>

---

## Why postquantumtestio?

Most TLS scanners only tell you whether a server speaks TLS 1.3. Turning on Post-Quantum hybrid key exchange (`X25519MLKEM768`) in production exposes two real-world blind spots:

1. **Expired/invalid certs hide cryptographic telemetry** — Standard TLS clients abort before you can inspect the negotiated key exchange. `postquantumtestio` runs `InsecureSkipVerify` during the probe and performs **manual `x509` chain verification afterwards**, so you always capture `ConnectionState().CurveID` *and* still catch expired/broken chains.
2. **~1.2 KB hybrid `ClientHello` middlebox intolerance** — Legacy firewalls, WAFs, and DPI load balancers frequently blackhole (timeout) or TCP-reset larger ML-KEM `ClientHello` packets while accepting classical TLS. `postquantumtestio` separates **TCP connect** from **TLS handshake** in a two-handshake cascade to distinguish:
   - `clean_tls_alert` (server cleanly rejected `X25519MLKEM768`, no middlebox breakage)
   - `middlebox_timeout` (TCP succeeded, hybrid `ClientHello` silently dropped / blackholed)
   - `middlebox_reset` (TCP `RST` or abrupt `EOF` right after sending hybrid `ClientHello`)
   - `tcp_unreachable` (host/port unreachable)

Prefer a hosted web scan with subdomain discovery, STARTTLS mail checks, and monthly grade-change monitoring? Try **[postquantumtest.io](https://postquantumtest.io)**.

---

## Features

- **Three-step preference-aware PQC cascade**:
  1. **Probe 1 (Browser-like)**: Offers standardized hybrid ML-KEM curves (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) ahead of classical curves (`X25519`, `P-256`, `P-384`, `P-521`) to test what modern browsers negotiate by default (`pqc_ready`)
  2. **Probe 2 (Strict PQC-only)**: If Probe 1 negotiates TLS 1.3 with a classical group, tests strictly ML-KEM curves to distinguish `pqc_forced` ("supported but not preferred") from `classical_only`
  3. **Probe 3 (Small classical fallback)**: If Probe 1 fails after TCP succeeded, falls back to a compact classical ClientHello (TLS 1.0–1.3) to classify ~1.2 KB hybrid `ClientHello` middlebox intolerance (`intolerant`) and measure legacy TLS servers
- **Before/after remediation diff & SHA-256 evidence bundles (`postquantumtestio diff`)**: Compare baseline and verification JSON snapshots across endpoints, track PQC upgrades and resolved middlebox intolerance, and export tamper-evident bundles (`SHA256SUMS.txt` + HTML/Markdown/JSON).
- **Confirmed middlebox intolerance detection**: Flags endpoints where the ~1.2 KB hybrid `ClientHello` timed out or reset, while a smaller classical handshake succeeded.
- **Manual X.509 certificate inspection**: Public key algorithm/bits, expiry countdown, chain validity, SANs, and SHA-256 fingerprint—even on expired certificates.
- **CycloneDX 1.6 CBOM export (`--format cbom` / `--cbom-out`)**: Machine-readable Cryptographic Bill of Materials with `nistQuantumSecurityLevel` mapped for auditors and GRC platforms.
- **White-label executive reports (`--html-out` / `--md-out`)**: Self-contained, print-to-PDF HTML and Markdown reports with `--client` and `--author` branding and a 30/60/90-day remediation roadmap.
- **Cross-platform, zero external dependencies**: Pure Go standard library, single static binary for **macOS, Linux, and Windows**.

See [METHODOLOGY.md](METHODOLOGY.md) for the full probe specification and [verification/](verification/README.md) to independently replicate results against OpenSSL 3.5+.

---

## Installation

### Prebuilt Binaries (macOS, Linux, Windows)

Download the archive for your OS and architecture from **[GitHub Releases](https://github.com/justmaaarco/postquantumtestio/releases/latest)** (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`, `windows_arm64`) and check it against `checksums.txt` before running it.

**macOS (Apple Silicon / Intel) & Linux:**

```bash
VERSION=0.1.1          # the latest version on the Releases page
OS=darwin ARCH=arm64   # OS: darwin or linux; ARCH: arm64 or amd64
FILE="postquantumtestio_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/justmaaarco/postquantumtestio/releases/download/v${VERSION}"

curl -sSfLO "$BASE/$FILE"
curl -sSfLO "$BASE/checksums.txt"
grep " $FILE\$" checksums.txt | shasum -a 256 -c -   # must print "OK"

tar -xzf "$FILE" postquantumtestio
sudo mv postquantumtestio /usr/local/bin/postquantumtestio
postquantumtestio version
```

**Windows (PowerShell):** download the `.zip` and `checksums.txt`, then compare the output of `(Get-FileHash .\postquantumtestio_<version>_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()` with the matching line in `checksums.txt`.

**Verify the build origin (optional, v0.1.1 and later):** every release archive carries a signed build provenance attestation. With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify "$FILE" --repo justmaaarco/postquantumtestio
```

> **macOS note:** If Gatekeeper warns on an unsigned binary downloaded via browser, run `xattr -d com.apple.quarantine /usr/local/bin/postquantumtestio`.

### Install via Go (macOS, Linux, Windows)

Requires **Go 1.26+**.

```bash
go install github.com/justmaaarco/postquantumtestio/cmd/postquantumtestio@latest
```

### Build from Source / Cross-Compile All Platforms

```bash
git clone https://github.com/justmaaarco/postquantumtestio.git
cd postquantumtestio
go build -o postquantumtestio ./cmd/postquantumtestio

# Cross-compile macOS, Linux, and Windows release archives into dist/
make build-all                         # macOS / Linux
.\scripts\build-all.ps1 -Version 0.1.1 # Windows PowerShell
```

---

## Quick Start

### Scan one or more domains

```bash
postquantumtestio scan cloudflare.com google.com github.com
```

### Generate a full vCISO / consultancy client deliverable in one pass

```bash
postquantumtestio scan -f client-domains.txt \
  --client "Acme Bank" \
  --author "Northstar Security Advisory" \
  --cbom-out reports/acme.cbom.json \
  --html-out reports/acme-pqc-report.html \
  --md-out reports/acme-pqc-report.md \
  --json-out reports/acme-raw.json
```

Open `reports/acme-pqc-report.html` in any browser and press **Ctrl/Cmd+P -> Save as PDF** for a clean, offline-safe client deliverable.

### Export CycloneDX 1.6 CBOM from stdin

```bash
cat domains.txt | postquantumtestio scan -f - --format cbom --quiet > inventory.cbom.json
```

### Verify remediation before & after with an evidence bundle

```bash
postquantumtestio scan -f targets.txt --vantage us-east --json-out baseline.json
# ... after enabling X25519MLKEM768 or fixing middlebox intolerance ...
postquantumtestio scan -f targets.txt --vantage us-east --json-out current.json
postquantumtestio diff baseline.json current.json --evidence-dir evidence-bundle/
```

---

## CLI Reference

```text
postquantumtestio scan [flags] [target ...]

Flags:
  -f, --file <path>         Read targets from file (one per line; "-" for stdin)
  -c, --concurrency <n>     Concurrent workers (default 20)
  -t, --timeout <duration>  Per-probe TCP/TLS timeout (default 8s)
  -p, --port <port>         Default port when omitted (default 443)
  -L, --follow-redirects    Follow same-domain HTTPS redirects (e.g. apex -> www) before probing
  --format <fmt>            Primary output: table, json, cbom, markdown, html (default table)
  -o, --output <path>       Write primary output to file instead of stdout
  --json-out <path>         Also write full JSON report to path
  --cbom-out <path>         Also write CycloneDX 1.6 CBOM JSON to path
  --md-out <path>           Also write executive Markdown report to path
  --html-out <path>         Also write white-label print-to-PDF HTML report to path
  --client <name>           Client organization name for executive/CBOM reports
  --author <name>           Consultancy or vCISO name for white-label reports
  --title <text>            Custom report title
  --vantage <label>         Measurement vantage label (e.g. "us-east", "uk-lon")
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs

postquantumtestio diff [flags] <baseline.json> <current.json>

Flags:
  --format <fmt>            Primary output: table, json, markdown, html (default table)
  -o, --output <path>       Write primary output to file instead of stdout
  --json-out <path>         Also write diff JSON to path
  --md-out <path>           Also write Markdown remediation report to path
  --html-out <path>         Also write print-to-PDF HTML remediation report to path
  --evidence-dir <dir>      Write full tamper-evident bundle + SHA256SUMS.txt
  --client <name>           Override client organization name
  --author <name>           Override consultancy or author name
  --title <text>            Custom diff report title
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs
```

---

## Support the Project

If `postquantumtestio` saved you time on an audit or migration, you can support ongoing development:

<a href="https://buymeacoffee.com/postquantumtest" target="_blank" rel="noopener noreferrer">
  <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="45">
</a>

Or run full hosted reports & monthly monitoring at **[postquantumtest.io](https://postquantumtest.io)**.

---

## Roadmap

- [x] Two-handshake `X25519MLKEM768` cascade + classical fallback
- [x] Hybrid `ClientHello` middlebox timeout/reset vs. clean TLS alert classification
- [x] Manual `x509` chain verification & certificate hygiene findings
- [x] CycloneDX 1.6 CBOM JSON export
- [x] White-label executive HTML (print-to-PDF) & Markdown reports
- [x] Prebuilt macOS, Linux, and Windows release binaries
- [ ] STARTTLS support (`SMTP`, `IMAP`, `PostgreSQL`) & non-HTTPS TLS services
- [ ] Certificate Transparency (CT) subdomain discovery helper
- [x] Diff mode (`postquantumtestio diff prev.json curr.json`) to track PQC migration progress over time
- [x] Additional PQC curves as standardized (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)

---

## U.S. Critical-Sector Benchmarks & Operator Pilot

- **U.S. Critical-Sector Benchmarks ([`benchmarks/us/`](benchmarks/us/README.md)):** Curated non-invasive public target lists across all 50 U.S. state portals, 35 federal executive portals, 35 U.S. banks/credit unions, and 35 U.S. health systems/insurers, paired with a monthly U.S.-vantage GitHub Actions workflow.
- **U.S. Operator Pilot Program ([`pilot/`](pilot/README.md)):** Permission-first, zero-cost readiness baselines, CycloneDX 1.6 CBOMs, and SHA-256-verified before/after remediation bundles for U.S. public-sector, banking, healthcare, university, and vCISO teams.
- **Citation:** See [`CITATION.cff`](CITATION.cff) for software and dataset citation metadata.

---

## Responsible Use

Only scan endpoints you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and the [changelog](CHANGELOG.md). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
