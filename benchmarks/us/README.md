# U.S. Critical-Sector Post-Quantum TLS Benchmarks

This directory contains curated, non-invasive public target lists for longitudinal measurement of hybrid post-quantum TLS key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) across four U.S. sectors:

| Sector List | Count | Scope |
|---|---|---|
| [`us-states.txt`](us-states.txt) | 50 | Primary web portals of all 50 U.S. states |
| [`us-federal.txt`](us-federal.txt) | 35 | Core U.S. federal executive and agency `.gov` portals |
| [`us-banks.txt`](us-banks.txt) | 35 | Major U.S. banks and federal credit unions |
| [`us-healthcare.txt`](us-healthcare.txt) | 35 | Major U.S. health systems and insurers |

## Standards & Policy Context

NIST IR 8547 identifies TLS as an early post-quantum cryptography migration priority due to "harvest now, decrypt later" exposure, and RFC 10024 defines hybrid ML-KEM key exchange groups for TLS 1.3. These lists measure operational adoption and configuration gaps across U.S. infrastructure; inclusion or exclusion does not imply endorsement by NIST, CISA, or any listed organization.

## Running Locally (Same-Domain Redirects + U.S. Vantage)

Use `-L` (`--follow-redirects`) so apex domains that redirect to `www.` are measured at their visitor-facing TLS host:

```bash
postquantumtestio scan -L -f benchmarks/us/us-states.txt \
  --vantage local-us \
  --json-out out/us-states.json \
  --cbom-out out/us-states.cbom.json \
  --md-out out/us-states.md \
  --html-out out/us-states.html
```

## Comparing Monthly Snapshots

Compare two dated runs and generate a SHA-256-verified remediation bundle:

```bash
postquantumtestio diff prev/us-states.json curr/us-states.json \
  --evidence-dir out/us-states-diff/
```

## Automated U.S. Vantage Runs

The [`.github/workflows/us-benchmark.yml`](../../.github/workflows/us-benchmark.yml) workflow runs on U.S.-hosted `ubuntu-latest` runners on the 1st of each month (and via manual `workflow_dispatch`), uploading signed JSON, CBOM, Markdown, HTML, and `SHA256SUMS.txt` artifacts.

## Published Snapshots

- **[`snapshots/2026-12-10/`](snapshots/2026-12-10/README.md)** — Initial `github-us` baseline across all four U.S. sectors (workflow run `48609028987`, verbatim outputs + `SHA256SUMS.txt`).
