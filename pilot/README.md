# U.S. Operator Post-Quantum TLS Pilot Program

`postquantumtestio` offers a free, permission-first, non-invasive TLS readiness and remediation verification pilot for U.S. organizations preparing for **NIST IR 8547**, **CNSA 2.0**, and browser hybrid ML-KEM adoption (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).

Eligible participants include U.S. state and local agencies, regional banks and credit unions, healthcare systems, universities, critical-infrastructure operators, and vCISO/MSP teams.

---

## What the Pilot Delivers

1. **Written Non-Invasive Scope Agreement ([`SCOPE-TEMPLATE.md`](SCOPE-TEMPLATE.md)):**
   - Only explicitly authorized public TLS hostnames and ports are tested.
   - Standard TLS handshakes and X.509 certificate chain reads only — **no credentials, no HTTP application requests, no fuzzing, and no exploit traffic**.
2. **Baseline Assessment Package:**
   - Machine-readable JSON report + **CycloneDX 1.6 CBOM** (`nistQuantumSecurityLevel`)
   - Executive Markdown & print-to-PDF HTML report
   - Diagnostic separation of:
     - `pqc_ready` (hybrid ML-KEM negotiated by default)
     - `pqc_forced` (server supports ML-KEM only when classical curves are omitted — often a 1-line group-priority fix)
     - `intolerant` (~1.2 KB hybrid `ClientHello` middlebox timeout or TCP reset)
     - `classical_only` and `legacy_tls` (`TLS 1.0–1.2`)
3. **Post-Fix Verification Diff & Evidence Bundle:**
   - Once your team applies any configuration change (or records an internal risk decision), we re-run the exact same probe set and generate a **`postquantumtestio diff`** verification bundle (`diff.html`, `diff.md`, `diff.json`, verbatim `baseline.json` / `current.json`, and `SHA256SUMS.txt`).
4. **Zero Obligation & Optional Anonymity:**
   - There is no fee and no commercial lock-in. Results remain confidential unless you explicitly choose to share a written remediation confirmation ([`REMEDIATION-CONFIRMATION-TEMPLATE.md`](REMEDIATION-CONFIRMATION-TEMPLATE.md)) or permit anonymized inclusion in aggregate sector trends.

---

## How to Participate

1. Complete [`SCOPE-TEMPLATE.md`](SCOPE-TEMPLATE.md) for the hostnames you own or are authorized to assess.
2. Send it to `hello@postquantumtest.io` (or run `postquantumtestio` locally yourself and share the feedback template).
3. Review the findings with your infrastructure team; if you remediate an endpoint or middlebox issue, request a verification re-scan to generate your before/after SHA-256 evidence bundle.
