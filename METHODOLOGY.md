# Post-Quantum Test Measurement Methodology (v1.1)

This document specifies the exact TLS probing, classification, scoring, CBOM export, and before/after diff methodology implemented by `postquantumtestio` (and aligned with the web scanner at [postquantumtest.io](https://postquantumtest.io)).

The goal is **independent reproducibility**: any security engineer or researcher can inspect this specification, run the pure-Go scanner against public test targets or their own authorized infrastructure, and cross-check classifications against an independent TLS stack such as OpenSSL 3.5+.

---

## 1. Three-Step Preference-Aware TLS Probe Cascade

For each target endpoint (`host:port`, default `443`), `postquantumtestio` separates TCP reachability from TLS handshake negotiation so network failures are never conflated with middlebox drops.

### Step 0 — Target Normalization & TCP Connect
- Raw inputs (`example.com`, `https://example.com:8443/path`, `[::1]:443`) are normalized to `host`, `port`, and `address`.
- A TCP connection is opened first with timeout `T` (default `8s`), recording `tcp_connect_ms`.
- If TCP fails, the endpoint is classified as `unreachable` with `failure_kind: "tcp_unreachable"`.

### Probe 1 — Browser-Like Hybrid + Classical Handshake
- Opens a TLS connection (`MinVersion: TLS 1.2`, ALPN `h2`, `http/1.1`, `InsecureSkipVerify: true` for telemetry capture with manual `x509` validation afterwards).
- Sends `supported_groups` in browser preference order:
  1. `X25519MLKEM768` (IANA / RFC 10024 codepoint `0x11EC`)
  2. `SecP256r1MLKEM768` (`0x11EB`)
  3. `SecP384r1MLKEM1024` (`0x11ED`)
  4. Classical ECDHE curves (`X25519`, `P-256`, `P-384`, `P-521`)
- **Outcomes:**
  - **Hybrid ML-KEM negotiated:** Classified immediately as `pqc_ready` (`pqc_ready: true`, `pqc_preferred: true`). No further handshakes are needed.
  - **TLS 1.3 negotiated with a classical group:** Proceed to **Probe 2**.
  - **TLS 1.2 or older negotiated:** Cannot carry ML-KEM key exchange; classified as `legacy_tls`.
  - **Probe 1 fails after TCP succeeded:** Proceed to **Probe 3**.

### Probe 2 — Strict PQC-Only Handshake (Preference Disambiguation)
- Triggered only when Probe 1 negotiated TLS 1.3 with a classical group.
- Opens a fresh TCP connection and performs a strict TLS 1.3 handshake offering **only** the three hybrid ML-KEM groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).
- **Outcomes:**
  - **Succeeds with ML-KEM:** Classified as `pqc_forced` (`pqc_ready: false`, `pqc_supported_when_forced: true`, `forced_pqc_key_exchange` populated). This indicates the server/load balancer supports ML-KEM but prefers classical groups over browser hybrid offers.
  - **Fails with a clean TLS alert:** Classified as `classical_only` (`pqc_ready: false`).

### Probe 3 — Small Classical-Only Fallback (Middlebox Intolerance & Legacy TLS)
- Triggered only when Probe 1 failed after TCP connect succeeded.
- Opens a fresh TCP connection with `MinVersion: TLS 1.0`, classical-only curves (`X25519`, `P-256`, `P-384`, `P-521` — keeping the `ClientHello` compact at ~300 bytes vs. ~1.2+ KB for hybrid ML-KEM), and legacy TLS 1.0–1.2 cipher suites (including RSA key exchange and 3DES for visibility into deprecated endpoints).
- **Outcomes:**
  - **Probe 1 timed out or suffered TCP RST/EOF, and Probe 3 succeeded:** Classified as `intolerant` (`hybrid_clienthello_intolerant: true`) with `pqc_probe.failure_kind` set to `middlebox_timeout` or `middlebox_reset`.
  - **Probe 1 returned a clean TLS alert and Probe 3 succeeded on TLS ≤ 1.2:** Classified as `legacy_tls`.
  - **Probe 3 also failed:** Classified as `unreachable`.

---

## 2. Classification & Middlebox Failure Taxonomy

| Status | Meaning | Browser Protection | Typical Root Cause |
|---|---|---|---|
| `pqc_ready` | Probe 1 negotiated `X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024` | Protected against HNDL | Modern CDN/TLS stack with hybrid ML-KEM enabled |
| `pqc_forced` | Probe 1 negotiated classical TLS 1.3; Probe 2 succeeded with ML-KEM | **Not protected** for normal browsers | Server group priority puts `X25519`/`P-256` ahead of ML-KEM |
| `classical_only` | TLS 1.3 classical only; Probe 2 cleanly rejected ML-KEM | **Not protected** | Older OpenSSL (<3.5), legacy ALB policy, or explicit curve override |
| `legacy_tls` | Server only negotiated TLS 1.0, 1.1, or 1.2 | **Not protected** | TLS 1.3 disabled or unsupported |
| `intolerant` | ~1.2 KB hybrid `ClientHello` dropped/reset; small classical succeeded | **Connection failure risk** | Legacy DPI/WAF/firewall dropping multi-packet `ClientHello` |
| `unreachable` | DNS/TCP connect failed or both probes failed | — | Host offline, filtered, or non-TLS port |

### `failure_kind` Values
- `clean_tls_alert`: Peer returned a standards-compliant TLS alert (`handshake_failure`, `protocol_version`, `illegal_parameter`).
- `middlebox_timeout`: TCP connect succeeded, but the ~1.2 KB hybrid `ClientHello` timed out (silent blackhole).
- `middlebox_reset`: TCP connect succeeded, but the peer/middlebox sent TCP `RST` or abrupt `EOF` during the hybrid handshake.
- `tcp_unreachable`: TCP dial failed (DNS error, `connection refused`, or network timeout before TLS).
- `other_tls_error`: Other transport/TLS error not matching the categories above.

---

## 3. Manual X.509 Chain Inspection

All TLS probes set `InsecureSkipVerify: true` solely so expired, self-signed, or hostname-mismatched certificates do not abort the handshake before `ConnectionState().CurveID` and `PeerCertificates` are captured. Immediately after the handshake, `postquantumtestio` runs `x509.Certificate.Verify` against system roots (or `Options.RootCAs` in tests) using `DNSName: host` and `CurrentTime: scannedAt` to record `chain_valid`, `is_expired`, `days_until_expiry`, `public_key_algorithm`, `key_size_bits`, and `sha256_fingerprint`.

---

## 4. CycloneDX 1.6 CBOM Mapping

`--format cbom` emits a CycloneDX 1.6 JSON document with `cryptographic-asset` components for each reachable endpoint's key exchange, X.509 certificate, and TLS protocol:

| Negotiated Group | `nistQuantumSecurityLevel` | Notes |
|---|---|---|
| `X25519MLKEM768` | `3` | ML-KEM-768 hybrid (NIST Category 3) |
| `SecP256r1MLKEM768` | `3` | FIPS P-256 + ML-KEM-768 hybrid (NIST Category 3) |
| `SecP384r1MLKEM1024` | `5` | CNSA 2.0 P-384 + ML-KEM-1024 hybrid (NIST Category 5) |
| Classical (`X25519`, `P-256`, `P-384`, `P-521`, `RSA/Static`) | `0` | Even if `pqc_supported_when_forced=true`, default browser traffic is classical (`0`) |

---

## 5. Before/After Remediation Diff & Evidence Bundles

`postquantumtestio diff <baseline.json> <current.json>` compares two immutable scan snapshots:
- Computes raw-file SHA-256 digests (`baseline_sha256`, `current_sha256`) before decoding.
- Matches endpoints by normalized `address` and classifies outcomes (`remediated`, `regressed`, `changed`, `unchanged`, `added`, `removed`).
- Tracks `pqc_upgrades` (non-`pqc_ready` → `pqc_ready`), `pqc_regressions`, `intolerance_resolved`, `resolved_findings`, `new_findings`, and readiness score deltas.
- With `--evidence-dir <dir>`, writes verbatim `baseline.json` and `current.json` alongside `diff.json`, `diff.md`, `diff.html`, and a deterministic `SHA256SUMS.txt` manifest.

---

## 6. Explicit Scope & Limitations

1. **Public TLS Endpoint Behavior Only:** Measurements observe externally reachable TLS handshakes on the specified host/port (default `443`). They do not inspect internal east-west traffic, VPN tunnels, SSH, code signing, data-at-rest encryption, or application-layer cryptography.
2. **Single-Vantage Observation:** Unless scans are executed from multiple `--vantage` locations, CDN edge routing, Anycast POPs, and regional WAF rules can cause results to differ by geography or network path.
3. **No Application Data Sent:** Probes perform TLS handshakes only and immediately close the connection without sending HTTP requests or credentials.
4. **Standards Alignment Note:** References to NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, OMB M-23-02, and RFC 10024 describe technical compliance context and do not imply endorsement by any standards body or government agency.
