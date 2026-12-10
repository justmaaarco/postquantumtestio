# Post-Quantum Cryptography (PQC) & TLS Readiness Assessment

**Assessment Date:** 2026-12-10 17:51 UTC  
**Vantage:** github-us  
**Environment:** Methodology v1.1 · go1.27.5  
**Scanner:** postquantumtestio 0.1.1 ([postquantumtest.io](https://postquantumtest.io))

## Executive Summary

| Metric | Value |
|---|---|
| **Overall Readiness Score** | **96 / 100** |
| **Targets Scanned / Reachable** | 35 / 35 (Unreachable: 0) |
| **PQC Ready (Hybrid ML-KEM Default)** | 31 / 35 (88.6%) |
| **PQC Supported Only When Forced** | 0 |
| **Classical Only (HNDL Exposed)** | 0 |
| **Legacy TLS (<= TLS 1.2)** | 4 |
| **Hybrid `ClientHello` Intolerant** | 0 (0 timeout/blackhole, 0 TCP RST/EOF, 4 clean TLS alert) |
| **Certificate Issues** | 0 expired, 0 expiring <=30d, 0 invalid chain |

## Endpoint Inventory

| Endpoint | Grade | Status | TLS | Key Exchange | Hybrid Probe | Certificate |
|---|---|---|---|---|---|---|
| `www.chase.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 155d left |
| `www.bankofamerica.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 59d left |
| `www.wellsfargo.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (11ms) | RSA 2048b, 90d left |
| `www.citi.com:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | RSA 2048b, 175d left |
| `www.usbank.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 86d left |
| `www.pnc.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 65d left |
| `www.truist.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 105d left |
| `www.capitalone.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | ECDSA (P-256) 256b, 53d left |
| `www.td.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 160d left |
| `bmo.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (15ms) | RSA 2048b, 65d left |
| `citizensbank.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (10ms) | RSA 2048b, 97d left |
| `www.53.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (16ms) | RSA 2048b, 91d left |
| `www.mtb.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 167d left |
| `huntington.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | ECDSA (P-256) 256b, 121d left |
| `key.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (20ms) | RSA 2048b, 92d left |
| `regions.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 121d left |
| `www.ally.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (8ms) | RSA 2048b, 86d left |
| `www.discover.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 48d left |
| `www.americanexpress.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 104d left |
| `www.schwab.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 83d left |
| `www.goldmansachs.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 43d left |
| `www.morganstanley.com:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | RSA 2048b, 141d left |
| `www.navyfederal.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | ECDSA (P-256) 256b, 31d left |
| `penfed.org:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 132d left |
| `www.becu.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 157d left |
| `www.schoolsfirstfcu.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | ECDSA (P-256) 256b, 64d left |
| `alliantcreditunion.org:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | ECDSA (P-256) 256b, 66d left |
| `firsttechfed.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 82d left |
| `www.frostbank.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 119d left |
| `www.bokfinancial.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 36d left |
| `zionsbank.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 181d left |
| `www.websterbank.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 154d left |
| `www.umb.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | ECDSA (P-256) 256b, 62d left |
| `www.eastwestbank.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 56d left |
| `www.synchrony.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 53d left |

## Priority Findings & Remediation

### `www.citi.com:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.morganstanley.com:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `penfed.org:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `alliantcreditunion.org:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

## Recommended 30 / 60 / 90-Day Roadmap

1. **Immediate (0-30 days):** Resolve any expired or invalid certificates, disable TLS 1.0/1.1, and remediate any endpoints exhibiting ~1.2 KB hybrid `ClientHello` middlebox blackholing/resets.
2. **Short-term (30-60 days):** Upgrade TLS 1.2-only endpoints to TLS 1.3 and enable hybrid Post-Quantum key exchange (`X25519MLKEM768`) on public ingress, CDNs, and API gateways to mitigate Harvest-Now-Decrypt-Later (HNDL) risk.
3. **Ongoing (60-90+ days):** Maintain a living CycloneDX Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.
