# Post-Quantum Cryptography (PQC) & TLS Readiness Assessment

**Assessment Date:** 2026-12-10 17:51 UTC  
**Vantage:** github-us  
**Environment:** Methodology v1.1 · go1.27.5  
**Scanner:** postquantumtestio 0.1.1 ([postquantumtest.io](https://postquantumtest.io))

## Executive Summary

| Metric | Value |
|---|---|
| **Overall Readiness Score** | **93 / 100** |
| **Targets Scanned / Reachable** | 35 / 35 (Unreachable: 0) |
| **PQC Ready (Hybrid ML-KEM Default)** | 31 / 35 (88.6%) |
| **PQC Supported Only When Forced** | 0 |
| **Classical Only (HNDL Exposed)** | 0 |
| **Legacy TLS (<= TLS 1.2)** | 3 |
| **Hybrid `ClientHello` Intolerant** | 1 (0 timeout/blackhole, 1 TCP RST/EOF, 3 clean TLS alert) |
| **Certificate Issues** | 0 expired, 2 expiring <=30d, 2 invalid chain |

## Endpoint Inventory

| Endpoint | Grade | Status | TLS | Key Exchange | Hybrid Probe | Certificate |
|---|---|---|---|---|---|---|
| `www.usa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 66d left |
| `www.whitehouse.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | ECDSA (P-256) 256b, 85d left |
| `www.nist.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (8ms) | ECDSA (P-256) 256b, 40d left |
| `www.cisa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | ECDSA (P-256) 256b, 83d left |
| `www.dhs.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 154d left |
| `treasury.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 156d left |
| `www.irs.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 31d left |
| `www.hhs.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 97d left |
| `www.cdc.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (15ms) | RSA 2048b, 177d left |
| `www.nih.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (22ms) | ECDSA (P-256) 256b, 69d left |
| `www.fda.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | ECDSA (P-256) 256b, 176d left |
| `www.cms.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (27ms) | RSA 2048b, 170d left |
| `www.va.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 39d left |
| `ssa.gov:443` | **F** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 24d left, INVALID-CHAIN |
| `www.justice.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 107d left |
| `fbi.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (12ms) | ECDSA (P-256) 256b, 59d left |
| `www.state.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 94d left |
| `defense.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (10ms) | ECDSA (P-256) 256b, 77d left |
| `energy.gov:443` | **F** | `intolerant` | TLS 1.2 | `RSA/Static` | middlebox_reset (7ms) | RSA 4096b, 161d left, INVALID-CHAIN |
| `www.transportation.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 188d left |
| `www.faa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 92d left |
| `www.epa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (12ms) | RSA 4096b, 135d left |
| `www.nasa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | ECDSA (P-256) 256b, 31d left |
| `www.nsf.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 155d left |
| `sec.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | ECDSA (P-256) 256b, 140d left |
| `www.fdic.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | ECDSA (P-256) 256b, 82d left |
| `ftc.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (16ms) | RSA 2048b, 60d left |
| `fcc.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (14ms) | RSA 2048b, 72d left |
| `www.dol.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 161d left |
| `ed.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (11ms) | RSA 2048b, 48d left |
| `www.hud.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 42d left |
| `www.usda.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 37d left |
| `www.doi.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | ECDSA (P-256) 256b, 68d left |
| `commerce.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (8ms) | ECDSA (P-256) 256b, 9d left |
| `www.sba.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 62d left |

## Priority Findings & Remediation

### `treasury.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.va.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `ssa.gov:443` (Grade F)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.
- **[LOW] TLS Certificate Expiring in 24 Days** (`CERT_EXPIRING_SOON`) _(Compliance: NIST SP 800-52r2, ISO 27001)_  
  Certificate expires on 2027-01-03.  
  **Remediation:** Verify automated certificate renewal is healthy before expiry.
- **[HIGH] Certificate Chain Validation Failed** (`CERT_CHAIN_INVALID`) _(Compliance: NIST SP 800-52r2, PCI DSS 4.0, SOC 2)_  
  Manual X.509 verification failed: x509: certificate signed by unknown authority  
  **Remediation:** Ensure the full intermediate certificate chain is served and SANs match the endpoint hostname.

### `energy.gov:443` (Grade F)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (RSA/Static) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[HIGH] Middlebox Intolerance to \~1.2 KB Hybrid ClientHello** (`HYBRID_CLIENTHELLO_INTOLERANCE`) _(Compliance: RFC 8446, RFC 10024, NIST SP 800-52r2)_  
  Endpoint sent a TCP RST / premature EOF when presented with a \~1.2 KB X25519MLKEM768 ClientHello, but succeeded on a smaller classical handshake. Modern browsers and Go/OpenSSL clients sending hybrid key shares by default may experience connection failures or latency spikes.  
  **Remediation:** Inspect perimeter firewalls, WAFs, DPI appliances, and legacy load balancers for fragmented ClientHello or TLS 1.3 extension size limits; update firmware or bypass deep TLS inspection for compliant TLS 1.3 traffic.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.
- **[HIGH] Certificate Chain Validation Failed** (`CERT_CHAIN_INVALID`) _(Compliance: NIST SP 800-52r2, PCI DSS 4.0, SOC 2)_  
  Manual X.509 verification failed: x509: certificate signed by unknown authority  
  **Remediation:** Ensure the full intermediate certificate chain is served and SANs match the endpoint hostname.

### `commerce.gov:443` (Grade A)

- **[LOW] TLS Certificate Expiring in 9 Days** (`CERT_EXPIRING_SOON`) _(Compliance: NIST SP 800-52r2, ISO 27001)_  
  Certificate expires on 2026-12-20.  
  **Remediation:** Verify automated certificate renewal is healthy before expiry.

## Recommended 30 / 60 / 90-Day Roadmap

1. **Immediate (0-30 days):** Resolve any expired or invalid certificates, disable TLS 1.0/1.1, and remediate any endpoints exhibiting ~1.2 KB hybrid `ClientHello` middlebox blackholing/resets.
2. **Short-term (30-60 days):** Upgrade TLS 1.2-only endpoints to TLS 1.3 and enable hybrid Post-Quantum key exchange (`X25519MLKEM768`) on public ingress, CDNs, and API gateways to mitigate Harvest-Now-Decrypt-Later (HNDL) risk.
3. **Ongoing (60-90+ days):** Maintain a living CycloneDX Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.
