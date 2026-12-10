# Post-Quantum Cryptography (PQC) & TLS Readiness Assessment

**Assessment Date:** 2026-12-10 17:51 UTC  
**Vantage:** github-us  
**Environment:** Methodology v1.1 · go1.27.5  
**Scanner:** postquantumtestio 0.1.1 ([postquantumtest.io](https://postquantumtest.io))

## Executive Summary

| Metric | Value |
|---|---|
| **Overall Readiness Score** | **93 / 100** |
| **Targets Scanned / Reachable** | 35 / 34 (Unreachable: 1) |
| **PQC Ready (Hybrid ML-KEM Default)** | 26 / 34 (76.5%) |
| **PQC Supported Only When Forced** | 0 |
| **Classical Only (HNDL Exposed)** | 3 |
| **Legacy TLS (<= TLS 1.2)** | 5 |
| **Hybrid `ClientHello` Intolerant** | 0 (0 timeout/blackhole, 1 TCP RST/EOF, 7 clean TLS alert) |
| **Certificate Issues** | 0 expired, 1 expiring <=30d, 0 invalid chain |

## Endpoint Inventory

| Endpoint | Grade | Status | TLS | Key Exchange | Hybrid Probe | Certificate |
|---|---|---|---|---|---|---|
| `www.mayoclinic.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (33ms) | ECDSA (P-256) 256b, 75d left |
| `my.clevelandclinic.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (11ms) | ECDSA (P-256) 256b, 71d left |
| `hopkinsmedicine.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | ECDSA (P-256) 256b, 73d left |
| `www.massgeneralbrigham.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 36d left |
| `stanfordhealthcare.org:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 196d left |
| `www.ucsfhealth.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 80d left |
| `www.uclahealth.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 88d left |
| `nyulangone.org:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | RSA 3072b, 195d left |
| `www.mountsinai.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | ECDSA (P-256) 256b, 198d left |
| `www.nyp.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | ECDSA (P-256) 256b, 73d left |
| `www.cedars-sinai.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 77d left |
| `www.pennmedicine.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 167d left |
| `www.upmc.com:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (11ms) | RSA 2048b, 76d left |
| `www.mdanderson.org:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 181d left |
| `www.mskcc.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (8ms) | ECDSA (P-256) 256b, 87d left |
| `kp.org:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (69ms) | RSA 2048b, 74d left |
| `www.hcahealthcare.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 177d left |
| `www.commonspirit.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | ECDSA (P-256) 256b, 60d left |
| `healthcare.ascension.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 25d left |
| `trinity-health.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 63d left |
| `www.providence.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (2ms) | RSA 2048b, 98d left |
| `www.advocatehealth.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (11ms) | RSA 2048b, 136d left |
| `intermountainhealthcare.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (12ms) | ECDSA (P-256) 256b, 66d left |
| `www.sutterhealth.org:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 64d left |
| `www.bswhealth.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 80d left |
| `unitedhealthgroup.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 179d left |
| `www.uhc.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 98d left |
| `www.elevancehealth.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (12ms) | RSA 2048b, 106d left |
| `www.cvshealth.com:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | RSA 2048b, 86d left |
| `www.aetna.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 86d left |
| `www.cigna.com:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 168d left |
| `humana.com:443` | **N/A** | `unreachable` | - | `-` | tcp_unreachable (2ms) | - |
| `www.centene.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 146d left |
| `www.molinahealthcare.com:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | ECDSA (P-256) 256b, 84d left |
| `bcbs.com:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | middlebox_reset (2ms) | RSA 2048b, 159d left |

## Priority Findings & Remediation

### `stanfordhealthcare.org:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `nyulangone.org:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.upmc.com:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `www.mdanderson.org:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `kp.org:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `healthcare.ascension.org:443` (Grade A)

- **[LOW] TLS Certificate Expiring in 25 Days** (`CERT_EXPIRING_SOON`) _(Compliance: NIST SP 800-52r2, ISO 27001)_  
  Certificate expires on 2027-01-05.  
  **Remediation:** Verify automated certificate renewal is healthy before expiry.

### `www.cvshealth.com:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.cigna.com:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `bcbs.com:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

## Recommended 30 / 60 / 90-Day Roadmap

1. **Immediate (0-30 days):** Resolve any expired or invalid certificates, disable TLS 1.0/1.1, and remediate any endpoints exhibiting ~1.2 KB hybrid `ClientHello` middlebox blackholing/resets.
2. **Short-term (30-60 days):** Upgrade TLS 1.2-only endpoints to TLS 1.3 and enable hybrid Post-Quantum key exchange (`X25519MLKEM768`) on public ingress, CDNs, and API gateways to mitigate Harvest-Now-Decrypt-Later (HNDL) risk.
3. **Ongoing (60-90+ days):** Maintain a living CycloneDX Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.
