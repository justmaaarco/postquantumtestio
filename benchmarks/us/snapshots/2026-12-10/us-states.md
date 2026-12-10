# Post-Quantum Cryptography (PQC) & TLS Readiness Assessment

**Assessment Date:** 2026-12-10 17:51 UTC  
**Vantage:** github-us  
**Environment:** Methodology v1.1 · go1.27.5  
**Scanner:** postquantumtestio 0.1.1 ([postquantumtest.io](https://postquantumtest.io))

## Executive Summary

| Metric | Value |
|---|---|
| **Overall Readiness Score** | **89 / 100** |
| **Targets Scanned / Reachable** | 50 / 49 (Unreachable: 1) |
| **PQC Ready (Hybrid ML-KEM Default)** | 32 / 49 (65.3%) |
| **PQC Supported Only When Forced** | 0 |
| **Classical Only (HNDL Exposed)** | 7 |
| **Legacy TLS (<= TLS 1.2)** | 10 |
| **Hybrid `ClientHello` Intolerant** | 0 (0 timeout/blackhole, 0 TCP RST/EOF, 17 clean TLS alert) |
| **Certificate Issues** | 0 expired, 1 expiring <=30d, 1 invalid chain |

## Endpoint Inventory

| Endpoint | Grade | Status | TLS | Key Exchange | Hybrid Probe | Certificate |
|---|---|---|---|---|---|---|
| `www.alabama.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 153d left |
| `alaska.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 50d left |
| `az.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | ECDSA (P-256) 256b, 84d left |
| `portal.arkansas.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (9ms) | RSA 2048b, 112d left |
| `www.ca.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 113d left |
| `www.colorado.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 63d left |
| `portal.ct.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 174d left |
| `delaware.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-384` | clean_tls_alert (0ms) | RSA 4096b, 115d left |
| `myflorida.com:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (37ms) | RSA 2048b, 34d left |
| `georgia.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 89d left |
| `hawaii.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | ECDSA (P-256) 256b, 98d left |
| `idaho.gov:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (110ms) | RSA 4096b, 92d left |
| `dceo.illinois.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 38d left |
| `www.in.gov:443` | **B** | `classical_only` | TLS 1.3 | `P-256` | clean_tls_alert (21ms) | RSA 2048b, 118d left |
| `www.iowa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | ECDSA (P-256) 256b, 47d left |
| `portal.kansas.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 172d left |
| `kentucky.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 85d left |
| `www.louisiana.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | ECDSA (P-256) 256b, 60d left |
| `www.maine.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 102d left |
| `www.maryland.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (8ms) | ECDSA (P-256) 256b, 55d left |
| `www.mass.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | ECDSA (P-256) 256b, 115d left |
| `michigan.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 72d left |
| `mn.gov:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (35ms) | RSA 4096b, 112d left |
| `www.ms.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (13ms) | RSA 2048b, 197d left |
| `mo.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (19ms) | RSA 2048b, 60d left |
| `mt.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 175d left |
| `www.nebraska.gov:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (5ms) | RSA 2048b, 105d left |
| `www.nv.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | ECDSA (P-256) 256b, 39d left |
| `www.nh.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 30d left |
| `nj.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (2ms) | RSA 2048b, 48d left |
| `www.nm.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (6ms) | RSA 2048b, 188d left |
| `www.ny.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (7ms) | RSA 2048b, 184d left |
| `www.nc.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 70d left |
| `www.nd.gov:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (46ms) | ECDSA (P-384) 384b, 177d left |
| `ohio.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (72ms) | RSA 2048b, 88d left |
| `oklahoma.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 190d left |
| `www.oregon.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 59d left |
| `www.pa.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 135d left |
| `www.ri.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 168d left |
| `sc.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 143d left |
| `www.sd.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | RSA 4096b, 32d left |
| `tn.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 118d left |
| `www.texas.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (5ms) | RSA 2048b, 182d left |
| `www.utah.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (4ms) | RSA 2048b, 43d left |
| `www.vermont.gov:443` | **A** | `pqc_ready` | TLS 1.3 | `X25519MLKEM768` | ok (3ms) | RSA 2048b, 160d left |
| `virginia.gov:443` | **F** | `legacy_tls` | TLS 1.2 | `P-521` | clean_tls_alert (0ms) | RSA 2048b, 106d left, INVALID-CHAIN |
| `wa.gov:443` | **B** | `classical_only` | TLS 1.3 | `X25519` | clean_tls_alert (3ms) | RSA 2048b, 40d left |
| `www.wv.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `X25519` | clean_tls_alert (0ms) | RSA 2048b, 135d left |
| `www.wisconsin.gov:443` | **C** | `legacy_tls` | TLS 1.2 | `P-256` | clean_tls_alert (0ms) | RSA 2048b, 97d left |
| `wyoming.gov:443` | **N/A** | `unreachable` | - | `-` | tcp_unreachable (69ms) | - |

## Priority Findings & Remediation

### `alaska.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.colorado.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `portal.ct.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `delaware.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-384) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `myflorida.com:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `hawaii.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `idaho.gov:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `www.in.gov:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `mn.gov:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `mt.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.nebraska.gov:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `www.nh.gov:443` (Grade A)

- **[LOW] TLS Certificate Expiring in 30 Days** (`CERT_EXPIRING_SOON`) _(Compliance: NIST SP 800-52r2, ISO 27001)_  
  Certificate expires on 2027-01-10.  
  **Remediation:** Verify automated certificate renewal is healthy before expiry.

### `www.nd.gov:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `www.sd.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `virginia.gov:443` (Grade F)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-521) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.
- **[HIGH] Certificate Chain Validation Failed** (`CERT_CHAIN_INVALID`) _(Compliance: NIST SP 800-52r2, PCI DSS 4.0, SOC 2)_  
  Manual X.509 verification failed: x509: certificate signed by unknown authority  
  **Remediation:** Ensure the full intermediate certificate chain is served and SANs match the endpoint hostname.

### `wa.gov:443` (Grade B)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.

### `www.wv.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (X25519) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

### `www.wisconsin.gov:443` (Grade C)

- **[MEDIUM] No Post-Quantum Hybrid Key Exchange (ML-KEM)** (`HNDL_EXPOSURE`) _(Compliance: NIST IR 8547, CNSA 2.0, RFC 10024, OMB M-23-02)_  
  Endpoint negotiated classical key exchange (P-256) and did not accept X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. Recorded traffic remains vulnerable to Harvest-Now-Decrypt-Later (HNDL) quantum attacks.  
  **Remediation:** Upgrade TLS termination (CDN, ingress controller, load balancer, or OpenSSL 3.5+ / Go 1.26+ / BoringSSL) and enable X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 for FIPS/CNSA 2.0) alongside TLS 1.3.
- **[MEDIUM] TLS 1.3 Not Supported (TLS 1.2 Fallback)** (`NO_TLS_1_3`) _(Compliance: NIST SP 800-52r2, NIST IR 8547, CNSA 2.0)_  
  Endpoint only negotiated TLS 1.2. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.  
  **Remediation:** Enable TLS 1.3 on the load balancer or web server as a prerequisite for Post-Quantum Cryptography.

## Recommended 30 / 60 / 90-Day Roadmap

1. **Immediate (0-30 days):** Resolve any expired or invalid certificates, disable TLS 1.0/1.1, and remediate any endpoints exhibiting ~1.2 KB hybrid `ClientHello` middlebox blackholing/resets.
2. **Short-term (30-60 days):** Upgrade TLS 1.2-only endpoints to TLS 1.3 and enable hybrid Post-Quantum key exchange (`X25519MLKEM768`) on public ingress, CDNs, and API gateways to mitigate Harvest-Now-Decrypt-Later (HNDL) risk.
3. **Ongoing (60-90+ days):** Maintain a living CycloneDX Cryptographic Bill of Materials (CBOM) aligned with NIST IR 8547, NIST SP 800-52r2, CNSA 2.0, and RFC 10024, and monitor endpoints for regressions.
