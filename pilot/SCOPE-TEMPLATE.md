# Post-Quantum TLS Pilot — Written Scope & Authorization Template

**Organization:** [Legal Organization Name]  
**Authorized Contact:** [Name, Title, Email]  
**Pilot Window:** [YYYY-MM-DD] to [YYYY-MM-DD]  
**Measurement Vantage:** [e.g., `us-east` / local operator run]  

## 1. Authorized In-Scope Endpoints

| Hostname / Endpoint | Port | Environment / Role (e.g., Public Portal, API, VPN) | Same-Domain Redirects (`-L`)? |
|---|---|---|---|
| `example.org` | `443` | Primary web portal | Yes / No |
| `api.example.org` | `443` | Customer / partner API | No |

## 2. Non-Invasive Assessment Bounds

- Probes are strictly limited to establishing TCP connections and executing up to three standard TLS handshakes per endpoint (`browser-like`, `strict-PQ`, and `classical-fallback`) plus reading public X.509 certificate chains.
- **No** HTTP application payloads, authentication attempts, vulnerability fuzzing, brute force, or port scanning outside the listed ports will be performed.
- No configuration changes will be made by the assessor; all remediation decisions remain solely with the organization's engineering/security team.

## 3. Deliverables & Confidentiality

- Deliverables: Baseline JSON, CycloneDX 1.6 CBOM, executive HTML/Markdown report, and (upon operator request after changes) a before/after `postquantumtestio diff` SHA-256 evidence bundle.
- **Data handling preference (select one):**
  - [ ] **Confidential** (no public attribution; findings shared only with Authorized Contact)
  - [ ] **Anonymized aggregate OK** (may include anonymized sector statistics without naming the organization)
  - [ ] **Named pilot participant** (organization name may be cited upon written confirmation)

**Authorized by:** ___________________________  
**Title:** ___________________________  
**Date:** ___________________________
