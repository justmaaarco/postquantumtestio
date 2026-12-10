# Post-Quantum TLS Pilot — Remediation & Operational Confirmation Template

**Organization:** [Organization Name]  
**Reviewer:** [Name, Role]  
**Date:** [YYYY-MM-DD]  

## 1. Assessment Artifacts Reviewed

- **Baseline Scan File & SHA-256:** `[baseline.json]` / `[sha256]`
- **Verification Scan File & SHA-256 (if re-tested):** `[current.json]` / `[sha256]`
- **Methodology Version:** `postquantumtestio` v1.1 (`METHODOLOGY.md`)

## 2. Findings Confirmed

Check all that accurately reflect your internal review:
- [ ] Independently confirmed the reported TLS version, key-exchange group, or `pqc_forced` / middlebox-intolerance classification on our endpoints.
- [ ] Identified previously unknown gaps (e.g., load-balancer group priority preferring `X25519`, legacy TLS 1.2 endpoint, or ~1.2 KB hybrid `ClientHello` firewall/WAF issue).

## 3. Operational Action or Decision Taken

- [ ] **Configuration change deployed** (describe change, e.g., reordered TLS curves to prioritize `X25519MLKEM768`, upgraded ALB/CDN TLS policy, or updated firewall/WAF rules):  
  _[Brief factual description]_
- [ ] **Verification diff confirmed remediation** (e.g., `classical_only` / `pqc_forced` / `intolerant` → `pqc_ready`, Grade `[before]` → `[after]`).
- [ ] **Formal migration ticket / risk decision logged** for upcoming maintenance window (target date: `[YYYY-MM]`).

## 4. Attribution Preference

- [ ] We permit citing this confirmation (and/or anonymized before/after metrics) as factual evidence of operational use of `postquantumtestio`.
- [ ] Keep organization name confidential; cite only as an anonymized U.S. `[sector]` operator.

**Signed:** ___________________________  
**Date:** ___________________________
