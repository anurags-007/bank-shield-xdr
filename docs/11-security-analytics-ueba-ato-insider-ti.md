# Phase 6 — Advanced Security Analytics, UEBA, ATO, Insider Threat, API, Network, Endpoint & Threat Intel

## 1. Phase 5 Remediation Gate Outcomes
1. **Deterministic Graph False Positive Reduction (`app/graph/network_ml.py` & `app/graph/analytics.py`)**:
   - Removed unintentional `cycle_participation` label peek in `network_ml.py` and added overlapping benign hub noise + stealthy mules + 8% missing telemetry (training-median imputed).
   - Added contextual merchant/corporate hub adjustments and multi-evidence corroboration.
   - Multi-seed unseen-community benchmark (`small`, 1,500 accounts / 10,000 txns):
     - Seed `20261226`: Precision improved `0.1387 -> 0.5789`, FPR reduced `0.6340 -> 0.0681` (-89.3%), legitimate hub FPR reduced `0.9130 -> 0.0652` (-92.9%).
     - Seed `20261227`: Precision improved `0.1451 -> 0.5111`, FPR reduced `0.6226 -> 0.0830`, legitimate hub FPR reduced `0.8095 -> 0.0000`.
2. **Dependency Security Audit**:
   - Frontend: Upgraded dev dependencies `vitest` (`2.1.8 -> 4.1.12`) and `jsdom` (`25.0.1 -> 31.3.0`), resolving all 8 advisories (`npm audit` and `npm audit --omit=dev` both `0` vulnerabilities).
   - Backend: Upgraded `PyJWT` (`2.10.1 -> 2.15.1`), `python-multipart` (`0.0.20 -> 0.0.37`), `fastapi` (`0.115.6 -> 0.168.5`), `pytest` (`8.3.4 -> 9.2.0`), and `pytest-asyncio` (`0.25.0 -> 1.5.0`), reducing `pip-audit` from 51 findings across 5 packages down to 1 unresolved upstream advisory (`pillow 13.0.0 CVE-2026-137940`, no upstream fix released; exposed only inside local matplotlib/shap static plots).

## 2. Implemented Engines & Separation Controls
- **Account Takeover (ATO)**: 18 indicators (`ATO-01`..`ATO-18`), single-unfamiliar-IP safety cap (`<= 28`), versioned 0–100 score (`ato_assessments`), legitimate alternatives (VPN/travel/NAT), never permanently freezes customer accounts automatically.
- **Privacy-Minimized UEBA & Peer Groups**: 10 role-aware peer cohorts (`BANKING_MAKERS`, `BANKING_CHECKERS`, `FRAUD_ANALYSTS`, `SOC_ANALYSTS`, `RETAIL_CUSTOMERS`, `CORPORATE_CUSTOMERS`, etc.), cold-start minimum 5-sample guard, incident-period exclusion, and statistical vs experimental ML benchmark (`Z_SCORE`, `ROBUST_MAD_Z`, `IQR_FENCE`, `PERCENTILE_P95`, `ISOLATION_FOREST`, `LOCAL_OUTLIER_FACTOR`). On 100k-event `standard` synthetic telemetry (`300` holdout entities), `ROBUST_MAD_Z` achieved F1 `0.8163`, Precision `0.8333`, Recall `0.8000`, FPR `0.0145`.
- **Insider Threat Analytics**: 18 indicators without keystroke or private-message monitoring; restricted `InsiderInvestigation` workflow enforcing dual-control separation between opening investigator and supervisor reviewer (`insider:review`).
- **OWASP API Top 10 (2023)**: OpenAPI-derived endpoint inventory separating preventive enforcement (`StrictSchema`, `require_permissions`, `validate_external_url_safe` SSRF guard, sliding-window rate limits) from redacted `ApiTelemetry` detection (`API1`..`API10`).
- **Network, Endpoint, Vulnerability & Open TI**: Suricata EVE JSON + Zeek JSON (`conn`/`dns`/`http`/`ssl`/`notice`) with Shannon entropy DNS tunneling/DGA detection; Windows Security/Sysmon, Linux `auditd`, and Wazuh host findings; CISA KEV / CVSS / EPSS fixture inventory (`LOCAL_CVE_KEV_FIXTURE`); STIX 2.1 importer + MISP/TAXII/URLhaus/MalwareBazaar/Feodo adapters (`Fixture Verified` vs `Live Unavailable` honestly tracked).
- **84 Total SIEM Rules & Entity Risk**: 42 new Phase 6 rules (`BS6-*`) + 12 additional MITRE ATT&CK v16.1 techniques + 0–100 explainable `EntityRiskScore` (`DEFAULT_ENTITY_RISK_V1`) ready for Phase 7 cyber-fraud correlation.
