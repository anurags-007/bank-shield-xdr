# BANK-SHIELD XDR — Publication Security & Licensing Review (`v1.3.0-profile-a-lab`)

**Document ID:** `DOC-38`  
**Phase:** 13 — Pre-Publication Hygiene & Open-Source License Audit

---

## 1. Repository & Git History Hygiene Inspection

Audited tracked files (`git ls-files`), `.gitignore`, configuration examples, docs, benchmarks, screenshots, and release metadata prior to tagging `v1.3.0-profile-a-lab`:

- **Prohibited Secrets / Databases / Keys Tracked (`0` Found):** Confirmed `.env`, `*.db`, `*.sqlite`, `*.pem`, and `*.key` are excluded by `.gitignore` and returned `0` hits in `git ls-files`. `.env.example` contains only `CHANGE_ME_*` placeholders.
- **Private Key / Cloud Token Literal Scan (`0` Unexpected Hits):** Verified `0` AWS (`AKIA...`), GitHub (`ghp_...`), Stripe (`sk_live_...`), or PEM private key blocks exist in tracked non-test source, docs, or configs.
- **Local Machine Username / Path Redaction (`3` Files Remediated):** Initial scan detected `C:\Users\<user>\...` strings inside Phase 11 artifacts (`benchmarks/phase11-baseline.json`, `benchmarks/phase11-optimized.json`, and `docs/19-clean-installation-verification.md`). All three were scrubbed cleanly to `<PROJECT_ROOT>`, `<PYTHON_HOME>`, and portable relative links (`../scripts/verify_clean_install.py`).
- **Real Banking Customer Data (`0` Present):** All customer names, emails (`*.local` / `*.synthetic.local`), masked PAN/phone fields, and IFSCs (`SIMB0000001`) are synthetic.
- **Git History Safety:** Git history was **not** rewritten. Previous baseline checkpoints (`v1.0.0-profile-a-lab`, `v1.1.0-profile-a-lab`, `v1.2.0-profile-a-lab`) remain intact.
- **Secret Scanner Status:** Automated `Gitleaks` CLI is `BLOCKED` (`NOT_FOUND` on Windows host); compensated via custom Python regex scan across all tracked files + CI guardrails in `.github/workflows/devsecops.yml`.

---

## 2. Open-Source License Review ([`THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md))

- **Core Project License:** **Apache License 2.0** ([`LICENSE`](../LICENSE)).
- **Core Profile A Dependencies (`394` CycloneDX SBOM components in [`release/sbom.cdx.json`](../release/sbom.cdx.json)):**
  - **Backend (`Python 3.12`):** Permissive (`MIT`, `BSD-3-Clause`, `Apache-2.0`, `PSF-2.0`, `ISC`), except optional `psycopg` / `psycopg-binary` (`LGPL-3.0`, dynamically imported). `matplotlib` / `Pillow` were removed cleanly in Phase 7.
  - **Frontend (`React 18`, `Vite`, `Tailwind`, `Cytoscape.js`, `Lucide`, `ECharts`, `TanStack Query`):** Permissive (`MIT`, `Apache-2.0`, `ISC`).
  - **Fonts & Brand Assets:** System geometric sans/mono stacks + original minimal SVG shield marks (`assets/logo/bank-shield-*.svg`); **zero** proprietary Splunk/Wazuh logos or source code.
- **Profile B Container Images (Service-Isolated via Network Protocols):**
  - `PostgreSQL 16` (`PostgreSQL License`), `Valkey 8` (`BSD-3-Clause` OSS fork chosen over Redis RSALv2/SSPLv1), `OpenSearch` (`Apache-2.0`), `Keycloak` (`Apache-2.0`), `OpenBao` (`MPL-2.0`).
  - `Neo4j CE` (`GPL-3.0`), `Wazuh` (`GPL-2.0`), `Suricata` (`GPL-2.0`), `Grafana` (`AGPL-3.0`), `Shuffle CE` (`AGPL-3.0`), `MISP` (`AGPL-3.0`): explicitly noted as copyleft container services communicating exclusively over isolated network interfaces (Bolt/HTTP/Syslog) without linking into the Apache-2.0 application codebase.
