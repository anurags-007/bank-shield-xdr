# BANK-SHIELD XDR v1.3.0-profile-a-lab Release Notes

**Release Date:** 2026-12-27  
**Baseline:** `v1.2.0-profile-a-lab` (`74d62c4`, tag `phase13-start-checkpoint`)  
**Tagline:** *Detect. Correlate. Investigate. Protect.*

## What's New in Phase 13 (Packaging, Demonstrations & Technical Assurance)
1. **Unified Branding & First-Time Onboarding:**
   - Added original minimal shield SVG brand assets (`assets/logo/bank-shield-mark.svg`, `bank-shield-logo.svg`, [`BrandLogo.tsx`](../frontend/src/components/soc/BrandLogo.tsx)) and updated favicon/login/shell titles across UI and docs with zero vendor logos.
   - Added non-blocking dismissible [`OnboardingGuide.tsx`](../frontend/src/components/soc/OnboardingGuide.tsx) + header `Guide` walkthrough button guiding first-time users across synthetic generation, SIEM, Threat Hunting, SHAP Fraud ML, Mule Graphs, SOAR, and honest integration statuses without relaxing authentication.
2. **One-Command Installation & Safe Demo Lifecycle:**
   - Upgraded [`scripts/setup.ps1`](../scripts/setup.ps1) and [`scripts/setup.sh`](../scripts/setup.sh) (prerequisite, RAM, disk checks, isolated `.venv`, random safe `.env` generation without hardcoding secrets or overwriting prior DBs, Alembic `0001 -> 0012`, Vite build, optional `-Start` / `--start`).
   - Added [`scripts/reset-demo.ps1`](../scripts/reset-demo.ps1) and [`scripts/reset-demo.sh`](../scripts/reset-demo.sh) with mandatory confirmation (`RESET-DEMO`) and automatic pre-reset DB backups.
3. **Flagship Scenarios A–G & Complete `100k` SIEM Validation:**
   - Added [`scripts/run_flagship_scenarios.py`](../scripts/run_flagship_scenarios.py) executing Scenarios A–G (`benchmarks/phase13-scenarios-results.json`, `7/7 PASSED`, `DELTA_PAISE=0`).
   - Expanded SIEM validation (`benchmarks/run_phase13_validation.py`) to `102,001` submitted events (`100,001` accepted including identical, out-of-order & 6h late timestamps, `1,000` duplicated ignored, `1,000` DLQ rejected, worker mid-drain crash & checkpoint restart with `0` skipped events, `20` generated alerts, `9,115.52 EPS`) plus pooled TCP tiers (`15c p95 = 155.88 ms`), Maker transactional workload (`50/50 201 Created`, `p95 = 22.93 ms`), and `120s` mixed soak (`0` errors).
4. **Comprehensive Documentation, White Paper PDF, OpenAPI & GitHub Portfolio Package:**
   - Added `docs/27`–`docs/40`, printable `docs/33-security-whitepaper.pdf`, `mkdocs.yml`, sanitized `docs/api/openapi.v1.json` (`317` paths) + Postman collection (`341` requests), 112-rule Detection Engineering Handbook (`84` SIEM + `28` CORR7), 105-question code-grounded Interview Guide, Source Code Learning Guide, 15-slide presentation deck, video production package, resume/LinkedIn kit, hardened `.github/workflows/devsecops.yml`, `CODE_OF_CONDUCT.md`, and GitHub issue/PR templates.
   - Redacted 3 Phase 11 local username path artifacts caught during pre-publication hygiene scan.
