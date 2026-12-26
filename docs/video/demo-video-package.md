# BANK-SHIELD XDR — 7–10 Minute Technical Demonstration Video Package

> **Recording Status Note:** Screen recording / video encoding tools (`ffmpeg`, OBS) are not present on this headless Windows verification workspace; therefore, this package provides the complete synchronized production script, commands, shot list, and metadata without falsely claiming a pre-recorded `.mp4` exists.

---

## 1. Video Metadata & Thumbnail Specification

- **Video Title:** `BANK-SHIELD XDR: Open-Source AI Banking Cyber Defense, SIEM & Fraud Correlation Platform (Live Walkthrough)`
- **Target Runtime:** `08:45` (7–10 min range)
- **Video Description:**
  > Walk through **BANK-SHIELD XDR (`v1.3.0-profile-a-lab`)** — *Detect. Correlate. Investigate. Protect.*
  >
  > Built entirely with self-hosted open-source technologies and synthetic banking data, BANK-SHIELD XDR integrates a double-entry Maker-Checker core banking simulator, 84 SIEM/XDR detection rules, calibrated XGBoost + SHAP Fraud ML, NetworkX/Cytoscape mule account graphs, 28 unified cyber-fraud correlation rules, human-approved TOTP SOAR playbooks, and AES-256-GCM digital forensics.
  >
  > Timestamps:
  > 00:00 Introduction · 00:30 Banking Security Problem · 01:15 Architecture · 02:00 SOC UI & Threat Hunting · 03:00 AI Fraud & SHAP · 04:00 Mule Account Graph · 05:00 Unified Correlation · 06:00 SOAR & Forensics · 07:00 Security & Testing · 08:00 Profiles & Limitations · 09:00 Wrap-Up
- **Thumbnail Design Spec (`1280x720`, PNG):**
  - Background: `#101419` canvas with subtle `#394452` grid lines
  - Left 35%: Original SVG shield logo (`assets/logo/bank-shield-mark.svg`) + bold title `"BANK-SHIELD XDR"` (`#E6EDF3`) + tagline `"SIEM · FRAUD ML · MULE GRAPH · SOAR"` (`#00A9E5`)
  - Right 65%: Clean cropped UI frame from [`02-security-overview.png`](../../release/screenshots-v1.2/02-security-overview.png) & [`12-mule-account-graph.png`](../../release/screenshots-v1.2/12-mule-account-graph.png) framed by a `2px` `#00A9E5` border.

---

## 2. Synchronized Narration & Screen Sequence

| Time | Segment | Visual / UI Workspace | Exact Actions & Talking Points |
|---|---|---|---|
| `00:00–00:30` | **Project Introduction** | [`01-login.png`](../../release/screenshots-v1.2/01-login.png) -> [`23-dark-theme.png`](../../release/screenshots-v1.2/23-dark-theme.png) | Show login screen with synthetic lab notice & shield branding. Log in with RBAC + optional TOTP MFA; highlight dark/light enterprise theme toggle. |
| `00:30–01:15` | **Banking Security Problem** | `Banking Overview` -> `Maker-Checker Queue` | Explain why financial fraud (ATO, mule networks, insider abuse) spans both cyber telemetry and core banking flows, and why Maker-Checker + double-entry paise integrity cannot be bypassed by ML. |
| `01:15–02:00` | **System Architecture** | [`docs/16-architecture-diagrams.md`](../16-architecture-diagrams.md) / `Command Center` | Show `SOC Command Center & System Health`: 84 rules, 110 compliance controls, 18 integration registry statuses, and `Ledger Delta = 0 p`. |
| `02:00–03:00` | **SOC Dashboard & Threat Hunting** | `SOC Overview` -> `SIEM Events` -> `Threat Hunting & Policy` | Trigger synthetic scenario, inspect expanded normalized + raw JSON event drawer, execute bounded query `severity=HIGH OR source=AUTH` showing histogram buckets and HTTP 400 injection rejection. |
| `03:00–04:00` | **Fraud Detection & XAI** | `Fraud Intelligence` -> `XAI & Fraud Reviews` | Explain 32 point-in-time features, calibrated XGBoost/RF composite risk score, and per-feature SHAP waterfall attributions on a suspicious transfer. |
| `04:00–05:00` | **Mule Account Graph** | `Mule Account Graph` -> `AML Cases` | Explore `<= 80`-node Cytoscape neighborhood, inspect rapid pass-through edges, contrast against legitimate corporate merchant hub context, and inspect an AML case. |
| `05:00–06:00` | **Unified Correlation** | `Cyber-Fraud Correlation` -> `Unified Investigations` | Demonstrate how ATO + Fraud ML + Network telemetry merge via `CORR7-*` rules using `EvidenceDependencyGroup` without double-counting duplicate derived alerts. |
| `06:00–07:00` | **SOAR & Forensic Evidence** | `Incident Management` -> `Response Approvals` -> `Digital Forensics` | Escalate investigation to NIST CSF 2.0 incident, enter dual-control TOTP code to approve `HOLD_SYNTHETIC_TXN`, inspect AES-256-GCM encrypted vault artifact & custody chain, export PDF report. |
| `07:00–08:00` | **Security Controls & Testing** | Terminal split-screen (`scripts/run_flagship_scenarios.py`, `scripts/verify-release.ps1`) | Show Scenarios A–G passing, Ruff/Bandit/`pip-audit`/`npm audit` clean, Vitest, Playwright Chrome E2E, and `scripts/verify_clean_install.py` (`0.4s` isolated DR restore). |
| `08:00–09:00` | **Deployment Profiles & Limitations** | `Sources & Integrations` (`21-integration-health.png`) + `docker-compose.enterprise-lab.yml` | Highlight honest `LIVE_LAB_VERIFIED` (Profile A) vs `FIXTURE_VERIFIED`/`BLOCKED` (Profile B containers on Windows), and non-certification disclaimer. |
| `09:00–10:00` | **Conclusion & Future Work** | Slide 15 / GitHub repo view | Summarize key takeaways and next steps (Linux Profile B stack, HSM signing, external WORM anchors). |

---

## 3. Pre-Recording Commands Checklist

```powershell
# 1. Start fresh demo environment cleanly (optional confirmation)
.\scripts\reset-demo.ps1 -Force

# 2. Launch local backend + frontend UI
.\scripts\start.ps1
.\scripts\healthcheck.ps1

# 3. Verify Scenarios A-G live CLI output for terminal segment
.\.venv\Scripts\python.exe scripts\run_flagship_scenarios.py

# 4. Stop services cleanly after recording
.\scripts\stop.ps1
```
