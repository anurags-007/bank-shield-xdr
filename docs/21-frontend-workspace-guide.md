# BANK-SHIELD XDR — Enterprise Frontend Workspace & Design Guide (v1.2)

**Document ID:** `DOC-21`  
**Phase:** 12 — Enterprise SOC Frontend Redesign & Investigation UX  
**Release Target:** `v1.2.0-profile-a-lab`

---

## 1. Global Navigation Shell & Layout

Implemented in [`frontend/src/components/SocLayout.tsx`](../frontend/src/components/SocLayout.tsx) backed by [`frontend/src/contexts/SocWorkspaceContext.tsx`](../frontend/src/contexts/SocWorkspaceContext.tsx):

- **Top Utility Bar (sticky 48 px):**
  - **Brand & Simulation Context:** `BANK-SHIELD XDR · SIMULATION MODE · V1.2 LAB` button returning to `#command-center`.
  - **Active Group & Breadcrumb:** Displays current sidebar group and module hash (`#soc-overview`, `#mule-graph`, etc.).
  - **Global Search Bar:** Accepts search input and navigates to `#threat-hunting` on submit.
  - **Global Time Range Picker (`TimeRangePicker`):** Synchronizes `15m`, `30m`, `1h`, `4h`, `12h`, `24h`, `7d`, `30d`, or `Custom` window state globally.
  - **Auto-Refresh & Timezone Controls:** Live Pause/Resume (`15s` / `30s` / `60s`), manual trigger, and `IST` / `UTC` selector (`bankshield_tz` in `localStorage`).
  - **Lab Health Pill & Alerts Bell:** Quick jump to `Sources & Integrations` (`#siem-integrations`) and `Security Alerts` (`#security-alerts`).
  - **Theme Toggle:** Persisted Dark (`#101419`) default vs Light (`#F4F6F8`) mode (`bankshield_theme` in `localStorage`), dynamically updating CSS custom properties across panels, tables, SVG charts, and Cytoscape graphs.
  - **Operator Profile & Logout:** MFA status dot (`mfa_enabled`), primary RBAC role, link to `#operator-security`, and active session revocation on logout.

- **Collapsible Left Sidebar (`w-60` expanded / `w-14` icon rail):**
  1. **SECURITY OPERATIONS:** `Command Center`, `SOC Overview`, `Threat Hunting & Policy`, `SIEM Events`, `Security Alerts`, `Detection Rules`, `MITRE ATT&CK`, `Endpoint Security`, `Network Security`, `API Security`, `Sources & Integrations`.
  2. **FINANCIAL CRIME & GRAPH:** `Fraud Intelligence`, `XAI & Fraud Reviews`, `Mule Account Graph`, `AML Cases & Reports`, `Graph Analytics & Neo4j`, `Account Takeover`, `Insider Threats`, `Cyber-Fraud Correlation`.
  3. **BANKING OPERATIONS:** `Banking Overview`, `Customers & Accounts`, `Live Transactions`, `Maker-Checker Queue`, `Ledger & Reconcile`.
  4. **INCIDENT RESPONSE:** `Unified Investigations`, `Incident Management`, `SOAR Playbooks`, `Response Approvals`, `Digital Forensics`, `Reports`.
  5. **GOVERNANCE:** `CISO & Enterprise GRC`, `Compliance & Controls`, `Zero Trust, Vault & DPDP`, `Observability, DR & SBOM`.
  6. **PLATFORM & SYSTEM:** `ML Models & Drift`, `System Health`, `Administration`, `MFA & Sessions`, `Synthetic Generator`.

All sidebar modules enforce permission-based visibility (`requiredAnyPermissions`) while backend APIs independently enforce server-side RBAC, object-level access controls, and TOTP step-up verification.

---

## 2. Shared Component Library (`frontend/src/components/soc/`)

| Module | Exported Components | Purpose |
|---|---|---|
| `LayoutPrimitives.tsx` | `PageHeader`, `DashboardPanel`, `MetricCard`, `FilterBar`, `SearchBar`, `TimeRangePicker`, `DetailDrawer`, `SplitPane` | High-density flat panels (`border-bs-border`, `4px–6px` radius), monospace KPI figures, global controls, expandable detail drawers |
| `DataTable.tsx` | `DataTable`, `DataColumn` | Client/server sortable columns, comfortable/compact density toggle, optional column visibility selector, expandable raw JSON/detail rows (`Expand row details`), tabular pagination |
| `StatusBadges.tsx` | `SeverityBadge`, `StatusBadge`, `RiskIndicator`, `SimulationIndicator`, `IntegrationStatus` | Unified severity tokens (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`), composite risk bars, explicit `SYNTHETIC LAB · SIMULATED DATA` badge, honest `LIVE_LAB_VERIFIED` / `FIXTURE_VERIFIED` / `BLOCKED` / `NOT_CONFIGURED` status pills |
| `Charts.tsx` | `ChartPanel`, `TimeSeriesChart`, `HorizontalBarChart`, `DonutChart`, `HistogramChart` | Theme-reactive SVG visualizations using `var(--bs-*)` tokens with interactive filter callbacks |
| `Inspectors.tsx` | `JsonViewer`, `EventInspector`, `TimelineView`, `EvidenceViewer` | Safe JSON formatter (`<pre>`), redacted raw/normalized field tabs, chronological timelines, hash/custody evidence inspection |
| `States.tsx` | `LoadingSkeleton`, `EmptyState`, `ErrorState`, `PermissionGuard` | Consistent loading skeletons, explicit empty states (`Unavailable` instead of synthetic fallback zeros), retryable error panels, RBAC access notices |

---

## 3. Analyst Investigation Workflows

1. **SIEM Triage & Threat Hunting:** Analysts move seamlessly from `SOC Overview` (`#soc-overview`) alert severity charts into `Security Alerts` (`#security-alerts`) or `SIEM Events` (`#siem-events`) with expandable normalized/raw JSON inspection, or execute bounded query expressions (`severity=CRITICAL AND source_module=FRAUD`) in `Threat Hunting & Policy` (`#threat-hunting`), backed by server-side strict allowlist parsing (`_parse_restricted_hunt_query`) and histogram timelines.
2. **Fraud + Graph + AML:** Clicking a scored transaction in `Fraud Intelligence` (`#fraud-intelligence`) passes the selected ID directly into `XAI & Fraud Reviews` (`#fraud-investigation`) for SHAP feature attribution and analyst disposition, and links into bounded `Mule Account Graph` (`#mule-graph`, `<= 80` visible Cytoscape nodes) and `AML Cases & Reports` (`#aml-cases`).
3. **Banking Maker-Checker & Ledger:** Makers submit transactions (`#live-transactions`), independent Checkers approve/reject with TOTP step-up verification in `Maker-Checker Queue` (`#maker-checker`), and ledger parity (`DELTA = 0 paise`) is audited in `Ledger & Reconcile` (`#ledger-explorer`).
4. **Incident Response, SOAR & GRC:** Correlated `Unified Investigations` (`#investigations-hub`) escalate into governed `Incident Management` (`#incidents`), `SOAR Playbooks` (`#soar-playbooks`), `Response Approvals` (`#response-approvals`), encrypted `Digital Forensics` (`#digital-forensics`), and `CISO & Enterprise GRC` (`#ciso-overview` / `#compliance`).
