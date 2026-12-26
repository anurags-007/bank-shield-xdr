# BANK-SHIELD XDR — Enterprise SOC UI Design System (Phase 12)

> **Attribution & Scope Notice:** The interaction architecture and token system of BANK-SHIELD XDR v1.2 are *inspired* by enterprise security operations patterns seen in Wazuh Dashboard, Splunk Enterprise Security, Splunk Search & Reporting, and OpenSearch Dashboards. BANK-SHIELD XDR uses **no proprietary Splunk source code, logos, trademarks, or branding assets** and does not claim affiliation with Wazuh, Inc. or Splunk LLC.

---

## 1. Enterprise SOC Interaction & Layout Patterns

| Pattern | Inspired Reference | BANK-SHIELD XDR Adoption |
| :--- | :--- | :--- |
| **Global Application Shell** | Wazuh Main Top Bar + Splunk App Bar | Persistent 48 px top utility bar (logo, active workspace pill, global search shortcut, `TimeRangePicker`, refresh interval, integration health dot, theme switcher, operator role/session chip, logout) paired with a collapsible, grouped 240 px left navigation sidebar. |
| **Domain Grouping** | Wazuh Security Operations / Threat Intel Modules | Navigation grouped into **6 analyst-centric pillars**: `Security Operations`, `Fraud Intelligence`, `Banking Operations`, `Incident Response`, `Governance`, and `Administration`. |
| **Search & Threat Hunting** | Splunk Search & Reporting (`Search` + Timeline + Field Sidebar) | Dedicated monospace structured query bar (`field=value`, `field!=value`, `field>=num`, `AND`/`OR`), validated server-side (no arbitrary SQL/Python), paired with event timeline histogram, field frequency stats, and expandable raw JSON event inspector. |
| **Alert & Incident Review** | Splunk ES Incident Review | Dense interactive table (`Alert ID`, `Timestamp`, `Rule`, `Severity`, `Risk`, `Confidence`, `Entity`, `Source`, `MITRE`, `Owner`, `Status`, `SLA`) opening a right-side `InvestigationDrawer` with rationale, timeline, evidence, notes, and state-change actions. |
| **MITRE ATT&CK Coverage** | Wazuh MITRE ATT&CK Module | Tactic columns with technique cards distinguishing `Configured`, `Telemetry Observed`, and `Awaiting Data Source` rules—never overstating full technique coverage from a single rule. |
| **Theme Discipline** | Wazuh / Splunk Dark Console (`#101419`) & Light Mode (`#F4F6F8`) | Flat 1 px bordered panels (`4–6 px` radius), zero glassmorphism, zero neon glow, zero gradients, zero decorative emoji, strict tabular monospace numbers/IPs/IDs, and comfortable/compact table density toggle. |

---

## 2. Design Token System (CSS Custom Properties)

Implemented in [`frontend/src/index.css`](../frontend/src/index.css) and mapped in [`frontend/tailwind.config.js`](../frontend/tailwind.config.js):

| Semantic Token | CSS Variable | Default Dark (`html.dark`) | Optional Light (`:root`) |
| :--- | :--- | :--- | :--- |
| Application background | `--bs-bg-app` | `#101419` | `#F4F6F8` |
| Sidebar background | `--bs-bg-sidebar` | `#171C24` | `#E9EDF2` |
| Header background | `--bs-bg-header` | `#171C24` | `#FFFFFF` |
| Panel background | `--bs-bg-panel` | `#1F2630` | `#FFFFFF` |
| Elevated surface | `--bs-bg-elevated` | `#252D38` | `#F8FAFC` |
| Table header | `--bs-bg-table-header` | `#29323E` | `#E8EDF3` |
| Hover surface | `--bs-bg-hover` | `#303B49` | `#EDF2F7` |
| Subtle border | `--bs-border` | `#394452` | `#D3DAE3` |
| Primary text | `--bs-text-primary` | `#E6EDF3` | `#1F2937` |
| Secondary text | `--bs-text-secondary` | `#9BA8B8` | `#526171` |
| Muted text | `--bs-text-muted` | `#788594` | `#64748B` |
| Primary accent | `--bs-accent` | `#00A9E5` | `#007CA8` |
| Secondary accent | `--bs-accent-secondary` | `#65A637` | `#3F7D24` |
| Selected navigation | `--bs-nav-selected` | `#293A49` | `#DCEAF5` |
| Severity — Critical | `--bs-critical` | `#E53935` | `#C62828` |
| Severity — High | `--bs-high` | `#F28C28` | `#C65D07` |
| Severity — Medium | `--bs-medium` | `#EAC54F` | `#9A6B00` |
| Severity — Low | `--bs-low` | `#65A637` | `#2E6B1E` |
| Informational | `--bs-info` | `#00A9E5` | `#007CA8` |
| Success | `--bs-success` | `#65A637` | `#2E6B1E` |

*(Contrast note: Light-mode severity foreground tokens are darkened—e.g. `#9A6B00` for Medium, `#2E6B1E` for Low/Success—to preserve >= 4.5:1 WCAG 2.2 AA contrast against `#FFFFFF`.)*

---

## 3. Typography, Radius & Density Scale

- **Sans Stack (Offline-Safe):** `"Inter", "Open Sans", "Segoe UI", system-ui, -apple-system, sans-serif`
- **Monospace Stack:** `"JetBrains Mono", "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` (applied to IPs, event IDs, SHA-256 hashes, TXN refs, rule codes, JSON, search expressions, and timestamps).
- **Type Scale:** App title `18 px`, Page heading `20–22 px`, Section heading `14 px`, Body/controls `13 px`, Table rows `12 px`, Metadata `11 px`, KPI values `24–28 px` (`tabular-nums`).
- **Border Radius:** Strictly `4 px` (`rounded`) and `6 px` (`rounded-md`) across panels, inputs, badges, and buttons.
- **Density Modes:** Global toggle (`compact` `py-1 px-2` vs `comfortable` `py-2 px-3`) persisted in `localStorage`.

---

## 4. Restricted Search Grammar (Threat Hunting)

The Threat Hunting workspace accepts a safe, deterministic field-expression subset (NOT Splunk SPL and NOT SQL):
- Key-value clauses: `source=AUTH`, `severity=CRITICAL`, `severity!=LOW`, `risk>=75`, `risk<=50`, `entity=CUST-*` or bare search keyword (`txn_001` / `10.0.0.5`).
- Boolean combinators: space-delimited `AND` (default) or explicit `OR` between top-level clauses (max 12 clauses, max query length 512 chars).
- Server-side validation in `backend/app/correlation/investigations_engine.py` rejects disallowed operators, subqueries, or oversized clauses with HTTP `400`, enforcing `limit <= 100`.
