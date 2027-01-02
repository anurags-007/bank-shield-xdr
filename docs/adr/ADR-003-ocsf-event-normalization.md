# ADR-003: OCSF-Aligned Telemetry Normalization & Backward Compatibility

- **Status:** Accepted (`v2.2.0-distributed-lab-rc.1`)
- **Date:** 2027-01-02
- **Context:** BANK-SHIELD XDR v2.1 normalizes events using a custom ECS/OCSF-inspired flat schema (`schema_version = "2.0"`). Integrating diverse telemetry sources (Windows Event Logs, Sysmon, Linux auth/auditd, Wazuh, Suricata, Zeek, firewall, DNS, IdP, and banking audit logs) in a distributed pipeline requires consistent class/category IDs and tenant provenance without breaking existing SIEM rules or database queries.
- **Decision:** Implement an **OCSF v1.3-aligned normalization layer** in Rust (`bsx_core::ocsf`) and Python (`app.siem.ocsf` / `app.siem.normalizer`) producing canonical OCSF fields inside structured event payloads while populating all existing v2.0 relational columns:
  - Maps `source_type` across 11+ canonical telemetry domains to OCSF classes (`2001` Security Finding, `2004` Detection Finding, `3002` Authentication, `1007` Process Activity, `4001` Network Activity, `4003` DNS Activity, `3005` Account Change, `6003` API Activity).
  - Preserves source provenance (`source_type`, `source_name`, `org_id`, `agent_id`), UTC ISO-8601 `time`, `severity_id` (`1..5`), `schema_version = "2.2-ocsf"`, and legacy attributes (`event_type`, `category`, `severity`, `ip_address`, `hostname`, `process_name`).
- **Consequences:** Existing detection rules and UI tables continue working identically while enterprise log search and cross-source correlation gain uniform OCSF indexing fields.
