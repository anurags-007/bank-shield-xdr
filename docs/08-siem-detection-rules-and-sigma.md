# BANK-SHIELD XDR — SIEM Normalization, Detection Rules & Sigma Compatibility

## 1. Event Schema Mapping (v1.0 -> v2.0 ECS/OCSF-Inspired)

| Canonical Column | v1.0 (Phase 2) | v2.0 (Phase 3) | Notes |
|---|---|---|---|
| `event_id` (`id`) | UUID | UUID | Primary key |
| `event_timestamp` (`occurred_at`) | UTC | UTC | Producer event time |
| `ingestion_timestamp` | `NULL` | UTC | SIEM collector receipt time |
| `source_type` | `banking_app` (default) | 18 adapters | `wazuh_json`, `suricata_eve`, `zeek_json`, `linux_auditd`, `windows_event_log`, `api_gateway`, `auth_log`, etc. |
| `source_name` | `bankshield-core` | Collector ID | Registered in `event_sources` |
| `event_category` (`category`) | `AUTH`, `BANKING`, etc. | Normalized | Uppercase category |
| `event_action` | `NULL` | Action verb | Normalized verb |
| `event_outcome` | `UNKNOWN` | `SUCCESS`/`FAILURE`/`BLOCKED` | Normalized outcome |
| `severity` | `INFO`..`CRITICAL` | `INFO`..`CRITICAL` | Mapped from Wazuh level / Suricata severity |
| `dedup_hash` | `NULL` | SHA-256 | Prevents duplicate ingestion |
| `raw_event_reference` | `NULL` | `sha256:<hash>` | Raw event integrity fingerprint |

## 2. Supported Sigma-Subset & YAML Rule Features

- **Parsing:** `yaml.safe_load` / `json.loads` only. Zero `eval`, `exec`, or arbitrary Python expressions.
- **Supported Sigma Keys:** `title`, `id`, `status`, `description`, `author`, `level`, `tags` (`attack.tXXXX`), `logsource`, `detection.selection` (with modifiers `|contains`, `|startswith`, `|endswith`, `|re`, list `IN` matching).
- **Supported Native Condition Operators:** `equals`, `not_equals`, `in`, `contains`, `startswith`, `endswith`, `regex` (bounded <= 128 chars, nested quantifiers rejected), `gt`, `gte`, `lt`, `lte`, `exists`, `all_of`, `any_of`, `not`.
- **Unsupported Sigma Syntax:** Complex multi-selection boolean algebra (`condition: sel1 and not (sel2 or 1 of filter*)`), `|base64offset`, `|windash`, `|cidr`, and timeframe aggregation expressions (`| count() by ...` — replaced by explicit `threshold_count`, `time_window_seconds`, and `group_by_fields`).

## 3. Detection Rule Inventory (42 Rules)

- **Authentication & Identity (11):** `BS-AUTH-001` .. `BS-AUTH-011`
- **Banking & Transaction Security (15):** `BS-BANK-001` .. `BS-BANK-015`
- **Insider & Administrative Security (8):** `BS-INS-001` .. `BS-INS-008`
- **API, Endpoint & Network Security (8):** `BS-NET-001` .. `BS-NET-008` (`BS-NET-006` and `BS-NET-007` remain in *Awaiting Source* until Suricata/Zeek/DNS telemetry arrives).
