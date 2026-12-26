# BANK-SHIELD XDR — Editable Architecture Diagram Sources (§14 Index)

All 18 Mermaid architecture, deployment, data-flow, security, and database diagrams representing the actual implemented architecture are maintained in editable Markdown/Mermaid form in:

- **[`docs/16-architecture-diagrams.md`](../16-architecture-diagrams.md)**

---

## Mapping to Required Phase 13 Architecture Diagrams (§14)

| # | Required Diagram | Location in `docs/16-architecture-diagrams.md` | Implementation Status Label |
|---|---|---|---|
| 1 | System Architecture | Diagram 1: *Platform Logical Architecture* | Implemented (Profile A) |
| 2 | Deployment Architecture | Diagram 2: *Deployment Topology (Profiles A, B, and C)* | Profile A Live / Profile B Config / Profile C Ref |
| 3 | Banking Transaction Lifecycle | Diagram 4: *Maker-Checker Transaction State Machine* | Implemented & Tested |
| 4 | Financial Ledger Architecture | Diagram 3: *Double-Entry Ledger & Maker-Checker Transaction Flow* | Implemented & Tested (`DELTA=0`) |
| 5 | SIEM Ingestion Pipeline | Diagram 5: *SIEM Ingestion, Normalization, Detection & Correlation Pipeline* | Implemented & Tested (`100k`) |
| 6 | Detection Rule Processing | Diagram 6: *Safe YAML/Sigma Rule Execution & Deduplication* | Implemented (`84` rules) |
| 7 | Fraud ML Pipeline | Diagram 7: *Point-in-Time Fraud ML Training, Scoring & SHAP Pipeline* | Implemented & Tested |
| 8 | Mule Graph Architecture | Diagram 8: *Financial Knowledge Graph & Mule Detection Pipeline* | NetworkX Live / Neo4j Optional |
| 9 | Unified Cyber-Fraud Correlation | Diagram 9: *Phase 7 Anti-Double-Counting Signal Lineage & Correlation* | Implemented (`28` rules) |
| 10 | SOAR Execution Lifecycle | Diagram 10: *Dual-Control SOAR Playbook & Approval Gate* | Implemented (`15` playbooks) |
| 11 | Incident Response Workflow | Diagram 11: *17-State NIST CSF 2.0 Incident Lifecycle* | Implemented & Tested |
| 12 | Evidence Chain of Custody | Diagram 12: *Forensic Vault Integrity, Legal Hold & Chain of Custody* | Implemented (AES-256-GCM) |
| 13 | Authentication and Authorization | Diagram 13: *Argon2id + Global TOTP Step Lock + 12-Role RBAC* | Implemented & Remediated |
| 14 | Zero Trust Architecture | Diagram 14: *Runtime Zero Trust & OIDC JWKS Decision Flow* | Implemented & Tested |
| 15 | Backup and Disaster Recovery | Diagram 15: *Encrypted Backup & 13-Stage Isolated Recovery* | Implemented (`0.438s` RTO) |
| 16 | Database Entity Relationship Diagram | [`docs/04-database-er-diagram.md`](../04-database-er-diagram.md) + Diagram 16 | Implemented (`0001`–`0012`) |
| 17 | Trust Boundaries and Threat Model | [`security/threat-model/STRIDE-threat-model.md`](../../security/threat-model/STRIDE-threat-model.md) + Diagram 17 | Implemented & Documented |

> **SVG / Render Export:** Any standard Mermaid renderer (`mmdc` CLI or VS Code / GitHub Markdown preview) renders these source blocks directly into SVG/PNG without modifying source structure. Since `mmdc` (`mermaid-cli`) is not pre-installed globally on this Windows host, editable Mermaid source blocks are authoritative and synced with `docs/16-architecture-diagrams.md`.
