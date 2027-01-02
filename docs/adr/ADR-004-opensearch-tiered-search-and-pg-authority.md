# ADR-004: OpenSearch Log Indexing Strategy & Authoritative PostgreSQL Boundary

- **Status:** Accepted (`v2.2.0-distributed-lab-rc.1`)
- **Date:** 2027-01-02
- **Context:** Full-text ad-hoc `LIKE` searches and multi-million-row event retention inside transactional RDBMS tables degrade OLTP banking and case workflows. Conversely, search engines are eventually consistent and unsuitable as financial or RBAC/audit ledgers.
- **Decision:**
  - **PostgreSQL Authoritative Scope:** Banking accounts, double-entry `ledger_entries` (`DELTA_PAISE = 0`), transactions, Maker-Checker approvals, IAM/RBAC, incidents, SOAR approvals, vulnerability lifecycle, and tamper-evident hash-chained `audit_logs` remain strictly synchronous and authoritative in PostgreSQL (or SQLite WAL in Profile A).
  - **OpenSearch Optional Scope:** Security event copies are indexed into time-based, tenant-namespaced daily indices (`bsx-events-<org_slug>-YYYY.MM.DD`) managed by Index State Management (ISM) hot/warm/delete lifecycle policies and periodic snapshot configs.
  - **Fail-Safe Indexing & Search Controls:** Indexing uses an outbox/retry queue (`SearchIndexOutbox`) so OpenSearch outages never reject ingestion; all searches enforce server-injected `term: {"org_id": ...}`, query timeouts (`5s`), max page size (`<= 200`), and regex/wildcard bounds. When OpenSearch is unconfigured (`NOT_CONFIGURED`), search degrades transparently to org-scoped SQL queries.
- **Consequences:** Horizontal log search scalability without compromising financial correctness or Profile A local usability.
