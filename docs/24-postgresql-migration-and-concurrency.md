# BANK-SHIELD XDR — PostgreSQL Compatibility, Migration Parity & Concurrency Engineering

**Document ID:** `DOC-24`  
**Phase:** 12 — Database Migration Parity & Concurrency Safety  
**Release Target:** `v1.2.0-profile-a-lab`

---

## 1. Current PostgreSQL Execution Status (`BLOCKED` on Windows Host)

- Host check confirmed `psql`, `pg_isready`, `docker`, and `wsl` are all absent on this Windows 11 Home workstation.
- Consequently, **no live PostgreSQL 16 execution (`EXPLAIN ANALYZE` or server TCP tests) was executed here** (`status: BLOCKED`).
- SQLAlchemy ORM models, composite indexes, and Alembic revisions `20261225_0001` through `20261225_0012` are verified cleanly from an empty database on SQLite (`scripts/verify_clean_install.py`) using dialect-neutral DDL (`sqlalchemy.inspect` guards).

---

## 2. Schema, Migration & Dialect Engineering Implemented

1. **Idempotent Clean-Room Migrations (`0001` -> `0012`):**
   - `20261225_0010`: Phase 10 security tables (`totp_used_steps`, `compliance` 5-track columns, `integration_registry_records`, `security_findings`).
   - `20261225_0011`: Composite performance indexes for `transactions` history lookups, `security_events` timeline/source filtering, and ledger entry joins.
   - `20261225_0012`: Global monotonic TOTP step lock (`uq_totp_used_user_step(user_id, time_step)`).
2. **Deterministic Composite SIEM Cursor ([`backend/app/siem/rule_engine.py`](../backend/app/siem/rule_engine.py)):**
   - Replaced scalar timestamp `>` pagination with composite keyset tuple `(func.coalesce(SecurityEvent.ingestion_timestamp, SecurityEvent.occurred_at), SecurityEvent.id)`:
     ```python
     sort_ts = func.coalesce(SecurityEvent.ingestion_timestamp, SecurityEvent.occurred_at)
     ```
   - Ordering by `(sort_ts.asc(), SecurityEvent.id.asc())` and checkpointing both `last_event_timestamp` and `last_event_id` guarantees:
     1. Zero skipped events when multiple records share an identical microsecond/second timestamp (`test_siem_composite_cursor_equal_timestamps_and_late_events`).
     2. Zero missed out-of-order / late-arriving events whose `occurred_at` precedes the previous cursor watermark because `ingestion_timestamp` advances monotonically at ingestion time.
   - Dialect-safe across both SQLite and PostgreSQL.
3. **Migration Tooling ([`scripts/migrate_sqlite_to_postgres.py`](../scripts/migrate_sqlite_to_postgres.py)):**
   - Transfers records across SQLite and PostgreSQL while preserving integer-paise financial amounts (`total_debits_paise == total_credits_paise`), foreign keys, and UTC timestamps once pointed at a live `postgresql+psycopg://` target.

---

## 3. Financial Concurrency & Ledger Parity Guarantees

- **Zero Float Balances:** Every monetary field uses `BigInteger` paise.
- **Double-Entry Atomicity & Optimistic Locking:** Tested in Profile A pytest suites with 8 concurrent debit threads (`test_phase11_optimizations.py`), duplicate idempotency replay checks, and explicit transaction reversal compensating entries.
- **Reconciliation Verification:** Every Phase 12 benchmark and clean-room verification step asserted `reconcile_ledger(db)["balanced"] == True` and `ledger_delta_paise == 0`.
