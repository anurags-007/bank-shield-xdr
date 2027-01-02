# ADR-005: Multi-Tenant Organization Isolation & PostgreSQL Row-Level Security

- **Status:** Accepted (`v2.2.0-distributed-lab-rc.1`)
- **Date:** 2027-01-02
- **Context:** Supporting multiple banking tenants / SOC business units on a shared platform requires ironclad data separation across users, endpoint agents, security events, alerts, incidents, vulnerability findings, detection rules, threat intelligence, forensic evidence, saved searches, and audit logs.
- **Decision:**
  1. **Schema & Migration (`20270102_0019`):** Introduce `organizations` (default `"default-org"`) and mandatory indexed `org_id` columns across all tenant-scoped tables, cleanly backfilling legacy records.
  2. **Server-Enforced Tenant Context:** Every API request derives `org_id` exclusively from the authenticated `User.org_id` or `EndpointAgent.org_id` token—never trusting client-supplied `org_id` or `X-Organization-ID` headers without authorized cross-tenant `super_admin` verification (mismatches return `403 TENANT_BOUNDARY_VIOLATION` and generate an audit log entry).
  3. **PostgreSQL Row-Level Security (RLS):** Migration `0019` installs `ENABLE ROW LEVEL SECURITY` policies bound to `current_setting('app.current_org_id', true)` on PostgreSQL deployments alongside ORM-level scoping, protecting multi-tenant tables even under application query bugs when connected as a non-bypassing DB role.
- **Consequences:** Cross-tenant horizontal privilege escalation and IDOR/BOLA across organization boundaries are systematically blocked at both API and PostgreSQL layers.
