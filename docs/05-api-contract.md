# BANK-SHIELD XDR — API Contract (`/api/v1`)

All endpoints are versioned under `/api/v1`, emit/propagate `X-Correlation-ID`, enforce RBAC permissions, validate schemas via Pydantic v2 (`extra="forbid"`), and return structured error envelopes.

## 1. Standard Response & Error Envelopes

### Success Paginated Response
```json
{
  "items": [],
  "total": 0,
  "page": 1,
  "page_size": 25,
  "correlation_id": "req-..."
}
```

### Error Envelope
```json
{
  "error": {
    "code": "AUTH_FORBIDDEN",
    "message": "Insufficient permissions for requested operation.",
    "correlation_id": "req-...",
    "details": []
  }
}
```

### Standard Headers
- `Authorization: Bearer <access_token>`
- `X-Correlation-ID: <uuid>` (generated if omitted, echoed on all responses)
- `Idempotency-Key: <uuid>` (required on financial mutating requests)

---

## 2. Endpoint Groups (24 Required Groups)

| Group | Base Path | Key Endpoints | Target Phase |
|---|---|---|---|
| Auth | `/api/v1/auth` | `POST /login`, `POST /mfa/verify`, `POST /mfa/setup`, `POST /refresh`, `POST /logout`, `GET /me`, `GET /sessions`, `DELETE /sessions/{id}` | Phase 1 |
| Users | `/api/v1/users` | `GET /`, `POST /`, `GET /{id}`, `PATCH /{id}`, `POST /{id}/roles`, `POST /{id}/lock`, `POST /{id}/unlock` | Phase 1 |
| Roles | `/api/v1/roles` | `GET /`, `GET /permissions`, `GET /{id}` | Phase 1 |
| System | `/api/v1/system` | `GET /health`, `GET /health/deep`, `GET /metrics-summary`, `GET /audit-logs`, `POST /audit-logs/verify` | Phase 1 |
| Customers | `/api/v1/customers` | `GET /`, `POST /`, `GET /{id}`, `GET /{id}/devices`, `POST /{id}/devices` | Phase 2 (Done) |
| Accounts | `/api/v1/accounts` | `GET /`, `POST /`, `GET /{id}`, `GET /{id}/ledger`, `POST /{id}/status`, `POST /{id}/fund` | Phase 2 (Done) |
| Beneficiaries | `/api/v1/beneficiaries` | `GET /`, `POST /`, `POST /{id}/approve` | Phase 2 (Done) |
| Transactions | `/api/v1/transactions` | `POST /`, `GET /`, `GET /{id}`, `PATCH /{id}`, `POST /{id}/submit`, `POST /{id}/approve`, `POST /{id}/reject`, `POST /{id}/risk-review`, `POST /{id}/holds/release`, `POST /{id}/reverse` | Phase 2 (Done) |
| Approvals | `/api/v1/approvals` | `GET /pending`, `GET /history` | Phase 2 (Done) |
| Ledger | `/api/v1/ledger` | `GET /entries`, `POST /reconcile`, `GET /overview` | Phase 2 (Done) |
| Security Events | `/api/v1/security-events` | `POST /ingest`, `POST /ingest/batch`, `GET /`, `GET /export`, `GET /{id}`, `GET /stats` | Phase 3 (Done) |
| Simulation | `/api/v1/simulation` | `GET /profiles`, `POST /generate` | Phase 2 (Done) |
| Detection Rules | `/api/v1/detection-rules` | `GET /`, `POST /`, `GET /{id}`, `PATCH /{id}`, `POST /{id}/test`, `POST /{id}/enable`, `POST /{id}/disable`, `POST /replay`, `GET /{id}/versions` | Phase 3 (Done) |
| Alerts | `/api/v1/alerts` | `GET /`, `GET /{id}`, `POST /{id}/acknowledge`, `POST /{id}/assign`, `POST /{id}/classify`, `POST /{id}/severity`, `POST /{id}/notes`, `POST /{id}/escalate`, `POST /{id}/resolve`, `POST /{id}/close`, `POST /{id}/reopen`, `GET /{id}/evidence`, `GET /{id}/timeline`, `GET /suppressions/list`, `POST /suppressions` | Phase 3 (Done) |
| SIEM Ops & Integrations | `/api/v1/siem`, `/mitre`, `/integrations` | `GET /siem/overview`, `GET /siem/metrics`, `GET /siem/sources`, `POST /siem/process-pending`, `POST /siem/lab-scenarios/{name}`, `GET /siem/stream`, `GET /mitre/coverage`, `GET /integrations/health`, `POST /integrations/{id}/test` | Phase 3 (Done) |
| Fraud & Reviews | `/api/v1/fraud` | `POST /predict`, `GET /predictions`, `GET /transactions/{id}`, `GET /explanations/{id}`, `GET /overview`, `GET /reviews/pending`, `POST /reviews/{id}/approve`, `POST /reviews/{id}/reject`, `POST /reviews/{id}/feedback` | Phase 4 (Done) |
| Models & Drift | `/api/v1/models` | `GET /`, `POST /train`, `GET /training-runs`, `GET /{id}/metrics`, `POST /{id}/promote`, `POST /{id}/rollback`, `GET /drift`, `POST /drift/evaluate` | Phase 4 (Done) |
| Datasets | `/api/v1/datasets` | `GET /`, `POST /generate`, `GET /{id}/summary` | Phase 4 (Done) |
| Mule Accounts | `/api/v1/mule` | `GET /overview`, `GET /accounts`, `GET /accounts/{id}`, `GET /networks`, `GET /networks/{id}`, `GET /investigations`, `POST /investigations`, `POST /investigations/{id}/notes` | Phase 5 (Done) |
| Graph & Entity Resolution | `/api/v1/graph` | `GET /overview`, `GET /health`, `GET /neo4j/health`, `POST /neo4j/sync`, `POST /sync`, `GET /sync/status`, `GET /reconcile`, `POST /snapshots`, `GET /entities`, `GET /entities/{id}`, `GET /entities/{id}/neighbors`, `GET /relationships`, `GET /accounts/{id}/risk`, `POST /accounts/{id}/risk/override`, `GET /accounts/{id}/timeline`, `POST /paths/search`, `POST /analytics/run`, `GET /analytics/jobs`, `GET /detections`, `GET /detections/{id}`, `GET /communities`, `GET /communities/{id}`, `GET /metrics`, `GET /risk-policies`, `PATCH /risk-policies/{id}`, `GET /entity-resolution`, `POST /entity-resolution/{id}/review`, `POST /export`, `POST /ml/evaluate` | Phase 5 (Done) |
| AML Investigation | `/api/v1/aml` | `GET /cases`, `POST /cases`, `GET /cases/{id}`, `POST /cases/{id}/notes`, `POST /cases/{id}/assign`, `POST /cases/{id}/escalate`, `POST /cases/{id}/submit-review`, `POST /cases/{id}/approve`, `POST /cases/{id}/close`, `POST /cases/{id}/reopen`, `POST /cases/{id}/reports`, `GET /reports/{id}` | Phase 5 (Done) |
| UEBA | `/api/v1/ueba` | `GET /profiles`, `GET /anomalies`, `GET /insider-threats`, `GET /ato-risks` | Phase 6 |
| Threat Intel | `/api/v1/threat-intelligence` | `GET /indicators`, `POST /indicators` | Phase 3 (Done) / Phase 6 |
| Risk | `/api/v1/risk` | `GET /accounts/{id}`, `GET /transactions/{id}`, `GET /policies`, `PATCH /policies/{id}` | Phase 4 (Done) / Phase 7 |
| Incidents | `/api/v1/incidents` | `POST /`, `GET /`, `GET /{id}`, `PATCH /{id}/status`, `POST /{id}/notes`, `POST /{id}/classify` | Phase 8 |
| Evidence | `/api/v1/evidence` | `POST /collect`, `GET /{id}`, `POST /{id}/verify`, `GET /{id}/export` | Phase 8 |
| Playbooks | `/api/v1/playbooks` | `GET /`, `POST /{id}/execute`, `GET /executions`, `POST /response-approvals/{id}/approve`, `POST /response-approvals/{id}/reject` | Phase 8 |
| Compliance | `/api/v1/compliance` | `GET /controls`, `PATCH /controls/{id}`, `GET /gaps`, `GET /export` | Phase 9 |
| Reports | `/api/v1/reports` | `GET /soc-summary`, `POST /generate`, `GET /{id}/download` | Phase 9 |
| Live Stream | `/api/v1/stream` | `GET /events` (SSE with JWT auth) | Phase 1 / 3 |
| Endpoint Agents, FIM & Vuln | `/api/v1/agents`, `/fim`, `/assets` | `POST /agents/enrollment-tokens`, `POST /agents/enroll`, `POST /agents/register`, `POST /agents/heartbeat`, `POST /agents/inventory`, `POST /fim/policies`, `POST /fim/baselines/approve`, `GET /assets/{id}/sbom` | v2.1 (`0014`–`0018`) |
| Distributed Pipeline, OCSF Search & Multi-Tenancy | `/api/v1/distributed` | `GET /pipeline-health`, `POST /search/events`, `GET /search/explorer`, `GET /saved-searches`, `POST /saved-searches`, `POST /broker/dlq-replay`, `POST /opensearch/flush-outbox`, `POST /ocsf/normalize`, `GET /organizations`, `POST /organizations`, `GET /worker/checkpoint`, `POST /worker/heartbeat` | v2.2 (`0019`) |
