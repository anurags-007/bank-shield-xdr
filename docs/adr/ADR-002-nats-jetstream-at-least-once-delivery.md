# ADR-002: NATS JetStream At-Least-Once Event Delivery & Idempotent Consumers

- **Status:** Accepted (`v2.2.0-distributed-lab-rc.1`)
- **Date:** 2027-01-02
- **Context:** Direct HTTP delivery drops or blocks agents during backend restarts or bursts unless buffered locally per endpoint. Distributed multi-worker consumption requires replayability, per-tenant isolation, consumer groups, bounded redelivery, and dead-letter handling.
- **Decision:** Adopt **NATS JetStream** (Apache-2.0 `nats:2.10-alpine`, Go client `github.com/nats-io/nats.go`) as the optional distributed event backbone:
  - **Subject Hierarchy:** `bsx.events.<org_id>.<source_type>` and dead-letter subject `bsx.dlq.<org_id>` enable tenant-scoped NATS ACLs and filtered subscriptions.
  - **Stream Retention & Dedup:** `BSX_EVENTS` (`StorageType: File`, configurable `MaxAge`, `MaxBytes`, `MaxMsgs`, `Duplicates` window using `Nats-Msg-Id = sha256(org_id + event_dedup_hash)`).
  - **Delivery Semantics:** **At-least-once delivery** with pull consumer groups (`MaxAckPending`, `AckWait`, `MaxDeliver`). Failed messages are `NakWithDelay()` retried up to `MaxDeliver` and routed to `BSX_DLQ` + backend `DeadLetterEvent` on exhaustion via `Term()`.
  - **Downstream Idempotency:** All consumers enforce deterministic SHA-256 `(org_id, dedup_hash)` deduplication and worker checkpoint persistence so duplicate deliveries never create duplicate stored events or duplicate alerts.
- **Profile A Alternative:** Direct Go collector -> FastAPI `/api/v1/security-events/ingest/batch` with disk WAL spooling (`internal/spool`) preserves zero silent loss without running `nats-server`.
- **Consequences:** Broker outages never lose acknowledged gateway events (gateway buffers to disk WAL); consumer restarts resume cleanly without gaps.
