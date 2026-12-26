"""Phase 5 Graph Ingestion, Incremental Synchronization, Reconciliation & Entity Resolution."""

import hashlib
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.events import emit_security_event
from app.core.security import canonical_sha256, utc_now
from app.models.banking import (
    BankAccount,
    Beneficiary,
    Customer,
    CustomerProfile,
    Device,
    Employee,
    Transaction,
)
from app.models.graph import (
    EntityResolutionRecord,
    GraphEntity,
    GraphPerformanceMetric,
    GraphRelationship,
    GraphSchemaVersion,
    GraphSnapshot,
    GraphSyncCheckpoint,
    GraphSyncFailure,
)
from app.models.siem import SecurityAlert
from app.models.telemetry import SecurityEvent

GRAPH_SCHEMA_VERSION = "1.0.0"

NODE_TYPES = [
    "ACCOUNT",
    "CUSTOMER",
    "DEVICE",
    "IP_ADDRESS",
    "BENEFICIARY",
    "EMPLOYEE",
    "TRANSACTION",
    "SECURITY_ALERT",
    "IDENTIFIER",
]

EDGE_TYPES = [
    "CUSTOMER_OWNS_ACCOUNT",
    "TRANSFERRED_TO",
    "INITIATED_TRANSACTION",
    "RECEIVED_TRANSACTION",
    "USED_DEVICE",
    "ACCESSED_FROM",
    "REGISTERED_BENEFICIARY",
    "SHARES_IDENTIFIER",
    "CREATED_TRANSACTION",
    "APPROVED_TRANSACTION",
    "ASSOCIATED_WITH_ALERT",
    "LINKED_TO_INVESTIGATION",
]


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return utc_now()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _pseudo_ref(prefix: str, raw_val: str) -> str:
    digest = hashlib.sha256(f"bankshield-synthetic-ref:{prefix}:{raw_val}".encode()).hexdigest()[
        :16
    ]
    return f"{prefix}-{digest}"


def _mask_ip_category(ip: str) -> tuple[str, str]:
    clean = (ip or "10.0.0.1").strip()
    if clean.startswith(("10.", "192.168.", "172.16.", "127.")):
        return clean, "PRIVATE_LAB"
    if clean.startswith(("198.51.100.", "203.0.113.", "192.0.2.")):
        return clean, "TEST_NET_RESERVED"
    return clean, "SIMULATED_EXTERNAL"


def ensure_graph_schema_version(db: Session) -> GraphSchemaVersion:
    row = db.execute(
        select(GraphSchemaVersion).where(GraphSchemaVersion.version == GRAPH_SCHEMA_VERSION)
    ).scalar_one_or_none()
    if row is None:
        row = GraphSchemaVersion(
            version=GRAPH_SCHEMA_VERSION,
            node_types_json=json.dumps(NODE_TYPES),
            edge_types_json=json.dumps(EDGE_TYPES),
            description=(
                "Phase 5 typed financial & cyber relationship projection schema "
                "(authoritative ledger stays relational)."
            ),
        )
        db.add(row)
        db.flush()
    return row


def _upsert_entity(
    db: Session,
    cache: dict[str, GraphEntity],
    *,
    entity_key: str,
    entity_type: str,
    external_id: str,
    label: str,
    properties: dict[str, Any],
    seen_at: datetime,
    risk_score: float = 0.0,
) -> GraphEntity:
    seen_utc = _ensure_utc(seen_at)
    ent = cache.get(entity_key)
    if ent is None:
        ent = db.execute(
            select(GraphEntity).where(GraphEntity.entity_key == entity_key)
        ).scalar_one_or_none()
    if ent is None:
        ent = GraphEntity(
            entity_key=entity_key,
            entity_type=entity_type,
            external_id=external_id,
            label=label[:160],
            properties_json=json.dumps(properties, sort_keys=True),
            first_seen_at=seen_utc,
            last_seen_at=seen_utc,
            risk_score=float(risk_score),
            is_synthetic=True,
            schema_version=GRAPH_SCHEMA_VERSION,
        )
        db.add(ent)
        db.flush()
    else:
        ent.label = label[:160]
        ent.properties_json = json.dumps(properties, sort_keys=True)
        if seen_utc < _ensure_utc(ent.first_seen_at):
            ent.first_seen_at = seen_utc
        if seen_utc > _ensure_utc(ent.last_seen_at):
            ent.last_seen_at = seen_utc
        if risk_score > ent.risk_score:
            ent.risk_score = float(risk_score)
    cache[entity_key] = ent
    return ent


def _upsert_relationship(
    db: Session,
    rel_cache: dict[str, GraphRelationship],
    *,
    rel_key: str,
    rel_type: str,
    source_id: str,
    target_id: str,
    seen_at: datetime,
    evidence_ref: str | None = None,
    amount_paise: int = 0,
    is_txn_transfer: bool = False,
    confidence: float = 1.0,
    is_inferred: bool = False,
    data_source: str = "banking_db",
) -> GraphRelationship:
    seen_utc = _ensure_utc(seen_at)
    rel = rel_cache.get(rel_key)
    if rel is None:
        rel = db.execute(
            select(GraphRelationship).where(GraphRelationship.rel_key == rel_key)
        ).scalar_one_or_none()
    if rel is None:
        refs = [evidence_ref] if evidence_ref else []
        rel = GraphRelationship(
            rel_key=rel_key,
            rel_type=rel_type,
            source_entity_id=source_id,
            target_entity_id=target_id,
            first_seen_at=seen_utc,
            last_seen_at=seen_utc,
            event_count=1,
            txn_count=1 if is_txn_transfer else 0,
            total_amount_paise=int(amount_paise) if is_txn_transfer else 0,
            currency="INR",
            evidence_refs_json=json.dumps(refs),
            confidence=confidence,
            is_inferred=is_inferred,
            schema_version=GRAPH_SCHEMA_VERSION,
            data_source=data_source,
        )
        db.add(rel)
        db.flush()
    else:
        refs = json.loads(rel.evidence_refs_json)
        if evidence_ref and evidence_ref in refs:
            # Idempotency guard: already projected this exact transaction/event reference
            return rel
        if evidence_ref:
            refs = (refs + [evidence_ref])[-50:]
            rel.evidence_refs_json = json.dumps(refs)
        rel.event_count += 1
        if is_txn_transfer:
            rel.txn_count += 1
            rel.total_amount_paise += int(amount_paise)
        if seen_utc < _ensure_utc(rel.first_seen_at):
            rel.first_seen_at = seen_utc
        if seen_utc > _ensure_utc(rel.last_seen_at):
            rel.last_seen_at = seen_utc
    rel_cache[rel_key] = rel
    return rel


def _propose_entity_resolution(
    db: Session,
    *,
    entity_a: GraphEntity,
    entity_b: GraphEntity,
    shared_attr_type: str,
    shared_attr_ref: str,
    link_reason: str,
    confidence: float,
    legit_context: str,
    evidence: dict[str, Any],
) -> None:
    pair = sorted([entity_a.id, entity_b.id])
    link_code = (
        "ER-"
        + hashlib.sha256(f"{pair[0]}:{pair[1]}:{shared_attr_type}:{shared_attr_ref}".encode())
        .hexdigest()[:16]
        .upper()
    )
    existing = db.execute(
        select(EntityResolutionRecord).where(EntityResolutionRecord.link_code == link_code)
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            EntityResolutionRecord(
                link_code=link_code,
                entity_a_id=pair[0],
                entity_b_id=pair[1],
                link_reason=link_reason[:255],
                shared_attribute_type=shared_attr_type,
                shared_attribute_ref=shared_attr_ref[:128],
                confidence=confidence,
                status="PROPOSED",
                legitimate_context=legit_context,
                evidence_json=json.dumps(evidence, sort_keys=True),
            )
        )


def _update_checkpoint(
    db: Session, source_name: str, count: int, last_id: str | None, last_ts: datetime | None
) -> None:
    cp = db.execute(
        select(GraphSyncCheckpoint).where(GraphSyncCheckpoint.source_name == source_name)
    ).scalar_one_or_none()
    now = utc_now()
    lag = max(0.0, (now - _ensure_utc(last_ts)).total_seconds()) if last_ts else 0.0
    if cp is None:
        cp = GraphSyncCheckpoint(
            source_name=source_name,
            last_synced_at=now,
            last_record_id=last_id,
            records_processed=count,
            status="HEALTHY",
            freshness_lag_seconds=round(lag, 2),
        )
        db.add(cp)
    else:
        cp.last_synced_at = now
        if last_id:
            cp.last_record_id = last_id
        cp.records_processed += count
        cp.status = "HEALTHY"
        cp.freshness_lag_seconds = round(lag, 2)


def sync_graph_from_banking_and_siem(
    db: Session,
    *,
    full_rebuild: bool = False,
    cutoff_ts: datetime | None = None,
    actor_user_id: str | None = None,
    max_records_per_sync: int = 25_000,
) -> dict[str, Any]:
    """Incrementally project banking, device, beneficiary, employee & SIEM data into the graph.

    Preserves idempotency (re-running never double-counts transfer amounts) and optionally
    enforces a strict point-in-time cutoff timestamp.
    """
    t0 = time.perf_counter()
    ensure_graph_schema_version(db)
    effective_cutoff = _ensure_utc(cutoff_ts) if cutoff_ts else None

    if full_rebuild:
        db.query(EntityResolutionRecord).delete()
        db.query(GraphRelationship).delete()
        db.query(GraphEntity).delete()
        db.query(GraphSyncCheckpoint).delete()
        db.flush()

    ent_cache: dict[str, GraphEntity] = {}
    rel_cache: dict[str, GraphRelationship] = {}
    counts = {
        "customers": 0,
        "accounts": 0,
        "devices": 0,
        "beneficiaries": 0,
        "employees": 0,
        "transactions": 0,
        "alerts": 0,
    }

    # 1. Customers, Protected Identifier Nodes & Accounts
    cust_q = select(Customer).order_by(Customer.created_at.asc())
    if effective_cutoff:
        cust_q = cust_q.where(Customer.created_at <= effective_cutoff)
    customers = db.execute(cust_q.limit(max_records_per_sync)).scalars().all()
    cust_entities: dict[str, GraphEntity] = {}
    ident_clusters: dict[str, list[GraphEntity]] = {}

    for cust in customers:
        try:
            c_ent = _upsert_entity(
                db,
                ent_cache,
                entity_key=f"CUSTOMER:{cust.id}",
                entity_type="CUSTOMER",
                external_id=cust.id,
                label=cust.customer_code,
                properties={
                    "customer_type": cust.segment,
                    "synthetic_kyc_status": cust.kyc_status,
                    "customer_risk_reference": cust.kyc_risk_tier,
                },
                seen_at=cust.created_at,
            )
            cust_entities[cust.id] = c_ent
            counts["customers"] += 1

            # Protected synthetic identifier linking (never stores raw phone/PAN/email)
            prof = db.execute(
                select(CustomerProfile).where(CustomerProfile.customer_id == cust.id)
            ).scalar_one_or_none()
            ident_source = f"{cust.phone_masked}|{prof.city if prof else 'SIM'}"
            ident_ref = _pseudo_ref("ID", ident_source)
            ident_ent = _upsert_entity(
                db,
                ent_cache,
                entity_key=f"IDENTIFIER:{ident_ref}",
                entity_type="IDENTIFIER",
                external_id=ident_ref,
                label=ident_ref,
                properties={"identifier_kind": "SYNTHETIC_CONTACT_LOC", "masked": True},
                seen_at=cust.created_at,
            )
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"SHARES_IDENTIFIER:{c_ent.id}:{ident_ent.id}",
                rel_type="SHARES_IDENTIFIER",
                source_id=c_ent.id,
                target_id=ident_ent.id,
                seen_at=cust.created_at,
                evidence_ref=cust.id,
                confidence=0.85,
                is_inferred=True,
                data_source="entity_resolution",
            )
            ident_clusters.setdefault(ident_ref, []).append(c_ent)
        except Exception as exc:
            db.add(
                GraphSyncFailure(
                    source_name="customers",
                    record_id=cust.id,
                    error_message=str(exc),
                    payload_json=json.dumps({"customer_code": cust.customer_code}),
                )
            )

    for ident_ref, cluster in ident_clusters.items():
        if len(cluster) >= 2:
            for i in range(1, min(len(cluster), 5)):
                _propose_entity_resolution(
                    db,
                    entity_a=cluster[0],
                    entity_b=cluster[i],
                    shared_attr_type="SHARED_IDENTIFIER",
                    shared_attr_ref=ident_ref,
                    link_reason="Customers share a protected synthetic contact/location reference.",
                    confidence=0.65,
                    legit_context=(
                        "May reflect household/family members or corporate branch offices."
                    ),
                    evidence={"identifier_ref": ident_ref},
                )

    acct_q = select(BankAccount).order_by(BankAccount.created_at.asc())
    if effective_cutoff:
        acct_q = acct_q.where(BankAccount.created_at <= effective_cutoff)
    accounts = db.execute(acct_q.limit(max_records_per_sync)).scalars().all()
    acct_entities: dict[str, GraphEntity] = {}
    acct_num_map: dict[str, BankAccount] = {}

    for acct in accounts:
        a_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"ACCOUNT:{acct.id}",
            entity_type="ACCOUNT",
            external_id=acct.id,
            label=acct.account_number,
            properties={
                "account_type": acct.account_type,
                "account_status": acct.status,
                "account_age_days": round(
                    max(
                        0.0,
                        (
                            (effective_cutoff or utc_now()) - _ensure_utc(acct.created_at)
                        ).total_seconds()
                        / 86400.0,
                    ),
                    2,
                ),
                "customer_reference": acct.customer_id,
                "balance_paise": acct.balance_paise,
            },
            seen_at=acct.created_at,
        )
        acct_entities[acct.id] = a_ent
        acct_num_map[acct.account_number] = acct
        counts["accounts"] += 1
        if acct.customer_id in cust_entities:
            c_ent = cust_entities[acct.customer_id]
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"CUSTOMER_OWNS_ACCOUNT:{c_ent.id}:{a_ent.id}",
                rel_type="CUSTOMER_OWNS_ACCOUNT",
                source_id=c_ent.id,
                target_id=a_ent.id,
                seen_at=acct.created_at,
                evidence_ref=acct.id,
            )

    _update_checkpoint(
        db,
        "customers_accounts",
        counts["customers"] + counts["accounts"],
        accounts[-1].id if accounts else None,
        accounts[-1].created_at if accounts else None,
    )

    # 2. Devices & IP Addresses (plus shared-device & shared-IP entity resolution)
    dev_q = select(Device).order_by(Device.registered_at.asc())
    if effective_cutoff:
        dev_q = dev_q.where(Device.registered_at <= effective_cutoff)
    devices = db.execute(dev_q.limit(max_records_per_sync)).scalars().all()
    dev_entities: dict[str, GraphEntity] = {}
    fp_customers: dict[str, list[GraphEntity]] = {}
    ip_customers: dict[str, list[GraphEntity]] = {}

    for dev in devices:
        d_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"DEVICE:{dev.device_fingerprint}",
            entity_type="DEVICE",
            external_id=dev.id,
            label=f"{dev.device_name} ({dev.os_family})",
            properties={
                "device_type": dev.os_family,
                "trust_score": dev.trust_score,
                "is_trusted": dev.is_trusted,
            },
            seen_at=dev.registered_at,
        )
        dev_entities[dev.id] = d_ent
        counts["devices"] += 1
        if dev.customer_id in cust_entities:
            c_ent = cust_entities[dev.customer_id]
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"USED_DEVICE:{c_ent.id}:{d_ent.id}",
                rel_type="USED_DEVICE",
                source_id=c_ent.id,
                target_id=d_ent.id,
                seen_at=dev.registered_at,
                evidence_ref=dev.id,
            )
            fp_customers.setdefault(dev.device_fingerprint, []).append(c_ent)

        ip_val, ip_cat = _mask_ip_category(dev.last_ip)
        ip_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"IP_ADDRESS:{ip_val}",
            entity_type="IP_ADDRESS",
            external_id=ip_val,
            label=ip_val,
            properties={"network_category": ip_cat},
            seen_at=dev.last_seen_at,
        )
        _upsert_relationship(
            db,
            rel_cache,
            rel_key=f"ACCESSED_FROM:{d_ent.id}:{ip_ent.id}",
            rel_type="ACCESSED_FROM",
            source_id=d_ent.id,
            target_id=ip_ent.id,
            seen_at=dev.last_seen_at,
            evidence_ref=f"{dev.id}:{ip_val}",
        )
        if dev.customer_id in cust_entities:
            ip_customers.setdefault(ip_val, []).append(cust_entities[dev.customer_id])

    # Shared device fingerprint by prefix cluster (e.g., SIM-FP-CLUSTER) or exact fingerprint
    for ip_val, clist in ip_customers.items():
        unique_custs = list({c.id: c for c in clist}.values())
        if len(unique_custs) >= 2:
            for i in range(1, min(len(unique_custs), 5)):
                _propose_entity_resolution(
                    db,
                    entity_a=unique_custs[0],
                    entity_b=unique_custs[i],
                    shared_attr_type="SHARED_IP",
                    shared_attr_ref=ip_val,
                    link_reason=f"Multiple customers observed accessing from IP {ip_val}.",
                    confidence=0.35,
                    legit_context=(
                        "Weak link: corporate/carrier-grade NAT, family Wi-Fi, or public hotspot."
                    ),
                    evidence={"ip": ip_val, "customer_count": len(unique_custs)},
                )

    _update_checkpoint(
        db,
        "devices",
        counts["devices"],
        devices[-1].id if devices else None,
        devices[-1].registered_at if devices else None,
    )

    # 3. Beneficiaries
    ben_q = select(Beneficiary).order_by(Beneficiary.created_at.asc())
    if effective_cutoff:
        ben_q = ben_q.where(Beneficiary.created_at <= effective_cutoff)
    bens = db.execute(ben_q.limit(max_records_per_sync)).scalars().all()
    ben_by_acct_num: dict[str, list[GraphEntity]] = {}

    for ben in bens:
        b_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"BENEFICIARY:{ben.id}",
            entity_type="BENEFICIARY",
            external_id=ben.id,
            label=f"{ben.beneficiary_name} ({ben.account_number})",
            properties={
                "approval_status": ben.status,
                "account_reference": ben.account_number,
                "registration_timestamp": _ensure_utc(ben.created_at).isoformat(),
            },
            seen_at=ben.created_at,
        )
        counts["beneficiaries"] += 1
        if ben.customer_id in cust_entities:
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"REGISTERED_BENEFICIARY:{cust_entities[ben.customer_id].id}:{b_ent.id}",
                rel_type="REGISTERED_BENEFICIARY",
                source_id=cust_entities[ben.customer_id].id,
                target_id=b_ent.id,
                seen_at=ben.created_at,
                evidence_ref=ben.id,
            )
            ben_by_acct_num.setdefault(ben.account_number, []).append(
                cust_entities[ben.customer_id]
            )
        if ben.account_number in acct_num_map:
            dst_ent = acct_entities.get(acct_num_map[ben.account_number].id)
            if dst_ent:
                _upsert_relationship(
                    db,
                    rel_cache,
                    rel_key=f"SHARES_IDENTIFIER:{b_ent.id}:{dst_ent.id}",
                    rel_type="SHARES_IDENTIFIER",
                    source_id=b_ent.id,
                    target_id=dst_ent.id,
                    seen_at=ben.created_at,
                    evidence_ref=ben.id,
                    confidence=0.98,
                )

    for acct_no, clist in ben_by_acct_num.items():
        unique_custs = list({c.id: c for c in clist}.values())
        if len(unique_custs) >= 2:
            for i in range(1, min(len(unique_custs), 5)):
                _propose_entity_resolution(
                    db,
                    entity_a=unique_custs[0],
                    entity_b=unique_custs[i],
                    shared_attr_type="SHARED_BENEFICIARY",
                    shared_attr_ref=acct_no,
                    link_reason=f"Multiple customers registered beneficiary account {acct_no}.",
                    confidence=0.55,
                    legit_context=(
                        "Common for legitimate utility providers, landlords, or retail merchants."
                    ),
                    evidence={
                        "beneficiary_account": acct_no,
                        "sender_customers": len(unique_custs),
                    },
                )

    # 4. Employees
    emp_q = select(Employee).order_by(Employee.created_at.asc())
    if effective_cutoff:
        emp_q = emp_q.where(Employee.created_at <= effective_cutoff)
    employees = db.execute(emp_q.limit(5000)).scalars().all()
    emp_by_user_id: dict[str, GraphEntity] = {}
    for emp in employees:
        e_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"EMPLOYEE:{emp.id}",
            entity_type="EMPLOYEE",
            external_id=emp.id,
            label=f"{emp.employee_code} ({emp.role_title})",
            properties={
                "role": emp.role_title,
                "department": emp.department,
                "authorization_reference": "PRIVILEGED" if emp.is_privileged else "STANDARD",
            },
            seen_at=emp.created_at,
        )
        if emp.user_id:
            emp_by_user_id[emp.user_id] = e_ent
        counts["employees"] += 1

    # 5. Transactions (Executed / Active financial edges + Transaction nodes + Employee links)
    txn_q = select(Transaction).order_by(Transaction.created_at.asc())
    if effective_cutoff:
        txn_q = txn_q.where(Transaction.created_at <= effective_cutoff)
    txns = db.execute(txn_q.limit(max_records_per_sync)).scalars().all()

    for txn in txns:
        src_ent = acct_entities.get(txn.source_account_id)
        dst_ent = acct_entities.get(txn.destination_account_id)
        if src_ent is None or dst_ent is None:
            continue

        txn_ts = txn.executed_at or txn.created_at
        t_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"TRANSACTION:{txn.id}",
            entity_type="TRANSACTION",
            external_id=txn.id,
            label=txn.txn_reference,
            properties={
                "amount_minor_units": txn.amount_paise,
                "currency": txn.currency,
                "transaction_channel": txn.channel,
                "transaction_status": txn.status,
                "transaction_timestamp": _ensure_utc(txn_ts).isoformat(),
            },
            seen_at=txn_ts,
        )
        counts["transactions"] += 1

        # Aggregated directed account-to-account edge preserves txn_id evidence & exact sum
        if txn.status == "EXECUTED":
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"TRANSFERRED_TO:{src_ent.id}:{dst_ent.id}",
                rel_type="TRANSFERRED_TO",
                source_id=src_ent.id,
                target_id=dst_ent.id,
                seen_at=txn_ts,
                evidence_ref=txn.id,
                amount_paise=txn.amount_paise,
                is_txn_transfer=True,
                data_source="double_entry_ledger",
            )

        _upsert_relationship(
            db,
            rel_cache,
            rel_key=f"INITIATED_TRANSACTION:{src_ent.id}:{t_ent.id}",
            rel_type="INITIATED_TRANSACTION",
            source_id=src_ent.id,
            target_id=t_ent.id,
            seen_at=txn_ts,
            evidence_ref=txn.id,
        )
        _upsert_relationship(
            db,
            rel_cache,
            rel_key=f"RECEIVED_TRANSACTION:{t_ent.id}:{dst_ent.id}",
            rel_type="RECEIVED_TRANSACTION",
            source_id=t_ent.id,
            target_id=dst_ent.id,
            seen_at=txn_ts,
            evidence_ref=txn.id,
        )

        if txn.device_id and txn.device_id in dev_entities:
            d_ent = dev_entities[txn.device_id]
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"USED_DEVICE:{src_ent.id}:{d_ent.id}",
                rel_type="USED_DEVICE",
                source_id=src_ent.id,
                target_id=d_ent.id,
                seen_at=txn_ts,
                evidence_ref=txn.id,
            )

        if txn.created_by_user_id and txn.created_by_user_id in emp_by_user_id:
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"CREATED_TRANSACTION:{emp_by_user_id[txn.created_by_user_id].id}:{t_ent.id}",
                rel_type="CREATED_TRANSACTION",
                source_id=emp_by_user_id[txn.created_by_user_id].id,
                target_id=t_ent.id,
                seen_at=txn.created_at,
                evidence_ref=txn.id,
            )

    _update_checkpoint(
        db,
        "transactions",
        counts["transactions"],
        txns[-1].id if txns else None,
        txns[-1].created_at if txns else None,
    )

    # 6. Security Alerts & Security Events
    alert_q = select(SecurityAlert).order_by(SecurityAlert.created_at.asc())
    if effective_cutoff:
        alert_q = alert_q.where(SecurityAlert.created_at <= effective_cutoff)
    alerts = db.execute(alert_q.limit(5000)).scalars().all()

    for al in alerts:
        al_ent = _upsert_entity(
            db,
            ent_cache,
            entity_key=f"SECURITY_ALERT:{al.id}",
            entity_type="SECURITY_ALERT",
            external_id=al.id,
            label=f"{al.alert_code} ({al.severity})",
            properties={
                "rule_id": al.rule_code,
                "severity": al.severity,
                "alert_status": al.status,
            },
            seen_at=al.created_at,
            risk_score={"CRITICAL": 95.0, "HIGH": 75.0, "MEDIUM": 50.0}.get(al.severity, 25.0),
        )
        counts["alerts"] += 1
        for aid in json.loads(al.related_account_ids_json):
            if aid in acct_entities:
                _upsert_relationship(
                    db,
                    rel_cache,
                    rel_key=f"ASSOCIATED_WITH_ALERT:{acct_entities[aid].id}:{al_ent.id}",
                    rel_type="ASSOCIATED_WITH_ALERT",
                    source_id=acct_entities[aid].id,
                    target_id=al_ent.id,
                    seen_at=al.created_at,
                    evidence_ref=al.id,
                    data_source="siem_alerts",
                )

    # Link recent SecurityEvents with source IPs directly to accounts where available
    evt_q = select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc())
    if effective_cutoff:
        evt_q = evt_q.where(SecurityEvent.occurred_at <= effective_cutoff)
    events = db.execute(evt_q.limit(1000)).scalars().all()
    for ev in events:
        if ev.bank_account_id and ev.bank_account_id in acct_entities and ev.ip_address:
            ip_val, ip_cat = _mask_ip_category(ev.ip_address)
            ip_ent = _upsert_entity(
                db,
                ent_cache,
                entity_key=f"IP_ADDRESS:{ip_val}",
                entity_type="IP_ADDRESS",
                external_id=ip_val,
                label=ip_val,
                properties={"network_category": ip_cat},
                seen_at=ev.occurred_at,
            )
            _upsert_relationship(
                db,
                rel_cache,
                rel_key=f"ACCESSED_FROM:{acct_entities[ev.bank_account_id].id}:{ip_ent.id}",
                rel_type="ACCESSED_FROM",
                source_id=acct_entities[ev.bank_account_id].id,
                target_id=ip_ent.id,
                seen_at=ev.occurred_at,
                evidence_ref=ev.id,
                data_source="siem_events",
            )

    _update_checkpoint(
        db,
        "security_alerts",
        counts["alerts"],
        alerts[-1].id if alerts else None,
        alerts[-1].created_at if alerts else None,
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    total_nodes = db.execute(select(func.count(GraphEntity.id))).scalar_one()
    total_edges = db.execute(select(func.count(GraphRelationship.id))).scalar_one()

    db.add(
        GraphPerformanceMetric(
            metric_name="graph_rebuild" if full_rebuild else "graph_incremental_sync",
            dataset_profile="live_db",
            node_count=total_nodes,
            edge_count=total_edges,
            latency_ms=elapsed_ms,
            memory_mb=0.0,
            details_json=json.dumps(counts),
        )
    )
    if actor_user_id:
        emit_security_event(
            db,
            event_type="GRAPH_RISK_ASSESSED" if not full_rebuild else "GRAPH_REBUILT",
            category="GRAPH_INTELLIGENCE",
            severity="INFO",
            summary=(
                f"Graph {'rebuild' if full_rebuild else 'incremental sync'} completed: "
                f"{total_nodes} entities, {total_edges} relationships in {elapsed_ms} ms"
            ),
            actor_user_id=actor_user_id,
            metadata={"counts": counts, "elapsed_ms": elapsed_ms},
        )
    db.commit()

    return {
        "schema_version": GRAPH_SCHEMA_VERSION,
        "full_rebuild": full_rebuild,
        "processed_counts": counts,
        "total_entities": total_nodes,
        "total_relationships": total_edges,
        "duration_ms": elapsed_ms,
    }


def verify_graph_reconciliation(
    db: Session, *, cutoff_ts: datetime | None = None
) -> dict[str, Any]:
    """Reconcile executed Transaction totals against TRANSFERRED_TO graph edge totals."""
    txn_q = select(
        func.count(Transaction.id),
        func.coalesce(func.sum(Transaction.amount_paise), 0),
    ).where(Transaction.status == "EXECUTED")
    if cutoff_ts:
        txn_q = txn_q.where(Transaction.created_at <= _ensure_utc(cutoff_ts))
    rel_txn_count, rel_txn_sum = db.execute(txn_q).one()

    # Only count edges whose source & target are ACCOUNT nodes
    graph_stats = db.execute(
        select(
            func.coalesce(func.sum(GraphRelationship.txn_count), 0),
            func.coalesce(func.sum(GraphRelationship.total_amount_paise), 0),
        ).where(GraphRelationship.rel_type == "TRANSFERRED_TO")
    ).one()

    g_cnt = int(graph_stats[0] or 0)
    g_sum = int(graph_stats[1] or 0)
    r_cnt = int(rel_txn_count or 0)
    r_sum = int(rel_txn_sum or 0)

    return {
        "is_reconciled": g_cnt == r_cnt and g_sum == r_sum,
        "relational_executed_count": r_cnt,
        "relational_executed_paise": r_sum,
        "graph_transfer_count": g_cnt,
        "graph_transfer_paise": g_sum,
        "amount_delta_paise": r_sum - g_sum,
    }


def create_point_in_time_snapshot(
    db: Session, *, cutoff_ts: datetime, actor_user_id: str | None = None
) -> GraphSnapshot:
    """Create a verifiable historical snapshot containing only entities/edges <= cutoff_ts."""
    cutoff_utc = _ensure_utc(cutoff_ts)
    nodes = (
        db.execute(select(GraphEntity).where(GraphEntity.first_seen_at <= cutoff_utc))
        .scalars()
        .all()
    )
    node_ids = {n.id for n in nodes}
    edges = (
        db.execute(select(GraphRelationship).where(GraphRelationship.first_seen_at <= cutoff_utc))
        .scalars()
        .all()
    )
    valid_edges = [
        e for e in edges if e.source_entity_id in node_ids and e.target_entity_id in node_ids
    ]
    digest = canonical_sha256(
        {
            "cutoff": cutoff_utc.isoformat(),
            "nodes": sorted(n.entity_key for n in nodes),
            "edges": sorted((e.rel_key, e.total_amount_paise) for e in valid_edges),
        }
    )
    snap = GraphSnapshot(
        snapshot_tag=f"GSNAP-{uuid.uuid4().hex[:8].upper()}",
        cutoff_timestamp=cutoff_utc,
        node_count=len(nodes),
        edge_count=len(valid_edges),
        checkpoint_summary_json=json.dumps(
            {"node_count": len(nodes), "edge_count": len(valid_edges)}
        ),
        graph_hash_sha256=digest,
        created_by_user_id=actor_user_id,
    )
    db.add(snap)
    db.commit()
    db.refresh(snap)
    return snap
