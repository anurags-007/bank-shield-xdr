"""Phase 3 Rust v2.1.0 Differential Parity, Correlation, Audit & Forensics Tests."""

import hashlib
import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import utc_now
from app.models.governance import AuditLog
from app.siem.normalizer import normalize_event
from app.siem.rust_bridge import (
    correlate_events_batch_rust,
    get_rust_engine_info,
    normalize_events_batch_rust,
    sha256_file_rust,
    verify_audit_chain_full_rust,
)


def test_rust_v21_differential_normalization_correlation_and_full_audit(
    db_session: Session, tmp_path: Path
) -> None:
    info = get_rust_engine_info()
    assert info["available"] is True
    assert info["engine_version"] == "2.1.0-rust"

    fixed_ts = utc_now().isoformat()
    samples = [
        {
            "source_type": "windows_event_log",
            "EventID": 4625,
            "Level": 2,
            "Message": "Failed logon attempt",
            "IpAddress": "198.51.100.12",
            "timestamp": fixed_ts,
            "metadata": {"password": "secret_leak", "logon_type": 10},
        },
        {
            "source_type": "linux_auditd",
            "type": "SYSCALL",
            "syscall": "execve",
            "comm": "curl",
            "exe": "/usr/bin/curl",
            "timestamp": fixed_ts,
            "metadata": {"token": "tok_leak"},
        },
        {
            "source_type": "suricata_eve",
            "event_type": "alert",
            "src_ip": "203.0.113.99",
            "dest_ip": "10.20.1.5",
            "alert": {
                "signature": "ET SCAN Potential SSH Scan",
                "severity": 1,
                "signature_id": 2001219,
            },
            "timestamp": fixed_ts,
        },
        {
            "source_type": "zeek_json",
            "proto": "tcp",
            "id.orig_h": "10.0.0.15",
            "id.resp_h": "198.51.100.66",
            "service": "ssl",
            "timestamp": fixed_ts,
        },
    ]

    rust_norm = normalize_events_batch_rust(
        samples, default_source_name="diff-test", default_ts_iso=fixed_ts
    )
    assert rust_norm is not None and len(rust_norm) == len(samples)

    for raw, r_item in zip(samples, rust_norm, strict=True):
        py_item = normalize_event(raw, default_source_name="diff-test")
        assert r_item["source_type"] == py_item["source_type"]
        assert r_item["event_type"] == py_item["event_type"]
        assert r_item["category"] == py_item["category"]
        assert r_item["severity"] == py_item["severity"]
        assert r_item["ip_address"] == py_item["ip_address"]

    assert rust_norm[0]["metadata"]["password"] == "[REDACTED]"
    assert rust_norm[1]["metadata"]["token"] == "[REDACTED]"

    # Stateful sliding-window correlation: Brute Force, Password Spray & Port Scan
    base_ts = 1767200000
    corr_events = [
        {
            "event_id": f"bf-{i}",
            "event_type": "AUTH_LOGIN_FAILED",
            "category": "AUTH",
            "ip_address": "198.51.100.77",
            "actor_user_id": f"user-{i}",
            "timestamp_epoch_s": base_ts + i * 2,
        }
        for i in range(6)
    ] + [
        {
            "event_id": f"ps-{p}",
            "event_type": "SURICATA_FLOW",
            "category": "NETWORK",
            "ip_address": "203.0.113.44",
            "destination_ip": "10.20.1.5",
            "destination_port": 8000 + p,
            "timestamp_epoch_s": base_ts + p,
        }
        for p in range(12)
    ]
    corr_res = correlate_events_batch_rust(corr_events, window_seconds=300)
    assert corr_res is not None
    det_codes = {d["rule_code"] for d in corr_res["detections"]}
    assert "CORR-RUST-BRUTE-FORCE" in det_codes
    assert "CORR-RUST-PASSWORD-SPRAY" in det_codes
    assert "CORR-RUST-PORT-SCAN" in det_codes

    # Full Audit-Chain cryptographic payload recomputation in Rust
    record_audit_log(
        db_session,
        actor_user_id="usr-1",
        actor_email="soc.admin@bankshield.local",
        action="PHASE3_TEST_EVENT",
        resource_type="rule",
        resource_id="R-1",
        details={"k": "v"},
    )
    db_session.commit()
    rows = db_session.execute(select(AuditLog).order_by(AuditLog.sequence_no.asc())).scalars().all()
    payload_rows = [
        {
            "sequence_no": r.sequence_no,
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "actor_user_id": r.actor_user_id,
            "actor_email": r.actor_email,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "outcome": r.outcome,
            "ip_address": r.ip_address,
            "correlation_id": r.correlation_id,
            "details_json": r.details_json,
            "created_at_iso": r.created_at_iso,
        }
        for r in rows
    ]
    ok_res = verify_audit_chain_full_rust(payload_rows)
    assert ok_res is not None and ok_res["valid"] is True

    # Tamper a field inside an entry while keeping entry_hash/prev_hash untouched
    tampered = json.loads(json.dumps(payload_rows))
    tampered[-1]["action"] = "FORGED_ACTION"
    bad_res = verify_audit_chain_full_rust(tampered)
    assert bad_res is not None and bad_res["valid"] is False
    assert "payload tampered" in bad_res["reason"].lower()

    # Streaming file hash verification
    sample_f = tmp_path / "fim_sample.bin"
    raw_data = b"BANKSHIELD_FIM_BASELINE_BYTES" * 100
    sample_f.write_bytes(raw_data)
    expected_sha = hashlib.sha256(raw_data).hexdigest()
    assert sha256_file_rust(str(sample_f)) == expected_sha
