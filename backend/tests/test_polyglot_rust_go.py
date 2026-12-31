"""Phase 18 Polyglot Differential, Compatibility & Fault-Injection Tests (Python vs Rust)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import bankshield_rust_engine as bsx
import pytest
from sqlalchemy.orm import Session

from app.models.siem import DetectionRule
from app.siem.normalizer import redact_sensitive_dict
from app.siem.rule_engine import (
    RuleParseError,
    evaluate_condition,
    parse_rule_definition,
    safe_compile_regex,
)
from app.siem.rules_catalog import ensure_default_rules
from app.siem.rust_bridge import RustRuleEvaluator, get_rust_engine_info


def test_rust_extension_loaded_and_versioned() -> None:
    info = get_rust_engine_info()
    assert info["available"] is True
    assert info["active"] is True
    assert info["engine_version"] == "2.1.0-rust"
    assert info["abi_version"] == 2


def test_differential_all_seeded_siem_rules_and_operators(db_session: Session) -> None:
    ensure_default_rules(db_session)
    db_rules = db_session.query(DetectionRule).all()
    assert len(db_rules) >= 42

    # Also include Sigma YAML rule from detection-rules/ and synthetic all-operator rules
    sigma_path = (
        Path(__file__).resolve().parents[2]
        / "detection-rules"
        / "sigma"
        / "sample_banking_brute_force.yml"
    )
    sigma_parsed = parse_rule_definition(sigma_path.read_text(encoding="utf-8"), fmt="YAML")

    rule_defs = [
        {"rule_code": r.rule_code, "conditions": json.loads(r.conditions_json)} for r in db_rules
    ] + [
        {"rule_code": "SIGMA-SAMPLE-BF", "conditions": sigma_parsed["conditions"]},
        {
            "rule_code": "OP-ALL-12",
            "conditions": {
                "all_of": [
                    {"field": "category", "op": "equals", "value": "auth"},
                    {"field": "event_outcome", "op": "not_equals", "value": "SUCCESS"},
                    {"field": "severity", "op": "in", "value": ["HIGH", "CRITICAL"]},
                    {"field": "summary", "op": "contains", "value": "brute"},
                    {"field": "ip_address", "op": "startswith", "value": "192.168."},
                    {"field": "hostname", "op": "endswith", "value": ".bank.local"},
                    {"field": "summary", "op": "regex", "value": r"(?:brute|spray).*attempt"},
                    {"field": "metadata.score", "op": "gte", "value": 80},
                    {"field": "metadata.score", "op": "lt", "value": 100},
                    {"field": "metadata.actor", "op": "exists"},
                ]
            },
        },
        {
            "rule_code": "OP-NOT-ANY",
            "conditions": {
                "not": {
                    "any_of": [
                        {"field": "metadata.amount", "op": "gt", "value": 50000},
                        {"field": "metadata.retries", "op": "lte", "value": 1},
                    ]
                }
            },
        },
    ]

    compiled_rust = bsx.compile_rules_json(json.dumps(rule_defs))
    assert compiled_rust.rule_count == len(rule_defs)

    # Diverse test corpus: positive, negative, missing fields, Unicode, numeric bounds
    events = [
        {
            "id": "e1",
            "category": "AUTH",
            "event_type": "AUTH_LOGIN_FAILED",
            "event_outcome": "FAILURE",
            "severity": "HIGH",
            "summary": "Brute force attempt detected from 192.168.1.10",
            "ip_address": "192.168.1.10",
            "hostname": "edge01.bank.local",
            "source_type": "auth_log",
            "metadata": {"score": 90, "actor": "u1", "amount": 1000, "retries": 3},
        },
        {
            "id": "e2",
            "category": "TRANSACTION",
            "event_type": "TXN_TRANSFER",
            "event_outcome": "SUCCESS",
            "severity": "INFO",
            "summary": "Normal transfer \u20b9500 Unicode test",
            "ip_address": "10.0.0.2",
            "source_type": "transaction_engine",
            "metadata": {"score": 10, "amount": 500, "retries": 2},
        },
        {
            "id": "e3",
            "category": None,
            "event_type": "UNKNOWN",
            "severity": "LOW",
            "summary": "",
            "metadata": {},
        },
        {
            "id": "e4",
            "category": "ENDPOINT",
            "event_type": "RANSOM_NOTE_MARKER",
            "severity": "CRITICAL",
            "summary": "Synthetic lsass_sim_dump detected",
            "source_type": "wazuh_json",
            "metadata": {"amount": 75000, "retries": 0},
        },
    ]

    rust_results = compiled_rust.evaluate_batch_json(json.dumps(events))
    for idx, ev in enumerate(events):
        py_hits = [r["rule_code"] for r in rule_defs if evaluate_condition(ev, r["conditions"])]
        assert rust_results[idx] == py_hits, (
            f"Mismatch on event {ev['id']}: {rust_results[idx]} != {py_hits}"
        )


def test_redos_parity_ioc_redaction_syslog_and_sha256() -> None:
    for bad_pat in ("(a+)+", "(a|aa)+", r"(a)\1", "(?=abc)a", "x" * 129):
        with pytest.raises(RuleParseError):
            safe_compile_regex(bad_pat)
        with pytest.raises(ValueError):
            bsx.compile_rules_json(
                json.dumps(
                    [
                        {
                            "rule_code": "BAD-RE",
                            "conditions": {"field": "summary", "op": "regex", "value": bad_pat},
                        }
                    ]
                )
            )

    # Redaction parity
    sample = {
        "user": "alice",
        "mfa_secret": "SECRET123",
        "nested": {"api_key": "K1", "msg": "ok\nline"},
    }
    py_red = redact_sensitive_dict(sample)
    rust_red = json.loads(bsx.redact_and_sanitize_json(json.dumps(sample)))
    assert rust_red == py_red

    # IOC Aho-Corasick matching
    hits = bsx.match_iocs_json(
        ["evil.example", "198.51.100.9"], ["connect to EVIL.EXAMPLE now", "clean"]
    )
    assert hits == [[0], []]

    # Syslog & SHA-256
    sys_ev = json.loads(bsx.parse_syslog_line_json("<34>Dec 30 12:00:00 gw auth: failed login"))
    assert sys_ev["severity"] == "CRITICAL"
    assert bsx.sha256_hex(b"bankshield") == hashlib.sha256(b"bankshield").hexdigest()


def test_pyo3_error_handling_and_monitored_fallback() -> None:
    with pytest.raises(ValueError):
        bsx.compile_rules_json("{not-valid-json")
    with pytest.raises(ValueError):
        bsx.redact_and_sanitize_json("x" * (16 * 1024 * 1024 + 10))

    ev_rule = RustRuleEvaluator(
        [{"rule_code": "R1", "conditions": {"field": "category", "op": "equals", "value": "AUTH"}}]
    )
    assert ev_rule.using_rust is True
    with patch.object(ev_rule, "_compiled") as mock_comp:
        mock_comp.evaluate_batch_json.side_effect = RuntimeError("Simulated native failure")
        # Returns None so caller safely falls back to Python without dropping events
        assert ev_rule.evaluate_batch([{"category": "AUTH"}]) is None


def test_rust_forensics_merkle_ed25519_zeroize_and_single_event_regex() -> None:
    import base64
    import os

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from app.enterprise.zero_trust_crypto_privacy import _merkle_root
    from app.forensics.vault_engine import run_safe_static_analysis

    # 1. Single-event regex evaluation via Rust
    assert evaluate_condition(
        {"summary": "Failed login from 10.0.0.1"},
        {"field": "summary", "op": "regex", "value": r"(?:failed|denied).*login"},
    )
    with pytest.raises(RuleParseError):
        evaluate_condition(
            {"summary": "aaaaa"},
            {"field": "summary", "op": "regex", "value": "(a+)+"},
        )

    # 2. Memory-safe Rust forensic static analyzer
    rep = run_safe_static_analysis(
        b"MZ\x90\x00 synthetic BANKSHIELD_SIM_RANSOM_TEST payload",
        filename="suspicious_sample.exe",
    )
    assert rep["analyzer_engine"] == "bsx-forensics-2.1.0"
    assert rep["magic_type"] == "PE_EXECUTABLE"
    assert rep["executed"] is False
    assert rep["yara_style_matches"][0]["rule"] == "SYNTHETIC_RANSOM_NOTE_MARKER"
    assert 0.0 <= rep["shannon_entropy"] <= 8.0

    # 3. Merkle root parity + Ed25519 verification + constant-time eq
    leaves = ["a" * 64, "b" * 64, "c" * 64]
    assert _merkle_root(leaves) == bsx.compute_merkle_root_hex(leaves)
    assert bsx.constant_time_eq_bytes(b"token123", b"token123") is True
    assert bsx.constant_time_eq_bytes(b"token123", b"token124") is False

    priv = ed25519.Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    msg = b'{"checkpoint":"CHK-1"}'
    sig_b64 = base64.b64encode(priv.sign(msg)).decode("ascii")
    assert bsx.verify_ed25519_sig(pub_pem, msg, sig_b64) is True
    assert bsx.verify_ed25519_sig(pub_pem, b"tampered", sig_b64) is False

    # 4. Zeroized AES-256-GCM decryption in Rust
    key = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"mfa:v1|user-1"
    pt = b"JBSWY3DPEHPK3PXP"
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    assert bsx.decrypt_aes256_gcm(key, nonce, ct, aad) == pt
    with pytest.raises(ValueError):
        bsx.decrypt_aes256_gcm(key, nonce, ct, b"wrong-aad")

    # 5. Audit chain verification in Rust
    chain = [
        {"sequence_no": 1, "prev_hash": "0" * 64, "entry_hash": "h1"},
        {"sequence_no": 2, "prev_hash": "h1", "entry_hash": "h2"},
    ]
    res = json.loads(bsx.verify_audit_chain_links_json(json.dumps(chain)))
    assert res["valid"] is True and res["total_checked"] == 2
