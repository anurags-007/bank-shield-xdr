"""Acquire official public cybersecurity feeds and run bounded polyglot evaluations.

Downloads:
1. CISA Known Exploited Vulnerabilities (KEV) JSON catalog
2. abuse.ch Feodo Tracker Botnet C2 IP Blocklist CSV

Runs three bounded evaluation pipelines:
(a) Rust `match_iocs_json` on public IOC patterns vs. mixed telemetry lines
(b) Rust `parse_syslog_line_json` + `RustRuleEvaluator` REPLAY evaluation
(c) Chronological + entity-disjoint Fraud ML evaluation (PR-AUC, ROC-AUC, F1, Brier)

Outputs manifest & metrics to `benchmarks/dataset_manifest.json`.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

import bankshield_rust_engine as bsx  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    average_precision_score,
    brier_score_loss,
    f1_score,
    roc_auc_score,
)

from app.fraud.dataset_engine import (  # noqa: E402
    chronological_and_account_split,
    generate_fraud_dataframe,
)
from app.fraud.features import FEATURE_NAMES  # noqa: E402
from app.siem.rules_catalog import RULES_SPEC  # noqa: E402
from app.siem.rust_bridge import RustRuleEvaluator  # noqa: E402

DATASET_DIR = REPO_ROOT / "backend" / "data" / "datasets"
BENCHMARK_OUT = REPO_ROOT / "benchmarks" / "dataset_manifest.json"

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
FEODO_IP_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download_feed(url: str, dest: Path, timeout: int = 30) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "BANK-SHIELD-XDR-Lab/3.0 (Security Research)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        raw = resp.read()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    return {
        "url": url,
        "local_path": str(dest.relative_to(REPO_ROOT)),
        "size_bytes": len(raw),
        "sha256": _sha256_bytes(raw),
        "downloaded_at_utc": datetime.now(UTC).isoformat(),
    }


def _extract_feodo_iocs(csv_path: Path, limit: int = 250) -> list[str]:
    text = csv_path.read_text(encoding="utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines)))
    ips: list[str] = []
    for row in reader:
        if len(row) >= 2 and "." in row[1] and row[1] != "dst_ip":
            ips.append(row[1].strip())
            if len(ips) >= limit:
                break
    return ips


def _extract_kev_cves(kev_path: Path, limit: int = 250) -> list[str]:
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    vulns = data.get("vulnerabilities", [])
    return [v["cveID"] for v in vulns[:limit] if "cveID" in v]


def eval_rust_ioc_matching(iocs: list[str]) -> dict[str, Any]:
    # Build 2,000 telemetry lines: 1,800 benign + 200 injected public IOC hits
    texts: list[str] = []
    for i in range(1800):
        texts.append(
            f"2026-12-31T05:00:{i % 60:02d}Z INFO gateway-01 GET /api/v1/health status=200 req={i}"
        )
    sample_hits = iocs[:200] if len(iocs) >= 200 else iocs
    for idx, ioc in enumerate(sample_hits):
        texts.append(
            f"2026-12-31T05:01:{idx % 60:02d}Z WARN proxy-01 outbound_match indicator={ioc}"
        )

    t0 = time.perf_counter()
    matches = bsx.match_iocs_json(iocs, texts)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    matched_lines = sum(1 for m in matches if len(m) > 0)
    return {
        "ioc_pattern_count": len(iocs),
        "telemetry_lines": len(texts),
        "matched_lines": matched_lines,
        "expected_injected_hits": len(sample_hits),
        "elapsed_ms": round(elapsed_ms, 3),
        "throughput_lines_per_sec": round(len(texts) / max(elapsed_ms / 1000.0, 1e-6), 1),
    }


def eval_rust_syslog_and_rules(feodo_iocs: list[str]) -> dict[str, Any]:
    rules = [{"rule_code": r[0], "conditions": r[5]} for r in RULES_SPEC]
    evaluator = RustRuleEvaluator(rules)

    sample_ip = feodo_iocs[0] if feodo_iocs else "198.51.100.45"
    syslog_samples = [
        "<34>Oct 11 22:14:15 core-auth-01 sshd[1234]: Failed password for invalid user admin from 198.51.100.45 port 22",
        "<134>1 2026-12-31T05:10:00Z bank-api-01 nginx 9001 - - GET /api/v1/accounts?id=1 UNION SELECT password FROM users",
        f"<134>1 2026-12-31T05:10:01Z bank-gw-01 envoy 4421 - - outbound connection dst_ip={sample_ip}",
        "<38>Oct 11 22:14:18 ledger-01 sudo[5521]: pam_unix(sudo:session): session opened for user root by operator",
    ]
    replay_events: list[dict[str, Any]] = []
    parsed_ok = 0
    t_parse_start = time.perf_counter()
    for i in range(1000):
        line = syslog_samples[i % len(syslog_samples)]
        parsed = json.loads(bsx.parse_syslog_line_json(line))
        if parsed:
            parsed_ok += 1
        # Map to normalized event structure for rule evaluation
        msg = parsed.get("message", line)
        ev_type = "AUTH_LOGIN_FAILED" if "Failed password" in msg else (
            "SQLI_ATTEMPT" if "UNION SELECT" in msg else (
                "THREAT_INTEL_HIT" if "outbound request" in msg else "PRIVILEGE_ESCALATION"
            )
        )
        replay_events.append(
            {
                "event_type": ev_type,
                "source": "auth_log" if ev_type == "AUTH_LOGIN_FAILED" else "api_gateway",
                "severity": "HIGH",
                "message": msg,
                "metadata": {"replay": True, "seq": i},
            }
        )
    parse_ms = (time.perf_counter() - t_parse_start) * 1000.0

    t_eval_start = time.perf_counter()
    rule_hits = evaluator.evaluate_batch(replay_events) or []
    eval_ms = (time.perf_counter() - t_eval_start) * 1000.0
    events_with_hits = sum(1 for h in rule_hits if len(h) > 0)
    total_rule_triggers = sum(len(h) for h in rule_hits)

    return {
        "using_rust": evaluator.using_rust,
        "rules_compiled": len(rules),
        "syslog_lines_parsed": parsed_ok,
        "parse_elapsed_ms": round(parse_ms, 3),
        "rule_eval_elapsed_ms": round(eval_ms, 3),
        "events_with_rule_hits": events_with_hits,
        "total_rule_triggers": total_rule_triggers,
        "eval_throughput_eps": round(len(replay_events) / max(eval_ms / 1000.0, 1e-6), 1),
    }


def eval_fraud_ml_chronological_disjoint() -> dict[str, Any]:
    df, meta = generate_fraud_dataframe(profile="small", seed=42)
    train_df, val_df, test_df, unseen_test_df = chronological_and_account_split(df)

    X_train = train_df[FEATURE_NAMES].fillna(0.0).to_numpy()
    y_train = train_df["is_fraud"].to_numpy()
    X_test = test_df[FEATURE_NAMES].fillna(0.0).to_numpy()
    y_test = test_df["is_fraud"].to_numpy()

    clf = RandomForestClassifier(
        n_estimators=80, max_depth=8, class_weight="balanced", random_state=42, n_jobs=-1
    )
    t0 = time.perf_counter()
    clf.fit(X_train, y_train)
    train_ms = (time.perf_counter() - t0) * 1000.0

    probs = clf.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)

    result: dict[str, Any] = {
        "dataset_profile": "small",
        "seed": 42,
        "total_rows": int(len(df)),
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "test_rows": int(len(test_df)),
        "unseen_account_test_rows": int(len(unseen_test_df)),
        "train_ms": round(train_ms, 2),
        "test_pr_auc": round(float(average_precision_score(y_test, probs)), 5),
        "test_roc_auc": round(float(roc_auc_score(y_test, probs)), 5),
        "test_f1": round(float(f1_score(y_test, preds, zero_division=0)), 5),
        "test_brier": round(float(brier_score_loss(y_test, probs)), 5),
    }

    if len(unseen_test_df) > 0 and unseen_test_df["is_fraud"].nunique() > 1:
        X_unseen = unseen_test_df[FEATURE_NAMES].fillna(0.0).to_numpy()
        y_unseen = unseen_test_df["is_fraud"].to_numpy()
        u_probs = clf.predict_proba(X_unseen)[:, 1]
        u_preds = (u_probs >= 0.5).astype(int)
        result["unseen_pr_auc"] = round(float(average_precision_score(y_unseen, u_probs)), 5)
        result["unseen_roc_auc"] = round(float(roc_auc_score(y_unseen, u_probs)), 5)
        result["unseen_f1"] = round(float(f1_score(y_unseen, u_preds, zero_division=0)), 5)
        result["unseen_brier"] = round(float(brier_score_loss(y_unseen, u_probs)), 5)
    return result


def main() -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    BENCHMARK_OUT.parent.mkdir(parents=True, exist_ok=True)

    kev_info = _download_feed(CISA_KEV_URL, DATASET_DIR / "cisa_kev.json")
    feodo_info = _download_feed(FEODO_IP_URL, DATASET_DIR / "feodo_ipblocklist.csv")

    feodo_iocs = _extract_feodo_iocs(DATASET_DIR / "feodo_ipblocklist.csv", limit=250)
    kev_cves = _extract_kev_cves(DATASET_DIR / "cisa_kev.json", limit=250)
    combined_iocs = list(dict.fromkeys(feodo_iocs + kev_cves))

    ioc_eval = eval_rust_ioc_matching(combined_iocs)
    replay_eval = eval_rust_syslog_and_rules(feodo_iocs)
    fraud_eval = eval_fraud_ml_chronological_disjoint()

    manifest = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "datasets": {
            "cisa_kev": {**kev_info, "license": "Public Domain (US Government / CISA)", "extracted_cves": len(kev_cves)},
            "feodo_ipblocklist": {**feodo_info, "license": "CC0 1.0 Universal (abuse.ch)", "extracted_ips": len(feodo_iocs)},
        },
        "evaluations": {
            "rust_public_ioc_matching": ioc_eval,
            "rust_syslog_replay_rules": replay_eval,
            "fraud_ml_chronological_disjoint": fraud_eval,
        },
    }
    BENCHMARK_OUT.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
