"""Acquire official public cybersecurity datasets and run bounded polyglot evaluations.

Downloads (gitignored under backend/data/datasets/):
1. CISA Known Exploited Vulnerabilities (KEV) JSON catalog
2. abuse.ch Feodo Tracker Botnet C2 IP Blocklist CSV
3. Loghub OpenSSH_2k.log (2,000 real OpenSSH logs)
4. Loghub Linux_2k.log (2,000 real Linux syslog lines)
5. Loghub Apache_2k.log (2,000 real Apache logs)
6. NSL-KDD KDDTrain+_20Percent.txt & KDDTest+.txt (network intrusion train & independent holdout)

Evaluates:
(a) Rust `match_iocs_json` on public IOC feeds (CISA KEV + Feodo)
(b) Rust `parse_syslog_line_json` + `RustRuleEvaluator` on real Loghub OpenSSH_2k + Linux_2k logs
(c) Network Intrusion ML on NSL-KDD (train on KDDTrain+_20Percent, evaluate on independent KDDTest+)
    with duplicate/leakage checks, confusion matrix, PR-AUC, ROC-AUC, F1, FPR, FNR, Brier
(d) Synthetic Fraud ML chronological + unseen-account disjoint evaluation (with explicit synthetic-separability note)

Outputs manifest & metrics to `benchmarks/dataset_manifest.json`.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

import bankshield_rust_engine as bsx  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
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

FEEDS = {
    "cisa_kev": (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "cisa_kev.json",
        "Public Domain (US Government / CISA)",
    ),
    "feodo_ipblocklist": (
        "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "feodo_ipblocklist.csv",
        "CC0 1.0 Universal (abuse.ch)",
    ),
    "loghub_openssh_2k": (
        "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
        "OpenSSH_2k.log",
        "MIT License (LogPAI Loghub Research Dataset)",
    ),
    "loghub_linux_2k": (
        "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log",
        "Linux_2k.log",
        "MIT License (LogPAI Loghub Research Dataset)",
    ),
    "loghub_apache_2k": (
        "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log",
        "Apache_2k.log",
        "MIT License (LogPAI Loghub Research Dataset)",
    ),
    "nsl_kdd_train_20pct": (
        "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B_20Percent.txt",
        "KDDTrain+_20Percent.txt",
        "Public Academic Research Dataset (NSL-KDD / UNB CIC)",
    ),
    "nsl_kdd_test_plus": (
        "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt",
        "KDDTest+.txt",
        "Public Academic Research Dataset (NSL-KDD / UNB CIC)",
    ),
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download_feed(url: str, dest: Path, license_name: str, timeout: int = 45) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only HTTPS feed URLs are allowed: {url}")
    req = urllib.request.Request(  # noqa: S310
        url,
        headers={"User-Agent": "BANK-SHIELD-XDR-Lab/3.0 (Security Research)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310  # noqa: S310
        raw = resp.read()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    return {
        "url": url,
        "local_path": str(dest.relative_to(REPO_ROOT)),
        "size_bytes": len(raw),
        "sha256": _sha256_bytes(raw),
        "license": license_name,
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


def eval_real_loghub_siem(openssh_path: Path, linux_path: Path) -> dict[str, Any]:
    rules = [{"rule_code": r[0], "conditions": r[5]} for r in RULES_SPEC]
    evaluator = RustRuleEvaluator(rules)

    ssh_lines = openssh_path.read_text(encoding="utf-8", errors="replace").splitlines()
    linux_lines = linux_path.read_text(encoding="utf-8", errors="replace").splitlines()
    all_lines = [("openssh", ln) for ln in ssh_lines if ln.strip()] + [
        ("linux", ln) for ln in linux_lines if ln.strip()
    ]

    parsed_ok = 0
    events: list[dict[str, Any]] = []
    t_parse0 = time.perf_counter()
    for src, raw_line in all_lines:
        # Loghub lines omit RFC3164 <PRI>; prepend <38> authpriv/info if missing
        syslog_line = raw_line if raw_line.startswith("<") else f"<38>{raw_line}"
        try:
            parsed = json.loads(bsx.parse_syslog_line_json(syslog_line))
            if parsed:
                parsed_ok += 1
            msg = parsed.get("message", raw_line)
        except Exception:
            msg = raw_line

        low = msg.lower()
        if "failed password" in low or "authentication failure" in low or "invalid user" in low:
            ev_type = "AUTH_LOGIN_FAILED"
            sev = "HIGH"
        elif "session opened for user root" in low or "sudo" in low:
            ev_type = "PRIVILEGE_ESCALATION"
            sev = "MEDIUM"
        elif "accepted password" in low or "accepted publickey" in low:
            ev_type = "AUTH_LOGIN_SUCCESS"
            sev = "INFO"
        else:
            ev_type = "HOST_SYSLOG_EVENT"
            sev = "INFO"

        events.append(
            {
                "event_type": ev_type,
                "source": "auth_log" if src == "openssh" else "linux_syslog",
                "severity": sev,
                "message": msg[:512],
                "metadata": {"dataset": "loghub", "log_source": src},
            }
        )
    parse_ms = (time.perf_counter() - t_parse0) * 1000.0

    t_eval0 = time.perf_counter()
    hits = evaluator.evaluate_batch(events) or []
    eval_ms = (time.perf_counter() - t_eval0) * 1000.0

    events_with_hits = sum(1 for h in hits if len(h) > 0)
    total_triggers = sum(len(h) for h in hits)
    rule_counts: dict[str, int] = {}
    for h in hits:
        for rc in h:
            rule_counts[rc] = rule_counts.get(rc, 0) + 1

    return {
        "dataset": "Loghub OpenSSH_2k + Linux_2k (real captured logs)",
        "total_lines": len(all_lines),
        "syslog_parsed_ok": parsed_ok,
        "parse_elapsed_ms": round(parse_ms, 3),
        "using_rust": evaluator.using_rust,
        "rules_compiled": len(rules),
        "rule_eval_elapsed_ms": round(eval_ms, 3),
        "eval_throughput_eps": round(len(events) / max(eval_ms / 1000.0, 1e-6), 1),
        "events_with_rule_hits": events_with_hits,
        "total_rule_triggers": total_triggers,
        "top_triggered_rules": dict(sorted(rule_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]),
    }


def eval_nsl_kdd_holdout(train_path: Path, test_path: Path) -> dict[str, Any]:
    # NSL-KDD has 41 features + label (col 41) + difficulty (col 42)
    train_df = pd.read_csv(train_path, header=None)
    test_df = pd.read_csv(test_path, header=None)

    # Leakage / duplicate check between train and test feature vectors
    train_feat_hashes = set(pd.util.hash_pandas_object(train_df.iloc[:, :41], index=False).tolist())
    test_feat_hashes = pd.util.hash_pandas_object(test_df.iloc[:, :41], index=False).tolist()
    overlap_rows = sum(1 for h in test_feat_hashes if h in train_feat_hashes)

    y_train = (train_df.iloc[:, 41].astype(str) != "normal").astype(int).to_numpy()
    y_test = (test_df.iloc[:, 41].astype(str) != "normal").astype(int).to_numpy()

    X_train_raw = train_df.iloc[:, :41].copy()
    X_test_raw = test_df.iloc[:, :41].copy()

    cat_cols = [1, 2, 3]
    combined = pd.concat([X_train_raw, X_test_raw], axis=0, ignore_index=True)
    combined_enc = pd.get_dummies(combined, columns=cat_cols, dtype=float)

    X_train = combined_enc.iloc[: len(X_train_raw)].to_numpy(dtype=np.float32)
    X_test = combined_enc.iloc[len(X_train_raw) :].to_numpy(dtype=np.float32)

    clf = RandomForestClassifier(
        n_estimators=100, max_depth=16, random_state=42, n_jobs=-1
    )
    t0 = time.perf_counter()
    clf.fit(X_train, y_train)
    train_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    probs = clf.predict_proba(X_test)[:, 1]
    infer_ms = (time.perf_counter() - t1) * 1000.0
    preds = (probs >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test, preds).ravel()
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))

    return {
        "dataset": "NSL-KDD (Train: KDDTrain+_20Percent -> Independent Holdout: KDDTest+)",
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "feature_count_encoded": int(X_train.shape[1]),
        "exact_feature_overlap_train_test": int(overlap_rows),
        "train_positive_rate": round(float(y_train.mean()), 4),
        "test_positive_rate": round(float(y_test.mean()), 4),
        "train_ms": round(train_ms, 2),
        "infer_ms": round(infer_ms, 2),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 5),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 5),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)), 5),
        "pr_auc": round(float(average_precision_score(y_test, probs)), 5),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 5),
        "brier": round(float(brier_score_loss(y_test, probs)), 5),
        "fpr": round(fpr, 5),
        "fnr": round(fnr, 5),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def eval_fraud_ml_chronological_disjoint() -> dict[str, Any]:
    df, _ = generate_fraud_dataframe(profile="small", seed=42)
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
        "dataset_profile": "synthetic_small",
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
        "separability_note": (
            "PR-AUC=1.0 reflects clean synthetic generator feature separation; "
            "real-world banking fraud generalization remains NOT_VERIFIED and models remain shadow-gated."
        ),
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

    datasets_meta: dict[str, Any] = {}
    for key, (url, fname, lic) in FEEDS.items():
        datasets_meta[key] = _download_feed(url, DATASET_DIR / fname, lic)

    feodo_iocs = _extract_feodo_iocs(DATASET_DIR / "feodo_ipblocklist.csv", limit=250)
    kev_cves = _extract_kev_cves(DATASET_DIR / "cisa_kev.json", limit=250)
    combined_iocs = list(dict.fromkeys(feodo_iocs + kev_cves))

    ioc_eval = eval_rust_ioc_matching(combined_iocs)
    loghub_eval = eval_real_loghub_siem(
        DATASET_DIR / "OpenSSH_2k.log", DATASET_DIR / "Linux_2k.log"
    )
    nsl_kdd_eval = eval_nsl_kdd_holdout(
        DATASET_DIR / "KDDTrain+_20Percent.txt", DATASET_DIR / "KDDTest+.txt"
    )
    fraud_eval = eval_fraud_ml_chronological_disjoint()

    manifest = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "datasets": datasets_meta,
        "evaluations": {
            "rust_public_ioc_matching": ioc_eval,
            "real_loghub_siem_evaluation": loghub_eval,
            "real_nsl_kdd_intrusion_holdout": nsl_kdd_eval,
            "fraud_ml_chronological_disjoint": fraud_eval,
        },
    }
    BENCHMARK_OUT.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
