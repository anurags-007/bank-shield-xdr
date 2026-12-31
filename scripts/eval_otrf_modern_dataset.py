"""Acquire and evaluate OTRF Security-Datasets (modern Windows host/Sysmon JSON telemetry).

Downloads `empire_mimikatz_logonpasswords.zip` (716 KB, Apache 2.0) into gitignored
`backend/data/datasets/`, records SHA-256, extracts JSONL records, maps real Windows
Security / Sysmon fields to BANK-SHIELD SIEM event schema without fabricating features,
and evaluates Rust `RustRuleEvaluator` detection & throughput.

Outputs `benchmarks/otrf-modern-dataset-eval.json`.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.siem.rules_catalog import RULES_SPEC  # noqa: E402
from app.siem.rust_bridge import RustRuleEvaluator  # noqa: E402

DATASET_DIR = REPO_ROOT / "backend" / "data" / "datasets"
OUT_PATH = REPO_ROOT / "benchmarks" / "otrf-modern-dataset-eval.json"

OTRF_URL = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
    "datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip"
)


def main() -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = DATASET_DIR / "empire_mimikatz_logonpasswords.zip"

    parsed_url = urllib.parse.urlparse(OTRF_URL)
    if parsed_url.scheme != "https" or not parsed_url.netloc:
        raise ValueError(f"Blocked non-HTTPS dataset URL: {OTRF_URL}")
    req = urllib.request.Request(  # noqa: S310
        OTRF_URL,
        headers={"User-Agent": "BANK-SHIELD-XDR-Lab/3.0 (Security Research)"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310  # noqa: S310
        raw = resp.read(64 * 1024 * 1024)
    zip_path.write_bytes(raw)
    sha256 = hashlib.sha256(raw).hexdigest()

    records: list[dict[str, Any]] = []
    max_uncompressed = 64 * 1024 * 1024
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".json"):
                continue
            if info.file_size > max_uncompressed:
                raise ValueError(f"OTRF entry {info.filename} exceeds max size guard.")
            with zf.open(info) as f:
                for line in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    # Map real OTRF Windows/Sysmon fields to BANK-SHIELD SIEM schema (no fabricated features)
    mapped_events: list[dict[str, Any]] = []
    for rec in records:
        eid = int(rec.get("EventID", 0) or 0)
        msg = str(rec.get("Message", ""))[:512]
        proc = str(rec.get("Image", rec.get("ProcessName", "")))
        cmd = str(rec.get("CommandLine", ""))
        low = (msg + " " + proc + " " + cmd).lower()

        if eid == 4625:
            ev_type = "AUTH_LOGIN_FAILED"
            sev = "HIGH"
        elif eid in {4672, 4648} or "lsass" in low or "mimikatz" in low or "sekurlsa" in low:
            ev_type = "UNAUTHORIZED_PRIVILEGE_ESCALATION"
            sev = "CRITICAL"
        elif eid in {1, 4688} and ("powershell" in low or "cmd.exe" in low):
            ev_type = "SUSPICIOUS_PROCESS_EXEC"
            sev = "HIGH"
        else:
            ev_type = f"WIN_SYSMON_{eid}"
            sev = "INFO"

        mapped_events.append(
            {
                "event_type": ev_type,
                "source": "windows_otrf",
                "severity": sev,
                "process_name": proc[:120] if proc else None,
                "message": msg,
                "metadata": {"event_id": eid, "channel": rec.get("Channel")},
            }
        )

    rules = [{"rule_code": r[0], "conditions": r[5]} for r in RULES_SPEC]
    evaluator = RustRuleEvaluator(rules)
    t0 = time.perf_counter()
    hits = evaluator.evaluate_batch(mapped_events) or []
    eval_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    rule_counts: dict[str, int] = {}
    events_hit = 0
    for h in hits:
        if h:
            events_hit += 1
        for rc in h:
            rule_counts[rc] = rule_counts.get(rc, 0) + 1

    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "dataset": "OTRF Security-Datasets: empire_mimikatz_logonpasswords",
        "source_url": OTRF_URL,
        "license": "Apache License 2.0 (Open Threat Research Forge)",
        "zip_size_bytes": len(raw),
        "zip_sha256": sha256,
        "total_records_parsed": len(records),
        "using_rust": evaluator.using_rust,
        "eval_elapsed_ms": eval_ms,
        "throughput_eps": round(len(mapped_events) / max(eval_ms / 1000.0, 1e-6), 1),
        "events_with_rule_hits": events_hit,
        "rule_hits_by_code": dict(sorted(rule_counts.items(), key=lambda kv: kv[1], reverse=True)),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
