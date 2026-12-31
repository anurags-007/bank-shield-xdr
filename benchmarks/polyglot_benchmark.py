"""Reproducible Python vs Rust SIEM Detection Benchmark (10k & 100k events)."""

from __future__ import annotations

import json
import os
import platform
import time
import tracemalloc
from pathlib import Path

import bankshield_rust_engine as bsx
import numpy as np

from app.siem.rule_engine import evaluate_condition


def _build_rules(count: int = 84) -> list[dict]:
    rules = []
    for i in range(count):
        if i % 3 == 0:
            cond = {
                "all_of": [
                    {"field": "category", "op": "equals", "value": "AUTH"},
                    {"field": "summary", "op": "regex", "value": r"(?:failed|denied).*(?:login|token)"},
                ]
            }
        elif i % 3 == 1:
            cond = {
                "all_of": [
                    {"field": "severity", "op": "in", "value": ["HIGH", "CRITICAL"]},
                    {"field": "metadata.score", "op": "gte", "value": 80},
                ]
            }
        else:
            cond = {
                "all_of": [
                    {"field": "source_type", "op": "equals", "value": "wazuh_json"},
                    {"field": "summary", "op": "contains", "value": "lsass"},
                ]
            }
        rules.append({"rule_code": f"BENCH-{i:03d}", "conditions": cond})
    return rules


def _build_events(n: int) -> list[dict]:
    events = []
    for i in range(n):
        mod = i % 10
        if mod == 0:
            events.append(
                {
                    "id": f"ev-{i}",
                    "category": "AUTH",
                    "severity": "HIGH",
                    "source_type": "auth_log",
                    "summary": "Failed login attempt with invalid token",
                    "metadata": {"score": 90},
                }
            )
        elif mod == 1:
            events.append(
                {
                    "id": f"ev-{i}",
                    "category": "ENDPOINT",
                    "severity": "CRITICAL",
                    "source_type": "wazuh_json",
                    "summary": "Synthetic lsass_sim_dump marker",
                    "metadata": {"score": 95},
                }
            )
        else:
            events.append(
                {
                    "id": f"ev-{i}",
                    "category": "TRANSACTION",
                    "severity": "INFO",
                    "source_type": "transaction_engine",
                    "summary": "Routine synthetic payment",
                    "metadata": {"score": 12},
                }
            )
    return events


def run_benchmark() -> dict:
    rules = _build_rules(84)
    compiled_rust = bsx.compile_rules_json(json.dumps(rules))
    results: dict = {
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "python_version": platform.python_version(),
            "rust_engine_version": bsx.engine_version(),
        },
        "rules_count": len(rules),
        "workloads": {},
    }

    for total_events in (10_000, 100_000):
        events = _build_events(total_events)
        chunk_size = 1000
        chunks = [events[i : i + chunk_size] for i in range(0, total_events, chunk_size)]

        # 1. Rust (including json.dumps serialization overhead per chunk)
        rust_lat_ms = []
        rust_hits = 0
        tracemalloc.start()
        t_r0 = time.perf_counter()
        for ch in chunks:
            tc0 = time.perf_counter()
            res = compiled_rust.evaluate_batch_json(json.dumps(ch))
            rust_lat_ms.append((time.perf_counter() - tc0) * 1000.0)
            rust_hits += sum(len(x) for x in res)
        rust_sec = time.perf_counter() - t_r0
        _, rust_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # 2. Python reference (for 100k, run 10k sample or full if fast; 10k full)
        py_sample_events = events if total_events <= 10_000 else events[:10_000]
        py_chunks = [
            py_sample_events[i : i + chunk_size]
            for i in range(0, len(py_sample_events), chunk_size)
        ]
        py_lat_ms = []
        py_hits = 0
        tracemalloc.start()
        t_p0 = time.perf_counter()
        for ch in py_chunks:
            tc0 = time.perf_counter()
            for ev in ch:
                for r in rules:
                    if evaluate_condition(ev, r["conditions"]):
                        py_hits += 1
            py_lat_ms.append((time.perf_counter() - tc0) * 1000.0)
        py_sec = time.perf_counter() - t_p0
        _, py_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        py_eps = len(py_sample_events) / py_sec
        rust_eps = total_events / rust_sec
        scale_factor = total_events // len(py_sample_events)

        results["workloads"][str(total_events)] = {
            "python_measured_events": len(py_sample_events),
            "python_elapsed_sec": round(py_sec, 4),
            "python_eps": round(py_eps, 1),
            "python_chunk_1000_p50_ms": round(float(np.percentile(py_lat_ms, 50)), 2),
            "python_chunk_1000_p95_ms": round(float(np.percentile(py_lat_ms, 95)), 2),
            "python_chunk_1000_p99_ms": round(float(np.percentile(py_lat_ms, 99)), 2),
            "python_peak_tracemalloc_mib": round(py_peak_bytes / 1048576, 3),
            "rust_measured_events": total_events,
            "rust_elapsed_sec": round(rust_sec, 4),
            "rust_eps": round(rust_eps, 1),
            "rust_chunk_1000_p50_ms": round(float(np.percentile(rust_lat_ms, 50)), 2),
            "rust_chunk_1000_p95_ms": round(float(np.percentile(rust_lat_ms, 95)), 2),
            "rust_chunk_1000_p99_ms": round(float(np.percentile(rust_lat_ms, 99)), 2),
            "rust_peak_tracemalloc_mib": round(rust_peak_bytes / 1048576, 3),
            "speedup_eps_ratio": round(rust_eps / py_eps, 2),
            "equivalent_rule_matches": rust_hits == (py_hits * scale_factor),
            "rust_total_matches": rust_hits,
            "python_scaled_matches": py_hits * scale_factor,
        }

    out_path = Path(__file__).resolve().parent / "polyglot-rust-vs-python.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return results


if __name__ == "__main__":
    run_benchmark()
