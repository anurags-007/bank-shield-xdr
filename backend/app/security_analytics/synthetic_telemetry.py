"""Reproducible synthetic security telemetry generator (micro / small / standard)."""

import math
from datetime import timedelta
from typing import Any

import numpy as np

from app.core.security import utc_now

TELEMETRY_PROFILES: dict[str, dict[str, int]] = {
    "micro": {
        "customers": 40,
        "employees": 10,
        "endpoints": 8,
        "events": 1_200,
    },
    "small": {
        "customers": 200,
        "employees": 25,
        "endpoints": 20,
        "events": 10_000,
    },
    "standard": {
        "customers": 1_200,
        "employees": 80,
        "endpoints": 60,
        "events": 100_000,
    },
}


def generate_synthetic_security_telemetry(
    *,
    profile: str = "micro",
    seed: int = 20261226,
    holdout_fraction: float = 0.25,
) -> dict[str, Any]:
    """Generate realistic multi-domain security telemetry with unseen holdout identities.

    Includes overlapping normal-but-unusual behaviour (VPN, corporate travel, night shifts,
    device replacement) and noisy/missing fields to prevent trivial overfitting.
    """
    if profile not in TELEMETRY_PROFILES:
        raise ValueError(f"Unsupported telemetry profile: {profile}")

    cfg = TELEMETRY_PROFILES[profile]
    rng = np.random.default_rng(seed)
    n_cust = cfg["customers"]
    n_emp = cfg["employees"]
    n_endp = cfg["endpoints"]
    n_events = cfg["events"]

    # Holdout split strictly at entity identity level (last 25% of entities never seen in train)
    cust_holdout_start = max(1, int(math.floor(n_cust * (1.0 - holdout_fraction))))
    emp_holdout_start = max(1, int(math.floor(n_emp * (1.0 - holdout_fraction))))

    # Ground truth scenario assignments (~10% ATO customers, ~12% insider employees)
    n_ato = max(2, int(round(n_cust * 0.10)))
    ato_customers = set(
        rng.choice(np.arange(n_cust), size=min(n_cust, n_ato), replace=False).tolist()
    )

    n_ins = max(1, int(round(n_emp * 0.12)))
    insider_employees = set(
        rng.choice(np.arange(n_emp), size=min(n_emp, n_ins), replace=False).tolist()
    )

    # Overlapping benign unusual identities (~15% travel/VPN/device upgrade)
    benign_unusual_custs = set(
        c for c in range(n_cust) if c not in ato_customers and rng.random() < 0.15
    )

    # Build lightweight UEBA feature matrix (strictly point-in-time simulated observations)
    ueba_records: list[dict[str, Any]] = []
    now = utc_now()

    for c_idx in range(n_cust):
        is_ato = 1 if c_idx in ato_customers else 0
        is_travel = c_idx in benign_unusual_custs
        is_holdout = 1 if c_idx >= cust_holdout_start else 0

        if is_ato:
            stealth = rng.random() < 0.28
            failed_logins = int(rng.integers(2, 6) if stealth else rng.integers(4, 14))
            mfa_fails = int(rng.integers(0, 3) if stealth else rng.integers(2, 7))
            unrec_dev = int(1 if rng.random() < 0.85 else 0)
            geo_km_hr = float(
                rng.uniform(180.0, 950.0) if not stealth else rng.uniform(40.0, 320.0)
            )
            bene_add = int(rng.integers(0, 2) if stealth else rng.integers(1, 4))
            txn_vel = float(rng.uniform(1.5, 6.5))
        elif is_travel:
            failed_logins = int(rng.integers(1, 5))
            mfa_fails = int(rng.integers(0, 3))
            unrec_dev = int(1 if rng.random() < 0.65 else 0)
            geo_km_hr = float(rng.uniform(120.0, 750.0))
            bene_add = int(rng.choice([0, 1], p=[0.85, 0.15]))
            txn_vel = float(rng.uniform(0.8, 3.8))
        else:
            failed_logins = int(rng.choice([0, 1, 2], p=[0.78, 0.17, 0.05]))
            mfa_fails = int(rng.choice([0, 1], p=[0.90, 0.10]))
            unrec_dev = int(rng.choice([0, 1], p=[0.92, 0.08]))
            geo_km_hr = float(rng.uniform(0.0, 65.0))
            bene_add = int(rng.choice([0, 1], p=[0.92, 0.08]))
            txn_vel = float(rng.uniform(0.2, 2.2))

        # Noisy missing telemetry (~6% dropped geo speed)
        geo_val = None if rng.random() < 0.06 else round(geo_km_hr, 2)
        ueba_records.append(
            {
                "entity_ref": f"CUST-SIM-{c_idx + 1:05d}",
                "entity_type": "CUSTOMER",
                "is_holdout": is_holdout,
                "failed_logins_24h": failed_logins,
                "mfa_failures_24h": mfa_fails,
                "unrecognized_device_flag": unrec_dev,
                "geo_velocity_kmh": geo_val,
                "new_beneficiary_24h": bene_add,
                "txn_velocity_ratio": round(txn_vel, 3),
                "synthetic_is_anomalous": is_ato,
                "archetype": (
                    "SYNTHETIC_ATO"
                    if is_ato
                    else ("BENIGN_VPN_OR_TRAVEL" if is_travel else "NORMAL_RETAIL")
                ),
            }
        )

    # Employee records (for insider baseline & holdout evaluation)
    emp_records: list[dict[str, Any]] = []
    for e_idx in range(n_emp):
        is_ins = 1 if e_idx in insider_employees else 0
        is_holdout = 1 if e_idx >= emp_holdout_start else 0
        after_hours = int(
            rng.integers(2, 9) if is_ins else rng.choice([0, 1, 2], p=[0.8, 0.15, 0.05])
        )
        bulk_rec = int(rng.integers(35, 220) if is_ins else rng.integers(3, 38))
        rbac_denies = int(rng.integers(2, 8) if is_ins else rng.choice([0, 1], p=[0.9, 0.1]))
        emp_records.append(
            {
                "entity_ref": f"EMP-SIM-{e_idx + 1:04d}",
                "entity_type": "EMPLOYEE",
                "is_holdout": is_holdout,
                "after_hours_ops": after_hours,
                "customer_records_accessed": bulk_rec,
                "rbac_denied_count": rbac_denies,
                "synthetic_is_anomalous": is_ins,
            }
        )

    # Sample structured Suricata/Zeek/Endpoint fixtures scaled cleanly (never bloated)
    network_fixtures = [
        {
            "sensor": "suricata_eve",
            "log_type": "alert",
            "src_ip": "10.20.4.18",
            "src_port": 51422,
            "dst_ip": "198.51.100.66",
            "dst_port": 8443,
            "proto": "TCP",
            "signature": "ET MALWARE Synthetic C2 Beacon Outbound",
            "severity": "CRITICAL",
            "bytes_out": 24800,
        },
        {
            "sensor": "zeek_json",
            "log_type": "dns",
            "src_ip": "10.20.4.18",
            "src_port": 53111,
            "dst_ip": "192.0.2.53",
            "dst_port": 53,
            "proto": "UDP",
            "domain_query": "a9f8c7d6e5b4a392817f.xk29mq7z.mule-c2.sim.invalid",
            "bytes_out": 9400,
            "severity": "HIGH",
        },
        {
            "sensor": "zeek_json",
            "log_type": "conn",
            "src_ip": "192.0.2.44",
            "src_port": 44210,
            "dst_ip": "10.10.1.12",
            "dst_port": 22,
            "proto": "TCP",
            "bytes_in": 480000,
            "bytes_out": 15200000,
            "signature": "ZE-PORT-SCAN-OR-EXFIL-SIM",
            "severity": "HIGH",
        },
    ]

    endpoint_fixtures = [
        {
            "hostname": "WIN-CBS-OPS-01.sim.local",
            "os_family": "WINDOWS",
            "source_type": "windows_event_log",
            "event_code": "4625",
            "category": "BRUTE_FORCE_ENDPOINT",
            "process_name": "lsass_sim.exe",
            "severity": "HIGH",
            "summary": "Repeated Event ID 4625 logon failures followed by 4672 privilege logon.",
            "timestamp": (now - timedelta(minutes=15)).isoformat(),
        },
        {
            "hostname": "LNX-API-GW-01.sim.local",
            "os_family": "LINUX",
            "source_type": "linux_auditd",
            "event_code": "AUDITD_EXECVE",
            "category": "SUSPICIOUS_SUDO_AUDIT",
            "process_name": "/usr/bin/curl",
            "severity": "HIGH",
            "summary": "Unexpected outbound curl invocation from banking worker user.",
            "timestamp": (now - timedelta(minutes=10)).isoformat(),
        },
    ]

    return {
        "profile": profile,
        "seed": seed,
        "event_target": n_events,
        "endpoint_target": n_endp,
        "customer_records": ueba_records,
        "employee_records": emp_records,
        "network_fixtures": network_fixtures,
        "endpoint_fixtures": endpoint_fixtures,
        "summary": {
            "total_customers": len(ueba_records),
            "holdout_customers": sum(r["is_holdout"] for r in ueba_records),
            "synthetic_ato_customers": sum(r["synthetic_is_anomalous"] for r in ueba_records),
            "benign_travel_vpn_customers": len(benign_unusual_custs),
            "total_employees": len(emp_records),
            "synthetic_insider_employees": sum(r["synthetic_is_anomalous"] for r in emp_records),
        },
    }
