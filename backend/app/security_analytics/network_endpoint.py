"""Phase 6 Network (Suricata EVE/Zeek), Endpoint (Win/Linux/Wazuh) & CVE/KEV Engines."""

import json
import math
import uuid
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.events import emit_security_event
from app.core.security import utc_now
from app.models.security_analytics import (
    EndpointInventory,
    EndpointSecurityFinding,
    EndpointVulnerability,
    NetworkFlow,
    NetworkSecurityFinding,
    VulnerabilityIntelligence,
)
from app.siem.threat_intel import load_active_indicator_map

NETWORK_CATEGORIES_15 = [
    ("NET-01", "PORT_SCANNING", "Network Port & Service Scanning", "HIGH", "T1046"),
    ("NET-02", "HOST_SWEEP", "Internal Host Sweep / Discovery", "MEDIUM", "T1046"),
    ("NET-03", "BRUTE_FORCE_NETWORK", "Network Auth Brute Force (SSH/RDP/HTTP)", "HIGH", "T1110"),
    ("NET-04", "DNS_TUNNELING", "High-Entropy Subdomain DNS Tunneling", "HIGH", "T1071"),
    ("NET-05", "DGA_DOMAIN_PATTERN", "Algorithmically Generated Domain (DGA)", "HIGH", "T1071"),
    ("NET-06", "SUSPICIOUS_C2_BEACON", "Periodic Outbound C2 Beaconing", "CRITICAL", "T1071"),
    (
        "NET-07",
        "DATA_EXFILTRATION_SPIKE",
        "Abnormally Large Outbound Transfer",
        "CRITICAL",
        "T1048",
    ),
    ("NET-08", "UNUSUAL_OUTBOUND_CONNECTION", "Unexpected Egress Port/Protocol", "MEDIUM", "T1071"),
    ("NET-09", "KNOWN_MALICIOUS_IP", "Outbound Connection to TI-Flagged IP", "CRITICAL", "T1071"),
    ("NET-10", "TLS_JA3_ANOMALY", "Anomalous TLS Client / Self-Signed SNI", "MEDIUM", "T1071"),
    ("NET-11", "TOR_OR_PROXY_INDICATOR", "Synthetic Anonymizer/Exit Node Hit", "HIGH", "T1090"),
    (
        "NET-12",
        "LATERAL_MOVEMENT_INDICATOR",
        "East-West SMB/WinRM Lateral Traffic",
        "HIGH",
        "T1021",
    ),
    ("NET-13", "SURICATA_IDS_ALERT", "Suricata IDS Signature Triggered", "HIGH", "T1190"),
    ("NET-14", "ZEEK_NOTICE_TRIGGER", "Zeek Protocol/Security Notice", "MEDIUM", "T1071"),
    ("NET-15", "DNS_EXFIL_TXT_QUERY", "Excessive DNS TXT/NULL Query Volume", "HIGH", "T1048"),
]

ENDPOINT_CATEGORIES_15 = [
    ("END-01", "SUSPICIOUS_PROCESS_EXEC", "Unusual Child Process Execution", "HIGH", "T1059"),
    (
        "END-02",
        "ENCODED_POWERSHELL",
        "Obfuscated / Encoded PowerShell Execution",
        "HIGH",
        "T1059.001",
    ),
    ("END-03", "UNEXPECTED_SCRIPT_EXEC", "Interactive Script Engine on Server", "MEDIUM", "T1059"),
    ("END-04", "CREDENTIAL_DUMP_INDICATOR", "LSASS / SAM Access Indicator", "CRITICAL", "T1003"),
    (
        "END-05",
        "PRIV_ESC_ENDPOINT",
        "Endpoint Privilege Escalation (4672/sudo)",
        "HIGH",
        "T1078.003",
    ),
    ("END-06", "PERSISTENCE_SCHEDULED_TASK", "Unauthorized Scheduled Task / Cron", "HIGH", "T1053"),
    ("END-07", "SECURITY_TOOL_DISABLED", "Defender/EDR/Auditd Tampering", "CRITICAL", "T1562"),
    ("END-08", "FILE_INTEGRITY_ALERT", "Critical Banking Binary/Config Change", "HIGH", "T1565"),
    ("END-09", "SUSPICIOUS_SUDO_AUDIT", "Unauthorized Sudo / Auditd Execve", "HIGH", "T1078.003"),
    ("END-10", "MALWARE_HASH_FIXTURE", "Known Malware/EICAR Hash Observed", "CRITICAL", "T1204"),
    ("END-11", "SUSPICIOUS_OUTBOUND_TOOL", "Unexpected Curl/Certutil Egress", "HIGH", "T1105"),
    ("END-12", "ANOMALOUS_ENDPOINT_AUTH", "Host Logon Failure Burst (4625/PAM)", "HIGH", "T1110"),
    ("END-13", "REMOTE_ACCESS_TOOL_ALERT", "Unauthorized Remote Support Binary", "MEDIUM", "T1219"),
    (
        "END-14",
        "PROCESS_INJECTION_SIGNAL",
        "Cross-Process Memory Write Signal",
        "CRITICAL",
        "T1055",
    ),
    (
        "END-15",
        "SYSMON_NETWORK_PROCESS",
        "Untrusted Binary Network Bind/Connect",
        "MEDIUM",
        "T1071",
    ),
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values() if c > 0), 3)


def _record_network_finding(
    db: Session,
    *,
    findings_added: list[dict[str, Any]],
    flow: NetworkFlow,
    sensor: str,
    src_ip: str,
    dst_port: int,
    ti_hit: bool,
    dom: Any,
    correlation_id: str,
    cat: str,
    f_sev: str,
    dst_val: str,
    summary: str,
    mitre: str,
) -> None:
    f = NetworkSecurityFinding(
        finding_code=f"NETF-{uuid.uuid4().hex[:8].upper()}",
        category=cat,
        source_sensor=sensor,
        severity=f_sev,
        src_ip=src_ip,
        dst_ip_or_domain=dst_val[:180],
        confidence=0.88 if ti_hit else 0.78,
        summary=summary[:255],
        mitre_technique_id=mitre,
        evidence_json=json.dumps({"flow_id": flow.id, "port": dst_port}, default=str),
    )
    db.add(f)
    findings_added.append(
        {
            "finding_code": f.finding_code,
            "category": cat,
            "severity": f_sev,
            "src_ip": src_ip,
            "dst": dst_val,
        }
    )
    evt = emit_security_event(
        db,
        event_type=f"NETWORK_{cat}",
        category="NETWORK_SECURITY",
        severity=f_sev,
        summary=summary[:255],
        ip_address=src_ip,
        correlation_id=correlation_id,
        metadata={"dst": dst_val, "category": cat, "domain": dom},
    )
    evt.source_type = "suricata_eve" if "suricata" in sensor else "zeek_json"
    evt.source_name = sensor[:100]


def ingest_network_telemetry_records(
    db: Session,
    *,
    records: list[dict[str, Any]],
    correlation_id: str = "net-ingest",
) -> dict[str, Any]:
    """Ingest Suricata EVE / Zeek JSON records, enrich with TI, and trigger network findings."""
    ti_map = load_active_indicator_map(db)
    flows_added = 0
    findings_added: list[dict[str, Any]] = []

    for rec in records:
        sensor = str(rec.get("sensor") or rec.get("source_type") or "suricata_eve")[:32]
        log_type = str(rec.get("log_type") or rec.get("event_type") or "flow")[:32]
        src_ip = str(rec.get("src_ip") or rec.get("id.orig_h") or "10.0.0.1")[:64]
        dst_ip = str(rec.get("dst_ip") or rec.get("id.resp_h") or "192.0.2.1")[:64]
        src_port = int(rec.get("src_port") or rec.get("id.orig_p") or 0)
        dst_port = int(rec.get("dst_port") or rec.get("id.resp_p") or 0)
        proto = str(rec.get("proto") or "TCP")[:16].upper()
        dom = rec.get("domain_query") or rec.get("query") or rec.get("dns_rrname")
        tls_sni = rec.get("tls_sni") or rec.get("server_name")
        b_in = int(rec.get("bytes_in") or rec.get("orig_bytes") or 0)
        b_out = int(rec.get("bytes_out") or rec.get("resp_bytes") or 0)
        sig = rec.get("signature") or (rec.get("alert") or {}).get("signature")
        sev = str(rec.get("severity") or "INFO").upper()

        ti_hit = (
            ("IP", dst_ip.lower()) in ti_map
            or ("IP", src_ip.lower()) in ti_map
            or (dom and ("DOMAIN", str(dom).lower()) in ti_map)
        )
        flow = NetworkFlow(
            source_sensor=sensor,
            log_type=log_type,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=proto,
            domain_query=str(dom)[:180] if dom else None,
            tls_sni=str(tls_sni)[:180] if tls_sni else None,
            bytes_in=b_in,
            bytes_out=b_out,
            signature=str(sig)[:180] if sig else None,
            severity="CRITICAL" if ti_hit and sev not in {"CRITICAL"} else sev,
            is_ti_matched=bool(ti_hit),
            metadata_json=json.dumps(rec, default=str)[:2000],
        )
        db.add(flow)
        db.flush()
        flows_added += 1

        common_kw = {
            "findings_added": findings_added,
            "flow": flow,
            "sensor": sensor,
            "src_ip": src_ip,
            "dst_port": dst_port,
            "ti_hit": bool(ti_hit),
            "dom": dom,
            "correlation_id": correlation_id,
        }

        if ti_hit:
            _record_network_finding(
                db,
                **common_kw,
                cat="KNOWN_MALICIOUS_IP",
                f_sev="CRITICAL",
                dst_val=dom or dst_ip,
                summary=f"Traffic matched active Threat Intelligence indicator ({dom or dst_ip}).",
                mitre="T1071",
            )
        if sig and ("SURICATA" in sensor.upper() or "MALWARE" in str(sig).upper()):
            _record_network_finding(
                db,
                **common_kw,
                cat="SURICATA_IDS_ALERT",
                f_sev="HIGH" if sev not in {"CRITICAL"} else "CRITICAL",
                dst_val=dst_ip,
                summary=f"Suricata IDS signature: {sig}",
                mitre="T1190",
            )
        if dom:
            lbl = str(dom).split(".")[0]
            ent = shannon_entropy(lbl)
            if ent >= 3.4 or len(lbl) >= 24:
                _record_network_finding(
                    db,
                    **common_kw,
                    cat="DNS_TUNNELING",
                    f_sev="HIGH",
                    dst_val=str(dom),
                    summary=f"High-entropy DNS label ({ent} bits, len={len(lbl)}) tunnel/DGA.",
                    mitre="T1071",
                )
        if b_out >= 10_000_000:
            _record_network_finding(
                db,
                **common_kw,
                cat="DATA_EXFILTRATION_SPIKE",
                f_sev="CRITICAL",
                dst_val=dst_ip,
                summary=f"Large outbound transfer ({b_out:,} bytes) to {dst_ip}:{dst_port}.",
                mitre="T1048",
            )
        if (
            dst_port in {445, 3389, 5985, 5986}
            and src_ip.startswith("10.")
            and dst_ip.startswith("10.")
        ):
            _record_network_finding(
                db,
                **common_kw,
                cat="LATERAL_MOVEMENT_INDICATOR",
                f_sev="HIGH",
                dst_val=dst_ip,
                summary=f"East-west admin protocol on port {dst_port} between internal hosts.",
                mitre="T1021",
            )
    db.flush()
    return {
        "flows_ingested": flows_added,
        "findings_created": len(findings_added),
        "findings": findings_added,
        "adapter_mode": "LIGHTWEIGHT_FIXTURE_VERIFIED (Live Suricata/Zeek sensors optional)",
    }


def ingest_endpoint_telemetry_records(
    db: Session,
    *,
    records: list[dict[str, Any]],
    correlation_id: str = "endp-ingest",
) -> dict[str, Any]:
    """Ingest Windows Event Log, Linux auditd, and Wazuh endpoint fixtures."""
    endpoints_upserted = 0
    findings_created: list[dict[str, Any]] = []

    for rec in records:
        host = str(rec.get("hostname") or "UNKNOWN-HOST.sim.local")[:128]
        os_fam = str(rec.get("os_family") or "LINUX").upper()[:32]
        src_type = str(rec.get("source_type") or "wazuh_json")[:32]
        ev_code = str(rec.get("event_code") or "")[:32]
        proc = str(rec.get("process_name") or "")[:128]
        sev = str(rec.get("severity") or "MEDIUM").upper()
        summary = str(rec.get("summary") or "Endpoint security telemetry alert")[:255]
        cat = str(rec.get("category") or "").upper()

        if not cat:
            if "powershell" in proc.lower() or "4104" in ev_code:
                cat = "ENCODED_POWERSHELL"
            elif "lsass" in proc.lower() or "lsass" in summary.lower():
                cat = "CREDENTIAL_DUMP_INDICATOR"
            elif ev_code in {"4625", "4672"}:
                cat = "PRIV_ESC_ENDPOINT" if ev_code == "4672" else "ANOMALOUS_ENDPOINT_AUTH"
            elif "auditd" in src_type.lower() or "sudo" in summary.lower():
                cat = "SUSPICIOUS_SUDO_AUDIT"
            else:
                cat = "SUSPICIOUS_PROCESS_EXEC"

        ep = db.execute(
            select(EndpointInventory).where(EndpointInventory.hostname == host)
        ).scalar_one_or_none()
        if ep is None:
            ep = EndpointInventory(
                hostname=host,
                os_family=os_fam,
                agent_type="WAZUH_FIXTURE" if "wazuh" in src_type else src_type.upper(),
                agent_status="ACTIVE_FIXTURE",
                ip_address=str(rec.get("ip_address") or "10.20.5.10")[:64],
                owner_employee_ref=rec.get("owner_employee_ref"),
            )
            db.add(ep)
            db.flush()
            endpoints_upserted += 1

        mitre = "T1059"
        for _, cname, _, _, mcode in ENDPOINT_CATEGORIES_15:
            if cname == cat:
                mitre = mcode
                break

        f = EndpointSecurityFinding(
            finding_code=f"ENDF-{uuid.uuid4().hex[:8].upper()}",
            endpoint_id=ep.id,
            hostname=host,
            source_type=src_type,
            category=cat,
            severity=sev,
            process_name=proc or None,
            event_code=ev_code or None,
            summary=summary,
            mitre_technique_id=mitre,
            evidence_json=json.dumps(rec, default=str)[:2000],
        )
        db.add(f)
        ep.open_findings_count += 1
        ep.risk_score = min(100.0, round(ep.risk_score + (25.0 if sev == "CRITICAL" else 15.0), 1))
        ep.last_seen_at = utc_now()
        findings_created.append(
            {
                "finding_code": f.finding_code,
                "hostname": host,
                "category": cat,
                "severity": sev,
            }
        )

        evt = emit_security_event(
            db,
            event_type=f"ENDPOINT_{cat}",
            category="ENDPOINT_SECURITY",
            severity=sev,
            summary=f"[{host}] {summary}",
            ip_address=ep.ip_address,
            correlation_id=correlation_id,
            metadata={"hostname": host, "process_name": proc, "event_code": ev_code},
        )
        evt.source_type = (
            src_type
            if src_type in {"windows_event_log", "linux_auditd", "wazuh_json"}
            else "wazuh_json"
        )
        evt.source_name = host[:100]
    db.flush()
    return {
        "endpoints_upserted": endpoints_upserted,
        "findings_created": len(findings_created),
        "findings": findings_created,
    }


def ensure_default_vulnerabilities_and_endpoints(db: Session) -> dict[str, int]:
    """Seed synthetic endpoints & local CVE/CISA-KEV/EPSS fixture catalog safely."""
    fixtures_ep = [
        ("WIN-CBS-OPS-01.sim.local", "WINDOWS", "10.20.4.18"),
        ("LNX-API-GW-01.sim.local", "LINUX", "10.20.2.11"),
        ("LNX-LEDGER-DB-01.sim.local", "LINUX", "10.20.1.5"),
    ]
    ep_map: dict[str, EndpointInventory] = {}
    ep_created = 0
    for host, osf, ip in fixtures_ep:
        row = db.execute(
            select(EndpointInventory).where(EndpointInventory.hostname == host)
        ).scalar_one_or_none()
        if row is None:
            row = EndpointInventory(
                hostname=host,
                os_family=osf,
                agent_type="WAZUH_OR_SYSMON_FIXTURE",
                agent_status="ACTIVE_FIXTURE",
                ip_address=ip,
            )
            db.add(row)
            db.flush()
            ep_created += 1
        ep_map[host] = row

    cve_fixtures = [
        (
            "CVE-2024-6387",
            "openssh-server",
            "9.6p1 (fixture)",
            8.1,
            0.74,
            True,
            "HIGH",
            "Synthetic regreSSHion OpenSSH fixture for banking bastion host.",
            "Upgrade openssh-server to patched vendor release.",
            "LNX-API-GW-01.sim.local",
        ),
        (
            "CVE-2024-3094-SIM",
            "xz-utils-sim",
            "5.6.0-sim",
            10.0,
            0.91,
            True,
            "CRITICAL",
            "Synthetic supply-chain backdoor fixture for endpoint/SBOM demo.",
            "Downgrade/replace package and verify SHA-256 provenance via Syft.",
            "LNX-LEDGER-DB-01.sim.local",
        ),
        (
            "CVE-2023-44487-FIXTURE",
            "nginx-http2-sim",
            "1.24.0",
            7.5,
            0.62,
            True,
            "HIGH",
            "HTTP/2 Rapid Reset DoS vulnerability fixture on edge reverse proxy.",
            "Apply nginx HTTP/2 stream limits and vendor security patch.",
            "WIN-CBS-OPS-01.sim.local",
        ),
    ]
    vuln_created = 0
    for cve, pkg, ver, cvss, epss, kev, sev, summ, rem, host in cve_fixtures:
        vrow = db.execute(
            select(VulnerabilityIntelligence).where(VulnerabilityIntelligence.cve_id == cve)
        ).scalar_one_or_none()
        if vrow is None:
            vrow = VulnerabilityIntelligence(
                cve_id=cve,
                package_name=pkg,
                affected_version=ver,
                cvss_score=cvss,
                epss_score=epss,
                is_kev=kev,
                severity=sev,
                source_feed="LOCAL_CVE_KEV_FIXTURE",
                summary=summ,
                remediation=rem,
            )
            db.add(vrow)
            db.flush()
            vuln_created += 1

        ep = ep_map.get(host)
        if ep is not None:
            link = db.execute(
                select(EndpointVulnerability).where(
                    EndpointVulnerability.endpoint_id == ep.id,
                    EndpointVulnerability.vulnerability_id == vrow.id,
                )
            ).scalar_one_or_none()
            if link is None:
                db.add(EndpointVulnerability(endpoint_id=ep.id, vulnerability_id=vrow.id))
                ep.open_vuln_count += 1
                ep.risk_score = min(100.0, round(ep.risk_score + (cvss * 3.0), 1))
    if ep_created or vuln_created:
        db.flush()
    return {"endpoints_created": ep_created, "vulnerabilities_created": vuln_created}
