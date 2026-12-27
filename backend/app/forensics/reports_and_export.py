"""Phase 8 Incident Reports (PDF/JSON/CSV/HTML) & Tamper-Verified Evidence Export Packages."""

import csv
import hashlib
import html
import io
import json
import textwrap
import uuid
import zipfile
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.security import utc_now
from app.forensics.vault_engine import (
    VAULT_ROOT,
    build_incident_forensic_timeline,
    read_evidence_plaintext_bytes,
    resolve_safe_vault_path,
    verify_evidence_integrity,
)
from app.models.soar_forensics import (
    EvidenceCustodyRecord,
    EvidenceExportPackage,
    ForensicEvidence,
    Incident,
    IncidentReport,
    IncidentRootCauseAnalysis,
    PostIncidentReview,
)


def _safe_csv_cell(val: str) -> str:
    """Neutralize CSV/spreadsheet formula injection characters."""
    if val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + val
    return val


def _normalize_pdf_text(text: str) -> str:
    """Normalize common Unicode currency/punctuation into Latin-1 Helvetica safe text."""
    repls = {
        "₹": "INR ",
        "€": "EUR ",
        "—": "--",
        "–": "-",
        "…": "...",
        "“": '"',
        "”": '"',
        "’": "'",
    }
    out = text
    for k, v in repls.items():
        out = out.replace(k, v)
    return out


def _build_minimal_pdf_bytes(lines: list[str]) -> bytes:
    """Build a valid multi-page wrapped PDF 1.4 document using standard Type1 Helvetica."""
    wrapped: list[str] = []
    for raw_ln in lines:
        norm = _normalize_pdf_text(str(raw_ln))
        chunks = textwrap.wrap(norm, width=88) or [""]
        wrapped.extend(chunks)

    lines_per_page = 48
    pages = [
        wrapped[i : i + lines_per_page] for i in range(0, max(1, len(wrapped)), lines_per_page)
    ]

    # Object allocation:
    # 1 = Catalog, 2 = Pages, 3 = Font Helvetica
    # For each page idx p: page_obj_id = 4 + p*2, content_obj_id = 5 + p*2
    n_pages = len(pages)
    page_ids = [4 + p * 2 for p in range(n_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)

    objs: list[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        f"2 0 obj << /Type /Pages /Kids [{kids_str}] /Count {n_pages} >> endobj\n".encode("ascii"),
        b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]

    for p_idx, page_lines in enumerate(pages):
        pid = 4 + p_idx * 2
        cid = pid + 1
        cmds = ["BT", "/F1 9.5 Tf", "42 758 Td", "14 TL"]
        for l_idx, ln in enumerate(page_lines):
            esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            cmds.append(f"({esc}) Tj" if l_idx == 0 else f"T* ({esc}) Tj")
        cmds.append(f"T* (-- Page {p_idx + 1} of {n_pages} --) Tj")
        cmds.append("ET")
        stream_bytes = "\n".join(cmds).encode("latin-1", errors="replace")
        objs.append(
            (
                f"{pid} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {cid} 0 R >> endobj\n"
            ).encode("ascii")
        )
        objs.append(
            f"{cid} 0 obj << /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream endobj\n"
        )

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(
        (f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").encode(
            "ascii"
        )
    )
    return buf.getvalue()


def generate_incident_report(
    db: Session,
    *,
    incident_id: str,
    report_type: str,
    report_format: str,
    author_user_id: str,
    author_email: str,
) -> IncidentReport:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")

    fmt = report_format.upper().strip()
    if fmt not in {"PDF", "JSON", "CSV", "HTML"}:
        raise ValueError("Unsupported report format; use PDF, JSON, CSV, or HTML.")

    evs = (
        db.execute(select(ForensicEvidence).where(ForensicEvidence.incident_id == inc.id))
        .scalars()
        .all()
    )
    tl = build_incident_forensic_timeline(db, incident_id=inc.id)
    rca = db.execute(
        select(IncidentRootCauseAnalysis).where(IncidentRootCauseAnalysis.incident_id == inc.id)
    ).scalar_one_or_none()
    pir = db.execute(
        select(PostIncidentReview).where(PostIncidentReview.incident_id == inc.id)
    ).scalar_one_or_none()

    report_code = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    payload: dict[str, Any] = {
        "report_code": report_code,
        "report_type": report_type.upper(),
        "generated_at": utc_now().isoformat(),
        "author_redacted": author_email.split("@")[0] + "@[REDACTED]",
        "incident": {
            "incident_code": inc.incident_code,
            "title": inc.title,
            "category": inc.category,
            "severity": inc.severity,
            "status": inc.status,
            "disposition": inc.disposition,
            "unified_risk_score": inc.unified_risk_score,
            "risk_confidence": inc.risk_confidence,
            "attempted_paise": inc.attempted_paise,
            "held_paise": inc.held_paise,
            "confirmed_synthetic_loss_paise": inc.confirmed_synthetic_loss_paise,
            "simulated_prevented_loss_paise": inc.simulated_prevented_loss_paise,
        },
        "evidence_references": [
            {
                "code": e.evidence_code,
                "file": e.file_name,
                "sha256": e.sha256_hash,
                "status": e.integrity_status,
            }
            for e in evs
        ],
        "timeline_count": len(tl),
        "timeline_preview": tl[:20],
        "rca_summary": rca.confirmed_root_cause if rca else "Pending RCA",
        "pir_summary": pir.what_happened if pir else "Pending Post-Incident Review",
        "disclaimer": (
            "BANK-SHIELD XDR SIMULATED LABORATORY REPORT: Synthetic banking data only; "
            "credentials/tokens redacted; simulated prevented loss != real financial savings."
        ),
    }

    if fmt == "JSON":
        raw = json.dumps(payload, indent=2).encode("utf-8")
    elif fmt == "CSV":
        sio = io.StringIO()
        writer = csv.writer(sio)
        writer.writerow(["timestamp_utc", "source_module", "stage", "description", "evidence_ref"])
        for row in tl:
            writer.writerow(
                [
                    _safe_csv_cell(str(row["timestamp_utc"])),
                    _safe_csv_cell(str(row["source_module"])),
                    _safe_csv_cell(str(row["stage"])),
                    _safe_csv_cell(str(row["description"])),
                    _safe_csv_cell(str(row.get("evidence_ref") or "")),
                ]
            )
        raw = sio.getvalue().encode("utf-8")
    elif fmt == "HTML":
        raw = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>"
            f"{html.escape(report_code)}</title></head><body>"
            f"<h1>BANK-SHIELD XDR Report {html.escape(report_code)}</h1>"
            f"<p><strong>Incident:</strong> {html.escape(str(inc.incident_code))} "
            f"({html.escape(str(inc.severity))}, {html.escape(str(inc.status))})</p>"
            f"<p><strong>Unified Risk:</strong> {inc.unified_risk_score}/100</p>"
            f"<p><strong>Attempted Exposure:</strong> {inc.attempted_paise} paise</p>"
            f"<p><em>{html.escape(str(payload['disclaimer']))}</em></p>"
            "</body></html>"
        ).encode()
    else:
        lines = [
            f"BANK-SHIELD XDR REPORT {report_code} ({report_type.upper()})",
            f"Incident: {inc.incident_code} | Severity: {inc.severity} | Status: {inc.status}",
            f"Title: {inc.title}",
            f"Summary: {inc.summary}",
            f"Unified Risk: {inc.unified_risk_score}/100 (Confidence: {inc.risk_confidence:.2f})",
            (
                f"Exposure Attempted: INR {inc.attempted_paise / 100:.2f} | "
                f"Held: INR {inc.held_paise / 100:.2f}"
            ),
            f"Evidence Count: {len(evs)} | Timeline Events: {len(tl)}",
            *[
                f"Evidence {e.evidence_code}: {e.file_name} SHA256={e.sha256_hash}"
                for e in evs[:25]
            ],
            *[
                (
                    f"Timeline [{row['timestamp_utc']}] {row['source_module']} "
                    f"{row['stage']}: {row['description']}"
                )
                for row in tl[:50]
            ],
            f"RCA: {payload['rca_summary']}",
            f"PIR: {payload['pir_summary']}",
            f"Disclaimer: {payload['disclaimer']}",
        ]
        raw = _build_minimal_pdf_bytes(lines)

    storage_key = f"rpt-{uuid.uuid4().hex}.{fmt.lower()}"
    dest = resolve_safe_vault_path(storage_key)
    dest.write_bytes(raw)
    rpt_sha = hashlib.sha256(raw).hexdigest()

    rpt = IncidentReport(
        report_code=report_code,
        incident_id=inc.id,
        report_type=report_type.upper()[:48],
        report_format=fmt,
        author_user_id=author_user_id,
        storage_key=storage_key,
        report_sha256=rpt_sha,
        redaction_applied=True,
    )
    db.add(rpt)
    record_audit_log(
        db,
        action="INCIDENT_REPORT_GENERATED",
        resource_type="incident_report",
        resource_id=inc.id,
        outcome="SUCCESS",
        actor_user_id=author_user_id,
        actor_email=author_email,
        details={"report_code": report_code, "format": fmt, "sha256": rpt_sha},
    )
    db.flush()
    return rpt


def build_evidence_export_package(
    db: Session,
    *,
    incident_id: str,
    actor_user_id: str,
    actor_email: str,
) -> EvidenceExportPackage:
    """Verify integrity of all incident evidence and emit standardized ZIP bundle."""
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise ValueError("Incident not found.")

    evs = (
        db.execute(select(ForensicEvidence).where(ForensicEvidence.incident_id == inc.id))
        .scalars()
        .all()
    )
    # Mandatory integrity verification before packaging!
    for ev in evs:
        ver = verify_evidence_integrity(
            db, evidence_id=ev.id, actor_user_id=actor_user_id, actor_identity=actor_email
        )
        if ver["status"] != "VERIFIED":
            raise PermissionError(
                f"Export blocked: evidence '{ev.evidence_code}' failed integrity check "
                f"({ver['status']})."
            )

    tl = build_incident_forensic_timeline(db, incident_id=inc.id)
    pdf_rpt = generate_incident_report(
        db,
        incident_id=inc.id,
        report_type="FORENSIC_EXPORT_SUMMARY",
        report_format="PDF",
        author_user_id=actor_user_id,
        author_email=actor_email,
    )
    pdf_bytes = resolve_safe_vault_path(pdf_rpt.storage_key).read_bytes()

    # Build timeline.csv
    csv_buf = io.StringIO()
    cw = csv.writer(csv_buf)
    cw.writerow(
        ["timestamp_utc", "source_module", "stage", "description", "observed", "evidence_ref"]
    )
    for row in tl:
        cw.writerow(
            [
                _safe_csv_cell(str(row["timestamp_utc"])),
                _safe_csv_cell(str(row["source_module"])),
                _safe_csv_cell(str(row["stage"])),
                _safe_csv_cell(str(row["description"])),
                str(row["observed"]),
                _safe_csv_cell(str(row.get("evidence_ref") or "")),
            ]
        )

    custody_dump: list[dict[str, Any]] = []
    sha_lines: list[str] = []
    manifest_files: list[dict[str, Any]] = []

    pkg_code = f"PKG-{uuid.uuid4().hex[:8].upper()}"
    zip_key = f"pkg-{uuid.uuid4().hex}.zip"
    zip_path = (VAULT_ROOT / zip_key).resolve()
    VAULT_ROOT.mkdir(parents=True, exist_ok=True)
    if not zip_path.is_relative_to(VAULT_ROOT):
        raise ValueError("Unsafe export package path.")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        root_dir = "incident-evidence-package"
        zf.writestr(f"{root_dir}/incident-summary.pdf", pdf_bytes)
        zf.writestr(f"{root_dir}/timeline.csv", csv_buf.getvalue().encode("utf-8"))

        for ev in evs:
            safe_arc = f"{root_dir}/evidence/{ev.evidence_code}_{Path(ev.file_name).name}"
            ev_bytes = read_evidence_plaintext_bytes(db, ev)
            if ev_bytes is None:
                raise FileNotFoundError(f"Evidence blob missing for {ev.evidence_code}.")
            zf.writestr(safe_arc, ev_bytes)
            sha_lines.append(
                f"{ev.sha256_hash}  evidence/{ev.evidence_code}_{Path(ev.file_name).name}"
            )
            manifest_files.append(
                {
                    "evidence_code": ev.evidence_code,
                    "archive_path": safe_arc,
                    "sha256": ev.sha256_hash,
                    "classification": ev.classification,
                }
            )
            c_rows = (
                db.execute(
                    select(EvidenceCustodyRecord)
                    .where(EvidenceCustodyRecord.evidence_id == ev.id)
                    .order_by(EvidenceCustodyRecord.sequence_no.asc())
                )
                .scalars()
                .all()
            )
            for cr in c_rows:
                custody_dump.append(
                    {
                        "evidence_code": ev.evidence_code,
                        "seq": cr.sequence_no,
                        "action": cr.action,
                        "actor": cr.actor_identity,
                        "reason": cr.reason,
                        "prev_hash": cr.prev_record_hash,
                        "curr_hash": cr.current_record_hash,
                        "timestamp": cr.created_at.isoformat(),
                    }
                )

        zf.writestr(f"{root_dir}/chain-of-custody.json", json.dumps(custody_dump, indent=2))
        zf.writestr(f"{root_dir}/evidence-hashes.sha256", "\n".join(sha_lines) + "\n")
        zf.writestr(
            f"{root_dir}/verification-instructions.txt",
            (
                "Offline Integrity Verification:\n"
                "1. Extract incident-evidence-package safely without path traversal.\n"
                "2. Run: sha256sum -c evidence-hashes.sha256\n"
                "Note: Cryptographic hashes establish tamper-evidence within this package; "
                "legal admissibility requires independent procedural validation.\n"
            ),
        )
        manifest = {
            "package_code": pkg_code,
            "package_format_version": "1.0.0",
            "incident_code": inc.incident_code,
            "exported_by": actor_email,
            "exported_at": utc_now().isoformat(),
            "evidence_count": len(evs),
            "redactions": ["Credentials, bearer tokens, and raw secret keys excluded."],
            "files": manifest_files,
            "disclaimer": (
                "Hashing alone does not establish legal admissibility; local DB custody chain is "
                "not WORM-immutable without external Phase 9 anchoring."
            ),
        }
        zf.writestr(f"{root_dir}/manifest.json", json.dumps(manifest, indent=2))

    zip_bytes = zip_path.read_bytes()
    pkg_sha = hashlib.sha256(zip_bytes).hexdigest()
    pkg = EvidenceExportPackage(
        package_code=pkg_code,
        incident_id=inc.id,
        exported_by_user_id=actor_user_id,
        storage_key=zip_key,
        package_sha256=pkg_sha,
        evidence_count=len(evs),
        file_size_bytes=len(zip_bytes),
        manifest_json=json.dumps(manifest),
    )
    db.add(pkg)
    record_audit_log(
        db,
        action="FORENSIC_EXPORT_PACKAGED",
        resource_type="evidence_export_package",
        resource_id=inc.id,
        outcome="SUCCESS",
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        details={"package_code": pkg_code, "evidence_count": len(evs), "sha256": pkg_sha},
    )
    db.flush()
    return pkg
