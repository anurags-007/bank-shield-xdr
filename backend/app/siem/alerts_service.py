"""SOC Alert Management lifecycle, audit trails, and CSV-injection-safe export."""

import csv
import io

from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.rbac import AuthenticatedPrincipal
from app.core.security import utc_now
from app.models.iam import User
from app.models.siem import AlertAssignment, AlertNote, AlertStatusHistory, SecurityAlert

VALID_STATUSES = frozenset(
    {"NEW", "ACKNOWLEDGED", "ASSIGNED", "INVESTIGATING", "ESCALATED", "RESOLVED", "CLOSED"}
)
VALID_SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})
VALID_CLASSIFICATIONS = frozenset(
    {"UNCLASSIFIED", "TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_POSITIVE", "INCONCLUSIVE"}
)


class AlertError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _record_transition(
    db: Session,
    *,
    alert: SecurityAlert,
    new_status: str,
    new_severity: str | None,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
    audit_action: str,
) -> SecurityAlert:
    old_status = alert.status
    old_sev = alert.severity
    target_sev = new_severity or old_sev
    now = utc_now()

    alert.status = new_status
    alert.severity = target_sev
    if new_status == "ACKNOWLEDGED" and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    if new_status in {"RESOLVED", "CLOSED"}:
        alert.resolved_at = now

    db.add(
        AlertStatusHistory(
            alert_id=alert.id,
            from_status=old_status,
            to_status=new_status,
            from_severity=old_sev,
            to_severity=target_sev,
            changed_by_user_id=principal.user.id,
            reason=reason[:255],
        )
    )
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action=audit_action,
        resource_type="security_alert",
        resource_id=alert.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={
            "alert_code": alert.alert_code,
            "from_status": old_status,
            "to_status": new_status,
            "from_severity": old_sev,
            "to_severity": target_sev,
            "reason": reason,
        },
    )
    db.commit()
    db.refresh(alert)
    return alert


def acknowledge_alert(
    db: Session,
    *,
    alert: SecurityAlert,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> SecurityAlert:
    if alert.status in {"RESOLVED", "CLOSED"}:
        raise AlertError("Cannot acknowledge a resolved or closed alert.", 409)
    return _record_transition(
        db,
        alert=alert,
        new_status="ACKNOWLEDGED",
        new_severity=None,
        reason=reason or "Acknowledged by SOC analyst",
        principal=principal,
        ip_address=ip_address,
        correlation_id=correlation_id,
        audit_action="ALERT_ACKNOWLEDGED",
    )


def assign_alert(
    db: Session,
    *,
    alert: SecurityAlert,
    assignee_user_id: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> SecurityAlert:
    assignee = db.get(User, assignee_user_id)
    if assignee is None or not assignee.is_active:
        raise AlertError("Target assignee user not found or inactive.", 404)

    alert.assigned_to_user_id = assignee.id
    db.add(
        AlertAssignment(
            alert_id=alert.id,
            assigned_to_user_id=assignee.id,
            assigned_by_user_id=principal.user.id,
            reason=reason[:255] or f"Assigned to {assignee.email}",
        )
    )
    next_status = "ASSIGNED" if alert.status in {"NEW", "ACKNOWLEDGED"} else alert.status
    return _record_transition(
        db,
        alert=alert,
        new_status=next_status,
        new_severity=None,
        reason=reason or f"Assigned to {assignee.email}",
        principal=principal,
        ip_address=ip_address,
        correlation_id=correlation_id,
        audit_action="ALERT_ASSIGNED",
    )


def classify_alert(
    db: Session,
    *,
    alert: SecurityAlert,
    classification: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> SecurityAlert:
    if classification not in VALID_CLASSIFICATIONS:
        raise AlertError(f"Invalid classification: {classification}", 400)
    alert.classification = classification
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ALERT_CLASSIFIED",
        resource_type="security_alert",
        resource_id=alert.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
        details={"classification": classification, "reason": reason},
    )
    db.commit()
    db.refresh(alert)
    return alert


def update_alert_severity(
    db: Session,
    *,
    alert: SecurityAlert,
    severity: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> SecurityAlert:
    if severity not in VALID_SEVERITIES:
        raise AlertError(f"Invalid severity: {severity}", 400)
    if len(reason.strip()) < 3:
        raise AlertError("Justification reason is required when modifying alert severity.", 400)
    return _record_transition(
        db,
        alert=alert,
        new_status=alert.status,
        new_severity=severity,
        reason=reason,
        principal=principal,
        ip_address=ip_address,
        correlation_id=correlation_id,
        audit_action="ALERT_SEVERITY_MODIFIED",
    )


def transition_alert_status(
    db: Session,
    *,
    alert: SecurityAlert,
    target_status: str,
    reason: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> SecurityAlert:
    if target_status not in VALID_STATUSES:
        raise AlertError(f"Invalid status: {target_status}", 400)
    return _record_transition(
        db,
        alert=alert,
        new_status=target_status,
        new_severity=None,
        reason=reason or f"Transitioned to {target_status}",
        principal=principal,
        ip_address=ip_address,
        correlation_id=correlation_id,
        audit_action=f"ALERT_{target_status}",
    )


def add_alert_note(
    db: Session,
    *,
    alert: SecurityAlert,
    note_text: str,
    principal: AuthenticatedPrincipal,
    ip_address: str,
    correlation_id: str,
) -> AlertNote:
    note = AlertNote(
        alert_id=alert.id,
        author_user_id=principal.user.id,
        author_email=principal.user.email,
        note=note_text.strip(),
    )
    db.add(note)
    record_audit_log(
        db,
        actor_user_id=principal.user.id,
        actor_email=principal.user.email,
        action="ALERT_NOTE_ADDED",
        resource_type="security_alert",
        resource_id=alert.id,
        outcome="SUCCESS",
        ip_address=ip_address,
        correlation_id=correlation_id,
    )
    db.commit()
    db.refresh(note)
    return note


def csv_safe_cell(value: str) -> str:
    """Neutralize CSV formula injection (CWE-1236) in exported cells."""
    s = str(value).replace("\r", " ").replace("\n", " ")
    if s and s[0] in ("=", "+", "-", "@", "\t"):
        return f"'{s}"
    return s


def export_events_csv(rows: list) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "event_id",
            "occurred_at_utc",
            "source_type",
            "source_name",
            "severity",
            "category",
            "event_type",
            "ip_address",
            "correlation_id",
            "summary",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                csv_safe_cell(r.id),
                csv_safe_cell(r.occurred_at.isoformat()),
                csv_safe_cell(r.source_type),
                csv_safe_cell(r.source_name),
                csv_safe_cell(r.severity),
                csv_safe_cell(r.category),
                csv_safe_cell(r.event_type),
                csv_safe_cell(r.ip_address),
                csv_safe_cell(r.correlation_id),
                csv_safe_cell(r.summary),
            ]
        )
    return buf.getvalue()
