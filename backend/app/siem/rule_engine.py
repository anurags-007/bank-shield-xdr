"""Safe YAML/Sigma-subset detection engine, threshold/window evaluator, and alert generator."""

import json
import time
import uuid
from collections import defaultdict
from datetime import timedelta
from functools import lru_cache
from typing import Any

import re2
import yaml
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.security import canonical_sha256, utc_now
from app.models.siem import (
    AlertEvidence,
    AlertStatusHistory,
    AlertSuppression,
    DetectionRule,
    DetectionRuleExecution,
    EventProcessingCheckpoint,
    MitreTechnique,
    RuleMitreMapping,
    SecurityAlert,
)
from app.models.telemetry import SecurityEvent
from app.siem.stream import broadcaster

MAX_REGEX_LEN = 128
MAX_REGEX_INPUT_LEN = 1024

OPEN_ALERT_STATUSES = frozenset({"NEW", "ACKNOWLEDGED", "ASSIGNED", "INVESTIGATING", "ESCALATED"})


class RuleParseError(ValueError):
    """Raised when a detection rule fails safe YAML/Sigma validation."""


def _has_catastrophic_backtracking_risk(pattern: str) -> str | None:
    """Reject nested quantifiers, backreferences, lookarounds, and excessive wildcards."""
    stack: list[dict[str, bool]] = []
    i = 0
    n = len(pattern)
    escaped = False
    in_char_class = False
    unbounded_quants = 0

    while i < n:
        ch = pattern[i]
        if escaped:
            if ch.isdigit() and ch != "0":
                return "Regex backreferences (\\1-\\9) rejected (ReDoS guard)."
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            i += 1
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            i += 1
            continue
        if in_char_class:
            i += 1
            continue

        if ch == "(":
            # Reject lookarounds / non-standard extensions (?=...), (?!...), (?<=...), (?P=...)
            if i + 1 < n and pattern[i + 1] == "?":
                if not (i + 2 < n and pattern[i + 2] == ":"):
                    return "Regex lookarounds and extension groups rejected (ReDoS guard)."
            stack.append({"has_quant": False, "has_alt": False})
            i += 1
            continue

        if ch == "|":
            if stack:
                stack[-1]["has_alt"] = True
            i += 1
            continue

        if ch == ")":
            group = stack.pop() if stack else {"has_quant": False, "has_alt": False}
            j = i + 1
            is_rep_quant = j < n and pattern[j] in ("+", "*", "{", "?")
            if is_rep_quant and (group["has_quant"] or group["has_alt"]):
                return "Nested quantifier or quantified alternation rejected (ReDoS guard)."
            if stack and (group["has_quant"] or is_rep_quant):
                stack[-1]["has_quant"] = True
            if stack and group["has_alt"]:
                stack[-1]["has_alt"] = True
            i += 1
            continue

        if ch in ("+", "*"):
            unbounded_quants += 1
            if unbounded_quants > 1:
                return "Excessive unbounded quantifiers rejected (ReDoS guard)."
            if stack:
                stack[-1]["has_quant"] = True
        elif ch == "?":
            if stack:
                stack[-1]["has_quant"] = True
        elif ch == "{":
            close = pattern.find("}", i + 1)
            if close != -1 and any(c.isdigit() for c in pattern[i + 1 : close]):
                if stack:
                    stack[-1]["has_quant"] = True
        i += 1
    return None


@lru_cache(maxsize=256)
def _compile_re2_cached(pattern: str) -> Any:
    """Compile and cache RE2 pattern with linear-time guarantees (bounded cache)."""
    opts = re2.Options()
    opts.case_sensitive = False
    opts.log_errors = False
    return re2.compile(pattern, opts)


def safe_compile_regex(pattern: str) -> Any:
    """Compile regex strictly with linear-time RE2 engine after structural safety validation."""
    if len(pattern) > MAX_REGEX_LEN:
        raise RuleParseError(f"Regex pattern exceeds {MAX_REGEX_LEN} characters.")
    risk = _has_catastrophic_backtracking_risk(pattern)
    if risk:
        raise RuleParseError(risk)
    try:
        return _compile_re2_cached(pattern)
    except Exception as exc:
        raise RuleParseError(f"Invalid regex pattern: {exc}") from exc


def validate_regex_pattern_safe(pattern: str) -> None:
    """Validate regex with Rust linear-time engine first, then RE2 linear-time fallback."""
    from app.siem.rust_bridge import regex_validate_safe_rust

    try:
        rust_ok = regex_validate_safe_rust(pattern)
    except ValueError as exc:
        raise RuleParseError(str(exc)) from exc
    if rust_ok is not None:
        return
    safe_compile_regex(pattern)


def parse_rule_definition(raw_text: str, fmt: str = "YAML") -> dict[str, Any]:
    """Safely parse YAML or JSON rule definition (supports Sigma-subset conversion)."""
    try:
        if fmt.upper() == "JSON":
            data = json.loads(raw_text)
        else:
            data = yaml.safe_load(raw_text)
    except Exception as exc:
        raise RuleParseError(f"Failed to parse rule definition: {exc}") from exc

    if not isinstance(data, dict):
        raise RuleParseError("Rule definition must evaluate to a mapping object.")

    # Convert Sigma-subset structure into BANK-SHIELD conditions_json if present
    if "detection" in data and isinstance(data["detection"], dict) and "conditions" not in data:
        det = data["detection"]
        sel = det.get("selection")
        if not isinstance(sel, dict):
            raise RuleParseError("Sigma subset requires 'detection.selection' mapping.")
        clauses = []
        for field_expr, expected in sel.items():
            parts = str(field_expr).split("|")
            field_name = parts[0]
            mod = parts[1] if len(parts) > 1 else "equals"
            if mod == "contains":
                clauses.append({"field": field_name, "op": "contains", "value": expected})
            elif mod == "startswith":
                clauses.append({"field": field_name, "op": "startswith", "value": expected})
            elif mod == "endswith":
                clauses.append({"field": field_name, "op": "endswith", "value": expected})
            elif mod == "re":
                validate_regex_pattern_safe(str(expected))
                clauses.append({"field": field_name, "op": "regex", "value": expected})
            elif isinstance(expected, list):
                clauses.append({"field": field_name, "op": "in", "value": expected})
            else:
                clauses.append({"field": field_name, "op": "equals", "value": expected})
        data["conditions"] = {"all_of": clauses}

    if "conditions" not in data or not isinstance(data["conditions"], dict):
        raise RuleParseError("Rule must define a 'conditions' mapping.")
    _validate_condition_tree(data["conditions"])
    return data


def _validate_condition_tree(node: dict[str, Any], depth: int = 0) -> None:
    if depth > 8:
        raise RuleParseError("Condition tree exceeds max nesting depth (8).")
    if "all_of" in node:
        for child in node["all_of"]:
            _validate_condition_tree(child, depth + 1)
        return
    if "any_of" in node:
        for child in node["any_of"]:
            _validate_condition_tree(child, depth + 1)
        return
    if "not" in node:
        _validate_condition_tree(node["not"], depth + 1)
        return
    op = node.get("op")
    if op not in {
        "equals",
        "not_equals",
        "in",
        "contains",
        "startswith",
        "endswith",
        "regex",
        "gt",
        "gte",
        "lt",
        "lte",
        "exists",
    }:
        raise RuleParseError(f"Unsupported rule operator: {op}")
    if op == "regex":
        validate_regex_pattern_safe(str(node.get("value", "")))


def _event_to_dict(
    evt: SecurityEvent, meta_cache: dict[str, dict[str, Any]] | None = None
) -> dict[str, Any]:
    if meta_cache is not None and evt.id in meta_cache:
        meta = meta_cache[evt.id]
    else:
        try:
            meta = json.loads(evt.metadata_json or "{}")
        except Exception:
            meta = {}
        if meta_cache is not None:
            meta_cache[evt.id] = meta

    return {
        "id": evt.id,
        "event_type": evt.event_type,
        "category": evt.category,
        "severity": evt.severity,
        "actor_user_id": evt.actor_user_id,
        "customer_id": evt.customer_id,
        "bank_account_id": evt.bank_account_id,
        "transaction_id": evt.transaction_id,
        "device_id": evt.device_id,
        "ip_address": evt.ip_address,
        "destination_ip": evt.destination_ip,
        "employee_id": evt.employee_id,
        "session_id": evt.session_id,
        "hostname": evt.hostname,
        "process_name": evt.process_name,
        "rule_id": evt.rule_id,
        "correlation_id": evt.correlation_id,
        "summary": evt.summary,
        "source_type": evt.source_type,
        "source_name": evt.source_name,
        "event_action": evt.event_action,
        "event_outcome": evt.event_outcome,
        "synthetic_label": evt.synthetic_label,
        "metadata": meta,
    }


def _resolve_field(event_dict: dict[str, Any], field_path: str) -> Any:
    if field_path.startswith("metadata."):
        cur: Any = event_dict.get("metadata") or {}
        for part in field_path.split(".")[1:]:
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                return None
        return cur
    return event_dict.get(field_path)


def evaluate_condition(event_dict: dict[str, Any], node: dict[str, Any]) -> bool:
    if "all_of" in node:
        return all(evaluate_condition(event_dict, c) for c in node["all_of"])
    if "any_of" in node:
        return any(evaluate_condition(event_dict, c) for c in node["any_of"])
    if "not" in node:
        return not evaluate_condition(event_dict, node["not"])

    actual = _resolve_field(event_dict, str(node.get("field", "")))
    op = node.get("op")
    expected = node.get("value")

    if op == "exists":
        return actual is not None
    if actual is None:
        return False
    if op == "equals":
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.lower() == expected.lower()
        return actual == expected
    if op == "not_equals":
        return actual != expected
    if op == "in":
        if isinstance(expected, list):
            if isinstance(actual, str):
                return actual.lower() in [str(x).lower() for x in expected]
            return actual in expected
        return False
    if op == "contains":
        return str(expected).lower() in str(actual).lower()
    if op == "startswith":
        return str(actual).lower().startswith(str(expected).lower())
    if op == "endswith":
        return str(actual).lower().endswith(str(expected).lower())
    if op == "regex":
        from app.siem.rust_bridge import regex_is_match_safe_rust

        bounded = str(actual)[:MAX_REGEX_INPUT_LEN]
        try:
            rust_hit = regex_is_match_safe_rust(str(expected), bounded)
        except ValueError as exc:
            raise RuleParseError(str(exc)) from exc
        if rust_hit is not None:
            return rust_hit
        return bool(safe_compile_regex(str(expected)).search(bounded))
    if op in {"gt", "gte", "lt", "lte"}:
        try:
            a_num, e_num = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        if op == "gt":
            return a_num > e_num
        if op == "gte":
            return a_num >= e_num
        if op == "lt":
            return a_num < e_num
        return a_num <= e_num
    return False


def _is_allowlisted(event_dict: dict[str, Any], allowlist: list[dict[str, Any]]) -> bool:
    for entry in allowlist:
        field = entry.get("field")
        val = entry.get("value")
        if field and _resolve_field(event_dict, str(field)) == val:
            return True
    return False


def _check_suppression(
    db: Session,
    *,
    rule_code: str,
    matched_events: list[SecurityEvent],
    active_suppressions: list[AlertSuppression],
) -> bool:
    if not active_suppressions:
        return False
    for sup in active_suppressions:
        if sup.rule_code not in (rule_code, "*"):
            continue
        for evt in matched_events:
            val = getattr(evt, sup.field_name, None)
            if val is not None and str(val) == sup.field_value:
                return True
    return False


def _create_or_dedup_alert(
    db: Session,
    *,
    rule: DetectionRule | None,
    rule_code: str,
    rule_version: int,
    title: str,
    description: str,
    severity: str,
    confidence: int,
    mitre_ids: list[str],
    recommendations: str,
    entity_key: str,
    matched_events: list[SecurityEvent],
    active_suppressions: list[AlertSuppression],
) -> tuple[SecurityAlert, bool]:
    """Create a persistent SecurityAlert or increment occurrence count if deduplicated."""
    dedup_fp = canonical_sha256({"rule_code": rule_code, "entity_key": entity_key})
    now = utc_now()
    dedup_cutoff = now - timedelta(hours=1)

    existing = db.execute(
        select(SecurityAlert).where(
            SecurityAlert.dedup_fingerprint == dedup_fp,
            SecurityAlert.status.in_(list(OPEN_ALERT_STATUSES)),
            SecurityAlert.last_seen_at >= dedup_cutoff,
        )
    ).scalar_one_or_none()

    suppressed = False
    if rule is None or not rule.is_critical_control:
        suppressed = _check_suppression(
            db,
            rule_code=rule_code,
            matched_events=matched_events,
            active_suppressions=active_suppressions,
        )

    if existing is not None:
        existing.occurrence_count += 1
        existing.last_seen_at = now
        if suppressed:
            existing.is_suppressed = True
        existing_evt_ids = set(
            db.execute(
                select(AlertEvidence.security_event_id).where(AlertEvidence.alert_id == existing.id)
            ).scalars()
        )
        for evt in matched_events[:25]:
            if evt.id not in existing_evt_ids:
                db.add(AlertEvidence(alert_id=existing.id, security_event_id=evt.id))
                existing_evt_ids.add(evt.id)
        db.flush()
        return existing, True

    acct_ids = sorted({e.bank_account_id for e in matched_events if e.bank_account_id})
    txn_ids = sorted({e.transaction_id for e in matched_events if e.transaction_id})
    dev_ids = sorted({e.device_id for e in matched_events if e.device_id})
    usr_ids = sorted({e.actor_user_id for e in matched_events if e.actor_user_id})
    first_ts = min(e.occurred_at for e in matched_events)
    last_ts = max(e.occurred_at for e in matched_events)

    alert = SecurityAlert(
        alert_code=f"ALT-{uuid.uuid4().hex[:10].upper()}",
        rule_id=rule.id if rule else None,
        rule_code=rule_code,
        rule_version=rule_version,
        title=title[:200],
        description=description,
        severity=severity,
        confidence=confidence,
        status="NEW",
        classification="UNCLASSIFIED",
        dedup_fingerprint=dedup_fp,
        occurrence_count=len(matched_events),
        mitre_techniques_json=json.dumps(mitre_ids),
        investigation_recommendations=recommendations,
        related_account_ids_json=json.dumps(acct_ids),
        related_transaction_ids_json=json.dumps(txn_ids),
        related_device_ids_json=json.dumps(dev_ids),
        related_user_ids_json=json.dumps(usr_ids),
        is_suppressed=suppressed,
        first_seen_at=first_ts,
        last_seen_at=last_ts,
    )
    db.add(alert)
    db.flush()

    seen_evts: set[str] = set()
    for evt in matched_events[:50]:
        if evt.id not in seen_evts:
            db.add(AlertEvidence(alert_id=alert.id, security_event_id=evt.id))
            seen_evts.add(evt.id)

    db.add(
        AlertStatusHistory(
            alert_id=alert.id,
            from_status="NONE",
            to_status="NEW",
            from_severity=severity,
            to_severity=severity,
            reason=f"Triggered by rule {rule_code} v{rule_version}",
        )
    )
    db.flush()

    broadcaster.publish_sync(
        "security_alert",
        {
            "id": alert.id,
            "alert_code": alert.alert_code,
            "title": alert.title,
            "severity": alert.severity,
            "rule_code": alert.rule_code,
            "is_suppressed": alert.is_suppressed,
        },
    )
    return alert, False


def _evaluate_rule_over_events(
    db: Session,
    *,
    rule: DetectionRule,
    events: list[SecurityEvent],
    event_dicts: dict[str, dict[str, Any]],
    mitre_ids: list[str],
    active_suppressions: list[AlertSuppression],
    mode: str = "LIVE",
    executed_by: str | None = None,
    persist_alerts: bool = True,
    precomputed_matched_ids: set[str] | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    from app.core.cache import siem_rule_cache

    cache_key = f"rule_v2:{rule.id}:{rule.current_version}"
    cached = siem_rule_cache.get(cache_key)
    if cached is None:
        from app.siem.rust_bridge import RustRuleEvaluator

        conditions = json.loads(rule.conditions_json)
        group_fields: list[str] = json.loads(rule.group_by_fields_json or "[]")
        allowlist: list[dict[str, Any]] = json.loads(rule.allowlist_json or "[]")
        rust_eval = RustRuleEvaluator([{"rule_code": rule.rule_code, "conditions": conditions}])
        cached = (conditions, group_fields, allowlist, rust_eval)
        siem_rule_cache.set(cache_key, cached)
    else:
        conditions, group_fields, allowlist, rust_eval = cached

    candidate_evts: list[SecurityEvent] = []
    candidate_dicts: list[dict[str, Any]] = []
    for evt in events:
        ed = event_dicts[evt.id]
        if allowlist and _is_allowlisted(ed, allowlist):
            continue
        candidate_evts.append(evt)
        candidate_dicts.append(ed)

    matching: list[SecurityEvent] = []
    if precomputed_matched_ids is not None:
        matching = [evt for evt in candidate_evts if evt.id in precomputed_matched_ids]
    else:
        rust_matches = (
            rust_eval.evaluate_batch(candidate_dicts)
            if rust_eval.using_rust and len(candidate_dicts) >= 16
            else None
        )
        if rust_matches is not None:
            matching = [
                evt for evt, hits in zip(candidate_evts, rust_matches, strict=True) if hits
            ]
        else:
            for evt, ed in zip(candidate_evts, candidate_dicts, strict=True):
                if evaluate_condition(ed, conditions):
                    matching.append(evt)

    alerts_created = 0
    alerts_deduped = 0
    triggered_clusters: list[list[SecurityEvent]] = []

    if matching:
        if rule.threshold_count <= 1:
            # Group by entity_key for clean alert grouping
            buckets: dict[str, list[SecurityEvent]] = defaultdict(list)
            for evt in matching:
                key_parts = [
                    str(_resolve_field(event_dicts[evt.id], f) or "-") for f in group_fields
                ]
                entity_key = "|".join(key_parts) if key_parts else evt.id
                buckets[entity_key].append(evt)
            for entity_key, cluster in buckets.items():
                triggered_clusters.append(cluster)
                if persist_alerts:
                    _, was_deduped = _create_or_dedup_alert(
                        db,
                        rule=rule,
                        rule_code=rule.rule_code,
                        rule_version=rule.current_version,
                        title=rule.name,
                        description=rule.description,
                        severity=rule.severity,
                        confidence=85,
                        mitre_ids=mitre_ids,
                        recommendations=rule.investigation_steps,
                        entity_key=entity_key,
                        matched_events=cluster,
                        active_suppressions=active_suppressions,
                    )
                    if was_deduped:
                        alerts_deduped += 1
                    else:
                        alerts_created += 1
        else:
            # Time-window threshold detection grouped by entity
            buckets = defaultdict(list)
            for evt in matching:
                key_parts = [
                    str(_resolve_field(event_dicts[evt.id], f) or "-") for f in group_fields
                ]
                entity_key = "|".join(key_parts) if key_parts else "global"
                buckets[entity_key].append(evt)

            window = timedelta(seconds=max(1, rule.time_window_seconds))
            for entity_key, group_evts in buckets.items():
                if len(group_evts) < rule.threshold_count:
                    continue
                group_evts.sort(key=lambda e: e.occurred_at)
                left = 0
                best_cluster: list[SecurityEvent] | None = None
                for right in range(len(group_evts)):
                    while (group_evts[right].occurred_at - group_evts[left].occurred_at) > window:
                        left += 1
                    if (right - left + 1) >= rule.threshold_count:
                        best_cluster = group_evts[left : right + 1]
                if best_cluster is not None:
                    triggered_clusters.append(best_cluster)
                    if persist_alerts:
                        _, was_deduped = _create_or_dedup_alert(
                            db,
                            rule=rule,
                            rule_code=rule.rule_code,
                            rule_version=rule.current_version,
                            title=f"{rule.name} ({len(best_cluster)} events)",
                            description=rule.description,
                            severity=rule.severity,
                            confidence=90,
                            mitre_ids=mitre_ids,
                            recommendations=rule.investigation_steps,
                            entity_key=entity_key,
                            matched_events=best_cluster,
                            active_suppressions=active_suppressions,
                        )
                        if was_deduped:
                            alerts_deduped += 1
                        else:
                            alerts_created += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    db.add(
        DetectionRuleExecution(
            rule_id=rule.id,
            mode=mode,
            events_evaluated=len(events),
            matches_found=len(matching),
            execution_ms=elapsed_ms,
            executed_by_user_id=executed_by,
        )
    )
    return {
        "rule_code": rule.rule_code,
        "events_evaluated": len(events),
        "matches_found": len(matching),
        "clusters_triggered": len(triggered_clusters),
        "alerts_created": alerts_created,
        "alerts_deduplicated": alerts_deduped,
        "execution_ms": elapsed_ms,
    }


def run_detection_pipeline(
    db: Session,
    *,
    events: list[SecurityEvent] | None = None,
    rule_ids: list[str] | None = None,
    mode: str = "LIVE",
    executed_by: str | None = None,
    batch_limit: int = 15000,
) -> dict[str, Any]:
    """Evaluate enabled detection rules over provided or incremental events."""
    t0 = time.perf_counter()

    if events is None:
        cp = db.execute(
            select(EventProcessingCheckpoint).where(
                EventProcessingCheckpoint.pipeline_name == "siem_detection"
            )
        ).scalar_one_or_none()
        # Deterministic composite cursor across ingestion_timestamp (late-event safe) & event ID
        sort_ts = func.coalesce(SecurityEvent.ingestion_timestamp, SecurityEvent.occurred_at)
        stmt = select(SecurityEvent)
        if cp and cp.last_processed_at:
            if cp.last_event_id:
                stmt = stmt.where(
                    or_(
                        sort_ts > cp.last_processed_at,
                        and_(
                            sort_ts == cp.last_processed_at,
                            SecurityEvent.id > cp.last_event_id,
                        ),
                    )
                )
            else:
                stmt = stmt.where(sort_ts > cp.last_processed_at)
        events = list(
            db.execute(stmt.order_by(sort_ts.asc(), SecurityEvent.id.asc()).limit(batch_limit))
            .scalars()
            .all()
        )

    rule_stmt = select(DetectionRule).where(DetectionRule.is_enabled.is_(True))
    if rule_ids:
        rule_stmt = select(DetectionRule).where(DetectionRule.id.in_(rule_ids))
    rules = list(db.execute(rule_stmt.order_by(DetectionRule.rule_code.asc())).scalars().all())

    if not events or not rules:
        return {
            "events_evaluated": len(events),
            "rules_executed": 0,
            "alerts_created": 0,
            "alerts_deduplicated": 0,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        }

    # Pre-decode event dicts & metadata once for fast multi-rule evaluation + index by source_type
    meta_cache: dict[str, dict[str, Any]] = {}
    event_dicts = {e.id: _event_to_dict(e, meta_cache) for e in events}
    events_by_source: dict[str, list[SecurityEvent]] = defaultdict(list)
    for e in events:
        events_by_source[e.source_type].append(e)
    available_sources = set(events_by_source.keys())

    # Pre-load MITRE mappings and active suppressions
    mitre_rows = db.execute(
        select(RuleMitreMapping.rule_id, MitreTechnique.technique_id).join(
            MitreTechnique, MitreTechnique.id == RuleMitreMapping.technique_id
        )
    ).all()
    rule_mitre_map: dict[str, list[str]] = defaultdict(list)
    for rid, tid in mitre_rows:
        rule_mitre_map[rid].append(tid)

    now = utc_now()
    active_suppressions = list(
        db.execute(
            select(AlertSuppression).where(
                AlertSuppression.is_active.is_(True),
                AlertSuppression.expires_at > now,
            )
        )
        .scalars()
        .all()
    )

    total_created = 0
    total_deduped = 0
    rules_run = 0

    # Prepare active rule subsets first so Rust can evaluate all rules in ONE shared batch pass
    prepared_rules: list[tuple[DetectionRule, list[SecurityEvent]]] = []
    for rule in rules:
        req_sources = set(json.loads(rule.required_sources_json or "[]"))
        # Auto-mark telemetry_available if its source events arrived
        if (
            req_sources
            and req_sources.intersection(available_sources)
            and not rule.telemetry_available
        ):
            rule.telemetry_available = True
        if not rule.telemetry_available and mode == "LIVE" and not rule_ids:
            continue
        if req_sources and rule.rule_format != "SIGMA_SUBSET":
            candidate_events = []
            for src in req_sources:
                candidate_events.extend(events_by_source.get(src, ()))
            if not candidate_events:
                rules_run += 1
                continue
        else:
            candidate_events = events
        prepared_rules.append((rule, candidate_events))

    precomputed_hits: dict[str, set[str]] | None = None
    if len(events) >= 16 and prepared_rules:
        from app.core.cache import siem_rule_cache
        from app.siem.rust_bridge import RustRuleEvaluator

        sig = "|".join(f"{r.rule_code}:{r.current_version}" for r, _ in prepared_rules)
        bundle_key = f"rule_bundle_v2:{canonical_sha256({'sig': sig})}"
        multi_eval = siem_rule_cache.get(bundle_key)
        if multi_eval is None:
            multi_defs = [
                {"rule_code": r.rule_code, "conditions": json.loads(r.conditions_json)}
                for r, _ in prepared_rules
            ]
            multi_eval = RustRuleEvaluator(multi_defs)
            siem_rule_cache.set(bundle_key, multi_eval)
        if multi_eval.using_rust:
            ordered_dicts = [event_dicts[e.id] for e in events]
            batch_hits = multi_eval.evaluate_batch(ordered_dicts)
            if batch_hits is not None:
                precomputed_hits = {r.rule_code: set() for r, _ in prepared_rules}
                for evt, rule_codes in zip(events, batch_hits, strict=True):
                    for rc in rule_codes:
                        if rc in precomputed_hits:
                            precomputed_hits[rc].add(evt.id)

    for rule, candidate_events in prepared_rules:
        res = _evaluate_rule_over_events(
            db,
            rule=rule,
            events=candidate_events,
            event_dicts=event_dicts,
            mitre_ids=rule_mitre_map.get(rule.id, []),
            active_suppressions=active_suppressions,
            mode=mode,
            executed_by=executed_by,
            persist_alerts=True,
            precomputed_matched_ids=(
                precomputed_hits.get(rule.rule_code) if precomputed_hits is not None else None
            ),
        )
        rules_run += 1
        total_created += res["alerts_created"]
        total_deduped += res["alerts_deduplicated"]

    if mode == "LIVE" and events:
        cp = db.execute(
            select(EventProcessingCheckpoint).where(
                EventProcessingCheckpoint.pipeline_name == "siem_detection"
            )
        ).scalar_one_or_none()
        last_ev = events[-1]
        newest_ts = last_ev.ingestion_timestamp or last_ev.occurred_at
        newest_id = last_ev.id
        if cp is None:
            db.add(
                EventProcessingCheckpoint(
                    pipeline_name="siem_detection",
                    last_processed_at=newest_ts,
                    last_event_id=newest_id,
                    events_processed_total=len(events),
                )
            )
        else:
            cp.last_processed_at = newest_ts
            cp.last_event_id = newest_id
            cp.events_processed_total += len(events)

    db.commit()
    return {
        "events_evaluated": len(events),
        "rules_executed": rules_run,
        "alerts_created": total_created,
        "alerts_deduplicated": total_deduped,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def test_rule_dry_run(
    db: Session, *, rule: DetectionRule, events: list[SecurityEvent]
) -> dict[str, Any]:
    """Dry-run a single detection rule against events without persisting alerts."""
    meta_cache: dict[str, dict[str, Any]] = {}
    event_dicts = {e.id: _event_to_dict(e, meta_cache) for e in events}
    res = _evaluate_rule_over_events(
        db,
        rule=rule,
        events=events,
        event_dicts=event_dicts,
        mitre_ids=[],
        active_suppressions=[],
        mode="TEST",
        persist_alerts=False,
    )
    db.commit()
    return res
