"""Phase 6 UEBA, ATO, Insider Threat, API, Network, Endpoint, Vuln & Threat Intel tables.

Revision ID: 20261225_0006
Revises: 20261225_0005
Create Date: 2026-12-26 01:45:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261225_0006"
down_revision: str | Sequence[str] | None = "20261225_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "security_entity_profiles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("external_id", sa.String(length=128), nullable=False),
        sa.Column("display_label", sa.String(length=160), nullable=False),
        sa.Column("role_or_category", sa.String(length=64), nullable=False),
        sa.Column("department", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("activity_summary_json", sa.Text(), nullable=False),
        sa.Column("associated_alert_count", sa.Integer(), nullable=False),
        sa.Column("baseline_reference_id", sa.String(length=36), nullable=True),
        sa.Column("latest_risk_score", sa.Float(), nullable=False),
        sa.Column("latest_risk_tier", sa.String(length=16), nullable=False),
        sa.Column("risk_confidence", sa.Float(), nullable=False),
        sa.Column("data_freshness_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_refs_json", sa.Text(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("entity_type", "external_id", name="uq_sec_entity_type_ext"),
    )
    op.create_index("ix_sec_ent_type", "security_entity_profiles", ["entity_type"])
    op.create_index("ix_sec_ent_ext", "security_entity_profiles", ["external_id"])
    op.create_index("ix_sec_ent_last_seen", "security_entity_profiles", ["last_seen_at"])

    op.create_table(
        "entity_risk_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_name", sa.String(length=80), nullable=False),
        sa.Column("active_version", sa.Integer(), nullable=False),
        sa.Column("weights_json", sa.Text(), nullable=False),
        sa.Column("thresholds_json", sa.Text(), nullable=False),
        sa.Column("auto_actions_disabled_note", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_name"),
    )

    op.create_table(
        "entity_risk_policy_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("weights_json", sa.Text(), nullable=False),
        sa.Column("thresholds_json", sa.Text(), nullable=False),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["policy_id"], ["entity_risk_policies.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "entity_risk_scores",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("external_id", sa.String(length=128), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_tier", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("ato_component", sa.Float(), nullable=False),
        sa.Column("ueba_component", sa.Float(), nullable=False),
        sa.Column("insider_component", sa.Float(), nullable=False),
        sa.Column("api_component", sa.Float(), nullable=False),
        sa.Column("network_component", sa.Float(), nullable=False),
        sa.Column("endpoint_component", sa.Float(), nullable=False),
        sa.Column("threat_intel_component", sa.Float(), nullable=False),
        sa.Column("contributing_factors_json", sa.Text(), nullable=False),
        sa.Column("evidence_refs_json", sa.Text(), nullable=False),
        sa.Column("legit_alternatives_json", sa.Text(), nullable=False),
        sa.Column("recommended_actions_json", sa.Text(), nullable=False),
        sa.Column("observation_window_hours", sa.Integer(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_entity_risk_scores_profile_ts",
        "entity_risk_scores",
        ["entity_profile_id", "assessed_at"],
    )
    op.create_index("ix_entity_risk_scores_ext", "entity_risk_scores", ["external_id"])

    op.create_table(
        "behavioural_baselines",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("domain", sa.String(length=32), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("learning_period_days", sa.Integer(), nullable=False),
        sa.Column("min_samples_required", sa.Integer(), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("incident_excluded_count", sa.Integer(), nullable=False),
        sa.Column("is_cold_start", sa.Boolean(), nullable=False),
        sa.Column("drift_score", sa.Float(), nullable=False),
        sa.Column("baseline_stats_json", sa.Text(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("entity_profile_id", "domain", name="uq_baseline_entity_domain"),
    )
    op.create_index(
        "ix_behavioural_baselines_prof", "behavioural_baselines", ["entity_profile_id"]
    )

    op.create_table(
        "baseline_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("baseline_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("stats_json", sa.Text(), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("drift_score", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["baseline_id"], ["behavioural_baselines.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "baseline_observations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("baseline_id", sa.String(length=36), nullable=False),
        sa.Column("metric_name", sa.String(length=64), nullable=False),
        sa.Column("metric_value", sa.Float(), nullable=False),
        sa.Column("excluded_due_to_incident", sa.Boolean(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["baseline_id"], ["behavioural_baselines.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_base_obs_bid", "baseline_observations", ["baseline_id"])

    op.create_table(
        "peer_groups",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("group_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("entity_scope", sa.String(length=32), nullable=False),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column("peer_stats_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("group_code"),
    )

    op.create_table(
        "peer_group_members",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("peer_group_id", sa.String(length=36), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("department", sa.String(length=64), nullable=False),
        sa.Column("shift_pattern", sa.String(length=32), nullable=False),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["peer_group_id"], ["peer_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("peer_group_id", "entity_profile_id", name="uq_peer_group_member"),
    )

    op.create_table(
        "behavioural_anomalies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("domain", sa.String(length=32), nullable=False),
        sa.Column("algorithm", sa.String(length=48), nullable=False),
        sa.Column("metric_name", sa.String(length=64), nullable=False),
        sa.Column("observed_value", sa.Float(), nullable=False),
        sa.Column("baseline_expected", sa.Float(), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("is_experimental_ml", sa.Boolean(), nullable=False),
        sa.Column("explanation_json", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_behav_anom_prof", "behavioural_anomalies", ["entity_profile_id"])

    op.create_table(
        "ato_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("assessment_code", sa.String(length=40), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("subject_ref", sa.String(length=128), nullable=False),
        sa.Column("ato_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_tier", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("observation_window_hours", sa.Integer(), nullable=False),
        sa.Column("triggered_count", sa.Integer(), nullable=False),
        sa.Column("legit_alternatives_json", sa.Text(), nullable=False),
        sa.Column("recommended_actions_json", sa.Text(), nullable=False),
        sa.Column("supporting_event_ids_json", sa.Text(), nullable=False),
        sa.Column("analyst_status", sa.String(length=24), nullable=False),
        sa.Column("reviewed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("assessment_code"),
    )
    op.create_index("ix_ato_assess_subj", "ato_assessments", ["subject_ref"])

    op.create_table(
        "ato_indicators",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("indicator_code", sa.String(length=64), nullable=False),
        sa.Column("indicator_name", sa.String(length=140), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("weight_contribution", sa.Float(), nullable=False),
        sa.Column("evidence_summary", sa.String(length=255), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["assessment_id"], ["ato_assessments.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ato_ind_aid", "ato_indicators", ["assessment_id"])

    op.create_table(
        "insider_threat_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_code", sa.String(length=40), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("employee_ref", sa.String(length=128), nullable=False),
        sa.Column("indicator_code", sa.String(length=64), nullable=False),
        sa.Column("indicator_name", sa.String(length=140), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("risk_contribution", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("peer_deviation_summary", sa.String(length=255), nullable=False),
        sa.Column("legit_context_note", sa.String(length=255), nullable=False),
        sa.Column("supporting_refs_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_code"),
    )
    op.create_index("ix_insider_find_emp", "insider_threat_findings", ["employee_ref"])

    op.create_table(
        "insider_investigations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_code", sa.String(length=40), nullable=False),
        sa.Column("entity_profile_id", sa.String(length=36), nullable=False),
        sa.Column("employee_ref", sa.String(length=128), nullable=False),
        sa.Column("role_context", sa.String(length=64), nullable=False),
        sa.Column("department_context", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("classification", sa.String(length=48), nullable=True),
        sa.Column("risk_score_snapshot", sa.Float(), nullable=False),
        sa.Column("investigator_user_id", sa.String(length=36), nullable=False),
        sa.Column("supervisor_reviewer_id", sa.String(length=36), nullable=True),
        sa.Column("investigator_notes", sa.Text(), nullable=False),
        sa.Column("supervisor_notes", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["entity_profile_id"], ["security_entity_profiles.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["investigator_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["supervisor_reviewer_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("case_code"),
    )

    op.create_table(
        "insider_investigation_evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_type", sa.String(length=32), nullable=False),
        sa.Column("reference_id", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["insider_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "insider_investigation_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=24), nullable=False),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("classification", sa.String(length=48), nullable=True),
        sa.Column("actor_user_id", sa.String(length=36), nullable=False),
        sa.Column("notes", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["insider_investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "api_inventory",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("method", sa.String(length=12), nullable=False),
        sa.Column("path_template", sa.String(length=180), nullable=False),
        sa.Column("version_tag", sa.String(length=16), nullable=False),
        sa.Column("auth_required", sa.Boolean(), nullable=False),
        sa.Column("preventive_controls_json", sa.Text(), nullable=False),
        sa.Column("owasp_categories_json", sa.Text(), nullable=False),
        sa.Column("is_sensitive_flow", sa.Boolean(), nullable=False),
        sa.Column("is_deprecated", sa.Boolean(), nullable=False),
        sa.Column("request_count", sa.Integer(), nullable=False),
        sa.Column("error_4xx_count", sa.Integer(), nullable=False),
        sa.Column("error_5xx_count", sa.Integer(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("method", "path_template", name="uq_api_method_path"),
    )

    op.create_table(
        "api_telemetry",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("method", sa.String(length=12), nullable=False),
        sa.Column("path", sa.String(length=220), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("response_bytes", sa.Integer(), nullable=False),
        sa.Column("client_ip", sa.String(length=64), nullable=False),
        sa.Column("actor_ref", sa.String(length=128), nullable=True),
        sa.Column("user_agent_summary", sa.String(length=160), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column("redacted_params_json", sa.Text(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_api_tel_path", "api_telemetry", ["path"])
    op.create_index("ix_api_tel_status", "api_telemetry", ["status_code"])

    op.create_table(
        "api_security_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_code", sa.String(length=40), nullable=False),
        sa.Column("owasp_api_id", sa.String(length=24), nullable=False),
        sa.Column("owasp_title", sa.String(length=140), nullable=False),
        sa.Column("control_layer", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("endpoint_path", sa.String(length=180), nullable=False),
        sa.Column("actor_or_ip", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("remediation_note", sa.String(length=255), nullable=False),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_code"),
    )
    op.create_index("ix_api_find_owasp", "api_security_findings", ["owasp_api_id"])

    op.create_table(
        "network_flows",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_sensor", sa.String(length=32), nullable=False),
        sa.Column("log_type", sa.String(length=32), nullable=False),
        sa.Column("src_ip", sa.String(length=64), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=False),
        sa.Column("dst_ip", sa.String(length=64), nullable=False),
        sa.Column("dst_port", sa.Integer(), nullable=False),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("domain_query", sa.String(length=180), nullable=True),
        sa.Column("tls_sni", sa.String(length=180), nullable=True),
        sa.Column("bytes_in", sa.Integer(), nullable=False),
        sa.Column("bytes_out", sa.Integer(), nullable=False),
        sa.Column("signature", sa.String(length=180), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("is_ti_matched", sa.Boolean(), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_net_flow_src", "network_flows", ["src_ip"])
    op.create_index("ix_net_flow_dom", "network_flows", ["domain_query"])

    op.create_table(
        "network_security_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_code", sa.String(length=40), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("source_sensor", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("src_ip", sa.String(length=64), nullable=False),
        sa.Column("dst_ip_or_domain", sa.String(length=180), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("mitre_technique_id", sa.String(length=32), nullable=True),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_code"),
    )

    op.create_table(
        "endpoint_inventory",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("hostname", sa.String(length=128), nullable=False),
        sa.Column("os_family", sa.String(length=32), nullable=False),
        sa.Column("agent_type", sa.String(length=32), nullable=False),
        sa.Column("agent_status", sa.String(length=24), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("owner_employee_ref", sa.String(length=128), nullable=True),
        sa.Column("open_findings_count", sa.Integer(), nullable=False),
        sa.Column("open_vuln_count", sa.Integer(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("hostname"),
    )

    op.create_table(
        "endpoint_security_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_code", sa.String(length=40), nullable=False),
        sa.Column("endpoint_id", sa.String(length=36), nullable=True),
        sa.Column("hostname", sa.String(length=128), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("process_name", sa.String(length=128), nullable=True),
        sa.Column("event_code", sa.String(length=32), nullable=True),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("mitre_technique_id", sa.String(length=32), nullable=True),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoint_inventory.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_code"),
    )

    op.create_table(
        "vulnerability_intelligence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("package_name", sa.String(length=128), nullable=False),
        sa.Column("affected_version", sa.String(length=64), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("epss_score", sa.Float(), nullable=False),
        sa.Column("is_kev", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("source_feed", sa.String(length=48), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("remediation", sa.String(length=255), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cve_id"),
    )

    op.create_table(
        "endpoint_vulnerabilities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("endpoint_id", sa.String(length=36), nullable=False),
        sa.Column("vulnerability_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoint_inventory.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability_intelligence.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("endpoint_id", "vulnerability_id", name="uq_endpoint_vuln"),
    )

    op.create_table(
        "threat_intelligence_sources",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_code", sa.String(length=48), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("feed_format", sa.String(length=32), nullable=False),
        sa.Column("endpoint_url", sa.String(length=255), nullable=False),
        sa.Column("license_note", sa.String(length=180), nullable=False),
        sa.Column("adapter_status", sa.String(length=32), nullable=False),
        sa.Column("fixture_verified", sa.Boolean(), nullable=False),
        sa.Column("indicator_count", sa.Integer(), nullable=False),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=255), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_code"),
    )

    op.create_table(
        "threat_indicator_matches",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("indicator_id", sa.String(length=36), nullable=False),
        sa.Column("matched_entity_ref", sa.String(length=128), nullable=False),
        sa.Column("matched_context", sa.String(length=64), nullable=False),
        sa.Column("event_or_flow_id", sa.String(length=64), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("matched_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["indicator_id"], ["threat_indicators.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "security_analytics_jobs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_code", sa.String(length=40), nullable=False),
        sa.Column("job_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("entities_evaluated", sa.Integer(), nullable=False),
        sa.Column("anomalies_detected", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("p95_latency_ms", sa.Float(), nullable=False),
        sa.Column("summary_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("job_code"),
    )

    op.create_table(
        "security_analytics_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("job_id", sa.String(length=36), nullable=False),
        sa.Column("algorithm", sa.String(length=48), nullable=False),
        sa.Column("dataset_profile", sa.String(length=32), nullable=False),
        sa.Column("precision", sa.Float(), nullable=False),
        sa.Column("recall", sa.Float(), nullable=False),
        sa.Column("f1_score", sa.Float(), nullable=False),
        sa.Column("false_positive_rate", sa.Float(), nullable=False),
        sa.Column("is_experimental", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["job_id"], ["security_analytics_jobs.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("security_analytics_metrics")
    op.drop_table("security_analytics_jobs")
    op.drop_table("threat_indicator_matches")
    op.drop_table("threat_intelligence_sources")
    op.drop_table("endpoint_vulnerabilities")
    op.drop_table("vulnerability_intelligence")
    op.drop_table("endpoint_security_findings")
    op.drop_table("endpoint_inventory")
    op.drop_table("network_security_findings")
    op.drop_table("network_flows")
    op.drop_table("api_security_findings")
    op.drop_table("api_telemetry")
    op.drop_table("api_inventory")
    op.drop_table("insider_investigation_history")
    op.drop_table("insider_investigation_evidence")
    op.drop_table("insider_investigations")
    op.drop_table("insider_threat_findings")
    op.drop_table("ato_indicators")
    op.drop_table("ato_assessments")
    op.drop_table("behavioural_anomalies")
    op.drop_table("peer_group_members")
    op.drop_table("peer_groups")
    op.drop_table("baseline_observations")
    op.drop_table("baseline_versions")
    op.drop_table("behavioural_baselines")
    op.drop_table("entity_risk_scores")
    op.drop_table("entity_risk_policy_versions")
    op.drop_table("entity_risk_policies")
    op.drop_table("security_entity_profiles")
