"""Phase 4 Fraud Detection, Hybrid Risk Scoring, XAI, Model Lifecycle & Drift.

Revision ID: 20261225_0004
Revises: 20261225_0003
Create Date: 2026-12-25 19:00:00+00:00
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "20261225_0004"
down_revision: str | Sequence[str] | None = "20261225_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "feature_schema_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("feature_names_json", sa.Text(), nullable=False),
        sa.Column("forbidden_leakage_columns_json", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("version"),
    )

    op.create_table(
        "dataset_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("dataset_tag", sa.String(length=64), nullable=False),
        sa.Column("profile", sa.String(length=32), nullable=False),
        sa.Column("seed", sa.Integer(), nullable=False),
        sa.Column("fraud_prevalence", sa.Float(), nullable=False),
        sa.Column("total_rows", sa.Integer(), nullable=False),
        sa.Column("train_rows", sa.Integer(), nullable=False),
        sa.Column("val_rows", sa.Integer(), nullable=False),
        sa.Column("test_rows", sa.Integer(), nullable=False),
        sa.Column("positive_count", sa.Integer(), nullable=False),
        sa.Column("fingerprint_sha256", sa.String(length=64), nullable=False),
        sa.Column("metadata_json", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_dataset_versions_dataset_tag", "dataset_versions", ["dataset_tag"], unique=True)

    op.create_table(
        "risk_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_code"),
    )

    op.create_table(
        "risk_policy_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("weights_json", sa.Text(), nullable=False),
        sa.Column("thresholds_json", sa.Text(), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("change_reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["changed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["policy_id"], ["risk_policies.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_id", "version", name="uq_risk_policy_ver"),
    )
    op.create_index("ix_risk_policy_versions_policy_id", "risk_policy_versions", ["policy_id"])

    op.create_table(
        "model_training_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("run_code", sa.String(length=48), nullable=False),
        sa.Column("dataset_version_id", sa.String(length=36), nullable=True),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("mlflow_run_id", sa.String(length=64), nullable=True),
        sa.Column("hyperparams_json", sa.Text(), nullable=False),
        sa.Column("duration_seconds", sa.Float(), nullable=False),
        sa.Column("peak_memory_mb", sa.Float(), nullable=False),
        sa.Column("started_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("error_message", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["dataset_version_id"], ["dataset_versions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["started_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_training_runs_run_code", "model_training_runs", ["run_code"], unique=True)

    op.create_table(
        "model_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("model_name", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("training_run_id", sa.String(length=36), nullable=True),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("is_default", sa.Boolean(), nullable=False),
        sa.Column("calibration_method", sa.String(length=32), nullable=False),
        sa.Column("selected_threshold", sa.Float(), nullable=False),
        sa.Column("approved_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approved_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["training_run_id"], ["model_training_runs.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("model_name", "version", name="uq_model_name_ver"),
    )
    op.create_index("ix_model_versions_model_name", "model_versions", ["model_name"])
    op.create_index("ix_model_versions_status", "model_versions", ["status"])

    op.create_table(
        "model_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("split_name", sa.String(length=48), nullable=False),
        sa.Column("accuracy", sa.Float(), nullable=False),
        sa.Column("precision", sa.Float(), nullable=False),
        sa.Column("recall", sa.Float(), nullable=False),
        sa.Column("f1_score", sa.Float(), nullable=False),
        sa.Column("specificity", sa.Float(), nullable=False),
        sa.Column("fpr", sa.Float(), nullable=False),
        sa.Column("fnr", sa.Float(), nullable=False),
        sa.Column("roc_auc", sa.Float(), nullable=True),
        sa.Column("pr_auc", sa.Float(), nullable=True),
        sa.Column("balanced_accuracy", sa.Float(), nullable=False),
        sa.Column("brier_score", sa.Float(), nullable=True),
        sa.Column("precision_at_capacity", sa.Float(), nullable=True),
        sa.Column("confusion_matrix_json", sa.Text(), nullable=False),
        sa.Column("extra_curves_json", sa.Text(), nullable=False),
        sa.Column("training_duration_s", sa.Float(), nullable=False),
        sa.Column("inference_p50_ms", sa.Float(), nullable=False),
        sa.Column("inference_p95_ms", sa.Float(), nullable=False),
        sa.Column("artifact_size_kb", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_versions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_metrics_model_version_id", "model_metrics", ["model_version_id"])
    op.create_index("ix_model_metrics_split_name", "model_metrics", ["split_name"])

    op.create_table(
        "model_artifacts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("artifact_path", sa.String(length=255), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("format", sa.String(length=32), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_versions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("model_version_id"),
    )

    op.create_table(
        "fraud_feature_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("feature_schema_version", sa.String(length=32), nullable=False),
        sa.Column("point_in_time_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("features_json", sa.Text(), nullable=False),
        sa.Column("missing_features_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_fraud_feature_snapshots_transaction_id", "fraud_feature_snapshots", ["transaction_id"])

    op.create_table(
        "fraud_detection_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=150), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("weight_points", sa.Integer(), nullable=False),
        sa.Column("conditions_json", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_code"),
    )

    op.create_table(
        "fraud_predictions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=True),
        sa.Column("feature_snapshot_id", sa.String(length=36), nullable=False),
        sa.Column("payload_hash_bound", sa.String(length=64), nullable=False),
        sa.Column("fraud_probability", sa.Float(), nullable=True),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("rule_score", sa.Float(), nullable=False),
        sa.Column("model_status", sa.String(length=24), nullable=False),
        sa.Column("inference_ms", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["feature_snapshot_id"], ["fraud_feature_snapshots.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_versions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_fraud_predictions_created_at", "fraud_predictions", ["created_at"])
    op.create_index("ix_fraud_predictions_transaction_id", "fraud_predictions", ["transaction_id"])

    op.create_table(
        "fraud_rule_matches",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("fraud_prediction_id", sa.String(length=36), nullable=False),
        sa.Column("fraud_rule_id", sa.String(length=36), nullable=True),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("points_awarded", sa.Integer(), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["fraud_prediction_id"], ["fraud_predictions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["fraud_rule_id"], ["fraud_detection_rules.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_fraud_rule_matches_fraud_prediction_id", "fraud_rule_matches", ["fraud_prediction_id"])

    op.create_table(
        "risk_scores",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("bank_account_id", sa.String(length=36), nullable=False),
        sa.Column("fraud_prediction_id", sa.String(length=36), nullable=False),
        sa.Column("policy_version_id", sa.String(length=36), nullable=True),
        sa.Column("payload_hash_bound", sa.String(length=64), nullable=False),
        sa.Column("composite_score", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("component_breakdown_json", sa.Text(), nullable=False),
        sa.Column("siem_alert_count", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_stale", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("composite_score >= 0 AND composite_score <= 100", name="ck_risk_range"),
        sa.ForeignKeyConstraint(["bank_account_id"], ["bank_accounts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["fraud_prediction_id"], ["fraud_predictions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["policy_version_id"], ["risk_policy_versions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_risk_scores_bank_account_id", "risk_scores", ["bank_account_id"])
    op.create_index("ix_risk_scores_created_at", "risk_scores", ["created_at"])
    op.create_index("ix_risk_scores_risk_level", "risk_scores", ["risk_level"])
    op.create_index("ix_risk_scores_transaction_id", "risk_scores", ["transaction_id"])
    op.create_index("ix_risk_scores_txn_stale", "risk_scores", ["transaction_id", "is_stale"])

    op.create_table(
        "fraud_explanations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("fraud_prediction_id", sa.String(length=36), nullable=False),
        sa.Column("risk_score_id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("model_name", sa.String(length=64), nullable=False),
        sa.Column("model_version", sa.String(length=32), nullable=False),
        sa.Column("baseline_value", sa.Float(), nullable=False),
        sa.Column("top_factors_json", sa.Text(), nullable=False),
        sa.Column("shap_values_json", sa.Text(), nullable=False),
        sa.Column("rule_explanations_json", sa.Text(), nullable=False),
        sa.Column("siem_references_json", sa.Text(), nullable=False),
        sa.Column("missing_info_json", sa.Text(), nullable=False),
        sa.Column("recommended_actions_json", sa.Text(), nullable=False),
        sa.Column("causation_disclaimer", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["fraud_prediction_id"], ["fraud_predictions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["risk_score_id"], ["risk_scores.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_fraud_explanations_risk_score_id", "fraud_explanations", ["risk_score_id"])
    op.create_index("ix_fraud_explanations_transaction_id", "fraud_explanations", ["transaction_id"])

    op.create_table(
        "fraud_reviews",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("risk_score_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("decision_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("decision_reason", sa.String(length=255), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["decision_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["risk_score_id"], ["risk_scores.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_fraud_reviews_status", "fraud_reviews", ["status"])
    op.create_index("ix_fraud_reviews_transaction_id", "fraud_reviews", ["transaction_id"])

    op.create_table(
        "fraud_review_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("fraud_review_id", sa.String(length=36), nullable=False),
        sa.Column("from_status", sa.String(length=24), nullable=False),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["fraud_review_id"], ["fraud_reviews.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_fraud_review_history_fraud_review_id", "fraud_review_history", ["fraud_review_id"])

    op.create_table(
        "analyst_feedback",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("transaction_id", sa.String(length=36), nullable=False),
        sa.Column("fraud_review_id", sa.String(length=36), nullable=True),
        sa.Column("analyst_user_id", sa.String(length=36), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("model_probability_at_review", sa.Float(), nullable=True),
        sa.Column("comments", sa.Text(), nullable=False),
        sa.Column("approved_for_retraining", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["analyst_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["fraud_review_id"], ["fraud_reviews.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["transaction_id"], ["transactions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_analyst_feedback_classification", "analyst_feedback", ["classification"])
    op.create_index("ix_analyst_feedback_transaction_id", "analyst_feedback", ["transaction_id"])

    op.create_table(
        "model_drift_metrics",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("window_label", sa.String(length=64), nullable=False),
        sa.Column("feature_psi_json", sa.Text(), nullable=False),
        sa.Column("js_divergence_score", sa.Float(), nullable=False),
        sa.Column("ks_pvalue_min", sa.Float(), nullable=False),
        sa.Column("missingness_rate", sa.Float(), nullable=False),
        sa.Column("mean_pred_prob", sa.Float(), nullable=False),
        sa.Column("mean_risk_score", sa.Float(), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("drift_detected", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_versions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_drift_metrics_model_version_id", "model_drift_metrics", ["model_version_id"])

    op.create_table(
        "model_drift_alerts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("drift_metric_id", sa.String(length=36), nullable=False),
        sa.Column("model_version_id", sa.String(length=36), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("summary", sa.String(255), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False),
        sa.Column("acknowledged", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["drift_metric_id"], ["model_drift_metrics.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["model_version_id"], ["model_versions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("model_drift_alerts")
    op.drop_table("model_drift_metrics")
    op.drop_table("analyst_feedback")
    op.drop_table("fraud_review_history")
    op.drop_table("fraud_reviews")
    op.drop_table("fraud_explanations")
    op.drop_table("risk_scores")
    op.drop_table("fraud_rule_matches")
    op.drop_table("fraud_predictions")
    op.drop_table("fraud_detection_rules")
    op.drop_table("fraud_feature_snapshots")
    op.drop_table("model_artifacts")
    op.drop_table("model_metrics")
    op.drop_table("model_versions")
    op.drop_table("model_training_runs")
    op.drop_table("risk_policy_versions")
    op.drop_table("risk_policies")
    op.drop_table("dataset_versions")
    op.drop_table("feature_schema_versions")
