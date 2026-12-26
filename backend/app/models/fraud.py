"""Phase 4 Fraud Detection, Hybrid Risk Scoring, XAI, Model Lifecycle & Drift SQLAlchemy models."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _uuid_str() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(UTC)


class FeatureSchemaVersion(Base):
    __tablename__ = "feature_schema_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    version: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    feature_names_json: Mapped[str] = mapped_column(Text, nullable=False)
    forbidden_leakage_columns_json: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class DatasetVersion(Base):
    __tablename__ = "dataset_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    dataset_tag: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    profile: Mapped[str] = mapped_column(String(32), nullable=False)
    seed: Mapped[int] = mapped_column(Integer, nullable=False)
    fraud_prevalence: Mapped[float] = mapped_column(Float, nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False)
    train_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    val_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    test_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    positive_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RiskPolicy(Base):
    __tablename__ = "risk_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class RiskPolicyVersion(Base):
    __tablename__ = "risk_policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_risk_policy_ver"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("risk_policies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    thresholds_json: Mapped[str] = mapped_column(Text, nullable=False)
    changed_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    change_reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ModelTrainingRun(Base):
    __tablename__ = "model_training_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    run_code: Mapped[str] = mapped_column(String(48), unique=True, index=True, nullable=False)
    dataset_version_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("dataset_versions.id", ondelete="SET NULL"), nullable=True
    )
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="RUNNING", nullable=False)
    mlflow_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hyperparams_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    peak_memory_mb: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    started_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    error_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ModelVersion(Base):
    __tablename__ = "model_versions"
    __table_args__ = (UniqueConstraint("model_name", "version", name="uq_model_name_ver"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    model_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    training_run_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("model_training_runs.id", ondelete="SET NULL"), nullable=True
    )
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="CANDIDATE", nullable=False, index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    calibration_method: Mapped[str] = mapped_column(String(32), default="sigmoid", nullable=False)
    selected_threshold: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    promoted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ModelMetric(Base):
    __tablename__ = "model_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    model_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    split_name: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    accuracy: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    precision: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    recall: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    specificity: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    fpr: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    fnr: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    roc_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    pr_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    balanced_accuracy: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    brier_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision_at_capacity: Mapped[float | None] = mapped_column(Float, nullable=True)
    confusion_matrix_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    extra_curves_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    training_duration_s: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    inference_p50_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    inference_p95_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    artifact_size_kb: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ModelArtifact(Base):
    __tablename__ = "model_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    model_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("model_versions.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    artifact_path: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    format: Mapped[str] = mapped_column(String(32), default="JOBLIB_TRUSTED", nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class FraudFeatureSnapshot(Base):
    __tablename__ = "fraud_feature_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    point_in_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    features_json: Mapped[str] = mapped_column(Text, nullable=False)
    missing_features_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class FraudDetectionRule(Base):
    __tablename__ = "fraud_detection_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    rule_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    weight_points: Mapped[int] = mapped_column(Integer, default=20, nullable=False)
    conditions_json: Mapped[str] = mapped_column(Text, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class FraudPrediction(Base):
    __tablename__ = "fraud_predictions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_version_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("model_versions.id", ondelete="SET NULL"), nullable=True
    )
    feature_snapshot_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("fraud_feature_snapshots.id", ondelete="CASCADE"),
        nullable=False,
    )
    payload_hash_bound: Mapped[str] = mapped_column(String(64), nullable=False)
    fraud_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rule_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    model_status: Mapped[str] = mapped_column(String(24), default="SCORED", nullable=False)
    inference_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class FraudRuleMatch(Base):
    __tablename__ = "fraud_rule_matches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    fraud_prediction_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("fraud_predictions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    fraud_rule_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("fraud_detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False)
    points_awarded: Mapped[int] = mapped_column(Integer, nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class RiskScore(Base):
    __tablename__ = "risk_scores"
    __table_args__ = (
        CheckConstraint("composite_score >= 0 AND composite_score <= 100", name="ck_risk_range"),
        Index("ix_risk_scores_txn_stale", "transaction_id", "is_stale"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    bank_account_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("bank_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fraud_prediction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("fraud_predictions.id", ondelete="CASCADE"), nullable=False
    )
    policy_version_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("risk_policy_versions.id", ondelete="SET NULL"), nullable=True
    )
    payload_hash_bound: Mapped[str] = mapped_column(String(64), nullable=False)
    composite_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.85, nullable=False)
    component_breakdown_json: Mapped[str] = mapped_column(Text, nullable=False)
    siem_alert_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_stale: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )


class FraudExplanation(Base):
    __tablename__ = "fraud_explanations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    fraud_prediction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("fraud_predictions.id", ondelete="CASCADE"), nullable=False
    )
    risk_score_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("risk_scores.id", ondelete="CASCADE"), nullable=False, index=True
    )
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    baseline_value: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    top_factors_json: Mapped[str] = mapped_column(Text, nullable=False)
    shap_values_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    rule_explanations_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    siem_references_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    missing_info_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    recommended_actions_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    causation_disclaimer: Mapped[str] = mapped_column(
        Text,
        default=(
            "Feature attributions indicate statistical model influence, not proof of causation."
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class FraudReview(Base):
    __tablename__ = "fraud_reviews"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    risk_score_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("risk_scores.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(24), default="PENDING", nullable=False, index=True)
    assigned_to_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decision_by_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decision_reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FraudReviewHistory(Base):
    __tablename__ = "fraud_review_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    fraud_review_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("fraud_reviews.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reason: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class AnalystFeedback(Base):
    __tablename__ = "analyst_feedback"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    transaction_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fraud_review_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("fraud_reviews.id", ondelete="SET NULL"), nullable=True
    )
    analyst_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    classification: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    model_probability_at_review: Mapped[float | None] = mapped_column(Float, nullable=True)
    comments: Mapped[str] = mapped_column(Text, default="", nullable=False)
    approved_for_retraining: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ModelDriftMetric(Base):
    __tablename__ = "model_drift_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    model_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    window_label: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_psi_json: Mapped[str] = mapped_column(Text, nullable=False)
    js_divergence_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ks_pvalue_min: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    missingness_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    mean_pred_prob: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    mean_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    drift_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )


class ModelDriftAlert(Base):
    __tablename__ = "model_drift_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    drift_metric_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("model_drift_metrics.id", ondelete="CASCADE"), nullable=False
    )
    model_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
