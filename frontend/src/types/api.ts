export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    correlation_id: string;
    details?: unknown[];
  };
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  session_id: string;
  mfa_verified: boolean;
  must_rotate_password?: boolean;
  mfa_enrollment_required?: boolean;
}

export interface BootstrapStatusResponse {
  requires_setup: boolean;
  setup_completed: boolean;
  operating_mode: string;
  simulation_mode: boolean;
  user_count: number;
  local_setup_only: boolean;
  setup_token_ready: boolean;
  setup_token_path_hint: string;
  legacy_seeded_users_detected: boolean;
}

export interface BootstrapStartResponse {
  bootstrap_challenge: string;
  totp_secret: string;
  provisioning_uri: string;
  issuer: string;
}

export interface BootstrapCompleteResponse {
  initialized: boolean;
  admin_user_id: string;
  email: string;
  mfa_enabled: boolean;
  recovery_codes: string[];
  setup_disabled_permanently: boolean;
}

export interface UserSummary {
  id: string;
  org_id?: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_locked: boolean;
  mfa_enabled: boolean;
  is_synthetic: boolean;
  must_rotate_password?: boolean;
  is_bootstrap_admin?: boolean;
  roles: string[];
  permissions: string[];
  created_at: string;
}

export interface RoleSummary {
  id: string;
  name: string;
  display_name: string;
  description: string;
  is_system_role: boolean;
  permissions: string[];
}

export interface SessionSummary {
  id: string;
  ip_address: string;
  user_agent: string;
  is_revoked: boolean;
  revoked_reason: string | null;
  expires_at: string;
  created_at: string;
  last_seen_at: string;
}

export interface DeepHealthResponse {
  status: string;
  deployment_profile: string;
  display_timezone: string;
  simulation_mode: boolean;
  database_dialect: string;
  database_latency_ms: number;
  metrics_observed: {
    users_total: number;
    roles_total: number;
    active_sessions: number;
    login_events_total: number;
    audit_logs_total: number;
  };
  components: Array<{
    component: string;
    status: string;
    latency_ms: number;
    details: Record<string, unknown>;
    checked_at: string;
  }>;
  checked_at_utc: string;
}

export interface OperationsStatusResponse {
  operating_mode: "LIVE" | "REPLAY" | "SIMULATION" | "TEST" | string;
  data_provenance: string;
  rust_engine: {
    available: boolean;
    active: boolean;
    engine_version: string | null;
    abi_version: number | null;
  };
  go_collector: {
    status: string;
    details: Record<string, unknown>;
  };
  agents_summary?: {
    total: number;
    online: number;
  };
  database_status: string;
  telemetry: {
    total_events: number;
    last_event_at: string | null;
    total_alerts: number;
    open_incidents: number;
  };
  checked_at: string;
}

export interface AuditLogEntry {
  id: string;
  sequence_no: number;
  actor_email: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  ip_address: string;
  correlation_id: string;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_checked: number;
  broken_at_sequence: number | null;
  reason: string;
  verified_at: string;
}

export interface MfaSetupResponse {
  secret: string;
  provisioning_uri: string;
  issuer: string;
}

export interface CustomerOut {
  id: string;
  user_id: string | null;
  customer_code: string;
  full_name: string;
  email: string;
  phone_masked: string;
  pan_masked: string;
  kyc_status: string;
  kyc_risk_tier: string;
  segment: string;
  is_synthetic: boolean;
  created_at: string;
}

export interface BankAccountOut {
  id: string;
  customer_id: string;
  account_number: string;
  ifsc_code: string;
  account_type: string;
  currency: string;
  status: string;
  balance_paise: number;
  allow_overdraft: boolean;
  daily_limit_paise: number;
  single_txn_limit_paise: number;
  is_synthetic: boolean;
  version: number;
  created_at: string;
}

export interface BeneficiaryOut {
  id: string;
  customer_id: string;
  beneficiary_name: string;
  account_number: string;
  ifsc_code: string;
  upi_vpa: string | null;
  status: string;
  cooling_until: string;
  is_synthetic: boolean;
  created_at: string;
}

export interface TransactionOut {
  id: string;
  txn_reference: string;
  idempotency_key: string | null;
  source_account_id: string;
  destination_account_id: string;
  beneficiary_id: string | null;
  device_id: string | null;
  channel: string;
  amount_paise: number;
  currency: string;
  purpose: string;
  status: string;
  requires_dual_approval: boolean;
  required_approval_levels: number;
  current_approval_level: number;
  payload_hash: string;
  created_by_user_id: string | null;
  submitted_at: string | null;
  approval_expires_at: string | null;
  executed_at: string | null;
  reversed_by_txn_id: string | null;
  is_reversal: boolean;
  failure_reason: string | null;
  is_synthetic: boolean;
  synthetic_label: string | null;
  created_at: string;
}

export interface TransactionApprovalOut {
  id: string;
  transaction_id: string;
  approval_level: number;
  approver_user_id: string;
  decision: string;
  mfa_verified_at_action: boolean;
  payload_hash_at_decision: string;
  reason: string;
  created_at: string;
}

export interface TransactionDetailOut {
  transaction: TransactionOut;
  approvals: TransactionApprovalOut[];
  holds: Array<{
    id: string;
    reason: string;
    status: string;
    created_at: string;
    released_at: string | null;
  }>;
  ledger_entries: LedgerEntryOut[];
}

export interface LedgerEntryOut {
  id: string;
  journal_batch_id: string;
  transaction_id: string;
  ledger_account_id: string;
  entry_type: string;
  amount_paise: number;
  running_balance_paise: number;
  description: string;
  created_at: string;
}

export interface ReconciliationResult {
  balanced: boolean;
  total_debits_paise: number;
  total_credits_paise: number;
  batches_checked: number;
  unbalanced_batches: string[];
  accounts_checked: number;
  account_mismatches: Array<Record<string, unknown>>;
  checked_at: string;
}

export interface BankingOverview {
  customers_total: number;
  accounts_total: number;
  transactions_total: number;
  transactions_executed: number;
  transactions_pending_workflow: number;
  executed_volume_paise: number;
  security_events_total: number;
  high_critical_events: number;
}

export interface SecurityEventOut {
  id: string;
  schema_version: string;
  event_type: string;
  category: string;
  severity: string;
  actor_user_id: string | null;
  customer_id: string | null;
  bank_account_id: string | null;
  transaction_id: string | null;
  device_id?: string | null;
  ip_address: string;
  destination_ip?: string | null;
  employee_id?: string | null;
  session_id?: string | null;
  hostname?: string | null;
  process_name?: string | null;
  rule_id?: string | null;
  correlation_id: string;
  summary: string;
  metadata: Record<string, unknown>;
  source_type?: string;
  source_name?: string;
  event_action?: string | null;
  event_outcome?: string | null;
  ingestion_timestamp?: string | null;
  raw_event_reference?: string | null;
  is_synthetic: boolean;
  synthetic_label: string | null;
  occurred_at: string;
}

export interface SimulationProfile {
  name: string;
  customers: number;
  accounts: number;
  employees: number;
  devices: number;
  transactions: number;
  security_events: number;
}

export interface SimulationResult {
  profile: string;
  seed: number;
  run_tag: string;
  elapsed_seconds: number;
  created: Record<string, number>;
  scenario_breakdown: Record<string, number>;
}

export interface SiemOverview {
  events_total: number;
  events_processed: number;
  processing_backlog: number;
  dead_letter_count: number;
  alerts_total: number;
  critical_alerts: number;
  high_alerts: number;
  open_alerts: number;
  assigned_alerts: number;
  resolved_alerts: number;
  true_positive_rate: number | null;
  false_positive_rate: number | null;
  mean_time_to_acknowledge_seconds: number | null;
  avg_rule_execution_ms: number | null;
  rules_total: number;
  rules_enabled: number;
  rules_with_active_telemetry: number;
  detection_coverage_pct: number;
}

export interface DetectionRuleOut {
  id: string;
  rule_code: string;
  name: string;
  description: string;
  rule_format: string;
  current_version: number;
  author: string;
  severity: string;
  category: string;
  required_sources: string[];
  raw_definition: string;
  time_window_seconds: number;
  threshold_count: number;
  mitre_techniques: string[];
  false_positive_notes: string;
  investigation_steps: string;
  is_enabled: boolean;
  is_critical_control: boolean;
  telemetry_available: boolean;
  updated_at: string;
}

export interface SecurityAlertOut {
  id: string;
  alert_code: string;
  rule_id: string | null;
  rule_code: string;
  rule_version: number;
  title: string;
  description: string;
  severity: string;
  confidence: number;
  status: string;
  classification: string;
  dedup_fingerprint: string;
  occurrence_count: number;
  assigned_to_user_id: string | null;
  mitre_techniques: string[];
  investigation_recommendations: string;
  related_account_ids: string[];
  related_transaction_ids: string[];
  is_suppressed: boolean;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
}

export interface AlertDetailOut {
  alert: SecurityAlertOut;
  notes: Array<{ id: string; author_email: string; note: string; created_at: string }>;
}

export interface AlertSuppressionOut {
  id: string;
  rule_code: string;
  field_name: string;
  field_value: string;
  reason: string;
  is_active: boolean;
  expires_at: string;
}

export interface MitreCoverageOut {
  attack_version: string;
  tactics_count: number;
  techniques_total: number;
  techniques_covered: number;
  techniques: Array<{
    technique_id: string;
    name: string;
    tactic_id: string;
    tactic_name: string;
    description: string;
    url: string;
    mapped_rules: Array<{ rule_code: string; name: string; is_enabled: boolean }>;
  }>;
}

export interface IntegrationHealthOut {
  id: string;
  integration_type: string;
  name: string;
  endpoint_url: string;
  verify_tls: boolean;
  is_enabled: boolean;
  status: string;
  latency_ms: number;
  last_error: string | null;
  checked_at: string | null;
}

export interface EventSourceOut {
  id: string;
  source_name: string;
  source_type: string;
  status: string;
  events_ingested: number;
  last_event_at: string | null;
}

export interface ThreatIndicatorOut {
  id: string;
  indicator_type: string;
  indicator_value: string;
  threat_tag: string;
  confidence: number;
  source: string;
  is_active: boolean;
  expires_at: string;
}

export interface FraudOverviewOut {
  total_assessed_transactions: number;
  suspicious_transactions: number;
  high_risk_transactions: number;
  critical_risk_transactions: number;
  pending_fraud_reviews: number;
  confirmed_synthetic_fraud: number;
  estimated_amount_at_risk_paise: number;
  simulated_prevented_losses_paise: number;
  avg_inference_ms: number | null;
  active_model: {
    id: string;
    model_name: string;
    version: string;
    recall: number | null;
    precision: number | null;
    fpr: number | null;
    pr_auc: number | null;
  } | null;
  drift_status: string;
}

export interface FraudPredictionItem {
  id: string;
  transaction_id: string;
  model_version_id: string | null;
  fraud_probability: number | null;
  anomaly_score: number;
  rule_score: number;
  model_status: string;
  inference_ms: number;
  composite_score: number | null;
  risk_level: string | null;
  is_stale: boolean;
  created_at: string;
}

export interface PendingFraudReview {
  review_id: string;
  transaction_id: string;
  txn_reference: string;
  channel: string;
  amount_paise: number;
  txn_status: string;
  composite_score: number;
  risk_level: string;
  review_status: string;
  created_at: string;
}

export interface FraudTxnDetailOut {
  risk_score: {
    id: string;
    transaction_id: string;
    composite_score: number;
    risk_level: string;
    confidence: number;
    is_stale: boolean;
    payload_hash_bound: string;
    component_breakdown: Record<string, unknown>;
    created_at: string;
  };
  prediction: FraudPredictionItem | null;
  features: Record<string, number>;
  missing_features: string[];
  rule_matches: Array<{ rule_code: string; points_awarded: number; details: Record<string, unknown> }>;
  explanation: {
    id: string;
    model_name: string;
    model_version: string;
    baseline_value: number;
    top_factors: string[];
    shap_values: Array<{
      feature: string;
      label: string;
      value: number;
      shap_value: number;
      direction: string;
    }>;
    rule_explanations: string[];
    siem_references: Array<{ alert_code: string; title: string; severity: string }>;
    recommended_actions: string[];
    causation_disclaimer: string;
  } | null;
  analyst_feedback: Array<{
    id: string;
    classification: string;
    comments: string;
    approved_for_retraining: boolean;
    created_at: string;
  }>;
}

export interface ModelVersionOut {
  id: string;
  model_name: string;
  version: string;
  status: string;
  is_default: boolean;
  selected_threshold: number;
  calibration_method: string;
  test_metrics: {
    precision: number;
    recall: number;
    f1_score: number;
    fpr: number;
    roc_auc: number | null;
    pr_auc: number | null;
    brier_score: number | null;
    inference_p95_ms: number;
    artifact_size_kb: number;
    confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
  } | null;
  created_at: string;
}

export interface RiskPolicyOut {
  id: string;
  policy_code: string;
  name: string;
  description: string;
  current_version: number;
  is_active: boolean;
  weights: Record<string, number>;
  thresholds: Record<string, number>;
}

export interface AccountRiskProfileOut {
  account_id: string;
  account_number: string;
  assessed_count: number;
  average_risk_score: number | null;
  max_risk_score: number | null;
  history: Array<{
    id: string;
    transaction_id: string;
    composite_score: number;
    risk_level: string;
    created_at: string;
  }>;
}

export interface ModelTrainingRunOut {
  id: string;
  run_code: string;
  status: string;
  mlflow_run_id: string | null;
  duration_seconds: number;
  peak_memory_mb: number;
  hyperparams: Record<string, unknown>;
  created_at: string;
}

export interface ModelDetailedMetricsOut {
  model_version_id: string;
  model_name: string;
  version: string;
  feature_importance: Array<{ feature: string; importance: number }>;
  splits: Array<{
    split_name: string;
    accuracy: number;
    precision: number;
    recall: number;
    f1_score: number;
    fpr: number;
    roc_auc: number | null;
    pr_auc: number | null;
    brier_score: number | null;
    confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
    curves: {
      roc?: Array<{ fpr: number; tpr: number }>;
      pr?: Array<{ recall: number; precision: number }>;
    };
  }>;
}

export interface GraphOverviewOut {
  total_entities: number;
  total_relationships: number;
  analysed_accounts: number;
  accounts_requiring_investigation: number;
  suspicious_communities: number;
  shared_device_clusters: number;
  open_aml_cases: number;
  pending_investigations: number;
  graph_sync_lag_seconds: number | null;
  last_analytics_ms: number | null;
  last_job_status: string;
  neo4j_status: string;
  neo4j_mode: string;
}

export interface GraphEntityItem {
  id: string;
  entity_key: string;
  entity_type: string;
  external_id: string;
  label: string;
  risk_score: number;
  properties: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
}

export interface GraphNeighborhoodOut {
  center_entity_id: string;
  truncated: boolean;
  nodes: Array<{
    id: string;
    entity_key: string;
    entity_type: string;
    external_id: string;
    label: string;
    risk_score: number;
    properties: Record<string, unknown>;
  }>;
  edges: Array<{
    id: string;
    source: string;
    target: string;
    rel_type: string;
    txn_count: number;
    total_amount_paise: number;
    confidence: number;
    is_inferred: boolean;
    first_seen_at: string;
    last_seen_at: string;
  }>;
}

export interface GraphDetectionItem {
  id: string;
  rule_code: string;
  category: string;
  primary_account_id: string | null;
  severity: string;
  confidence: number;
  affected_accounts: string[];
  risk_indicators: string[];
  legitimate_alternatives: string;
  recommendations: string[];
  detected_at: string;
}

export interface GraphCommunityItem {
  id: string;
  community_code: string;
  algorithm: string;
  member_count: number;
  density: number;
  total_volume_paise: number;
  is_suspicious: boolean;
  created_at: string;
}

export interface EntityResolutionItem {
  id: string;
  link_code: string;
  entity_a_id: string;
  entity_b_id: string;
  link_reason: string;
  shared_attribute_type: string;
  shared_attribute_ref: string;
  confidence: number;
  status: string;
  legitimate_context: string;
}

export interface MuleAccountRiskItem {
  account_id: string;
  account_number: string;
  account_type: string;
  graph_risk_score: number;
  risk_level: string;
  confidence: number;
  triggered_categories: string[];
  created_at: string;
}

export interface AmlCaseItem {
  id: string;
  case_code: string;
  title: string;
  primary_account_id: string | null;
  status: string;
  priority: string;
  risk_score: number;
  created_at: string;
}

export interface AmlCaseDetailOut {
  case: {
    id: string;
    case_code: string;
    title: string;
    status: string;
    priority: string;
    risk_score: number;
    findings_summary: string;
    alternative_explanations: string;
    primary_account_id: string | null;
    created_at: string;
  };
  notes: Array<{ id: string; author: string; note: string; at: string }>;
  evidence: Array<{ id: string; type: string; ref: string; sha256: string; summary: string }>;
  history: Array<{ from: string; to: string; reason: string; at: string }>;
  reports: Array<{ id: string; report_code: string; disclaimer: string; sha256: string }>;
}

export interface GraphPolicyOut {
  id: string;
  policy_code: string;
  name: string;
  current_version: number;
  shadow_mode: boolean;
  approved_for_decisioning: boolean;
  weights: Record<string, number>;
  thresholds: Record<string, number>;
}

export interface SecurityAnalyticsOverview {
  entity_profiles: number;
  ato_assessments: number;
  ato_high_or_critical: number;
  ueba_baselines: number;
  ueba_anomalies: number;
  peer_groups: number;
  insider_findings: number;
  insider_open_cases: number;
  api_endpoints_inventoried: number;
  api_security_findings: number;
  network_flows: number;
  network_findings: number;
  endpoints_tracked: number;
  endpoint_findings: number;
  open_cve_intel: number;
  ti_sources: number;
  ti_indicators: number;
}

export interface SecurityEntityProfileItem {
  id: string;
  entity_type: string;
  external_id: string;
  display_label: string;
  role_or_category: string;
  department: string;
  associated_alert_count: number;
  latest_risk_score: number;
  latest_risk_tier: string;
  risk_confidence: number;
  data_freshness_at: string;
}

export interface AtoAssessmentItem {
  id: string;
  assessment_code: string;
  subject_ref: string;
  ato_risk_score: number;
  risk_tier: string;
  confidence: number;
  triggered_count: number;
  analyst_status: string;
  legitimate_alternatives: string[];
  recommended_actions: string[];
  indicators: Array<{ code: string; name: string; severity: string; summary: string }>;
  assessed_at: string;
}

export interface InsiderOverviewOut {
  cases: Array<{
    id: string;
    case_code: string;
    employee_ref: string;
    role_context: string;
    department_context: string;
    title: string;
    status: string;
    classification: string | null;
    investigator_user_id: string;
    supervisor_reviewer_id: string | null;
    investigator_notes: string;
    supervisor_notes: string;
    created_at: string;
  }>;
  findings: Array<{
    finding_code: string;
    employee_ref: string;
    indicator_code: string;
    indicator_name: string;
    severity: string;
    peer_deviation_summary: string;
    legit_context_note: string;
    detected_at: string;
  }>;
}

export interface CorrelationOverview {
  unified_signals: number;
  dependency_groups: number;
  correlation_rules: number;
  correlation_matches: number;
  total_investigations: number;
  open_critical_investigations: number;
  duplicate_alerts_consolidated: number;
  estimated_exposure_paise: number;
  checkpoint_status: string;
  last_watermark_at: string | null;
  metrics_recorded: number;
}

export interface InvestigationListItem {
  id: string;
  investigation_code: string;
  title: string;
  category: string;
  severity: string;
  unified_risk_score: number;
  risk_confidence: number;
  confidence_tier: string;
  status: string;
  classification: string | null;
  primary_entity_type: string;
  primary_entity_id: string;
  priority_score: number;
  estimated_exposure_paise: number;
  independent_groups_count: number;
  duplicate_alerts_consolidated: number;
  hard_control_decision: string;
  created_at: string;
}

export interface UnifiedRiskPolicyOut {
  id: string;
  policy_code: string;
  name: string;
  status: string;
  active_version: number;
  weights: Record<string, number>;
  thresholds: Record<string, number>;
  shadow_eval: Record<string, unknown>;
  author_user_id: string | null;
  reviewer_user_id: string | null;
}

export interface IncidentItem {
  id: string;
  incident_code: string;
  investigation_id: string | null;
  title: string;
  category: string;
  severity: string;
  status: string;
  disposition: string;
  priority_score: number;
  unified_risk_score: number;
  risk_confidence: number;
  deterministic_control_locked: boolean;
  primary_entity_type: string;
  primary_entity_id: string;
  nist_csf_function: string;
  attempted_paise: number;
  held_paise: number;
  reversed_paise: number;
  confirmed_synthetic_loss_paise: number;
  simulated_prevented_loss_paise: number;
  assigned_to_user_id: string | null;
  created_at: string;
  closed_at: string | null;
}

export interface SoarOverviewOut {
  total_incidents: number;
  open_incidents: number;
  critical_incidents: number;
  active_playbooks: number;
  playbook_executions: number;
  successful_executions: number;
  failed_executions: number;
  pending_approvals: number;
  expired_approvals: number;
  mean_time_to_acknowledge_minutes: number | null;
  mean_time_to_contain_minutes: number | null;
  mean_time_to_resolve_minutes: number | null;
  automation_success_rate: number | null;
  evidence_items_collected: number;
  evidence_integrity_failures: number;
  sla_breaches: number;
  estimated_financial_exposure_paise: number;
  simulated_held_paise: number;
  simulated_prevented_loss_paise: number;
  simulated_recovery_paise: number;
  action_registry: {
    auto_permitted: string[];
    approval_required_simulated: string[];
  };
  disclaimer: string;
}

export interface SoarPlaybookItem {
  id: string;
  playbook_code: string;
  name: string;
  description: string;
  category: string;
  active_version: number;
  status: string;
  is_simulation_default: boolean;
}

export interface ResponseRequestItem {
  id: string;
  request_code: string;
  incident_id: string | null;
  action_type: string;
  target_entity_type: string;
  target_entity_id: string;
  risk_score: number;
  confidence: number;
  justification: string;
  policy_decision: string;
  status: string;
  is_simulated: boolean;
  reversibility: string;
  expires_at: string;
  created_at: string;
}

export interface ForensicEvidenceItem {
  id: string;
  evidence_code: string;
  incident_id: string | null;
  evidence_type: string;
  file_name: string;
  file_size_bytes: number;
  sha256_hash: string;
  integrity_status: string;
  legal_hold: boolean;
  classification: string;
  static_analysis: Record<string, unknown>;
  acquired_at: string;
}

export interface IncidentReportItem {
  id: string;
  report_code: string;
  incident_id: string;
  report_type: string;
  report_format: string;
  report_sha256: string;
  redaction_applied: boolean;
  created_at: string;
}

export interface ComplianceOverview {
  total_controls: number;
  assessed_controls: number;
  verified_in_lab_controls: number;
  evidence_available_controls: number;
  failed_or_missing_controls: number;
  unassessed_controls: number;
  approved_exceptions: number;
  assessment_coverage_pct: number;
  evidence_coverage_pct: number;
  verified_lab_coverage_pct: number;
  disclaimer: string;
}

export interface ComplianceControlItem {
  id: string;
  control_code: string;
  title: string;
  domain: string;
  control_nature: string;
  assessment_status: string;
  automation_supported: boolean;
  owner_role: string;
  evidence_requirement: string;
  review_cadence_days: number;
}

export interface EnterpriseRiskItem {
  id: string;
  risk_code: string;
  title: string;
  affected_assets: string;
  inherent_score: number;
  residual_score: number;
  treatment: string;
  status: string;
  owner_user_id: string | null;
}

export interface ZeroTrustDecision {
  decision: "ALLOW" | "STEP_UP_REQUIRED" | "MANUAL_REVIEW_REQUIRED" | "DENY";
  reasons: string[];
  note: string;
}

export interface BackupJobItem {
  id: string;
  backup_code: string;
  scope: string;
  status: string;
  created_at: string;
}

export interface RecoveryDrillItem {
  id: string;
  drill_code: string;
  scenario_name: string;
  passed: boolean;
  rto_measured_seconds: number;
  findings: string;
}

export interface EndpointAgentSummary {
  agent_id: string;
  hostname: string;
  os_family: string;
  os_version: string;
  arch: string;
  agent_version: string;
  ip_address: string;
  status: "ONLINE" | "STALE" | "OFFLINE" | "REVOKED" | string;
  is_revoked?: boolean;
  credential_version?: number;
  credential_expires_at?: string | null;
  uptime_seconds: number;
  queue_depth: number;
  forwarded_total: number;
  dlq_total: number;
  capabilities: Array<{ channel: string; status: string; access_mode?: string }>;
  security_posture: Record<string, unknown>;
  resources: Record<string, unknown>;
  software_count: number;
  last_heartbeat_at: string;
  last_inventory_at: string | null;
}

export interface AgentEnrollmentTokenSummary {
  id: string;
  agent_id_hint: string | null;
  status: "ACTIVE" | "USED" | "EXPIRED" | "REVOKED" | string;
  used_by_agent_id: string | null;
  expires_at: string;
  used_at: string | null;
  created_at: string;
}

export interface CreateEnrollmentTokenResponse {
  id: string;
  enrollment_token: string;
  agent_id_hint: string | null;
  expires_at: string;
}

export interface AgentsListResponse {
  summary: {
    total: number;
    online: number;
    stale: number;
    offline: number;
  };
  agents: EndpointAgentSummary[];
}

export interface FimOverviewResponse {
  summary: {
    policies_total: number;
    baseline_files_total: number;
    baseline_approved: number;
    open_change_events: number;
  };
  policies: Array<{
    id: string;
    policy_name: string;
    os_target: string;
    watch_paths: string[];
    exclusions: string[];
    debounce_seconds: number;
    require_baseline_approval: boolean;
    is_enabled: boolean;
  }>;
  events: Array<{
    id: string;
    policy_id: string;
    hostname: string;
    file_path: string;
    change_type: string;
    prev_sha256: string | null;
    new_sha256: string | null;
    prev_mode: string | null;
    new_mode: string | null;
    severity: string;
    status: string;
    occurrence_count: number;
    first_seen_at: string;
    last_seen_at: string;
  }>;
}

export interface AssetsVulnOverviewResponse {
  summary: {
    assets_total: number;
    advisories_total: number;
    findings_total: number;
    open_kev_findings: number;
  };
  assets: Array<{
    hostname: string;
    agent_id: string | null;
    os_family: string;
    os_version: string;
    asset_criticality: string;
    exposure_tier: string;
    business_unit: string;
    owner: string;
    sbom_sha256: string | null;
    sbom_components_count: number;
    software_count: number;
  }>;
  advisories: Array<{
    id: string;
    cve_id: string;
    cwe_id: string | null;
    ecosystem: string;
    package_name: string;
    fixed_version: string | null;
    cvss_score: number;
    epss_score: number;
    is_kev: boolean;
    source_feed: string;
    summary: string;
    remediation: string;
  }>;
  findings: Array<{
    id: string;
    hostname: string;
    cve_id: string;
    package_name: string;
    installed_version: string;
    fixed_version: string | null;
    asset_criticality: string;
    priority_score: number;
    lifecycle_status: string;
    remediation_note: string | null;
    detected_at: string;
  }>;
}

export interface DetectionRuleAnalyticsResponse {
  rules_count: number;
  analytics: Array<{
    rule_code: string;
    name: string;
    severity: string;
    category: string;
    current_version: number;
    is_enabled: boolean;
    executions: number;
    matches_found: number;
    avg_execution_ms: number;
    alerts_total: number;
    true_positives: number;
    false_positives: number;
    empirical_precision: number | null;
    empirical_fp_rate: number | null;
    avg_confidence: number;
  }>;
}

export interface DistributedPipelineHealthResponse {
  operating_mode: string;
  deployment_profile: string;
  org_id: string;
  database_dialect: string;
  gateway: { component: string; state: string; detail: string };
  broker: {
    backend: string;
    state: string;
    stream_name: string;
    stream_msgs: number;
    stream_bytes: number;
    consumer_count: number;
    dlq_msgs: number;
    delivery_semantics: string;
    detail: string;
  };
  rust_in_process: {
    available: boolean;
    active: boolean;
    engine_version: string | null;
    abi_version: number | null;
  };
  rust_worker_daemon: { component: string; state: string; detail: string };
  opensearch: {
    backend: string;
    state: string;
    index_prefix: string;
    pending_outbox: number;
    docs_count: number;
    latency_ms: number;
    detail: string;
  };
  registered_workers: Array<{
    worker_id: string;
    worker_type: string;
    status: string;
    rule_cache_version: number;
    events_processed: number;
    alerts_emitted: number;
    dedup_suppressed: number;
    watermark_epoch_s: number;
    queue_depth: number;
    last_heartbeat_at: string;
  }>;
  agents_summary: { total: number; online: number };
  observability: {
    otel_initialized: boolean;
    db_pool: { checked_out: number; pool_size: number };
    detection_latency: { p50_ms: number; p95_ms: number; p99_ms: number };
    indexing_latency: { p50_ms: number; p95_ms: number; p99_ms: number };
  };
  otel_configured: boolean;
  checked_at_utc: string;
}

export interface DistributedLogSearchResponse {
  search_backend: string;
  org_id: string;
  total: number;
  took_ms: number;
  items: Array<{
    event_id: string;
    org_id: string;
    schema_version: string;
    event_type: string;
    category: string;
    severity: string;
    source_type: string;
    source_name: string;
    ip_address: string;
    hostname?: string | null;
    process_name?: string | null;
    ocsf_class_uid?: number | null;
    summary: string;
    "@timestamp": string;
  }>;
}

export interface SavedSearchItem {
  id: string;
  org_id: string;
  name: string;
  query_params: Record<string, unknown>;
  created_by_user_id: string;
  created_at: string;
}

export interface OrganizationOut {
  id: string;
  slug: string;
  name: string;
  status: string;
  plan_tier: string;
  retention_days: number;
  created_at: string;
}





