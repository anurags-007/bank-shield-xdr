import type {
  AccountRiskProfileOut,
  AgentEnrollmentTokenSummary,
  AgentsListResponse,
  AlertDetailOut,
  AlertSuppressionOut,
  AmlCaseDetailOut,
  AmlCaseItem,
  ApiErrorEnvelope,
  AssetsVulnOverviewResponse,
  AtoAssessmentItem,
  AuditLogEntry,
  AuditVerifyResponse,
  BankAccountOut,
  BankingOverview,
  BeneficiaryOut,
  BootstrapCompleteResponse,
  BootstrapStartResponse,
  BootstrapStatusResponse,
  CorrelationOverview,
  CreateEnrollmentTokenResponse,
  CustomerOut,
  DeepHealthResponse,
  OperationsStatusResponse,
  DetectionRuleAnalyticsResponse,
  DetectionRuleOut,
  DistributedLogSearchResponse,
  DistributedPipelineHealthResponse,
  EntityResolutionItem,
  EventSourceOut,
  FimOverviewResponse,
  FraudOverviewOut,
  FraudPredictionItem,
  FraudTxnDetailOut,
  GraphCommunityItem,
  GraphDetectionItem,
  GraphEntityItem,
  GraphNeighborhoodOut,
  GraphOverviewOut,
  GraphPolicyOut,
  InsiderOverviewOut,
  IntegrationHealthOut,
  InvestigationListItem,
  LedgerEntryOut,
  MfaSetupResponse,
  MitreCoverageOut,
  ModelDetailedMetricsOut,
  ModelTrainingRunOut,
  ModelVersionOut,
  MuleAccountRiskItem,
  OrganizationOut,
  PaginatedResponse,
  PendingFraudReview,
  SavedSearchItem,
  ReconciliationResult,
  RiskPolicyOut,
  RoleSummary,
  SecurityAlertOut,
  SecurityAnalyticsOverview,
  SecurityEntityProfileItem,
  SecurityEventOut,
  SessionSummary,
  SiemOverview,
  SimulationProfile,
  SimulationResult,
  ThreatIndicatorOut,
  TokenResponse,
  TransactionDetailOut,
  TransactionOut,
  UnifiedRiskPolicyOut,
  UserSummary,
} from "../types/api";

const ACCESS_KEY = "bankshield_access_token";
const REFRESH_KEY = "bankshield_refresh_token";

export class ApiError extends Error {
  status: number;
  correlationId?: string;

  constructor(message: string, status: number, correlationId?: string) {
    super(message);
    this.status = status;
    this.correlationId = correlationId;
  }
}

export function getStoredTokens(): { access: string | null; refresh: string | null } {
  return {
    access: sessionStorage.getItem(ACCESS_KEY),
    refresh: sessionStorage.getItem(REFRESH_KEY),
  };
}

export function setStoredTokens(access: string, refresh: string): void {
  sessionStorage.setItem(ACCESS_KEY, access);
  sessionStorage.setItem(REFRESH_KEY, refresh);
}

export function clearStoredTokens(): void {
  sessionStorage.removeItem(ACCESS_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
}

async function parseError(res: Response): Promise<ApiError> {
  try {
    const body = (await res.json()) as ApiErrorEnvelope;
    return new ApiError(
      body?.error?.message || `Request failed (${res.status})`,
      res.status,
      body?.error?.correlation_id,
    );
  } catch {
    return new ApiError(`Request failed (${res.status})`, res.status);
  }
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  allowRefresh = true,
): Promise<T> {
  const { access, refresh } = getStoredTokens();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (access) {
    headers.set("Authorization", `Bearer ${access}`);
  }

  const res = await fetch(path, { ...options, headers });

  if (res.status === 401 && allowRefresh && refresh && !path.includes("/auth/login")) {
    const refreshRes = await fetch("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refresh }),
    });
    if (refreshRes.ok) {
      const next = (await refreshRes.json()) as TokenResponse;
      setStoredTokens(next.access_token, next.refresh_token);
      return apiFetch<T>(path, options, false);
    }
    clearStoredTokens();
  }

  if (!res.ok) {
    throw await parseError(res);
  }
  return (await res.json()) as T;
}

export const api = {
  getBootstrapStatus: () =>
    apiFetch<BootstrapStatusResponse>("/api/v1/auth/bootstrap/status", {}, false),
  bootstrapStart: (setup_token: string) =>
    apiFetch<BootstrapStartResponse>(
      "/api/v1/auth/bootstrap/start",
      { method: "POST", body: JSON.stringify({ setup_token }) },
      false,
    ),
  bootstrapComplete: (payload: {
    setup_token: string;
    bootstrap_challenge: string;
    email: string;
    full_name: string;
    password: string;
    totp_code: string;
  }) =>
    apiFetch<BootstrapCompleteResponse>(
      "/api/v1/auth/bootstrap/complete",
      { method: "POST", body: JSON.stringify(payload) },
      false,
    ),
  login: (email: string, password: string, totp_code?: string, recovery_code?: string) =>
    apiFetch<TokenResponse>(
      "/api/v1/auth/login",
      {
        method: "POST",
        body: JSON.stringify({
          email,
          password,
          ...(totp_code ? { totp_code } : {}),
          ...(recovery_code ? { recovery_code } : {}),
        }),
      },
      false,
    ),
  logout: () => apiFetch<{ status: string }>("/api/v1/auth/logout", { method: "POST" }, false),
  getMe: () => apiFetch<UserSummary>("/api/v1/auth/me"),
  setupMfa: (payload?: { current_password?: string; current_totp_code?: string }) =>
    apiFetch<MfaSetupResponse>("/api/v1/auth/mfa/setup", {
      method: "POST",
      ...(payload ? { body: JSON.stringify(payload) } : {}),
    }),
  verifyMfa: (totp_code: string) =>
    apiFetch<{ mfa_enabled: boolean; recovery_codes?: string[] }>("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ totp_code }),
    }),
  changePassword: (payload: {
    current_password: string;
    new_password: string;
    totp_code?: string;
  }) =>
    apiFetch<{ password_changed: boolean; must_rotate_password: boolean }>(
      "/api/v1/auth/change-password",
      { method: "POST", body: JSON.stringify(payload) },
    ),
  regenerateRecoveryCodes: (payload: {
    current_password: string;
    current_totp_code: string;
  }) =>
    apiFetch<{ recovery_codes: string[] }>("/api/v1/auth/mfa/recovery-codes/regenerate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSessions: () => apiFetch<SessionSummary[]>("/api/v1/auth/sessions"),
  revokeSession: (id: string) =>
    apiFetch<{ status: string }>(`/api/v1/auth/sessions/${id}`, { method: "DELETE" }),
  getDeepHealth: () => apiFetch<DeepHealthResponse>("/api/v1/system/health/deep"),
  getOperationsStatus: () => apiFetch<OperationsStatusResponse>("/api/v1/system/operations-status"),
  getSiemStreamTicket: () =>
    apiFetch<{ ticket: string; expires_in_seconds: number }>("/api/v1/siem/stream-ticket", {
      method: "POST",
    }),
  listUsers: (page = 1, pageSize = 25) =>
    apiFetch<PaginatedResponse<UserSummary>>(
      `/api/v1/users?page=${page}&page_size=${pageSize}`,
    ),
  createUser: (payload: {
    email: string;
    full_name: string;
    password: string;
    role_names: string[];
    is_synthetic?: boolean;
    require_password_rotation?: boolean;
  }) =>
    apiFetch<UserSummary>("/api/v1/users", {
      method: "POST",
      body: JSON.stringify({
        ...payload,
        is_synthetic: payload.is_synthetic ?? false,
        require_password_rotation: payload.require_password_rotation ?? true,
      }),
    }),
  lockUser: (id: string) => apiFetch<UserSummary>(`/api/v1/users/${id}/lock`, { method: "POST" }),
  unlockUser: (id: string) =>
    apiFetch<UserSummary>(`/api/v1/users/${id}/unlock`, { method: "POST" }),
  disableUser: (id: string) =>
    apiFetch<UserSummary>(`/api/v1/users/${id}/disable`, { method: "POST" }),
  enableUser: (id: string) =>
    apiFetch<UserSummary>(`/api/v1/users/${id}/enable`, { method: "POST" }),
  adminResetPassword: (id: string, new_password: string, require_rotation = true) =>
    apiFetch<UserSummary>(`/api/v1/users/${id}/reset-password`, {
      method: "POST",
      body: JSON.stringify({ new_password, require_rotation }),
    }),
  revokeUserSessions: (id: string) =>
    apiFetch<{ user_id: string; sessions_revoked: number }>(
      `/api/v1/users/${id}/revoke-sessions`,
      { method: "POST" },
    ),
  enforceLegacySeededRotation: () =>
    apiFetch<{ flagged_users: number; revoked_sessions: number }>(
      "/api/v1/users/legacy-seeded/require-rotation",
      { method: "POST" },
    ),
  listRoles: () => apiFetch<RoleSummary[]>("/api/v1/roles"),
  listAuditLogs: (page = 1, pageSize = 20, action = "") => {
    const qs = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (action.trim()) qs.set("action", action.trim());
    return apiFetch<PaginatedResponse<AuditLogEntry>>(`/api/v1/system/audit-logs?${qs}`);
  },
  verifyAuditChain: () =>
    apiFetch<AuditVerifyResponse>("/api/v1/system/audit-logs/verify", { method: "POST" }),
  // Phase 2 Banking, Ledger, Maker-Checker, Security Events & Simulation
  getBankingOverview: () => apiFetch<BankingOverview>("/api/v1/ledger/overview"),
  listCustomers: (page = 1, pageSize = 25, search = "") => {
    const qs = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (search.trim()) qs.set("search", search.trim());
    return apiFetch<PaginatedResponse<CustomerOut>>(`/api/v1/customers?${qs}`);
  },
  createCustomer: (payload: {
    full_name: string;
    email: string;
    segment: string;
    kyc_status: string;
    kyc_risk_tier: string;
    city: string;
  }) =>
    apiFetch<CustomerOut>("/api/v1/customers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listAccounts: (page = 1, pageSize = 25, status = "", search = "") => {
    const qs = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (status) qs.set("status", status);
    if (search.trim()) qs.set("search", search.trim());
    return apiFetch<PaginatedResponse<BankAccountOut>>(`/api/v1/accounts?${qs}`);
  },
  createAccount: (payload: {
    customer_id: string;
    account_type: string;
    initial_deposit_paise: number;
  }) =>
    apiFetch<BankAccountOut>("/api/v1/accounts", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  fundAccount: (accountId: string, amount_paise: number, purpose: string) =>
    apiFetch<BankAccountOut>(`/api/v1/accounts/${accountId}/fund`, {
      method: "POST",
      body: JSON.stringify({ amount_paise, purpose }),
    }),
  updateAccountStatus: (accountId: string, status: string, reason: string) =>
    apiFetch<BankAccountOut>(`/api/v1/accounts/${accountId}/status`, {
      method: "POST",
      body: JSON.stringify({ status, reason }),
    }),
  listBeneficiaries: (page = 1, pageSize = 25) =>
    apiFetch<PaginatedResponse<BeneficiaryOut>>(
      `/api/v1/beneficiaries?page=${page}&page_size=${pageSize}`,
    ),
  createBeneficiary: (payload: {
    customer_id: string;
    beneficiary_name: string;
    account_number: string;
    upi_vpa?: string;
    cooling_minutes: number;
  }) =>
    apiFetch<BeneficiaryOut>("/api/v1/beneficiaries", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  approveBeneficiary: (id: string) =>
    apiFetch<BeneficiaryOut>(`/api/v1/beneficiaries/${id}/approve`, { method: "POST" }),
  listTransactions: (params: {
    page?: number;
    pageSize?: number;
    status?: string;
    channel?: string;
    search?: string;
    date_from?: string;
    date_to?: string;
  }) => {
    const qs = new URLSearchParams({
      page: String(params.page || 1),
      page_size: String(params.pageSize || 20),
    });
    if (params.status) qs.set("status", params.status);
    if (params.channel) qs.set("channel", params.channel);
    if (params.search?.trim()) qs.set("search", params.search.trim());
    if (params.date_from) qs.set("date_from", params.date_from);
    if (params.date_to) qs.set("date_to", params.date_to);
    return apiFetch<PaginatedResponse<TransactionOut>>(`/api/v1/transactions?${qs}`);
  },
  getTransactionDetail: (id: string) =>
    apiFetch<TransactionDetailOut>(`/api/v1/transactions/${id}`),
  createTransaction: (payload: {
    source_account_id: string;
    destination_account_id: string;
    channel: string;
    amount_paise: number;
    purpose: string;
    idempotency_key: string;
  }) =>
    apiFetch<TransactionOut>("/api/v1/transactions", {
      method: "POST",
      headers: { "Idempotency-Key": payload.idempotency_key },
      body: JSON.stringify(payload),
    }),
  submitTransaction: (id: string) =>
    apiFetch<TransactionOut>(`/api/v1/transactions/${id}/submit`, { method: "POST" }),
  approveTransaction: (id: string, reason: string, expected_payload_hash: string, totp_code?: string) =>
    apiFetch<TransactionOut>(`/api/v1/transactions/${id}/approve`, {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({
        reason,
        expected_payload_hash,
        ...(totp_code ? { totp_code } : {}),
      }),
    }),
  rejectTransaction: (id: string, reason: string, expected_payload_hash: string) =>
    apiFetch<TransactionOut>(`/api/v1/transactions/${id}/reject`, {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ reason, expected_payload_hash }),
    }),
  riskReviewTransaction: (id: string, decision: "CLEAR_AND_EXECUTE" | "HOLD", reason: string) =>
    apiFetch<TransactionOut>(`/api/v1/transactions/${id}/risk-review`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    }),
  reverseTransaction: (id: string, reason: string) =>
    apiFetch<TransactionOut>(`/api/v1/transactions/${id}/reverse`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  listPendingApprovals: (page = 1, pageSize = 25) =>
    apiFetch<PaginatedResponse<TransactionOut>>(
      `/api/v1/approvals/pending?page=${page}&page_size=${pageSize}`,
    ),
  listLedgerEntries: (page = 1, pageSize = 25, entryType = "") => {
    const qs = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (entryType) qs.set("entry_type", entryType);
    return apiFetch<PaginatedResponse<LedgerEntryOut>>(`/api/v1/ledger/entries?${qs}`);
  },
  reconcileLedger: () =>
    apiFetch<ReconciliationResult>("/api/v1/ledger/reconcile", { method: "POST" }),
  listSecurityEvents: (params: {
    page?: number;
    pageSize?: number;
    severity?: string;
    category?: string;
    search?: string;
  }) => {
    const qs = new URLSearchParams({
      page: String(params.page || 1),
      page_size: String(params.pageSize || 25),
    });
    if (params.severity) qs.set("severity", params.severity);
    if (params.category) qs.set("category", params.category);
    if (params.search?.trim()) qs.set("search", params.search.trim());
    return apiFetch<PaginatedResponse<SecurityEventOut>>(`/api/v1/security-events?${qs}`);
  },
  listSimulationProfiles: () => apiFetch<SimulationProfile[]>("/api/v1/simulation/profiles"),
  generateSimulationDataset: (profile: string, seed: number) =>
    apiFetch<SimulationResult>("/api/v1/simulation/generate", {
      method: "POST",
      body: JSON.stringify({ profile, seed }),
    }),
  // Phase 3 SIEM, Rules, Alerts, MITRE, TI & Integrations
  getSiemOverview: () => apiFetch<SiemOverview>("/api/v1/siem/overview"),
  getSiemMetrics: () => apiFetch<{ recent_executions: Array<Record<string, unknown>>; dedup_effectiveness: Array<{ rule_code: string; unique_alerts: number; total_occurrences: number }> }>("/api/v1/siem/metrics"),
  listEventSources: () => apiFetch<EventSourceOut[]>("/api/v1/siem/sources"),
  processPendingSiem: () =>
    apiFetch<Record<string, unknown>>("/api/v1/siem/process-pending", { method: "POST" }),
  runLabScenario: (scenario: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/siem/lab-scenarios/${scenario}`, { method: "POST" }),
  ingestEvent: (source_name: string, event: Record<string, unknown>) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-events/ingest", {
      method: "POST",
      body: JSON.stringify({ source_name, event, run_detection: true }),
    }),
  listDetectionRules: (params: { category?: string; severity?: string; search?: string; page?: number }) => {
    const qs = new URLSearchParams({ page: String(params.page || 1), page_size: "50" });
    if (params.category) qs.set("category", params.category);
    if (params.severity) qs.set("severity", params.severity);
    if (params.search?.trim()) qs.set("search", params.search.trim());
    return apiFetch<PaginatedResponse<DetectionRuleOut>>(`/api/v1/detection-rules?${qs}`);
  },
  createDetectionRule: (payload: {
    rule_code: string;
    name: string;
    description: string;
    rule_format: string;
    severity: string;
    category: string;
    raw_definition: string;
  }) =>
    apiFetch<DetectionRuleOut>("/api/v1/detection-rules", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  toggleDetectionRule: (id: string, enable: boolean) =>
    apiFetch<{ rule_code: string; is_enabled: boolean }>(
      `/api/v1/detection-rules/${id}/${enable ? "enable" : "disable"}`,
      { method: "POST" },
    ),
  testDetectionRule: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/detection-rules/${id}/test`, { method: "POST" }),
  replayDetectionRules: (limit = 2000) =>
    apiFetch<Record<string, unknown>>("/api/v1/detection-rules/replay", {
      method: "POST",
      body: JSON.stringify({ limit }),
    }),
  listAlerts: (params: {
    page?: number;
    severity?: string;
    status?: string;
    include_suppressed?: boolean;
    search?: string;
  }) => {
    const qs = new URLSearchParams({
      page: String(params.page || 1),
      page_size: "25",
      include_suppressed: String(Boolean(params.include_suppressed)),
    });
    if (params.severity) qs.set("severity", params.severity);
    if (params.status) qs.set("status", params.status);
    if (params.search?.trim()) qs.set("search", params.search.trim());
    return apiFetch<PaginatedResponse<SecurityAlertOut>>(`/api/v1/alerts?${qs}`);
  },
  getAlertDetail: (id: string) => apiFetch<AlertDetailOut>(`/api/v1/alerts/${id}`),
  getAlertEvidence: (id: string) =>
    apiFetch<Array<Record<string, unknown>>>(`/api/v1/alerts/${id}/evidence`),
  getAlertTimeline: (id: string) =>
    apiFetch<Array<Record<string, unknown>>>(`/api/v1/alerts/${id}/timeline`),
  alertAction: (id: string, action: "acknowledge" | "escalate" | "resolve" | "close" | "reopen", reason: string) =>
    apiFetch<SecurityAlertOut>(`/api/v1/alerts/${id}/${action}`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  classifyAlert: (id: string, classification: string, reason: string) =>
    apiFetch<SecurityAlertOut>(`/api/v1/alerts/${id}/classify`, {
      method: "POST",
      body: JSON.stringify({ classification, reason }),
    }),
  addAlertNote: (id: string, note: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/alerts/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  listSuppressions: () => apiFetch<AlertSuppressionOut[]>("/api/v1/alerts/suppressions/list"),
  createSuppression: (payload: {
    rule_code: string;
    field_name: string;
    field_value: string;
    reason: string;
    duration_hours: number;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/alerts/suppressions", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getMitreCoverage: () => apiFetch<MitreCoverageOut>("/api/v1/mitre/coverage"),
  listIntegrationsHealth: () => apiFetch<IntegrationHealthOut[]>("/api/v1/integrations/health"),
  testIntegrationHealth: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/integrations/${id}/test`, { method: "POST" }),
  listThreatIndicators: () =>
    apiFetch<ThreatIndicatorOut[]>("/api/v1/threat-intelligence/indicators"),
  // Phase 4 Fraud Intelligence, Risk Policies, XAI, Models & Drift
  getFraudOverview: () => apiFetch<FraudOverviewOut>("/api/v1/fraud/overview"),
  listFraudPredictions: (riskLevel = "", page = 1) => {
    const qs = new URLSearchParams({ page: String(page), page_size: "25" });
    if (riskLevel) qs.set("risk_level", riskLevel);
    return apiFetch<PaginatedResponse<FraudPredictionItem>>(`/api/v1/fraud/predictions?${qs}`);
  },
  scoreTransactionFraud: (transaction_id: string, simulate_model_failure = false) =>
    apiFetch<Record<string, unknown>>("/api/v1/fraud/predict", {
      method: "POST",
      body: JSON.stringify({ transaction_id, simulate_model_failure }),
    }),
  getFraudTxnDetail: (txnId: string) =>
    apiFetch<FraudTxnDetailOut>(`/api/v1/fraud/transactions/${txnId}`),
  listPendingFraudReviews: () => apiFetch<PendingFraudReview[]>("/api/v1/fraud/reviews/pending"),
  decideFraudReview: (reviewId: string, decision: "approve" | "reject", reason: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/fraud/reviews/${reviewId}/${decision}`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  submitFraudFeedback: (
    reviewId: string,
    classification: string,
    comments: string,
    approved_for_retraining: boolean,
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/fraud/reviews/${reviewId}/feedback`, {
      method: "POST",
      body: JSON.stringify({ classification, comments, approved_for_retraining }),
    }),
  listRiskPolicies: () => apiFetch<RiskPolicyOut[]>("/api/v1/risk/policies"),
  updateRiskPolicy: (
    policyId: string,
    payload: {
      weights?: Record<string, number>;
      thresholds?: Record<string, number>;
      change_reason: string;
    },
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/risk/policies/${policyId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  getAccountRiskProfile: (accountId: string) =>
    apiFetch<AccountRiskProfileOut>(`/api/v1/risk/accounts/${accountId}`),
  listModels: () => apiFetch<ModelVersionOut[]>("/api/v1/models"),
  listTrainingRuns: () => apiFetch<ModelTrainingRunOut[]>("/api/v1/models/training-runs"),
  trainModels: (profile: string, seed: number, fraud_prevalence: number) =>
    apiFetch<Record<string, unknown>>("/api/v1/models/train", {
      method: "POST",
      body: JSON.stringify({
        profile,
        seed,
        fraud_prevalence,
        auto_promote_if_none_active: true,
      }),
    }),
  promoteModel: (modelId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/models/${modelId}/promote`, { method: "POST" }),
  rollbackModel: (modelId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/models/${modelId}/rollback`, { method: "POST" }),
  getModelMetrics: (modelId: string) =>
    apiFetch<ModelDetailedMetricsOut>(`/api/v1/models/${modelId}/metrics`),
  getDriftHistory: () =>
    apiFetch<{ metrics: Array<Record<string, unknown>>; alerts: Array<Record<string, unknown>> }>(
      "/api/v1/models/drift",
    ),
  evaluateDrift: (shift_amount_multiplier: number) =>
    apiFetch<Record<string, unknown>>("/api/v1/models/drift/evaluate", {
      method: "POST",
      body: JSON.stringify({ shift_amount_multiplier, window_label: "soc_ui_check" }),
    }),
  listDatasets: () => apiFetch<Array<Record<string, unknown>>>("/api/v1/datasets"),
  generateFraudDataset: (profile: string, seed: number, fraud_prevalence: number) =>
    apiFetch<Record<string, unknown>>("/api/v1/datasets/generate", {
      method: "POST",
      body: JSON.stringify({ profile, seed, fraud_prevalence }),
    }),
  // Phase 5 Mule Graph Intelligence, Entity Resolution & AML
  getGraphOverview: () => apiFetch<GraphOverviewOut>("/api/v1/graph/overview"),
  getGraphHealth: () => apiFetch<Record<string, unknown>>("/api/v1/graph/health"),
  syncGraph: (full_rebuild = false) =>
    apiFetch<Record<string, unknown>>("/api/v1/graph/sync", {
      method: "POST",
      body: JSON.stringify({ full_rebuild }),
    }),
  reconcileGraph: () => apiFetch<Record<string, unknown>>("/api/v1/graph/reconcile"),
  runGraphAnalytics: (window_hours = 720, simulate_failure = false) =>
    apiFetch<Record<string, unknown>>("/api/v1/graph/analytics/run", {
      method: "POST",
      body: JSON.stringify({ window_hours, simulate_failure }),
    }),
  listGraphEntities: (entityType = "", search = "", page = 1) => {
    const qs = new URLSearchParams({ page: String(page), page_size: "25" });
    if (entityType) qs.set("entity_type", entityType);
    if (search.trim()) qs.set("search", search.trim());
    return apiFetch<PaginatedResponse<GraphEntityItem>>(`/api/v1/graph/entities?${qs}`);
  },
  getEntityNeighbors: (entityId: string, depth = 1, relType = "") => {
    const qs = new URLSearchParams({ depth: String(depth), max_nodes: "80" });
    if (relType) qs.set("rel_type", relType);
    return apiFetch<GraphNeighborhoodOut>(`/api/v1/graph/entities/${entityId}/neighbors?${qs}`);
  },
  searchGraphPaths: (source_entity_id: string, target_entity_id: string, max_depth = 4) =>
    apiFetch<Record<string, unknown>>("/api/v1/graph/paths/search", {
      method: "POST",
      body: JSON.stringify({ source_entity_id, target_entity_id, max_depth }),
    }),
  getAccountTimeline: (accountId: string) =>
    apiFetch<Array<Record<string, unknown>>>(`/api/v1/graph/accounts/${accountId}/timeline`),
  getAccountGraphRisk: (accountId: string, recompute = false) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/graph/accounts/${accountId}/risk?recompute=${recompute}`,
    ),
  overrideAccountGraphRisk: (accountId: string, override_score: number, reason: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/graph/accounts/${accountId}/risk/override`, {
      method: "POST",
      body: JSON.stringify({ override_score, reason }),
    }),
  listGraphDetections: (severity = "") => {
    const qs = severity ? `?severity=${encodeURIComponent(severity)}` : "";
    return apiFetch<GraphDetectionItem[]>(`/api/v1/graph/detections${qs}`);
  },
  listGraphCommunities: () => apiFetch<GraphCommunityItem[]>("/api/v1/graph/communities"),
  getCommunityDetail: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/graph/communities/${id}`),
  listEntityResolution: () => apiFetch<EntityResolutionItem[]>("/api/v1/graph/entity-resolution"),
  reviewEntityResolution: (linkId: string, decision: "CONFIRMED" | "REJECTED_LEGITIMATE", notes: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/graph/entity-resolution/${linkId}/review`, {
      method: "POST",
      body: JSON.stringify({ decision, notes }),
    }),
  listGraphPolicies: () => apiFetch<GraphPolicyOut[]>("/api/v1/graph/risk-policies"),
  updateGraphPolicy: (
    policyId: string,
    payload: { shadow_mode?: boolean; approved_for_decisioning?: boolean; change_reason: string },
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/graph/risk-policies/${policyId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  runGraphMlEval: (profile: "micro" | "small", seed: number) =>
    apiFetch<Record<string, unknown>>("/api/v1/graph/ml/evaluate", {
      method: "POST",
      body: JSON.stringify({ profile, seed }),
    }),
  exportBoundedGraph: (entityId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/graph/export?entity_id=${entityId}`, {
      method: "POST",
    }),
  listMuleAccounts: () => apiFetch<MuleAccountRiskItem[]>("/api/v1/mule/accounts"),
  listAmlCases: () => apiFetch<AmlCaseItem[]>("/api/v1/aml/cases"),
  createAmlCase: (payload: {
    title: string;
    primary_account_id?: string | null;
    priority: string;
    risk_score: number;
    findings_summary: string;
    alternative_explanations: string;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/aml/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getAmlCaseDetail: (id: string) => apiFetch<AmlCaseDetailOut>(`/api/v1/aml/cases/${id}`),
  addAmlNote: (id: string, note: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/aml/cases/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  transitionAmlCase: (
    id: string,
    action: "assign" | "escalate" | "submit-review" | "approve" | "close" | "reopen",
    reason: string,
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/aml/cases/${id}/${action}`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  generateAmlReport: (caseId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/aml/cases/${caseId}/reports`, { method: "POST" }),
  // Phase 6 Security Analytics
  getSecurityAnalyticsOverview: () =>
    apiFetch<SecurityAnalyticsOverview>("/api/v1/security-analytics/overview"),
  listSecurityEntities: (entityType?: string) => {
    const qs = entityType ? `?entity_type=${encodeURIComponent(entityType)}` : "";
    return apiFetch<SecurityEntityProfileItem[]>(`/api/v1/security-analytics/entities${qs}`);
  },
  assessEntityRisk: (entity_profile_id: string, window_hours = 168) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/entities/risk-score", {
      method: "POST",
      body: JSON.stringify({ entity_profile_id, window_hours }),
    }),
  assessCustomerAto: (customer_id: string, window_hours = 24) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/ato/assess", {
      method: "POST",
      body: JSON.stringify({ customer_id, window_hours }),
    }),
  listAtoAssessments: () => apiFetch<AtoAssessmentItem[]>("/api/v1/security-analytics/ato/assessments"),
  computeUebaBaselines: (window_days = 14) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/security-analytics/ueba/baselines/compute?window_days=${window_days}`,
      { method: "POST" },
    ),
  listUebaBaselines: () =>
    apiFetch<{
      baselines: Array<Record<string, unknown>>;
      peer_groups: Array<{ id: string; group_code: string; name: string; scope: string; member_count: number }>;
      anomalies: Array<Record<string, unknown>>;
    }>("/api/v1/security-analytics/ueba/baselines"),
  evaluateUebaAlgorithms: (profile: "micro" | "small", seed: number) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/ueba/evaluate", {
      method: "POST",
      body: JSON.stringify({ profile, seed }),
    }),
  listUebaMetrics: () =>
    apiFetch<{
      jobs: Array<Record<string, unknown>>;
      metrics: Array<{
        algorithm: string;
        dataset_profile: string;
        precision: number;
        recall: number;
        f1_score: number;
        false_positive_rate: number;
        is_experimental: boolean;
      }>;
    }>("/api/v1/security-analytics/ueba/metrics"),
  getInsiderCatalog: () =>
    apiFetch<{ indicators: Array<Record<string, unknown>>; classifications: string[] }>(
      "/api/v1/security-analytics/insider/catalog",
    ),
  evaluateInsiderRisk: (employee_id: string, window_hours = 168) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/insider/evaluate", {
      method: "POST",
      body: JSON.stringify({ employee_id, window_hours }),
    }),
  listInsiderCases: () => apiFetch<InsiderOverviewOut>("/api/v1/security-analytics/insider/cases"),
  openInsiderCase: (payload: { employee_id: string; title: string; notes: string }) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/insider/cases", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  reviewInsiderCase: (caseId: string, classification: string, supervisor_notes: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/security-analytics/insider/cases/${caseId}/review`, {
      method: "POST",
      body: JSON.stringify({ classification, supervisor_notes }),
    }),
  getApiSecurityInventory: () =>
    apiFetch<{
      owasp_top_10_2023: Record<string, { title: string; preventive: string; detection: string }>;
      inventory: Array<{
        id: string;
        method: string;
        path_template: string;
        request_count: number;
        error_4xx_count: number;
        error_5xx_count: number;
        owasp_categories: string[];
      }>;
      findings: Array<Record<string, unknown>>;
    }>("/api/v1/security-analytics/api-security/inventory"),
  analyzeApiSecurity: (window_minutes = 60) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/security-analytics/api-security/analyze?window_minutes=${window_minutes}`,
      { method: "POST" },
    ),
  checkSsrfUrl: (url: string) =>
    apiFetch<{ allowed: boolean; reason: string }>("/api/v1/security-analytics/api-security/ssrf-check", {
      method: "POST",
      body: JSON.stringify({ url }),
    }),
  getNetworkOverview: () =>
    apiFetch<{
      adapter_status: Record<string, string>;
      findings: Array<{
        finding_code: string;
        category: string;
        source_sensor: string;
        severity: string;
        src_ip: string;
        dst_ip_or_domain: string;
        summary: string;
      }>;
    }>("/api/v1/security-analytics/network/overview"),
  getEndpointOverview: () =>
    apiFetch<{
      adapter_status: Record<string, string>;
      endpoints: Array<{
        id: string;
        hostname: string;
        os_family: string;
        agent_status: string;
        ip_address: string;
        open_findings_count: number;
        open_vuln_count: number;
        risk_score: number;
      }>;
      vulnerabilities: Array<{
        cve_id: string;
        package_name: string;
        affected_version: string;
        cvss_score: number;
        epss_score: number;
        is_kev: boolean;
        summary: string;
        remediation: string;
      }>;
    }>("/api/v1/security-analytics/endpoint/overview"),
  getThreatIntelSources: () =>
    apiFetch<{
      sources: Array<{
        source_code: string;
        name: string;
        feed_format: string;
        license_note: string;
        adapter_status: string;
        indicator_count: number;
      }>;
    }>("/api/v1/security-analytics/threat-intel/sources"),
  runTiMatchSweep: () =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/threat-intel/match-sweep", {
      method: "POST",
    }),
  generatePhase6Telemetry: (profile: "micro" | "small", seed: number) =>
    apiFetch<Record<string, unknown>>("/api/v1/security-analytics/synthetic-telemetry/generate", {
      method: "POST",
      body: JSON.stringify({ profile, seed }),
    }),
  // Phase 7 Unified Cyber-Fraud Correlation, Risk & Investigations
  getCorrelationOverview: () =>
    apiFetch<CorrelationOverview>("/api/v1/correlation/overview"),
  listCorrelationRules: () =>
    apiFetch<
      Array<{
        id: string;
        rule_code: string;
        family: string;
        name: string;
        severity: string;
        window_seconds: number;
        min_independent_evidence: number;
        sequence_ordered: boolean;
        required_sources: string[];
        financial_crime_context: string;
      }>
    >("/api/v1/correlation/rules"),
  listCorrelationMatches: () =>
    apiFetch<
      Array<{
        id: string;
        match_code: string;
        rule_code: string;
        primary_entity_type: string;
        primary_entity_id: string;
        severity: string;
        confidence: number;
        independent_groups_count: number;
        late_events_included: number;
        summary: string;
      }>
    >("/api/v1/correlation/matches"),
  runCorrelationJob: (job_type: "INCREMENTAL" | "REPLAY" = "INCREMENTAL", window_hours = 168) =>
    apiFetch<Record<string, unknown>>("/api/v1/correlation/jobs", {
      method: "POST",
      body: JSON.stringify({ job_type, window_hours, simulate_crash: false }),
    }),
  runCorrelationEval: (profile: "micro" | "small" = "small") =>
    apiFetch<Record<string, unknown>>("/api/v1/correlation/evaluate", {
      method: "POST",
      body: JSON.stringify({ profile, seeds: [20261226, 20261227] }),
    }),
  getCorrelationHealth: () =>
    apiFetch<{
      checkpoint: { status: string; signals_processed_total: number; last_job_code: string | null };
      recent_jobs: Array<Record<string, unknown>>;
      ablation_metrics: Array<{
        variant: string;
        seed: number;
        precision: number;
        recall: number;
        f1_score: number;
        fpr: number;
        consolidation_ratio: number;
        p95_latency_ms: number;
      }>;
    }>("/api/v1/correlation/health"),
  listInvestigations: () => apiFetch<InvestigationListItem[]>("/api/v1/investigations"),
  getInvestigationDetail: (id: string) =>
    apiFetch<{
      investigation: {
        id: string;
        investigation_code: string;
        title: string;
        severity: string;
        unified_risk_score: number;
        risk_confidence: number;
        confidence_tier: string;
        status: string;
        classification: string | null;
        hard_control_decision: string;
        soar_recommendations: Array<{
          action: string;
          rationale: string;
          approval_required: boolean;
          required_authorization: string;
        }>;
      };
      exposure: {
        total_suspicious_paise: number;
        executed_paise: number;
        pending_paise: number;
        held_paise: number;
        reversed_paise: number;
        related_balance_paise: number;
        unique_account_count: number;
        unique_txn_count: number;
      };
      timeline: Array<{
        occurred_at: string;
        source_module: string;
        stage_label: string;
        observed_activity: string;
        confidence: number;
        mitre_technique: string | null;
      }>;
      evidence: Array<{ type: string; reference_id: string; root_event_id: string; summary: string }>;
      notes: Array<{ author: string; note: string; at: string }>;
    }>(`/api/v1/investigations/${id}`),
  getInvestigationGraph: (id: string) =>
    apiFetch<{
      elements: {
        nodes: Array<{ data: Record<string, unknown> }>;
        edges: Array<{ data: Record<string, unknown> }>;
      };
      node_count: number;
      edge_count: number;
      disclaimer: string;
    }>(`/api/v1/investigations/${id}/graph`),
  addInvestigationNote: (id: string, note: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/investigations/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  classifyInvestigation: (id: string, status: string, classification: string, reason: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/investigations/${id}/classify`, {
      method: "POST",
      body: JSON.stringify({ status, classification, reason }),
    }),
  submitInvestigationFeedback: (id: string, decision: string, reason: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/investigations/${id}/feedback`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    }),
  listUnifiedPolicies: () => apiFetch<UnifiedRiskPolicyOut[]>("/api/v1/unified-risk/policies"),
  createUnifiedPolicyDraft: (payload: {
    policy_code: string;
    name: string;
    weights: Record<string, number>;
    thresholds: Record<string, number>;
    change_reason: string;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/unified-risk/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  shadowEvalUnifiedPolicy: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/unified-risk/policies/${id}/evaluate`, {
      method: "POST",
    }),
  activateUnifiedPolicy: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/unified-risk/policies/${id}/activate`, {
      method: "POST",
    }),
  searchThreatHunting: (payload: {
    entity_query?: string;
    structured_query?: string;
    source_module?: string;
    severity?: string;
    min_risk_score?: number;
    from_iso?: string;
    to_iso?: string;
    limit?: number;
  }) =>
    apiFetch<{
      signals_matched: Array<{
        id: string;
        signal_code: string;
        source_module: string;
        category: string;
        severity: string;
        source_risk_score: number;
        customer_id?: string | null;
        bank_account_id?: string | null;
        transaction_id?: string | null;
        employee_id?: string | null;
        endpoint_id?: string | null;
        root_event_id: string;
        occurred_at: string;
      }>;
      related_investigations: Array<{
        id: string;
        investigation_code: string;
        title: string;
        severity: string;
        unified_risk_score: number;
        status: string;
      }>;
      total_matched?: number;
      query_time_ms?: number;
      grammar_notice?: string;
      histogram_buckets?: Array<{ label: string; count: number }>;
      field_stats?: {
        by_severity: Array<{ label: string; value: number }>;
        by_source_module: Array<{ label: string; value: number }>;
        by_category: Array<{ label: string; value: number }>;
      };
      saved_queries_count?: number;
    }>("/api/v1/threat-hunting/search", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSavedHuntQueries: () =>
    apiFetch<Array<{ id: string; name: string; query_params: Record<string, unknown> }>>(
      "/api/v1/threat-hunting/saved-queries",
    ),
  saveHuntQuery: (name: string, query_params: Record<string, unknown>) =>
    apiFetch<{ id: string; name: string }>("/api/v1/threat-hunting/saved-queries", {
      method: "POST",
      body: JSON.stringify({ name, query_params }),
    }),
  // Phase 8 Incident Response, SOAR & Digital Forensics
  listIncidents: (statusFilter?: string) =>
    apiFetch<import("../types/api").IncidentItem[]>(
      `/api/v1/incidents${statusFilter ? `?status_filter=${encodeURIComponent(statusFilter)}` : ""}`,
    ),
  createIncident: (payload: {
    title: string;
    category: string;
    severity: string;
    primary_entity_type: string;
    primary_entity_id: string;
    summary: string;
    investigation_id?: string;
    unified_risk_score?: number;
  }) =>
    apiFetch<import("../types/api").IncidentItem>("/api/v1/incidents", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getIncidentDetail: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/incidents/${id}`),
  transitionIncident: (
    id: string,
    payload: { target_status: string; reason: string; new_severity?: string },
  ) =>
    apiFetch<import("../types/api").IncidentItem>(`/api/v1/incidents/${id}/transition`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  closeIncident: (id: string, payload: { reason: string; force_task_exception_reason?: string }) =>
    apiFetch<import("../types/api").IncidentItem>(`/api/v1/incidents/${id}/close`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateIncidentTask: (incidentId: string, taskId: string, status: string, notes = "") =>
    apiFetch<Record<string, unknown>>(`/api/v1/incidents/${incidentId}/tasks/${taskId}`, {
      method: "POST",
      body: JSON.stringify({ status, notes }),
    }),
  getIncidentImpact: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/incidents/${id}/impact`),
  getIncidentTimeline: (id: string) =>
    apiFetch<{ incident_id: string; events: Array<Record<string, unknown>> }>(
      `/api/v1/incidents/${id}/timeline`,
    ),
  saveIncidentRca: (
    id: string,
    payload: {
      initial_detection_source: string;
      confirmed_root_cause: string;
      five_whys: string[];
      control_failures: string[];
    },
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/incidents/${id}/rca`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  submitIncidentPir: (
    id: string,
    payload: { what_happened: string; what_worked: string; what_failed: string },
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/incidents/${id}/review`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getSlaOverview: () => apiFetch<Record<string, unknown>>("/api/v1/incidents/sla"),
  getCommDraft: (id: string, audience = "SOC_MANAGEMENT") =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/incidents/${id}/communication-draft?audience=${encodeURIComponent(audience)}`,
    ),
  getSoarOverview: () =>
    apiFetch<import("../types/api").SoarOverviewOut>("/api/v1/soar/overview"),
  listPlaybooks: () =>
    apiFetch<import("../types/api").SoarPlaybookItem[]>("/api/v1/soar/playbooks"),
  getPlaybookDetail: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/soar/playbooks/${id}`),
  createDraftPlaybook: (payload: {
    playbook_code: string;
    name: string;
    description: string;
    category: string;
    raw_definition: string;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/soar/playbooks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  activatePlaybook: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/soar/playbooks/${id}/activate`, {
      method: "POST",
    }),
  dryRunPlaybook: (
    id: string,
    payload: { target_entity_type: string; target_entity_id: string; incident_id?: string },
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/soar/playbooks/${id}/dry-run`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  executePlaybook: (
    id: string,
    payload: { target_entity_type: string; target_entity_id: string; incident_id?: string },
  ) =>
    apiFetch<Record<string, unknown>>(`/api/v1/soar/playbooks/${id}/execute`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSoarExecutions: () =>
    apiFetch<Array<Record<string, unknown>>>("/api/v1/soar/executions"),
  getSoarHealth: () => apiFetch<Record<string, unknown>>("/api/v1/soar/health"),
  runSoarBenchmark: () =>
    apiFetch<Record<string, unknown>>("/api/v1/soar/benchmark", {
      method: "POST",
      body: JSON.stringify({ incidents_count: 1000, executions_count: 5000, evidence_count: 10000 }),
    }),
  listResponseRequests: () =>
    apiFetch<import("../types/api").ResponseRequestItem[]>("/api/v1/response/requests"),
  submitResponseRequest: (payload: {
    action_type: string;
    target_entity_type: string;
    target_entity_id: string;
    evidence_refs: string[];
    justification: string;
    incident_id?: string;
    risk_score?: number;
    confidence?: number;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/response/requests", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  approveResponseRequest: (id: string, mfa_code: string, comments = "") =>
    apiFetch<Record<string, unknown>>(`/api/v1/response/requests/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ mfa_code, comments }),
    }),
  rejectResponseRequest: (id: string, comments: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/response/requests/${id}/reject`, {
      method: "POST",
      body: JSON.stringify({ comments }),
    }),
  executeResponseRequest: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/response/requests/${id}/execute`, {
      method: "POST",
    }),
  compensateResponseRequest: (id: string, reason: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/response/requests/${id}/compensate`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  listForensicEvidence: () =>
    apiFetch<import("../types/api").ForensicEvidenceItem[]>("/api/v1/forensics/evidence"),
  registerForensicEvidence: (payload: {
    incident_id?: string;
    file_name: string;
    evidence_type: string;
    content_text: string;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/forensics/evidence", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getEvidenceCustody: (id: string) =>
    apiFetch<Array<Record<string, unknown>>>(`/api/v1/forensics/evidence/${id}/custody`),
  verifyEvidence: (id: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/forensics/evidence/${id}/verify`, {
      method: "POST",
    }),
  placeLegalHold: (id: string, reason: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/forensics/evidence/${id}/legal-hold`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  createExportPackage: (incident_id: string) =>
    apiFetch<Record<string, unknown>>("/api/v1/forensics/exports", {
      method: "POST",
      body: JSON.stringify({ incident_id }),
    }),
  listReports: () =>
    apiFetch<import("../types/api").IncidentReportItem[]>("/api/v1/reports"),
  generateReport: (payload: { incident_id: string; report_type: string; report_format: string }) =>
    apiFetch<Record<string, unknown>>("/api/v1/reports/generate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getCisoOverview: () => apiFetch<Record<string, unknown>>("/api/v1/ciso/overview"),
  getComplianceOverview: () =>
    apiFetch<import("../types/api").ComplianceOverview>("/api/v1/compliance/overview"),
  listComplianceFrameworks: () =>
    apiFetch<{ total: number; frameworks: Array<Record<string, unknown>> }>(
      "/api/v1/compliance/frameworks",
    ),
  listComplianceControls: (domain?: string, statusFilter?: string) => {
    const qs = new URLSearchParams();
    if (domain) qs.set("domain", domain);
    if (statusFilter) qs.set("status_filter", statusFilter);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<{
      total: number;
      returned: number;
      controls: import("../types/api").ComplianceControlItem[];
    }>(`/api/v1/compliance/controls${suffix}`);
  },
  collectComplianceEvidence: () =>
    apiFetch<Record<string, unknown>>("/api/v1/compliance/evidence/collect", { method: "POST" }),
  assessComplianceControl: (controlId: string, payload: { status: string; findings: string }) =>
    apiFetch<Record<string, unknown>>(`/api/v1/compliance/controls/${controlId}/assess`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listEnterpriseRisks: () =>
    apiFetch<{ total: number; risks: import("../types/api").EnterpriseRiskItem[] }>(
      "/api/v1/governance/risks",
    ),
  createEnterpriseRisk: (payload: {
    title: string;
    description: string;
    affected_assets: string;
    threat: string;
    vulnerability: string;
    inherent_likelihood: number;
    inherent_impact: number;
    residual_likelihood: number;
    residual_impact: number;
    treatment: string;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/governance/risks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSecurityPolicies: () =>
    apiFetch<{
      policies: Array<Record<string, unknown>>;
      third_parties: Array<Record<string, unknown>>;
    }>("/api/v1/governance/policies"),
  listRegulatoryObligations: () =>
    apiFetch<{
      obligations: Array<Record<string, unknown>>;
      drafts: Array<Record<string, unknown>>;
    }>("/api/v1/compliance/regulatory-obligations"),
  generateRegulatoryDraft: (obligationCode: string, incidentId?: string) =>
    apiFetch<Record<string, unknown>>("/api/v1/compliance/regulatory-reports/draft", {
      method: "POST",
      body: JSON.stringify({ obligation_code: obligationCode, incident_id: incidentId || null }),
    }),
  evaluateZeroTrust: (payload: {
    roles: string[];
    mfa_verified: boolean;
    session_age_minutes: number;
    device_trust_score: number;
    entity_risk_score: number;
    resource_sensitivity: string;
    requested_action: string;
  }) =>
    apiFetch<import("../types/api").ZeroTrustDecision>("/api/v1/zero-trust/evaluate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listPrivilegedAccess: () =>
    apiFetch<{
      grants: Array<Record<string, unknown>>;
      reviews: Array<Record<string, unknown>>;
      service_accounts: Array<Record<string, unknown>>;
    }>("/api/v1/privileged-access"),
  requestJitAccess: (payload: {
    target_privilege: string;
    grant_type: string;
    reason: string;
    duration_minutes: number;
  }) =>
    apiFetch<Record<string, unknown>>("/api/v1/privileged-access/request", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runAccessReview: () =>
    apiFetch<Record<string, unknown>>("/api/v1/governance/access-reviews/run", {
      method: "POST",
    }),
  listKeysAndVault: () =>
    apiFetch<{
      keys: Array<Record<string, unknown>>;
      secrets: Array<Record<string, unknown>>;
      encrypted_evidence: Array<Record<string, unknown>>;
      checkpoints: Array<Record<string, unknown>>;
    }>("/api/v1/crypto/keys-and-vault"),
  rotateEncryptionKey: (purpose: string, mfa_code?: string) =>
    apiFetch<Record<string, unknown>>("/api/v1/crypto/keys/rotate", {
      method: "POST",
      body: JSON.stringify({ purpose, mfa_code: mfa_code || null }),
    }),
  createAuditCheckpoint: () =>
    apiFetch<Record<string, unknown>>("/api/v1/audit/checkpoints", { method: "POST" }),
  verifyAuditCheckpoint: (checkpointId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/audit/checkpoints/${checkpointId}/verify`),
  getPrivacyOverview: () =>
    apiFetch<{
      classifications: Array<Record<string, unknown>>;
      processing_inventory: Array<Record<string, unknown>>;
      retention_policies: Array<Record<string, unknown>>;
      subject_requests: Array<Record<string, unknown>>;
    }>("/api/v1/privacy/overview"),
  submitPrivacySubjectRequest: (request_type: string, subject_ref: string) =>
    apiFetch<Record<string, unknown>>("/api/v1/privacy/subject-requests", {
      method: "POST",
      body: JSON.stringify({ request_type, subject_ref }),
    }),
  listAssetsAndDrift: () =>
    apiFetch<{
      assets: Array<Record<string, unknown>>;
      vulnerabilities: number;
      drift_findings: Array<Record<string, unknown>>;
      control_tests: Array<Record<string, unknown>>;
    }>("/api/v1/assurance/assets-and-drift"),
  runConfigDriftScan: () =>
    apiFetch<Record<string, unknown>>("/api/v1/assurance/config-drift/scan", {
      method: "POST",
      body: JSON.stringify({}),
    }),
  runControlTests: () =>
    apiFetch<Record<string, unknown>>("/api/v1/assurance/control-tests/run", {
      method: "POST",
    }),
  getObservabilityOverview: () => apiFetch<Record<string, unknown>>("/api/v1/observability/overview"),
  listBackupsAndRestores: () =>
    apiFetch<{
      backups: import("../types/api").BackupJobItem[];
      restore_requests: Array<Record<string, unknown>>;
      restore_executions: Array<Record<string, unknown>>;
    }>("/api/v1/backups"),
  createEncryptedBackup: (scope = "FULL_SQLITE_AND_CONFIG") =>
    apiFetch<Record<string, unknown>>("/api/v1/backups", {
      method: "POST",
      body: JSON.stringify({ scope }),
    }),
  verifyBackupIntegrity: (backupJobId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/backups/${backupJobId}/verify`, { method: "POST" }),
  requestIsolatedRestore: (backupJobId: string) =>
    apiFetch<Record<string, unknown>>("/api/v1/restores/request", {
      method: "POST",
      body: JSON.stringify({ backup_job_id: backupJobId }),
    }),
  getDrAndBcp: () =>
    apiFetch<{
      plans: Array<Record<string, unknown>>;
      business_impact: Array<Record<string, unknown>>;
      drills: import("../types/api").RecoveryDrillItem[];
    }>("/api/v1/disaster-recovery/plans-and-bcp"),
  runDrDrillSuite: () =>
    apiFetch<Record<string, unknown>>("/api/v1/disaster-recovery/drills/run", { method: "POST" }),
  listSbomAndScans: () =>
    apiFetch<{
      sboms: Array<Record<string, unknown>>;
      scans: Array<Record<string, unknown>>;
    }>("/api/v1/devsecops/sbom-and-scans"),
  generateCyclonedxSbom: () =>
    apiFetch<Record<string, unknown>>("/api/v1/devsecops/sbom/generate", { method: "POST" }),
  getEnterpriseCommandSummary: () =>
    apiFetch<Record<string, unknown>>("/api/v1/command-center/enterprise-summary"),
  listIntegrationRegistry: () =>
    apiFetch<{ total: number; integrations: Array<Record<string, unknown>> }>(
      "/api/v1/integrations/registry",
    ),
  listSecurityFindings: () =>
    apiFetch<{ total: number; open_release_blockers: number; findings: Array<Record<string, unknown>> }>(
      "/api/v1/security/findings-register",
    ),
  runFullRecoveryDrill: () =>
    apiFetch<Record<string, unknown>>("/api/v1/disaster-recovery/drills/full-recovery", {
      method: "POST",
    }),
  // Phase 2-6 Live Endpoint Agents, FIM, Vulnerability & Rule Analytics
  listAgents: () => apiFetch<AgentsListResponse>("/api/v1/agents"),
  createAgentEnrollmentToken: (payload: { agent_id_hint?: string; ttl_minutes?: number }) =>
    apiFetch<CreateEnrollmentTokenResponse>("/api/v1/agents/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listAgentEnrollmentTokens: () =>
    apiFetch<AgentEnrollmentTokenSummary[]>("/api/v1/agents/enrollment-tokens"),
  revokeAgentEnrollmentToken: (tokenId: string) =>
    apiFetch<{ id: string; status: string }>(
      `/api/v1/agents/enrollment-tokens/${encodeURIComponent(tokenId)}/revoke`,
      { method: "POST" },
    ),
  revokeAgent: (agentId: string, reason = "REVOKED_BY_ADMIN") =>
    apiFetch<{ agent_id: string; status: string; is_revoked: boolean }>(
      `/api/v1/agents/${encodeURIComponent(agentId)}/revoke`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  getAgentDetail: (agentId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/agents/${encodeURIComponent(agentId)}`),
  getFimOverview: () => apiFetch<FimOverviewResponse>("/api/v1/fim/overview"),
  runFimScan: (policyId: string, hostname?: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/fim/policies/${policyId}/scan`, {
      method: "POST",
      body: JSON.stringify(hostname ? { hostname } : {}),
    }),
  approveFimBaseline: (eventId: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/fim/events/${eventId}/approve-baseline`, {
      method: "POST",
    }),
  getAssetsVulnOverview: () => apiFetch<AssetsVulnOverviewResponse>("/api/v1/assets-vuln/overview"),
  syncKevAdvisories: (maxEntries = 100) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/assets-vuln/advisories/sync-kev?max_entries=${maxEntries}`,
      { method: "POST" },
    ),
  runVulnScan: (hostname?: string) =>
    apiFetch<Record<string, unknown>>("/api/v1/assets-vuln/scan", {
      method: "POST",
      body: JSON.stringify(hostname ? { hostname } : {}),
    }),
  getAssetSbom: (hostname: string) =>
    apiFetch<Record<string, unknown>>(
      `/api/v1/assets-vuln/assets/${encodeURIComponent(hostname)}/sbom`,
    ),
  updateVulnLifecycle: (findingId: string, lifecycle_status: string, remediation_note: string) =>
    apiFetch<Record<string, unknown>>(`/api/v1/assets-vuln/findings/${findingId}/lifecycle`, {
      method: "PATCH",
      body: JSON.stringify({ lifecycle_status, remediation_note }),
    }),
  getDetectionRuleAnalytics: () =>
    apiFetch<DetectionRuleAnalyticsResponse>("/api/v1/detection-rules/analytics/summary"),
  getDistributedPipelineHealth: () =>
    apiFetch<DistributedPipelineHealthResponse>("/api/v1/distributed/pipeline-health"),
  exploreDistributedLogs: (params: {
    q?: string;
    severity?: string;
    source_type?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.severity) qs.set("severity", params.severity);
    if (params.source_type) qs.set("source_type", params.source_type);
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.offset) qs.set("offset", String(params.offset));
    return apiFetch<DistributedLogSearchResponse>(
      `/api/v1/distributed/logs/explore?${qs.toString()}`,
    );
  },
  listSavedSearches: () => apiFetch<SavedSearchItem[]>("/api/v1/distributed/saved-searches"),
  createSavedSearch: (payload: { name: string; query_params: Record<string, unknown> }) =>
    apiFetch<{ id: string; org_id: string; name: string }>("/api/v1/distributed/saved-searches", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listOrganizations: () => apiFetch<OrganizationOut[]>("/api/v1/distributed/organizations"),
  createOrganization: (payload: { slug: string; name: string; retention_days: number }) =>
    apiFetch<OrganizationOut>("/api/v1/distributed/organizations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  replayBrokerDlq: (limit = 50) =>
    apiFetch<Record<string, unknown>>(`/api/v1/distributed/broker/replay?limit=${limit}`, {
      method: "POST",
    }),
  flushOpenSearchOutbox: () =>
    apiFetch<Record<string, number>>("/api/v1/distributed/search/flush-outbox", {
      method: "POST",
    }),
};
