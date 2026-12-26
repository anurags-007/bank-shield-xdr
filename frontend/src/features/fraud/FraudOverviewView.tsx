import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, BrainCircuit, ShieldAlert, Sliders } from "lucide-react";
import {
  ChartPanel,
  DashboardPanel,
  DataTable,
  DonutChart,
  EmptyState,
  ErrorState,
  FilterBar,
  HorizontalBarChart,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  PermissionGuard,
  RiskIndicator,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { FraudPredictionItem, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
  onInspectTransaction?: (txnId: string) => void;
}

export function FraudOverviewView({ currentUser, onInspectTransaction }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
  const [riskFilter, setRiskFilter] = useState("");
  const [page, setPage] = useState(1);
  const [selectedAccountId, setSelectedAccountId] = useState("");
  const [policyReason, setPolicyReason] = useState("");
  const [highThreshold, setHighThreshold] = useState("60");
  const [critThreshold, setCritThreshold] = useState("80");
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);

  const canReadFraud = currentUser.permissions.includes("fraud:read");
  const canAdminModels = currentUser.permissions.includes("models:admin");

  const overviewQ = useQuery({
    queryKey: ["fraud-overview"],
    queryFn: api.getFraudOverview,
    enabled: canReadFraud,
    refetchInterval: 15000,
  });

  const predsQ = useQuery({
    queryKey: ["fraud-predictions", riskFilter, page],
    queryFn: () => api.listFraudPredictions(riskFilter, page),
    enabled: canReadFraud,
  });

  const policiesQ = useQuery({
    queryKey: ["risk-policies"],
    queryFn: api.listRiskPolicies,
    enabled: canReadFraud,
  });

  const accountsQ = useQuery({
    queryKey: ["accounts-risk-select"],
    queryFn: () => api.listAccounts(1, 20),
    enabled: canReadFraud && currentUser.permissions.includes("accounts:read"),
  });

  const accountRiskQ = useQuery({
    queryKey: ["account-risk-profile", selectedAccountId],
    queryFn: () => api.getAccountRiskProfile(selectedAccountId),
    enabled: canReadFraud && Boolean(selectedAccountId),
  });

  const updatePolicyMut = useMutation({
    mutationFn: (policyId: string) =>
      api.updateRiskPolicy(policyId, {
        thresholds: {
          low_max: 29,
          medium_max: Number(highThreshold) - 1,
          high_max: Number(critThreshold) - 1,
          critical_min: Number(critThreshold),
        },
        change_reason: policyReason.trim() || "Analyst threshold recalibration",
      }),
    onSuccess: () => {
      setFeedbackMsg("Risk policy updated cleanly with versioned audit record.");
      setPolicyReason("");
      qc.invalidateQueries({ queryKey: ["risk-policies"] });
    },
    onError: (err: Error) => setFeedbackMsg(`Policy update failed: ${err.message}`),
  });

  if (!canReadFraud) {
    return (
      <PermissionGuard user={currentUser} required="fraud:read">
        <></>
      </PermissionGuard>
    );
  }

  const ov = overviewQ.data;
  const preds = predsQ.data?.items || [];
  const riskCounts = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((lvl) => ({
    lvl,
    count: preds.filter((p) => p.risk_level === lvl).length,
  }));

  function handlePolicySubmit(e: FormEvent, policyId: string) {
    e.preventDefault();
    updatePolicyMut.mutate(policyId);
  }

  const predCols: DataColumn<FraudPredictionItem>[] = [
    {
      key: "txn",
      header: "Transaction ID",
      mono: true,
      render: (p) => `${p.transaction_id.slice(0, 14)}...`,
    },
    {
      key: "score",
      header: "Composite Risk",
      sortValue: (p) => p.composite_score ?? -1,
      render: (p) =>
        p.composite_score !== null ? (
          <RiskIndicator score={p.composite_score} label={p.is_stale ? "(STALE)" : undefined} />
        ) : (
          <span className="font-mono text-bs-muted">N/A</span>
        ),
    },
    {
      key: "level",
      header: "Risk Level",
      render: (p) => <SeverityBadge severity={p.risk_level || "INFO"} />,
    },
    {
      key: "prob",
      header: "ML Prob",
      align: "right",
      mono: true,
      render: (p) => (p.fraud_probability !== null ? p.fraud_probability.toFixed(3) : "UNAVAILABLE"),
    },
    {
      key: "anom",
      header: "Anomaly",
      align: "right",
      mono: true,
      render: (p) => p.anomaly_score.toFixed(3),
    },
    {
      key: "rules",
      header: "Rules",
      align: "right",
      mono: true,
      render: (p) => p.rule_score.toFixed(1),
    },
    {
      key: "model",
      header: "Model State",
      render: (p) => <StatusBadge status={p.model_status} />,
    },
    {
      key: "lat",
      header: "Latency",
      align: "right",
      mono: true,
      render: (p) => `${p.inference_ms.toFixed(1)} ms`,
    },
    {
      key: "time",
      header: "Assessed At",
      mono: true,
      render: (p) => formatTimestamp(p.created_at, timezone),
    },
    {
      key: "xai",
      header: "XAI",
      align: "right",
      render: (p) =>
        onInspectTransaction ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onInspectTransaction(p.transaction_id);
            }}
            className="rounded border border-bs-accent/40 bg-bs-accent/10 px-2 py-0.5 text-[11px] font-medium text-bs-accent hover:bg-bs-accent/20"
          >
            Inspect XAI
          </button>
        ) : null,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="AI Fraud Intelligence & Risk Monitor"
        subtitle="Hybrid scoring combining calibrated ML, Isolation Forest anomalies, deterministic rules, and correlated SIEM signals. Distinguishes simulated exposure from confirmed fraud loss."
        badge={
          <div className="flex flex-wrap items-center gap-2">
            <SimulationIndicator />
            {ov && (
              <StatusBadge
                status={ov.drift_status === "DRIFT_DETECTED" ? "FAILED" : "LIVE_LAB_VERIFIED"}
              />
            )}
          </div>
        }
      />

      {overviewQ.isLoading ? (
        <LoadingSkeleton rows={3} />
      ) : overviewQ.isError ? (
        <ErrorState error={overviewQ.error} onRetry={() => overviewQ.refetch()} />
      ) : ov ? (
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          <MetricCard
            label="Assessed Txns"
            value={ov.total_assessed_transactions.toLocaleString()}
            icon={<BrainCircuit className="w-4 h-4" />}
            tone="accent"
          />
          <MetricCard
            label="Suspicious (Med+)"
            value={ov.suspicious_transactions.toLocaleString()}
            tone="medium"
          />
          <MetricCard
            label="High / Critical"
            value={`${ov.high_risk_transactions} / ${ov.critical_risk_transactions}`}
            tone={ov.critical_risk_transactions > 0 ? "critical" : "high"}
          />
          <MetricCard
            label="Pending Reviews"
            value={ov.pending_fraud_reviews}
            subvalue="Analyst review queue"
            tone={ov.pending_fraud_reviews > 0 ? "accent" : "default"}
          />
          <MetricCard
            label="Sim. Exposure at Risk"
            value={formatInrFromPaise(ov.estimated_amount_at_risk_paise)}
            subvalue="Unconfirmed simulated exposure"
          />
          <MetricCard
            label="Sim. Prevented Losses"
            value={formatInrFromPaise(ov.simulated_prevented_losses_paise)}
            subvalue="Held / rejected synthetic txns"
            tone="success"
          />
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DashboardPanel
          title="Active Scoring Model & Latency"
          headerActions={<Activity className="w-4 h-4 text-bs-accent" />}
        >
          {ov?.active_model ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted uppercase">Model</div>
                <div className="font-mono font-semibold text-bs-primary mt-0.5">
                  {ov.active_model.model_name} v{ov.active_model.version}
                </div>
              </div>
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted uppercase">Recall / Prec</div>
                <div className="font-mono font-semibold text-bs-primary mt-0.5">
                  {ov.active_model.recall !== null ? `${(ov.active_model.recall * 100).toFixed(1)}%` : "N/A"} /{" "}
                  {ov.active_model.precision !== null ? `${(ov.active_model.precision * 100).toFixed(1)}%` : "N/A"}
                </div>
              </div>
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted uppercase">PR-AUC / FPR</div>
                <div className="font-mono font-semibold text-bs-primary mt-0.5">
                  {ov.active_model.pr_auc !== null ? ov.active_model.pr_auc.toFixed(3) : "N/A"} /{" "}
                  {ov.active_model.fpr !== null ? `${(ov.active_model.fpr * 100).toFixed(2)}%` : "N/A"}
                </div>
              </div>
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted uppercase">Avg Inference</div>
                <div className="font-mono font-semibold text-bs-accent mt-0.5">
                  {ov.avg_inference_ms !== null ? `${ov.avg_inference_ms} ms` : "Unavailable"}
                </div>
              </div>
            </div>
          ) : (
            <EmptyState
              title="No Active ML Model Promoted"
              description="System operates fail-safe in deterministic rule + review gate mode until a model is trained & promoted."
            />
          )}
          <div className="mt-4 pt-3 border-t border-bs-border">
            <HorizontalBarChart
              items={riskCounts.map((rc) => ({
                label: `${rc.lvl} Risk`,
                value: rc.count,
                colorVar:
                  rc.lvl === "CRITICAL"
                    ? "--bs-critical"
                    : rc.lvl === "HIGH"
                      ? "--bs-high"
                      : rc.lvl === "MEDIUM"
                        ? "--bs-medium"
                        : "--bs-low",
              }))}
              onBarClick={(lbl) => {
                setRiskFilter(lbl.split(" ")[0]);
                setPage(1);
              }}
            />
          </div>
        </DashboardPanel>

        <ChartPanel title="Observed Risk Tier Mix (Current Page)" empty={preds.length === 0}>
          <DonutChart
            centerLabel="TXNS"
            slices={[
              { label: "CRITICAL", value: riskCounts[0].count, colorVar: "--bs-critical" },
              { label: "HIGH", value: riskCounts[1].count, colorVar: "--bs-high" },
              { label: "MEDIUM", value: riskCounts[2].count, colorVar: "--bs-medium" },
              { label: "LOW", value: riskCounts[3].count, colorVar: "--bs-low" },
            ]}
            onSliceClick={(lvl) => {
              setRiskFilter(lvl);
              setPage(1);
            }}
          />
        </ChartPanel>
      </div>

      <FilterBar densityToggle>
        <div className="flex items-center gap-1.5 text-xs font-semibold text-bs-primary">
          <ShieldAlert className="w-3.5 h-3.5 text-bs-high" />
          Live Transaction Risk Assessments
        </div>
        <select
          aria-label="Filter risk level"
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value);
            setPage(1);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-xs text-bs-primary"
        >
          <option value="">All Risk Levels</option>
          <option value="LOW">LOW (0–29)</option>
          <option value="MEDIUM">MEDIUM (30–59)</option>
          <option value="HIGH">HIGH (60–79)</option>
          <option value="CRITICAL">CRITICAL (80–100)</option>
        </select>
      </FilterBar>

      <DataTable
        rows={preds}
        columns={predCols}
        rowKey={(p) => p.id}
        onRowClick={onInspectTransaction ? (p) => onInspectTransaction(p.transaction_id) : undefined}
        columnSelector
        emptyTitle="No Fraud Predictions Recorded"
        emptyDescription="Submit or approve a transaction in Maker-Checker, or trigger scoring in Fraud Investigation."
        pagination={
          predsQ.data
            ? {
                page,
                total: predsQ.data.total,
                pageSize: 20,
                onPageChange: setPage,
              }
            : undefined
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DashboardPanel title="Account Risk Profile Lookup">
          <select
            aria-label="Select account for risk profile"
            value={selectedAccountId}
            onChange={(e) => setSelectedAccountId(e.target.value)}
            className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
          >
            <option value="">Select synthetic bank account...</option>
            {(accountsQ.data?.items || []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.account_number} ({a.account_type} · {a.status})
              </option>
            ))}
          </select>
          {accountRiskQ.data && (
            <div className="grid grid-cols-3 gap-2 mt-3 text-xs">
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted">Assessed Txns</div>
                <div className="font-mono font-bold text-bs-primary">{accountRiskQ.data.assessed_count}</div>
              </div>
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted">Avg Risk Score</div>
                <div className="font-mono font-bold text-bs-primary">
                  {accountRiskQ.data.average_risk_score ?? "N/A"}
                </div>
              </div>
              <div className="soc-panel-elevated p-2.5">
                <div className="text-[10px] text-bs-muted">Max Risk Score</div>
                <div className="font-mono font-bold text-bs-high">
                  {accountRiskQ.data.max_risk_score ?? "N/A"}
                </div>
              </div>
            </div>
          )}
        </DashboardPanel>

        <DashboardPanel
          title="Versioned Hybrid Risk Policies"
          headerActions={<Sliders className="w-4 h-4 text-bs-accent" />}
        >
          {feedbackMsg && (
            <div className="mb-2.5 rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-1.5 text-xs text-bs-accent flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              {feedbackMsg}
            </div>
          )}
          <div className="space-y-3">
            {(policiesQ.data || []).map((pol) => (
              <div key={pol.id} className="soc-panel-elevated p-3 space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-bs-primary">
                    {pol.name} (<code className="font-mono">{pol.policy_code}</code> · v{pol.current_version})
                  </span>
                  <StatusBadge status={pol.is_active ? "ACTIVE" : "CLOSED"} />
                </div>
                <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-bs-secondary">
                  {Object.entries(pol.weights).map(([k, v]) => (
                    <span key={k} className="rounded border border-bs-border bg-bs-panel px-1.5 py-0.5">
                      {k}: {(v * 100).toFixed(0)}%
                    </span>
                  ))}
                </div>
                {canAdminModels && (
                  <form
                    onSubmit={(e) => handlePolicySubmit(e, pol.id)}
                    className="grid grid-cols-1 sm:grid-cols-4 gap-2 pt-1"
                  >
                    <input
                      type="number"
                      min={35}
                      max={85}
                      value={highThreshold}
                      onChange={(e) => setHighThreshold(e.target.value)}
                      placeholder="High min"
                      className="rounded border border-bs-border bg-bs-panel px-2 py-1 text-xs font-mono text-bs-primary"
                    />
                    <input
                      type="number"
                      min={50}
                      max={99}
                      value={critThreshold}
                      onChange={(e) => setCritThreshold(e.target.value)}
                      placeholder="Crit min"
                      className="rounded border border-bs-border bg-bs-panel px-2 py-1 text-xs font-mono text-bs-primary"
                    />
                    <input
                      type="text"
                      value={policyReason}
                      onChange={(e) => setPolicyReason(e.target.value)}
                      placeholder="Audit reason..."
                      className="rounded border border-bs-border bg-bs-panel px-2 py-1 text-xs text-bs-primary"
                    />
                    <button
                      type="submit"
                      disabled={updatePolicyMut.isPending}
                      className="rounded bg-bs-accent hover:opacity-90 text-white px-2.5 py-1 text-xs font-semibold"
                    >
                      Update Policy
                    </button>
                  </form>
                )}
              </div>
            ))}
          </div>
        </DashboardPanel>
      </div>
    </div>
  );
}
