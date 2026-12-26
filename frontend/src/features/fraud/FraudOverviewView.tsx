import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, BrainCircuit, ShieldAlert, Sliders } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
  onInspectTransaction?: (txnId: string) => void;
}

function riskBadgeClass(level: string | null) {
  switch (level) {
    case "CRITICAL":
      return "bg-rose-500/20 text-rose-400 border-rose-500/40";
    case "HIGH":
      return "bg-amber-500/20 text-amber-400 border-amber-500/40";
    case "MEDIUM":
      return "bg-sky-500/20 text-sky-400 border-sky-500/40";
    case "LOW":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    default:
      return "bg-slate-500/20 text-slate-400 border-slate-500/40";
  }
}

export function FraudOverviewView({ currentUser, onInspectTransaction }: Props) {
  const qc = useQueryClient();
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
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-300">
        Access denied: <code>fraud:read</code> permission is required to view Fraud Intelligence.
      </div>
    );
  }

  const ov = overviewQ.data;
  const preds = predsQ.data?.items || [];
  const riskCounts = ["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((lvl) => ({
    lvl,
    count: preds.filter((p) => p.risk_level === lvl).length,
  }));
  const maxBar = Math.max(1, ...riskCounts.map((r) => r.count));

  function handlePolicySubmit(e: FormEvent, policyId: string) {
    e.preventDefault();
    updatePolicyMut.mutate(policyId);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <BrainCircuit className="w-5 h-5 text-sky-400" />
            AI Fraud Intelligence & Risk Monitor
          </h1>
          <p className="text-xs text-slate-400">
            Real-time hybrid scoring combining calibrated ML, Isolation Forest anomalies, deterministic fraud rules, and SIEM alerts (Synthetic Lab).
          </p>
        </div>
        {ov && (
          <span
            className={`px-2.5 py-1 rounded-full text-xs font-mono border ${
              ov.drift_status === "DRIFT_DETECTED"
                ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
                : "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
            }`}
          >
            Drift Status: {ov.drift_status}
          </span>
        )}
      </div>

      {overviewQ.isLoading ? (
        <div className="text-xs text-slate-400">Loading fraud intelligence telemetry...</div>
      ) : ov ? (
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-6 gap-3">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-[11px] text-slate-400">Assessed Transactions</div>
            <div className="text-xl font-bold mt-1">{ov.total_assessed_transactions}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-[11px] text-slate-400">Suspicious (Med/High/Crit)</div>
            <div className="text-xl font-bold mt-1 text-amber-400">{ov.suspicious_transactions}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-[11px] text-slate-400">High / Critical Risk</div>
            <div className="text-xl font-bold mt-1 text-rose-400">
              {ov.high_risk_transactions} / {ov.critical_risk_transactions}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-[11px] text-slate-400">Pending Analyst Reviews</div>
            <div className="text-xl font-bold mt-1 text-sky-400">{ov.pending_fraud_reviews}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-[11px] text-slate-400">Est. Amount at Risk</div>
            <div className="text-sm font-bold mt-1.5 font-mono">
              {formatInrFromPaise(ov.estimated_amount_at_risk_paise)}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-[11px] text-slate-400">Sim. Prevented Losses</div>
            <div className="text-sm font-bold mt-1.5 font-mono text-emerald-400">
              {formatInrFromPaise(ov.simulated_prevented_losses_paise)}
            </div>
          </div>
        </div>
      ) : null}

      {/* Active Model & Live Risk Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-sky-400" />
            Active Scoring Model & Latency
          </div>
          {ov?.active_model ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1 text-xs">
              <div>
                <div className="text-slate-400">Model</div>
                <div className="font-mono font-semibold">
                  {ov.active_model.model_name} v{ov.active_model.version}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Test Recall / Prec</div>
                <div className="font-mono">
                  {ov.active_model.recall !== null ? `${(ov.active_model.recall * 100).toFixed(1)}%` : "N/A"} /{" "}
                  {ov.active_model.precision !== null ? `${(ov.active_model.precision * 100).toFixed(1)}%` : "N/A"}
                </div>
              </div>
              <div>
                <div className="text-slate-400">PR-AUC / FPR</div>
                <div className="font-mono">
                  {ov.active_model.pr_auc !== null ? ov.active_model.pr_auc.toFixed(3) : "N/A"} /{" "}
                  {ov.active_model.fpr !== null ? `${(ov.active_model.fpr * 100).toFixed(2)}%` : "N/A"}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Avg Inference</div>
                <div className="font-mono">
                  {ov.avg_inference_ms !== null ? `${ov.avg_inference_ms} ms` : "Unavailable"}
                </div>
              </div>
            </div>
          ) : (
            <div className="text-xs text-amber-400 flex items-center gap-2 pt-2">
              <AlertTriangle className="w-4 h-4" />
              No ACTIVE ML model promoted yet. Train & promote a model in Models & Drift, or system runs fail-safe in deterministic/review mode.
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Recent Page Risk Tier Distribution
          </div>
          <div className="space-y-1.5 pt-1">
            {riskCounts.map((item) => (
              <div key={item.lvl} className="flex items-center gap-2 text-xs">
                <span className="w-20 font-mono text-[11px]">{item.lvl}</span>
                <div className="flex-1 h-2.5 rounded bg-slate-200 dark:bg-soc-bg overflow-hidden">
                  <div
                    className={`h-full ${
                      item.lvl === "CRITICAL"
                        ? "bg-rose-500"
                        : item.lvl === "HIGH"
                          ? "bg-amber-500"
                          : item.lvl === "MEDIUM"
                            ? "bg-sky-500"
                            : "bg-emerald-500"
                    }`}
                    style={{ width: `${Math.round((item.count / maxBar) * 100)}%` }}
                  />
                </div>
                <span className="w-8 text-right font-mono">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live Transaction Risk Monitor */}
      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            Live Transaction Risk Assessments
          </h2>
          <select
            aria-label="Filter risk level"
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value);
              setPage(1);
            }}
            className="rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1 text-xs"
          >
            <option value="">All Risk Levels</option>
            <option value="LOW">LOW (0–29)</option>
            <option value="MEDIUM">MEDIUM (30–59)</option>
            <option value="HIGH">HIGH (60–79)</option>
            <option value="CRITICAL">CRITICAL (80–100)</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Transaction ID</th>
                <th className="py-2 pr-3">Composite Score</th>
                <th className="py-2 pr-3">Risk Level</th>
                <th className="py-2 pr-3">ML Prob</th>
                <th className="py-2 pr-3">Anomaly</th>
                <th className="py-2 pr-3">Rules</th>
                <th className="py-2 pr-3">Model Status</th>
                <th className="py-2 pr-3">Latency</th>
                <th className="py-2 pr-3">Assessed At</th>
                <th className="py-2 text-right">XAI</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60">
              {preds.length === 0 ? (
                <tr>
                  <td colSpan={10} className="py-6 text-center text-slate-400">
                    No fraud predictions recorded yet. Approve a transaction through Maker-Checker or trigger real-time scoring in Fraud Investigation.
                  </td>
                </tr>
              ) : (
                preds.map((p) => (
                  <tr key={p.id} className="hover:bg-slate-50 dark:hover:bg-soc-panel/40">
                    <td className="py-2 pr-3 font-mono text-[11px]">{p.transaction_id.slice(0, 14)}...</td>
                    <td className="py-2 pr-3 font-mono font-bold">
                      {p.composite_score !== null ? `${p.composite_score.toFixed(1)}/100` : "N/A"}
                      {p.is_stale && (
                        <span className="ml-1 text-[10px] text-amber-400">(STALE)</span>
                      )}
                    </td>
                    <td className="py-2 pr-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded border text-[10px] font-semibold ${riskBadgeClass(p.risk_level)}`}
                      >
                        {p.risk_level || "UNKNOWN"}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {p.fraud_probability !== null ? p.fraud_probability.toFixed(3) : "UNAVAILABLE"}
                    </td>
                    <td className="py-2 pr-3 font-mono">{p.anomaly_score.toFixed(3)}</td>
                    <td className="py-2 pr-3 font-mono">{p.rule_score.toFixed(1)}</td>
                    <td className="py-2 pr-3 font-mono text-[11px]">{p.model_status}</td>
                    <td className="py-2 pr-3 font-mono">{p.inference_ms.toFixed(1)} ms</td>
                    <td className="py-2 pr-3 text-slate-400">{formatTimestamp(p.created_at)}</td>
                    <td className="py-2 text-right">
                      {onInspectTransaction && (
                        <button
                          onClick={() => onInspectTransaction(p.transaction_id)}
                          className="px-2 py-1 rounded bg-sky-500/15 text-sky-400 hover:bg-sky-500/25 text-[11px]"
                        >
                          Inspect XAI
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Account Risk Profiles & Risk Policies */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Account Risk Profile Lookup</h2>
          <div className="flex gap-2">
            <select
              aria-label="Select account for risk profile"
              value={selectedAccountId}
              onChange={(e) => setSelectedAccountId(e.target.value)}
              className="flex-1 rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs"
            >
              <option value="">Select synthetic bank account...</option>
              {(accountsQ.data?.items || []).map((a) => (
                <option key={a.id} value={a.id}>
                  {a.account_number} ({a.account_type} · {a.status})
                </option>
              ))}
            </select>
          </div>
          {accountRiskQ.data && (
            <div className="space-y-2 text-xs">
              <div className="grid grid-cols-3 gap-2 rounded-lg bg-slate-100 dark:bg-soc-bg p-2.5">
                <div>
                  <div className="text-slate-400">Assessed Txns</div>
                  <div className="font-mono font-bold">{accountRiskQ.data.assessed_count}</div>
                </div>
                <div>
                  <div className="text-slate-400">Avg Risk Score</div>
                  <div className="font-mono font-bold">
                    {accountRiskQ.data.average_risk_score ?? "N/A"}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Max Risk Score</div>
                  <div className="font-mono font-bold text-amber-400">
                    {accountRiskQ.data.max_risk_score ?? "N/A"}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-sky-400" />
            Versioned Hybrid Risk Policies
          </h2>
          {feedbackMsg && (
            <div className="text-xs px-3 py-1.5 rounded bg-sky-500/15 text-sky-300">{feedbackMsg}</div>
          )}
          {(policiesQ.data || []).map((pol) => (
            <div
              key={pol.id}
              className="rounded-lg border border-slate-200 dark:border-soc-border p-3 space-y-2 text-xs"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold">
                  {pol.name} (<code>{pol.policy_code}</code> · v{pol.current_version})
                </span>
                <span className="text-emerald-400 font-mono">{pol.is_active ? "ACTIVE" : "INACTIVE"}</span>
              </div>
              <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-400">
                {Object.entries(pol.weights).map(([k, v]) => (
                  <span key={k} className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-soc-bg">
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
                    className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
                  />
                  <input
                    type="number"
                    min={50}
                    max={99}
                    value={critThreshold}
                    onChange={(e) => setCritThreshold(e.target.value)}
                    placeholder="Crit min"
                    className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
                  />
                  <input
                    type="text"
                    value={policyReason}
                    onChange={(e) => setPolicyReason(e.target.value)}
                    placeholder="Audit reason..."
                    className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
                  />
                  <button
                    type="submit"
                    disabled={updatePolicyMut.isPending}
                    className="rounded bg-sky-600 hover:bg-sky-500 text-white px-2.5 py-1 text-xs font-medium"
                  >
                    Update Policy
                  </button>
                </form>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
