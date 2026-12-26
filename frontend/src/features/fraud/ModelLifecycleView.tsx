import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BarChart3, Database, Play, RotateCcw, TrendingUp } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

function CurvePlot({
  title,
  points,
  xKey,
  yKey,
  stroke,
}: {
  title: string;
  points: Array<Record<string, number>>;
  xKey: string;
  yKey: string;
  stroke: string;
}) {
  if (!points || points.length === 0) {
    return (
      <div className="rounded-lg border border-slate-200 dark:border-soc-border p-3 text-xs text-slate-400">
        {title}: Curve data unavailable for this model.
      </div>
    );
  }
  const path = points
    .map((pt, idx) => {
      const x = 10 + Math.min(1, Math.max(0, pt[xKey] || 0)) * 180;
      const y = 110 - Math.min(1, Math.max(0, pt[yKey] || 0)) * 100;
      return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");

  return (
    <div className="rounded-lg border border-slate-200 dark:border-soc-border p-3">
      <div className="text-xs font-semibold mb-1">{title}</div>
      <svg viewBox="0 0 200 120" className="w-full h-36 bg-slate-950/30 rounded">
        <line x1="10" y1="110" x2="190" y2="110" stroke="#475569" strokeWidth="1" />
        <line x1="10" y1="10" x2="10" y2="110" stroke="#475569" strokeWidth="1" />
        <path d={path} fill="none" stroke={stroke} strokeWidth="2" />
      </svg>
    </div>
  );
}

export function ModelLifecycleView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [profile, setProfile] = useState("small");
  const [seed, setSeed] = useState("20261226");
  const [prevalence, setPrevalence] = useState("0.02");
  const [selectedModelId, setSelectedModelId] = useState<string>("");
  const [shiftMult, setShiftMult] = useState("2.5");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const canReadModels = currentUser.permissions.includes("models:read");
  const canTrainModels = currentUser.permissions.includes("models:train");
  const canAdminModels = currentUser.permissions.includes("models:admin");

  const modelsQ = useQuery({
    queryKey: ["fraud-models"],
    queryFn: api.listModels,
    enabled: canReadModels,
  });

  const detailMetricsQ = useQuery({
    queryKey: ["model-detailed-metrics", selectedModelId],
    queryFn: () => api.getModelMetrics(selectedModelId),
    enabled: canReadModels && Boolean(selectedModelId),
  });

  const driftQ = useQuery({
    queryKey: ["model-drift-history"],
    queryFn: api.getDriftHistory,
    enabled: canReadModels,
  });

  const datasetsQ = useQuery({
    queryKey: ["fraud-datasets"],
    queryFn: api.listDatasets,
    enabled: canReadModels,
  });

  const trainMut = useMutation({
    mutationFn: (e: FormEvent) => {
      e.preventDefault();
      return api.trainModels(profile, Number(seed), Number(prevalence));
    },
    onSuccess: (res) => {
      setStatusMsg(`5-model training complete (${String(res.run_code || "OK")}).`);
      qc.invalidateQueries({ queryKey: ["fraud-models"] });
      qc.invalidateQueries({ queryKey: ["fraud-datasets"] });
      qc.invalidateQueries({ queryKey: ["fraud-overview"] });
    },
    onError: (err: Error) => setStatusMsg(`Training error: ${err.message}`),
  });

  const promoteMut = useMutation({
    mutationFn: (id: string) => api.promoteModel(id),
    onSuccess: () => {
      setStatusMsg("Model promoted to ACTIVE status (SHA-256 verified).");
      qc.invalidateQueries({ queryKey: ["fraud-models"] });
      qc.invalidateQueries({ queryKey: ["fraud-overview"] });
    },
    onError: (err: Error) => setStatusMsg(`Promotion failed: ${err.message}`),
  });

  const rollbackMut = useMutation({
    mutationFn: (id: string) => api.rollbackModel(id),
    onSuccess: () => {
      setStatusMsg("Model rollback completed.");
      qc.invalidateQueries({ queryKey: ["fraud-models"] });
      qc.invalidateQueries({ queryKey: ["fraud-overview"] });
    },
    onError: (err: Error) => setStatusMsg(`Rollback failed: ${err.message}`),
  });

  const driftMut = useMutation({
    mutationFn: () => api.evaluateDrift(Number(shiftMult)),
    onSuccess: (res) => {
      setStatusMsg(
        `Drift check finished · Drift Detected: ${String(res.drift_detected)} · JS: ${String(res.js_divergence_score)}`,
      );
      qc.invalidateQueries({ queryKey: ["model-drift-history"] });
      qc.invalidateQueries({ queryKey: ["fraud-overview"] });
    },
    onError: (err: Error) => setStatusMsg(`Drift check failed: ${err.message}`),
  });

  const datasetMut = useMutation({
    mutationFn: () => api.generateFraudDataset(profile, Number(seed), Number(prevalence)),
    onSuccess: () => {
      setStatusMsg("Synthetic fraud dataset registered with SHA-256 fingerprint.");
      qc.invalidateQueries({ queryKey: ["fraud-datasets"] });
    },
    onError: (err: Error) => setStatusMsg(`Dataset generation failed: ${err.message}`),
  });

  if (!canReadModels) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-300">
        Access denied: <code>models:read</code> permission is required.
      </div>
    );
  }

  const models = modelsQ.data || [];
  const testSplit = detailMetricsQ.data?.splits.find((s) => s.split_name === "test");

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <BarChart3 className="w-5 h-5 text-sky-400" />
          ML Model Lifecycle, Comparison & Drift Monitoring
        </h1>
        <p className="text-xs text-slate-400">
          Train & evaluate Logistic Regression, Random Forest, XGBoost, Isolation Forest, and Rule Baseline on chronological splits with SHA-256 verified artifacts.
        </p>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-2 text-xs text-sky-200">
          {statusMsg}
        </div>
      )}

      {/* Training & Dataset Control Panel */}
      {canTrainModels && (
        <form
          onSubmit={(e) => trainMut.mutate(e)}
          className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 flex flex-wrap items-end gap-3 text-xs"
        >
          <div>
            <label className="block text-slate-400 mb-1">Dataset Profile</label>
            <select
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
              className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
            >
              <option value="micro">Micro (~1,000 txns)</option>
              <option value="small">Small (~5,000 txns)</option>
              <option value="standard">Standard (~100,000 txns)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Random Seed</label>
            <input
              type="number"
              value={seed}
              onChange={(e) => setSeed(e.target.value)}
              className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 w-28 font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Fraud Prevalence</label>
            <select
              value={prevalence}
              onChange={(e) => setPrevalence(e.target.value)}
              className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 font-mono"
            >
              <option value="0.005">0.5%</option>
              <option value="0.01">1.0%</option>
              <option value="0.02">2.0%</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={trainMut.isPending}
            className="inline-flex items-center gap-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white px-3.5 py-1.5 font-medium"
          >
            <Play className="w-3.5 h-3.5" />
            {trainMut.isPending ? "Training 5 Models..." : "Train & Compare Models"}
          </button>
          <button
            type="button"
            disabled={datasetMut.isPending}
            onClick={() => datasetMut.mutate()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 dark:border-soc-border px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-soc-panel"
          >
            <Database className="w-3.5 h-3.5" />
            Generate Dataset Only
          </button>
        </form>
      )}

      {/* Model Comparison Table */}
      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <h2 className="text-sm font-semibold">Registered Models & Held-Out Test Performance</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Model</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Precision</th>
                <th className="py-2 pr-3">Recall</th>
                <th className="py-2 pr-3">F1</th>
                <th className="py-2 pr-3">PR-AUC</th>
                <th className="py-2 pr-3">ROC-AUC</th>
                <th className="py-2 pr-3">FPR</th>
                <th className="py-2 pr-3">p95 (ms)</th>
                <th className="py-2 text-right">Governance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60">
              {models.length === 0 ? (
                <tr>
                  <td colSpan={10} className="py-5 text-center text-slate-400">
                    No models trained yet. Click &quot;Train &amp; Compare Models&quot; above.
                  </td>
                </tr>
              ) : (
                models.map((m) => (
                  <tr key={m.id} className="hover:bg-slate-50 dark:hover:bg-soc-panel/40">
                    <td className="py-2 pr-3 font-mono font-semibold">
                      {m.model_name} v{m.version}
                    </td>
                    <td className="py-2 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          m.status === "ACTIVE"
                            ? "bg-emerald-500/20 text-emerald-400"
                            : m.status === "RETIRED"
                              ? "bg-slate-500/20 text-slate-400"
                              : "bg-sky-500/20 text-sky-400"
                        }`}
                      >
                        {m.status}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics ? `${(m.test_metrics.precision * 100).toFixed(1)}%` : "N/A"}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics ? `${(m.test_metrics.recall * 100).toFixed(1)}%` : "N/A"}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics ? m.test_metrics.f1_score.toFixed(3) : "N/A"}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics?.pr_auc !== null && m.test_metrics?.pr_auc !== undefined
                        ? m.test_metrics.pr_auc.toFixed(4)
                        : "N/A"}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics?.roc_auc !== null && m.test_metrics?.roc_auc !== undefined
                        ? m.test_metrics.roc_auc.toFixed(4)
                        : "N/A"}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics ? `${(m.test_metrics.fpr * 100).toFixed(2)}%` : "N/A"}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.test_metrics ? m.test_metrics.inference_p95_ms.toFixed(2) : "N/A"}
                    </td>
                    <td className="py-2 text-right space-x-1.5">
                      <button
                        onClick={() => setSelectedModelId(m.id)}
                        className="px-2 py-1 rounded bg-sky-500/15 text-sky-400 text-[11px]"
                      >
                        Curves &amp; CM
                      </button>
                      {canAdminModels && m.status !== "ACTIVE" && (
                        <button
                          onClick={() =>
                            m.status === "RETIRED"
                              ? rollbackMut.mutate(m.id)
                              : promoteMut.mutate(m.id)
                          }
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px]"
                        >
                          {m.status === "RETIRED" && <RotateCcw className="w-3 h-3" />}
                          {m.status === "RETIRED" ? "Rollback" : "Promote"}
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

      {/* Confusion Matrix, ROC/PR Curves, Feature Importance */}
      {detailMetricsQ.data && testSplit && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
            <h3 className="font-semibold text-sm">
              Test Confusion Matrix · {detailMetricsQ.data.model_name}
            </h3>
            <div className="grid grid-cols-2 gap-2 text-center font-mono">
              <div className="rounded bg-emerald-500/15 p-3">
                <div className="text-[10px] text-slate-400">True Neg (TN)</div>
                <div className="text-lg font-bold text-emerald-400">{testSplit.confusion_matrix.tn}</div>
              </div>
              <div className="rounded bg-amber-500/15 p-3">
                <div className="text-[10px] text-slate-400">False Pos (FP)</div>
                <div className="text-lg font-bold text-amber-400">{testSplit.confusion_matrix.fp}</div>
              </div>
              <div className="rounded bg-rose-500/15 p-3">
                <div className="text-[10px] text-slate-400">False Neg (FN)</div>
                <div className="text-lg font-bold text-rose-400">{testSplit.confusion_matrix.fn}</div>
              </div>
              <div className="rounded bg-sky-500/15 p-3">
                <div className="text-[10px] text-slate-400">True Pos (TP)</div>
                <div className="text-lg font-bold text-sky-400">{testSplit.confusion_matrix.tp}</div>
              </div>
            </div>
            {detailMetricsQ.data.feature_importance.length > 0 && (
              <div className="space-y-1 pt-2">
                <div className="text-slate-400 font-semibold">Global Feature Importance</div>
                {detailMetricsQ.data.feature_importance.slice(0, 6).map((fi) => (
                  <div key={fi.feature} className="flex justify-between font-mono text-[11px]">
                    <span>{fi.feature}</span>
                    <span>{fi.importance.toFixed(4)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <CurvePlot
            title="ROC Curve (Held-out Test)"
            points={testSplit.curves.roc || []}
            xKey="fpr"
            yKey="tpr"
            stroke="#38bdf8"
          />
          <CurvePlot
            title="Precision-Recall Curve (Held-out Test)"
            points={testSplit.curves.pr || []}
            xKey="recall"
            yKey="precision"
            stroke="#f59e0b"
          />
        </div>
      )}

      {/* Drift Monitoring & Dataset Registry */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-1.5">
              <TrendingUp className="w-4 h-4 text-amber-400" />
              Model & Data Drift Monitoring (PSI / JS / KS)
            </h2>
            <div className="flex items-center gap-2">
              <input
                type="number"
                step="0.5"
                value={shiftMult}
                onChange={(e) => setShiftMult(e.target.value)}
                aria-label="Drift shift multiplier"
                className="w-16 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 font-mono"
              />
              <button
                onClick={() => driftMut.mutate()}
                disabled={driftMut.isPending}
                className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-500 text-white font-medium"
              >
                Run Drift Check
              </button>
            </div>
          </div>
          {(driftQ.data?.metrics || []).length === 0 ? (
            <div className="text-slate-400">No drift checks executed yet.</div>
          ) : (
            <div className="space-y-2">
              {(driftQ.data?.metrics || []).slice(0, 4).map((dm) => (
                <div
                  key={String(dm.id)}
                  className="rounded border border-slate-200 dark:border-soc-border p-2.5 flex justify-between"
                >
                  <div>
                    <div className="font-semibold">
                      Window: <code>{String(dm.window_label)}</code>
                    </div>
                    <div className="text-slate-400 font-mono text-[11px]">
                      JS={String(dm.js_divergence_score)} · KS p={String(dm.ks_pvalue_min)}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 h-fit rounded text-[10px] font-bold ${
                      dm.drift_detected
                        ? "bg-rose-500/20 text-rose-400"
                        : "bg-emerald-500/20 text-emerald-400"
                    }`}
                  >
                    {dm.drift_detected ? "DRIFT ALERT" : "STABLE"}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold">Registered Fraud Dataset Versions</h2>
          {(datasetsQ.data || []).length === 0 ? (
            <div className="text-slate-400">No dataset versions generated yet.</div>
          ) : (
            <div className="space-y-2">
              {(datasetsQ.data || []).slice(0, 5).map((ds) => (
                <div
                  key={String(ds.id)}
                  className="rounded border border-slate-200 dark:border-soc-border p-2.5 flex justify-between"
                >
                  <div>
                    <div className="font-mono font-semibold">{String(ds.dataset_tag)}</div>
                    <div className="text-slate-400 text-[11px]">
                      Split {String(ds.train_rows)}/{String(ds.val_rows)}/{String(ds.test_rows)} · Seed{" "}
                      {String(ds.seed)}
                    </div>
                  </div>
                  <div className="text-right font-mono text-[10px] text-slate-400">
                    <div>{String(ds.fingerprint_sha256).slice(0, 12)}...</div>
                    <div>{formatTimestamp(String(ds.created_at))}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
