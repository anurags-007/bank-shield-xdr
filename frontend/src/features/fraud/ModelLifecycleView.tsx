import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BarChart3, Database, Play, RotateCcw, TrendingUp } from "lucide-react";
import {
  ChartPanel,
  DashboardPanel,
  DataTable,
  EmptyState,
  PageHeader,
  PermissionGuard,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { ModelVersionOut, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

function CurvePlot({
  title,
  points,
  xKey,
  yKey,
  colorVar,
}: {
  title: string;
  points: Array<Record<string, number>>;
  xKey: string;
  yKey: string;
  colorVar: string;
}) {
  if (!points || points.length === 0) {
    return (
      <ChartPanel title={title} empty>
        <></>
      </ChartPanel>
    );
  }
  const path = points
    .map((pt, idx) => {
      const x = 14 + Math.min(1, Math.max(0, pt[xKey] || 0)) * 176;
      const y = 108 - Math.min(1, Math.max(0, pt[yKey] || 0)) * 96;
      return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");

  return (
    <ChartPanel title={title}>
      <svg viewBox="0 0 200 120" className="w-full h-36 rounded border border-bs-border bg-bs-app">
        <line x1="14" y1="108" x2="190" y2="108" stroke="var(--bs-border)" strokeWidth="1" />
        <line x1="14" y1="12" x2="14" y2="108" stroke="var(--bs-border)" strokeWidth="1" />
        <path d={path} fill="none" stroke={`var(${colorVar})`} strokeWidth="2" />
      </svg>
    </ChartPanel>
  );
}

export function ModelLifecycleView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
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
      <PermissionGuard user={currentUser} required="models:read">
        <></>
      </PermissionGuard>
    );
  }

  const models = modelsQ.data || [];
  const testSplit = detailMetricsQ.data?.splits.find((s) => s.split_name === "test");

  const modelCols: DataColumn<ModelVersionOut>[] = [
    { key: "model", header: "Model", mono: true, render: (m) => `${m.model_name} v${m.version}` },
    { key: "status", header: "Lifecycle State", render: (m) => <StatusBadge status={m.status} /> },
    {
      key: "prec",
      header: "Precision",
      align: "right",
      mono: true,
      render: (m) => (m.test_metrics ? `${(m.test_metrics.precision * 100).toFixed(1)}%` : "N/A"),
    },
    {
      key: "rec",
      header: "Recall",
      align: "right",
      mono: true,
      render: (m) => (m.test_metrics ? `${(m.test_metrics.recall * 100).toFixed(1)}%` : "N/A"),
    },
    {
      key: "f1",
      header: "F1",
      align: "right",
      mono: true,
      render: (m) => (m.test_metrics ? m.test_metrics.f1_score.toFixed(3) : "N/A"),
    },
    {
      key: "prauc",
      header: "PR-AUC",
      align: "right",
      mono: true,
      render: (m) =>
        m.test_metrics?.pr_auc !== null && m.test_metrics?.pr_auc !== undefined
          ? m.test_metrics.pr_auc.toFixed(4)
          : "N/A",
    },
    {
      key: "fpr",
      header: "FPR",
      align: "right",
      mono: true,
      render: (m) => (m.test_metrics ? `${(m.test_metrics.fpr * 100).toFixed(2)}%` : "N/A"),
    },
    {
      key: "p95",
      header: "p95 (ms)",
      align: "right",
      mono: true,
      render: (m) => (m.test_metrics ? m.test_metrics.inference_p95_ms.toFixed(2) : "N/A"),
    },
    {
      key: "gov",
      header: "Governance",
      align: "right",
      render: (m) => (
        <div className="inline-flex gap-1.5">
          <button
            type="button"
            onClick={() => setSelectedModelId(m.id)}
            className="rounded border border-bs-accent/40 bg-bs-accent/10 px-2 py-0.5 text-[11px] font-medium text-bs-accent"
          >
            Curves & CM
          </button>
          {canAdminModels && m.status !== "ACTIVE" && (
            <button
              type="button"
              onClick={() =>
                m.status === "RETIRED" ? rollbackMut.mutate(m.id) : promoteMut.mutate(m.id)
              }
              className="inline-flex items-center gap-1 rounded bg-bs-success px-2 py-0.5 text-[11px] font-semibold text-white"
            >
              {m.status === "RETIRED" && <RotateCcw className="w-3 h-3" />}
              {m.status === "RETIRED" ? "Rollback" : "Promote"}
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="ML Model Lifecycle, Comparison & Drift Monitoring"
        subtitle="Chronological holdout evaluation across Logistic Regression, Random Forest, XGBoost, Isolation Forest, and Deterministic Rules with SHA-256 artifact digests."
        badge={<SimulationIndicator />}
      />

      {statusMsg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {statusMsg}
        </div>
      )}

      {canTrainModels && (
        <DashboardPanel
          title="Model Training & Benchmark Pipeline"
          headerActions={<BarChart3 className="w-4 h-4 text-bs-accent" />}
        >
          <form onSubmit={(e) => trainMut.mutate(e)} className="flex flex-wrap items-end gap-3 text-xs">
            <div>
              <label className="block text-[11px] text-bs-muted mb-1">Dataset Profile</label>
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              >
                <option value="micro">Micro (~1,000 txns)</option>
                <option value="small">Small (~5,000 txns)</option>
                <option value="standard">Standard (~100,000 txns)</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-bs-muted mb-1">Random Seed</label>
              <input
                type="number"
                value={seed}
                onChange={(e) => setSeed(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 w-28 font-mono text-bs-primary"
              />
            </div>
            <div>
              <label className="block text-[11px] text-bs-muted mb-1">Fraud Prevalence</label>
              <select
                value={prevalence}
                onChange={(e) => setPrevalence(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
              >
                <option value="0.005">0.5%</option>
                <option value="0.01">1.0%</option>
                <option value="0.02">2.0%</option>
              </select>
            </div>
            <button
              type="submit"
              disabled={trainMut.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 text-white px-3.5 py-1.5 font-semibold"
            >
              <Play className="w-3.5 h-3.5" />
              {trainMut.isPending ? "Training 5 Models..." : "Train & Compare Models"}
            </button>
            <button
              type="button"
              disabled={datasetMut.isPending}
              onClick={() => datasetMut.mutate()}
              className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-3 py-1.5 hover:bg-bs-hover text-bs-primary"
            >
              <Database className="w-3.5 h-3.5" />
              Generate Dataset Only
            </button>
          </form>
        </DashboardPanel>
      )}

      <DashboardPanel title="Registered Models & Held-Out Test Performance" noPadding>
        <DataTable
          rows={models}
          columns={modelCols}
          rowKey={(m) => m.id}
          selectedRowId={selectedModelId}
          emptyTitle="No Models Trained Yet"
          emptyDescription="Run the training pipeline above to evaluate all 5 model families."
        />
      </DashboardPanel>

      {detailMetricsQ.data && testSplit && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <DashboardPanel title={`Confusion Matrix · ${detailMetricsQ.data.model_name}`}>
            <div className="grid grid-cols-2 gap-2 text-center font-mono">
              <div className="rounded border border-bs-success/40 bg-bs-success/10 p-3">
                <div className="text-[10px] text-bs-muted">True Neg (TN)</div>
                <div className="text-lg font-bold text-bs-success">{testSplit.confusion_matrix.tn}</div>
              </div>
              <div className="rounded border border-bs-medium/40 bg-bs-medium/10 p-3">
                <div className="text-[10px] text-bs-muted">False Pos (FP)</div>
                <div className="text-lg font-bold text-bs-medium">{testSplit.confusion_matrix.fp}</div>
              </div>
              <div className="rounded border border-bs-critical/40 bg-bs-critical/10 p-3">
                <div className="text-[10px] text-bs-muted">False Neg (FN)</div>
                <div className="text-lg font-bold text-bs-critical">{testSplit.confusion_matrix.fn}</div>
              </div>
              <div className="rounded border border-bs-accent/40 bg-bs-accent/10 p-3">
                <div className="text-[10px] text-bs-muted">True Pos (TP)</div>
                <div className="text-lg font-bold text-bs-accent">{testSplit.confusion_matrix.tp}</div>
              </div>
            </div>
            {detailMetricsQ.data.feature_importance.length > 0 && (
              <div className="space-y-1 pt-3 mt-3 border-t border-bs-border text-xs">
                <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                  Global Feature Importance
                </div>
                {detailMetricsQ.data.feature_importance.slice(0, 6).map((fi) => (
                  <div key={fi.feature} className="flex justify-between font-mono text-[11px]">
                    <span className="text-bs-primary">{fi.feature}</span>
                    <span className="text-bs-secondary">{fi.importance.toFixed(4)}</span>
                  </div>
                ))}
              </div>
            )}
          </DashboardPanel>

          <CurvePlot
            title="ROC Curve (Held-Out Test)"
            points={testSplit.curves.roc || []}
            xKey="fpr"
            yKey="tpr"
            colorVar="--bs-accent"
          />
          <CurvePlot
            title="Precision-Recall Curve (Held-Out Test)"
            points={testSplit.curves.pr || []}
            xKey="recall"
            yKey="precision"
            colorVar="--bs-high"
          />
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DashboardPanel
          title="Model & Data Drift Monitoring (PSI / JS / KS)"
          headerActions={
            <div className="flex items-center gap-2">
              <input
                type="number"
                step="0.5"
                value={shiftMult}
                onChange={(e) => setShiftMult(e.target.value)}
                aria-label="Drift shift multiplier"
                className="w-16 rounded border border-bs-border bg-bs-elevated px-2 py-1 font-mono text-xs text-bs-primary"
              />
              <button
                type="button"
                onClick={() => driftMut.mutate()}
                disabled={driftMut.isPending}
                className="inline-flex items-center gap-1 rounded bg-bs-high px-2.5 py-1 text-xs font-semibold text-white"
              >
                <TrendingUp className="w-3.5 h-3.5" /> Run Drift Check
              </button>
            </div>
          }
        >
          {(driftQ.data?.metrics || []).length === 0 ? (
            <EmptyState title="No Drift Checks Executed" description="Run drift check above to measure distribution shift." />
          ) : (
            <div className="space-y-2 text-xs">
              {(driftQ.data?.metrics || []).slice(0, 4).map((dm) => (
                <div key={String(dm.id)} className="soc-panel-elevated p-2.5 flex justify-between items-center">
                  <div>
                    <div className="font-semibold text-bs-primary">
                      Window: <code className="font-mono">{String(dm.window_label)}</code>
                    </div>
                    <div className="text-bs-muted font-mono text-[11px]">
                      JS={String(dm.js_divergence_score)} · KS p={String(dm.ks_pvalue_min)}
                    </div>
                  </div>
                  <StatusBadge status={dm.drift_detected ? "FAILED" : "LIVE_LAB_VERIFIED"} />
                </div>
              ))}
            </div>
          )}
        </DashboardPanel>

        <DashboardPanel title="Registered Fraud Dataset Versions">
          {(datasetsQ.data || []).length === 0 ? (
            <EmptyState title="No Datasets Generated" />
          ) : (
            <div className="space-y-2 text-xs">
              {(datasetsQ.data || []).slice(0, 5).map((ds) => (
                <div key={String(ds.id)} className="soc-panel-elevated p-2.5 flex justify-between">
                  <div>
                    <div className="font-mono font-semibold text-bs-primary">{String(ds.dataset_tag)}</div>
                    <div className="text-bs-secondary text-[11px]">
                      Split {String(ds.train_rows)}/{String(ds.val_rows)}/{String(ds.test_rows)} · Seed{" "}
                      {String(ds.seed)}
                    </div>
                  </div>
                  <div className="text-right font-mono text-[10px] text-bs-muted">
                    <div>{String(ds.fingerprint_sha256).slice(0, 12)}...</div>
                    <div>{formatTimestamp(String(ds.created_at), timezone)}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </DashboardPanel>
      </div>
    </div>
  );
}
