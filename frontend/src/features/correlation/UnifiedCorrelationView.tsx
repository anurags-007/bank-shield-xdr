import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Network, Play } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  MetricCard,
  PageHeader,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";

export function UnifiedCorrelationView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"overview" | "rules" | "matches" | "lab">("overview");
  const canExecute = currentUser.permissions.includes("correlation:execute");

  const ovQ = useQuery({ queryKey: ["p7-overview"], queryFn: api.getCorrelationOverview });
  const rulesQ = useQuery({ queryKey: ["p7-rules"], queryFn: api.listCorrelationRules });
  const matchesQ = useQuery({ queryKey: ["p7-matches"], queryFn: api.listCorrelationMatches });
  const healthQ = useQuery({ queryKey: ["p7-health"], queryFn: api.getCorrelationHealth });

  const runJobMut = useMutation({
    mutationFn: () => api.runCorrelationJob("INCREMENTAL", 168),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p7-overview"] });
      qc.invalidateQueries({ queryKey: ["p7-matches"] });
      qc.invalidateQueries({ queryKey: ["p7-health"] });
      qc.invalidateQueries({ queryKey: ["p7-investigations"] });
    },
  });

  const evalMut = useMutation({
    mutationFn: () => api.runCorrelationEval("small"),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p7-health"] }),
  });

  const ov = ovQ.data;

  const ruleCols: DataColumn<NonNullable<typeof rulesQ.data>[number]>[] = [
    { key: "code", header: "Rule ID", mono: true, render: (r) => <strong>{r.rule_code}</strong> },
    { key: "fam", header: "Family", mono: true, render: (r) => r.family },
    { key: "name", header: "Correlation Rule", render: (r) => r.name },
    { key: "win", header: "Window", align: "right", mono: true, render: (r) => `${r.window_seconds}s` },
    { key: "src", header: "Required Domains", mono: true, render: (r) => r.required_sources.join(" + ") },
    { key: "sev", header: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Unified Cyber-Fraud Correlation Engine"
        subtitle="Cross-domain temporal correlation, evidence-lineage deduplication, and checkpointed replay across SIEM, Fraud ML, ATO, UEBA, Insider, API, Network, Endpoint & Mule Graph."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex flex-wrap gap-1.5">
            {(
              [
                ["overview", "Overview & Health"],
                ["rules", "CORR7 Rules (28)"],
                ["matches", "Matches"],
                ["lab", "Ablation & Eval Lab"],
              ] as const
            ).map(([id, lbl]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`rounded px-3 py-1.5 text-xs font-medium border ${
                  tab === id
                    ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                    : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
                }`}
              >
                {lbl}
              </button>
            ))}
            {canExecute && (
              <button
                type="button"
                disabled={runJobMut.isPending}
                onClick={() => runJobMut.mutate()}
                className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 text-white px-3 py-1.5 text-xs font-semibold"
              >
                <Play className="w-3.5 h-3.5" />
                {runJobMut.isPending ? "Correlating..." : "Run Correlation & Consolidate"}
              </button>
            )}
          </div>
        }
      />

      {ov && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <MetricCard
            label="Unified Signals"
            value={ov.unified_signals}
            subvalue={`${ov.dependency_groups} independent root groups`}
            icon={<Network className="w-4 h-4" />}
          />
          <MetricCard
            label="Correlation Matches"
            value={ov.correlation_matches}
            subvalue={`${ov.correlation_rules} active CORR7 rules`}
          />
          <MetricCard
            label="Investigations"
            value={ov.total_investigations}
            subvalue={`${ov.open_critical_investigations} open critical`}
            tone={ov.open_critical_investigations > 0 ? "critical" : "default"}
          />
          <MetricCard
            label="Alerts Consolidated"
            value={ov.duplicate_alerts_consolidated}
            subvalue="Evidence-lineage dedup"
            tone="success"
          />
          <MetricCard
            label="Simulated Exposure"
            value={formatInrFromPaise(ov.estimated_exposure_paise)}
            tone="high"
          />
        </div>
      )}

      {tab === "overview" && healthQ.data && (
        <DashboardPanel
          title="Correlation Processing Checkpoint"
          headerActions={<StatusBadge status={healthQ.data.checkpoint.status} />}
        >
          <div className="grid sm:grid-cols-3 gap-3 text-xs font-mono">
            <div className="soc-panel-elevated p-3">
              <div className="text-[10px] text-bs-muted uppercase">Status</div>
              <div className="mt-1 font-semibold text-bs-success">{healthQ.data.checkpoint.status}</div>
            </div>
            <div className="soc-panel-elevated p-3">
              <div className="text-[10px] text-bs-muted uppercase">Signals Processed</div>
              <div className="mt-1 font-semibold text-bs-primary">
                {healthQ.data.checkpoint.signals_processed_total}
              </div>
            </div>
            <div className="soc-panel-elevated p-3">
              <div className="text-[10px] text-bs-muted uppercase">Last Job Code</div>
              <div className="mt-1 font-semibold text-bs-accent">
                {healthQ.data.checkpoint.last_job_code ?? "None yet"}
              </div>
            </div>
          </div>
        </DashboardPanel>
      )}

      {tab === "rules" && (
        <DashboardPanel title="Cross-Domain Correlation Rules" noPadding>
          <DataTable
            rows={rulesQ.data ?? []}
            columns={ruleCols}
            rowKey={(r) => r.id}
            columnSelector
          />
        </DashboardPanel>
      )}

      {tab === "matches" && (
        <div className="space-y-2.5">
          {(matchesQ.data ?? []).map((m) => (
            <DashboardPanel
              key={m.id}
              title={`${m.match_code} · ${m.rule_code} → ${m.primary_entity_type}:${m.primary_entity_id}`}
              headerActions={
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={m.severity} />
                  <span className="font-mono text-[11px] text-bs-secondary">
                    {m.independent_groups_count} independent roots
                  </span>
                </div>
              }
            >
              <p className="text-xs text-bs-primary">{m.summary}</p>
            </DashboardPanel>
          ))}
        </div>
      )}

      {tab === "lab" && (
        <DashboardPanel
          title="Multi-Seed Correlation Ablation Benchmark"
          headerActions={
            canExecute ? (
              <button
                type="button"
                disabled={evalMut.isPending}
                onClick={() => evalMut.mutate()}
                className="rounded bg-bs-accent hover:opacity-90 text-white px-3 py-1 text-xs font-semibold"
              >
                {evalMut.isPending ? "Evaluating..." : "Run Multi-Seed Ablation Benchmark (10k)"}
              </button>
            ) : undefined
          }
          noPadding
        >
          <DataTable
            rows={healthQ.data?.ablation_metrics ?? []}
            columns={[
              { key: "var", header: "Variant", render: (m) => <strong>{m.variant}</strong> },
              { key: "seed", header: "Seed", mono: true, render: (m) => m.seed },
              { key: "prec", header: "Precision", align: "right", mono: true, render: (m) => m.precision },
              { key: "rec", header: "Recall", align: "right", mono: true, render: (m) => m.recall },
              { key: "f1", header: "F1", align: "right", mono: true, render: (m) => m.f1_score },
              { key: "fpr", header: "FPR", align: "right", mono: true, render: (m) => m.fpr },
              { key: "cons", header: "Consolidation", align: "right", mono: true, render: (m) => `${m.consolidation_ratio}x` },
            ]}
            rowKey={(m) => `${m.variant}-${m.seed}`}
          />
        </DashboardPanel>
      )}
    </div>
  );
}
