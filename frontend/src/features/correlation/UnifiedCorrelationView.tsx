import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Network, Play } from "lucide-react";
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

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <Network className="w-5 h-5 text-sky-400" />
            Unified Cyber-Fraud Correlation Engine
          </h1>
          <p className="text-xs text-slate-400">
            Cross-domain temporal correlation, evidence-lineage deduplication, and checkpointed
            replay across SIEM, Fraud ML, ATO, UEBA, Insider, API, Network, Endpoint & Mule Graph.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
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
              onClick={() => setTab(id)}
              className={`px-3 py-1.5 rounded-lg text-xs border ${
                tab === id
                  ? "bg-sky-500/20 border-sky-500/40 text-sky-300"
                  : "border-slate-300 dark:border-soc-border text-slate-400"
              }`}
            >
              {lbl}
            </button>
          ))}
          {canExecute && (
            <button
              disabled={runJobMut.isPending}
              onClick={() => runJobMut.mutate()}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 text-xs font-medium flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              {runJobMut.isPending ? "Correlating..." : "Run Correlation & Consolidate"}
            </button>
          )}
        </div>
      </div>

      {ov && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Unified Signals</div>
            <div className="text-lg font-bold">{ov.unified_signals}</div>
            <div className="text-[11px] text-slate-400">{ov.dependency_groups} root groups</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Correlation Matches</div>
            <div className="text-lg font-bold">{ov.correlation_matches}</div>
            <div className="text-[11px] text-slate-400">{ov.correlation_rules} CORR7 rules</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Investigations</div>
            <div className="text-lg font-bold">{ov.total_investigations}</div>
            <div className="text-[11px] text-rose-400">
              {ov.open_critical_investigations} open critical
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Duplicates Consolidated</div>
            <div className="text-lg font-bold text-emerald-400">
              {ov.duplicate_alerts_consolidated}
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Estimated Exposure</div>
            <div className="text-lg font-bold text-amber-400">
              {formatInrFromPaise(ov.estimated_exposure_paise)}
            </div>
          </div>
        </div>
      )}

      {tab === "overview" && healthQ.data && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 text-xs space-y-2">
          <div className="font-semibold">
            Checkpoint Status: <span className="text-emerald-400">{healthQ.data.checkpoint.status}</span> ·
            Processed Total: {healthQ.data.checkpoint.signals_processed_total}
          </div>
          <div className="text-slate-400">
            Last job: {healthQ.data.checkpoint.last_job_code ?? "None yet"}
          </div>
        </div>
      )}

      {tab === "rules" && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto text-xs">
          <table className="w-full text-left">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="p-3">Rule</th>
                <th className="p-3">Family</th>
                <th className="p-3">Name</th>
                <th className="p-3">Window</th>
                <th className="p-3">Sources</th>
                <th className="p-3">Severity</th>
              </tr>
            </thead>
            <tbody>
              {(rulesQ.data ?? []).map((r) => (
                <tr key={r.id} className="border-b border-slate-200/40 dark:border-soc-border/40">
                  <td className="p-3 font-mono font-semibold">{r.rule_code}</td>
                  <td className="p-3">{r.family}</td>
                  <td className="p-3">{r.name}</td>
                  <td className="p-3">{r.window_seconds}s</td>
                  <td className="p-3 text-slate-400">{r.required_sources.join(" + ")}</td>
                  <td className="p-3 font-bold text-rose-400">{r.severity}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "matches" && (
        <div className="space-y-2 text-xs">
          {(matchesQ.data ?? []).map((m) => (
            <div
              key={m.id}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3 flex justify-between items-center"
            >
              <div>
                <div className="font-semibold">
                  {m.match_code} · {m.rule_code} → {m.primary_entity_type}:{m.primary_entity_id}
                </div>
                <div className="text-slate-400">{m.summary}</div>
              </div>
              <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-semibold">
                {m.severity} · {m.independent_groups_count} roots
              </span>
            </div>
          ))}
        </div>
      )}

      {tab === "lab" && (
        <div className="space-y-3 text-xs">
          {canExecute && (
            <button
              disabled={evalMut.isPending}
              onClick={() => evalMut.mutate()}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 font-medium"
            >
              {evalMut.isPending ? "Evaluating..." : "Run Multi-Seed Ablation Benchmark (10k)"}
            </button>
          )}
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="p-3">Variant</th>
                  <th className="p-3">Seed</th>
                  <th className="p-3">Precision</th>
                  <th className="p-3">Recall</th>
                  <th className="p-3">F1</th>
                  <th className="p-3">FPR</th>
                  <th className="p-3">Consolidation</th>
                </tr>
              </thead>
              <tbody>
                {(healthQ.data?.ablation_metrics ?? []).map((m, idx) => (
                  <tr key={`${m.variant}-${idx}`} className="border-b border-slate-200/40 dark:border-soc-border/40">
                    <td className="p-3 font-medium">{m.variant}</td>
                    <td className="p-3">{m.seed}</td>
                    <td className="p-3">{m.precision}</td>
                    <td className="p-3">{m.recall}</td>
                    <td className="p-3">{m.f1_score}</td>
                    <td className="p-3">{m.fpr}</td>
                    <td className="p-3">{m.consolidation_ratio}x</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
