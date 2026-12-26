import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Database, Layers, Server, Sliders } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function GraphAnalyticsAdminView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [selectedCommId, setSelectedCommId] = useState("");
  const [mlProfile, setMlProfile] = useState<"micro" | "small">("micro");
  const [mlResult, setMlResult] = useState<Record<string, unknown> | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const canRead = currentUser.permissions.includes("graph:read");
  const canWrite = currentUser.permissions.includes("graph:write");
  const canAdmin = currentUser.permissions.includes("graph:admin");

  const detectionsQ = useQuery({
    queryKey: ["graph-detections"],
    queryFn: () => api.listGraphDetections(),
    enabled: canRead,
  });

  const communitiesQ = useQuery({
    queryKey: ["graph-communities"],
    queryFn: api.listGraphCommunities,
    enabled: canRead,
  });

  const commDetailQ = useQuery({
    queryKey: ["graph-community-detail", selectedCommId],
    queryFn: () => api.getCommunityDetail(selectedCommId),
    enabled: canRead && Boolean(selectedCommId),
  });

  const policiesQ = useQuery({
    queryKey: ["graph-policies"],
    queryFn: api.listGraphPolicies,
    enabled: canRead,
  });

  const healthQ = useQuery({
    queryKey: ["graph-health"],
    queryFn: api.getGraphHealth,
    enabled: canRead,
  });

  const mlEvalMut = useMutation({
    mutationFn: () => api.runGraphMlEval(mlProfile, 20261226),
    onSuccess: (res) => {
      setMlResult(res);
      setStatusMsg("Experimental community-isolated Graph ML comparison completed.");
    },
    onError: (err: Error) => setStatusMsg(`ML eval failed: ${err.message}`),
  });

  const toggleShadowMut = useMutation({
    mutationFn: ({ id, nextShadow }: { id: string; nextShadow: boolean }) =>
      api.updateGraphPolicy(id, {
        shadow_mode: nextShadow,
        approved_for_decisioning: !nextShadow,
        change_reason: `Admin toggled shadow_mode=${String(nextShadow)}`,
      }),
    onSuccess: () => {
      setStatusMsg("Graph risk policy governance state updated.");
      qc.invalidateQueries({ queryKey: ["graph-policies"] });
    },
  });

  if (!canRead) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-300">
        Access denied: <code>graph:read</code> permission is required.
      </div>
    );
  }

  const neo = (healthQ.data?.neo4j || {}) as Record<string, unknown>;
  const comparisons = (mlResult?.comparisons || []) as Array<Record<string, unknown>>;

  return (
    <div className="space-y-6 text-xs">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Layers className="w-5 h-5 text-sky-400" />
          Communities, 15 Mule Detections, Neo4j Health &amp; Graph ML Lab
        </h1>
        <p className="text-xs text-slate-400">
          Inspect Louvain account communities, centrality metrics, legitimate alternatives, shadow-mode graph risk policies, and experimental Transaction vs Graph ML comparisons.
        </p>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-2 text-sky-200">
          {statusMsg}
        </div>
      )}

      {/* Neo4j CE Integration Health & Graph Risk Policies */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Server className="w-4 h-4 text-sky-400" />
            Graph Engine &amp; Neo4j Community Edition Status
          </h2>
          <div className="grid grid-cols-2 gap-2 rounded bg-slate-100 dark:bg-soc-bg p-3">
            <div>
              <div className="text-slate-400">Profile A Engine</div>
              <div className="font-mono font-bold text-emerald-400">
                {String(healthQ.data?.networkx_engine || "HEALTHY")} (NetworkX)
              </div>
            </div>
            <div>
              <div className="text-slate-400">Profile B Neo4j CE</div>
              <div className="font-mono font-bold text-amber-400">
                {String(neo.status || "UNCONFIGURED")}
              </div>
            </div>
          </div>
          <div className="text-[11px] text-slate-400">{String(neo.message || neo.mode || "")}</div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-sky-400" />
            Graph Risk Policies (Shadow Mode Control)
          </h2>
          {(policiesQ.data || []).map((pol) => (
            <div
              key={pol.id}
              className="rounded border border-slate-200 dark:border-soc-border p-3 flex items-center justify-between gap-2"
            >
              <div>
                <div className="font-semibold">
                  {pol.name} (v{pol.current_version})
                </div>
                <div className="font-mono text-[11px] text-slate-400">
                  Shadow Mode: {pol.shadow_mode ? "TRUE" : "FALSE"} · Approved for Decisioning:{" "}
                  {pol.approved_for_decisioning ? "YES" : "NO"}
                </div>
              </div>
              {canAdmin && (
                <button
                  onClick={() => toggleShadowMut.mutate({ id: pol.id, nextShadow: !pol.shadow_mode })}
                  className="px-2.5 py-1 rounded bg-sky-600 text-white font-medium"
                >
                  {pol.shadow_mode ? "Approve Decisioning" : "Revert to Shadow"}
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Communities + Centrality Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Louvain Communities</h2>
          <div className="max-h-72 overflow-y-auto divide-y divide-slate-200/60 dark:divide-soc-border/60">
            {(communitiesQ.data || []).length === 0 ? (
              <div className="py-4 text-center text-slate-400">
                No communities computed yet. Run 15-Rule Analytics in Graph Explorer.
              </div>
            ) : (
              (communitiesQ.data || []).map((c) => (
                <button
                  key={c.id}
                  onClick={() => setSelectedCommId(c.id)}
                  className="w-full text-left py-2 px-2 hover:bg-slate-100 dark:hover:bg-soc-panel rounded flex justify-between items-center"
                >
                  <div>
                    <div className="font-mono font-semibold">
                      {c.community_code} ({c.member_count} accts · density {c.density})
                    </div>
                    <div className="text-slate-400 text-[11px]">
                      Volume: {formatInrFromPaise(c.total_volume_paise)}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      c.is_suspicious
                        ? "bg-rose-500/20 text-rose-400"
                        : "bg-emerald-500/20 text-emerald-400"
                    }`}
                  >
                    {c.is_suspicious ? "SUSPICIOUS" : "NORMAL"}
                  </span>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Community Member Centralities</h2>
          {!commDetailQ.data ? (
            <div className="py-8 text-center text-slate-400">
              Select a community on the left to inspect PageRank, Betweenness &amp; Degree counts.
            </div>
          ) : (
            <div className="overflow-x-auto max-h-72">
              <table className="w-full text-left">
                <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                  <tr>
                    <th className="py-1.5 pr-2">Account</th>
                    <th className="py-1.5 pr-2">PageRank</th>
                    <th className="py-1.5 pr-2">Betweenness</th>
                    <th className="py-1.5">In / Out</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60 font-mono text-[11px]">
                  {((commDetailQ.data.members || []) as Array<Record<string, unknown>>).map((m) => (
                    <tr key={String(m.entity_id)}>
                      <td className="py-1.5 pr-2">{String(m.label)}</td>
                      <td className="py-1.5 pr-2">{String(m.pagerank)}</td>
                      <td className="py-1.5 pr-2">{String(m.betweenness)}</td>
                      <td className="py-1.5">
                        {String(m.in_degree)} / {String(m.out_degree)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Experimental Graph ML vs Transaction-Only Evaluation */}
      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold flex items-center gap-1.5">
              <Cpu className="w-4 h-4 text-sky-400" />
              Experimental Graph ML Comparison (Community-Isolated Unseen Cohort)
            </h2>
            <div className="text-[11px] text-slate-400">
              Evaluates Transaction-only vs Graph-only vs Combined Transaction+Graph on held-out synthetic communities.
            </div>
          </div>
          {canWrite && (
            <div className="flex items-center gap-2">
              <select
                value={mlProfile}
                onChange={(e) => setMlProfile(e.target.value as "micro" | "small")}
                className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
              >
                <option value="micro">Micro (120 accts / 1k txns)</option>
                <option value="small">Small (1.5k accts / 10k txns)</option>
              </select>
              <button
                onClick={() => mlEvalMut.mutate()}
                disabled={mlEvalMut.isPending}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-sky-600 text-white font-medium"
              >
                <Database className="w-3.5 h-3.5" />
                {mlEvalMut.isPending ? "Evaluating..." : "Run Experiment"}
              </button>
            </div>
          )}
        </div>

        {comparisons.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="py-1.5 pr-3">Model Variant</th>
                  <th className="py-1.5 pr-3">Precision</th>
                  <th className="py-1.5 pr-3">Recall</th>
                  <th className="py-1.5 pr-3">F1</th>
                  <th className="py-1.5 pr-3">PR-AUC</th>
                  <th className="py-1.5 pr-3">FPR</th>
                  <th className="py-1.5">Legit Hub FPR</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60 font-mono text-[11px]">
                {comparisons.map((row) => (
                  <tr key={String(row.variant)}>
                    <td className="py-1.5 pr-3 font-semibold">{String(row.variant)}</td>
                    <td className="py-1.5 pr-3">{String(row.precision)}</td>
                    <td className="py-1.5 pr-3">{String(row.recall)}</td>
                    <td className="py-1.5 pr-3">{String(row.f1_score)}</td>
                    <td className="py-1.5 pr-3">{String(row.pr_auc ?? "N/A")}</td>
                    <td className="py-1.5 pr-3">{String(row.fpr)}</td>
                    <td className="py-1.5 text-amber-400">{String(row.legitimate_hub_fpr)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 15-Category Mule Detections */}
      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <h2 className="text-sm font-semibold">Mule Graph Detections &amp; Legitimate Alternatives</h2>
        <div className="space-y-2">
          {(detectionsQ.data || []).length === 0 ? (
            <div className="text-slate-400">No mule graph detections recorded yet.</div>
          ) : (
            (detectionsQ.data || []).slice(0, 12).map((d) => (
              <div
                key={d.id}
                className="rounded border border-slate-200 dark:border-soc-border p-3 space-y-1"
              >
                <div className="flex justify-between font-mono font-semibold">
                  <span>
                    {d.rule_code} · {d.category} ({d.severity})
                  </span>
                  <span className="text-slate-400">{formatTimestamp(d.detected_at)}</span>
                </div>
                <div>{d.risk_indicators.join("; ")}</div>
                <div className="text-[11px] text-amber-300">
                  Alternative explanation: {d.legitimate_alternatives}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
