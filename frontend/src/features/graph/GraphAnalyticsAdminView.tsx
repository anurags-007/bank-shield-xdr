import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Database, Layers, Server, Sliders } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  EmptyState,
  PageHeader,
  PermissionGuard,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function GraphAnalyticsAdminView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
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
      <PermissionGuard user={currentUser} required="graph:read">
        <></>
      </PermissionGuard>
    );
  }

  const neo = (healthQ.data?.neo4j || {}) as Record<string, unknown>;
  const comparisons = (mlResult?.comparisons || []) as Array<Record<string, unknown>>;

  const memberCols: DataColumn<Record<string, unknown>>[] = [
    { key: "label", header: "Account", mono: true, render: (m) => String(m.label) },
    { key: "pr", header: "PageRank", align: "right", mono: true, render: (m) => String(m.pagerank) },
    { key: "btw", header: "Betweenness", align: "right", mono: true, render: (m) => String(m.betweenness) },
    {
      key: "deg",
      header: "In / Out",
      align: "right",
      mono: true,
      render: (m) => `${String(m.in_degree)} / ${String(m.out_degree)}`,
    },
  ];

  const mlCols: DataColumn<Record<string, unknown>>[] = [
    { key: "var", header: "Model Variant", mono: true, render: (r) => String(r.variant) },
    { key: "prec", header: "Precision", align: "right", mono: true, render: (r) => String(r.precision) },
    { key: "rec", header: "Recall", align: "right", mono: true, render: (r) => String(r.recall) },
    { key: "f1", header: "F1", align: "right", mono: true, render: (r) => String(r.f1_score) },
    { key: "pr", header: "PR-AUC", align: "right", mono: true, render: (r) => String(r.pr_auc ?? "N/A") },
    { key: "fpr", header: "FPR", align: "right", mono: true, render: (r) => String(r.fpr) },
    {
      key: "hub",
      header: "Legit Hub FPR",
      align: "right",
      mono: true,
      render: (r) => <span className="text-bs-high">{String(r.legitimate_hub_fpr)}</span>,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Communities, 15 Mule Detections & Graph ML Lab"
        subtitle="Inspect Louvain clusters, centrality metrics, legitimate alternatives, shadow-mode graph policies, and community-isolated Graph ML validation."
        badge={<SimulationIndicator />}
      />

      {statusMsg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DashboardPanel
          title="Graph Engine & Neo4j CE Connectivity"
          headerActions={<Server className="w-4 h-4 text-bs-accent" />}
        >
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="soc-panel-elevated p-3">
              <div className="text-[10px] text-bs-muted uppercase">Profile A Engine</div>
              <div className="mt-1 font-mono font-bold text-bs-success">
                {String(healthQ.data?.networkx_engine || "HEALTHY")} (NetworkX)
              </div>
            </div>
            <div className="soc-panel-elevated p-3">
              <div className="text-[10px] text-bs-muted uppercase">Profile B Neo4j CE</div>
              <div className="mt-1">
                <StatusBadge status={String(neo.status || "NOT_CONFIGURED")} />
              </div>
            </div>
          </div>
          <div className="mt-2 text-[11px] text-bs-muted">{String(neo.message || neo.mode || "")}</div>
        </DashboardPanel>

        <DashboardPanel
          title="Graph Risk Policies (Shadow Mode Governance)"
          headerActions={<Sliders className="w-4 h-4 text-bs-accent" />}
        >
          <div className="space-y-2 text-xs">
            {(policiesQ.data || []).map((pol) => (
              <div
                key={pol.id}
                className="soc-panel-elevated p-3 flex items-center justify-between gap-2"
              >
                <div>
                  <div className="font-semibold text-bs-primary">
                    {pol.name} (v{pol.current_version})
                  </div>
                  <div className="font-mono text-[11px] text-bs-muted">
                    Shadow Mode: {pol.shadow_mode ? "TRUE" : "FALSE"} · Decisioning:{" "}
                    {pol.approved_for_decisioning ? "APPROVED" : "BLOCKED"}
                  </div>
                </div>
                {canAdmin && (
                  <button
                    type="button"
                    onClick={() => toggleShadowMut.mutate({ id: pol.id, nextShadow: !pol.shadow_mode })}
                    className="rounded bg-bs-accent px-2.5 py-1 text-white font-semibold"
                  >
                    {pol.shadow_mode ? "Approve Decisioning" : "Revert to Shadow"}
                  </button>
                )}
              </div>
            ))}
          </div>
        </DashboardPanel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DashboardPanel
          title="Louvain Account Communities"
          headerActions={<Layers className="w-4 h-4 text-bs-accent" />}
        >
          {(communitiesQ.data || []).length === 0 ? (
            <EmptyState title="No Communities Computed" description="Run 15-Rule Analytics in Mule Account Graph." />
          ) : (
            <div className="max-h-72 overflow-y-auto divide-y divide-bs-border/60 text-xs">
              {(communitiesQ.data || []).map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setSelectedCommId(c.id)}
                  className={`w-full text-left py-2 px-2 rounded flex justify-between items-center ${
                    selectedCommId === c.id ? "bg-bs-navSelected" : "hover:bg-bs-hover"
                  }`}
                >
                  <div>
                    <div className="font-mono font-semibold text-bs-primary">
                      {c.community_code} ({c.member_count} accts · density {c.density})
                    </div>
                    <div className="text-bs-muted text-[11px]">
                      Volume: {formatInrFromPaise(c.total_volume_paise)}
                    </div>
                  </div>
                  <SeverityBadge severity={c.is_suspicious ? "HIGH" : "LOW"} />
                </button>
              ))}
            </div>
          )}
        </DashboardPanel>

        <DashboardPanel title="Community Member Centralities" noPadding>
          {!commDetailQ.data ? (
            <div className="p-4">
              <EmptyState title="Select a Community" description="Inspect PageRank, Betweenness, and In/Out Degree metrics." />
            </div>
          ) : (
            <DataTable
              rows={(commDetailQ.data.members || []) as Array<Record<string, unknown>>}
              columns={memberCols}
              rowKey={(m) => String(m.entity_id)}
            />
          )}
        </DashboardPanel>
      </div>

      <DashboardPanel
        title="Experimental Graph ML vs Transaction-Only Evaluation (Shadow Mode)"
        subtitle="Community-isolated held-out cohort comparing Transaction-only, Graph-only, and Combined models"
        headerActions={
          <div className="flex items-center gap-2 text-xs">
            <Cpu className="w-4 h-4 text-bs-accent" />
            {canWrite && (
              <>
                <select
                  value={mlProfile}
                  onChange={(e) => setMlProfile(e.target.value as "micro" | "small")}
                  className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-bs-primary"
                >
                  <option value="micro">Micro (120 accts / 1k txns)</option>
                  <option value="small">Small (1.5k accts / 10k txns)</option>
                </select>
                <button
                  type="button"
                  onClick={() => mlEvalMut.mutate()}
                  disabled={mlEvalMut.isPending}
                  className="inline-flex items-center gap-1 rounded bg-bs-accent px-3 py-1 text-white font-semibold"
                >
                  <Database className="w-3.5 h-3.5" />
                  {mlEvalMut.isPending ? "Evaluating..." : "Run Experiment"}
                </button>
              </>
            )}
          </div>
        }
      >
        {comparisons.length > 0 ? (
          <DataTable
            rows={comparisons}
            columns={mlCols}
            rowKey={(r) => String(r.variant)}
          />
        ) : (
          <EmptyState title="No Experiment Run Yet" description="Click Run Experiment to compare variants." />
        )}
      </DashboardPanel>

      <DashboardPanel title="Mule Graph Detections & Legitimate Alternatives">
        {(detectionsQ.data || []).length === 0 ? (
          <EmptyState title="No Mule Graph Detections Recorded" />
        ) : (
          <div className="space-y-2 text-xs">
            {(detectionsQ.data || []).slice(0, 12).map((d) => (
              <div key={d.id} className="soc-panel-elevated p-3 space-y-1">
                <div className="flex justify-between items-center font-mono">
                  <span className="font-semibold text-bs-primary">
                    {d.rule_code} · {d.category}
                  </span>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={d.severity} />
                    <span className="text-bs-muted text-[11px]">
                      {formatTimestamp(d.detected_at, timezone)}
                    </span>
                  </div>
                </div>
                <div className="text-bs-primary">{d.risk_indicators.join("; ")}</div>
                <div className="text-[11px] text-bs-medium">
                  Alternative explanation: {d.legitimate_alternatives}
                </div>
              </div>
            ))}
          </div>
        )}
      </DashboardPanel>
    </div>
  );
}
