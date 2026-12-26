import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import { Download, GitBranch, Maximize2, Network, Play, RefreshCw, Search, ShieldAlert, ZoomIn, ZoomOut } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  EntityDetails,
  GraphLegend,
  JsonViewer,
  MetricCard,
  PageHeader,
  PermissionGuard,
  RiskIndicator,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { EntityResolutionItem, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function MuleGraphExplorerView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { theme, timezone } = useSocWorkspace();
  const cyContainerRef = useRef<HTMLDivElement | null>(null);
  const cyInstanceRef = useRef<cytoscape.Core | null>(null);

  const [entityType, setEntityType] = useState("ACCOUNT");
  const [search, setSearch] = useState("");
  const [selectedEntityId, setSelectedEntityId] = useState("");
  const [depth, setDepth] = useState(2);
  const [relFilter, setRelFilter] = useState("");
  const [targetEntityId, setTargetEntityId] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [selectedNodeMeta, setSelectedNodeMeta] = useState<{
    id: string;
    label: string;
    entity_type: string;
    risk_score: number;
  } | null>(null);
  const [exportedSnap, setExportedSnap] = useState<unknown | null>(null);

  const canRead = currentUser.permissions.includes("graph:read");
  const canWrite = currentUser.permissions.includes("graph:write");
  const canExport = currentUser.permissions.includes("graph:export");
  const canAdmin = currentUser.permissions.includes("graph:admin");

  const overviewQ = useQuery({
    queryKey: ["graph-overview"],
    queryFn: api.getGraphOverview,
    enabled: canRead,
    refetchInterval: 20000,
  });

  const entitiesQ = useQuery({
    queryKey: ["graph-entities", entityType, search],
    queryFn: () => api.listGraphEntities(entityType, search, 1),
    enabled: canRead,
  });

  const neighborhoodQ = useQuery({
    queryKey: ["graph-neighborhood", selectedEntityId, depth, relFilter],
    queryFn: () => api.getEntityNeighbors(selectedEntityId, depth, relFilter),
    enabled: canRead && Boolean(selectedEntityId),
  });

  const erQ = useQuery({
    queryKey: ["entity-resolution"],
    queryFn: api.listEntityResolution,
    enabled: canRead,
  });

  const reconcileQ = useQuery({
    queryKey: ["graph-reconcile"],
    queryFn: api.reconcileGraph,
    enabled: canRead,
  });

  const syncMut = useMutation({
    mutationFn: (rebuild: boolean) => api.syncGraph(rebuild),
    onSuccess: (res) => {
      setStatusMsg(
        `Graph synced (${String(res.total_entities)} entities, ${String(res.total_relationships)} edges in ${String(res.duration_ms)} ms).`,
      );
      qc.invalidateQueries({ queryKey: ["graph-overview"] });
      qc.invalidateQueries({ queryKey: ["graph-entities"] });
      qc.invalidateQueries({ queryKey: ["graph-reconcile"] });
      qc.invalidateQueries({ queryKey: ["entity-resolution"] });
    },
    onError: (err: Error) => setStatusMsg(`Sync error: ${err.message}`),
  });

  const runJobMut = useMutation({
    mutationFn: (simulateFail: boolean) => api.runGraphAnalytics(720, simulateFail),
    onSuccess: (res) => {
      setStatusMsg(
        `Analytics job ${String(res.job_code)} (${String(res.status)}): ${String(res.communities_found ?? 0)} communities, ${String(res.new_detections ?? 0)} new detections.`,
      );
      qc.invalidateQueries({ queryKey: ["graph-overview"] });
      qc.invalidateQueries({ queryKey: ["graph-detections"] });
      qc.invalidateQueries({ queryKey: ["graph-communities"] });
    },
    onError: (err: Error) => setStatusMsg(`Analytics error: ${err.message}`),
  });

  const pathMut = useMutation({
    mutationFn: () => api.searchGraphPaths(selectedEntityId, targetEntityId, 4),
    onSuccess: (res) => {
      setStatusMsg(`Bounded path search found ${String(res.count || 0)} paths (depth <= 4).`);
    },
    onError: (err: Error) => setStatusMsg(`Path search error: ${err.message}`),
  });

  const erReviewMut = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "CONFIRMED" | "REJECTED_LEGITIMATE" }) =>
      api.reviewEntityResolution(id, decision, "Reviewed via Graph Explorer"),
    onSuccess: () => {
      setStatusMsg("Entity resolution link decision recorded.");
      qc.invalidateQueries({ queryKey: ["entity-resolution"] });
    },
  });

  const exportMut = useMutation({
    mutationFn: () => api.exportBoundedGraph(selectedEntityId),
    onSuccess: (res) => setExportedSnap(res),
  });

  useEffect(() => {
    const container = cyContainerRef.current;
    const sub = neighborhoodQ.data;
    if (!container || !sub) return;

    const isDark = theme === "dark";
    const textColor = isDark ? "#E6EDF3" : "#1F2937";
    const edgeColor = isDark ? "#4B5B70" : "#94A3B8";
    const arrowColor = isDark ? "#00A9E5" : "#007CA8";

    try {
      const elements = [
        ...sub.nodes.map((n) => ({
          data: {
            id: n.id,
            label: n.label,
            entity_type: n.entity_type,
            risk_score: n.risk_score,
          },
        })),
        ...sub.edges.map((e) => ({
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            rel_type: e.rel_type,
            label:
              e.rel_type === "TRANSFERRED_TO"
                ? `${e.rel_type} (${formatInrFromPaise(e.total_amount_paise)})`
                : e.rel_type,
          },
        })),
      ];

      const cy = cytoscape({
        container,
        elements,
        style: [
          {
            selector: "node",
            style: {
              "background-color": (ele) => {
                const t = ele.data("entity_type");
                const r = Number(ele.data("risk_score") || 0);
                if (r >= 70) return "#E53935";
                if (t === "SECURITY_ALERT") return "#F28C28";
                if (t === "DEVICE" || t === "IP_ADDRESS") return "#EAC54F";
                if (t === "ACCOUNT") return "#00A9E5";
                return "#65A637";
              },
              label: "data(label)",
              color: textColor,
              "font-size": "10px",
              "text-valign": "bottom",
              "text-margin-y": 4,
              width: 26,
              height: 26,
            },
          },
          {
            selector: "edge",
            style: {
              width: 2,
              "line-color": edgeColor,
              "line-style": (ele) =>
                ele.data("rel_type") === "SHARES_IDENTIFIER" ? "dashed" : "solid",
              "target-arrow-color": arrowColor,
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              label: "data(label)",
              "font-size": "8px",
              color: isDark ? "#9BA8B8" : "#526171",
            },
          },
        ],
        layout: { name: "cose", animate: false, padding: 20 },
      });

      cy.on("tap", "node", (evt) => {
        const d = evt.target.data();
        setSelectedNodeMeta({
          id: String(d.id),
          label: String(d.label),
          entity_type: String(d.entity_type),
          risk_score: Number(d.risk_score || 0),
        });
        setSelectedEntityId(String(d.id));
      });

      cyInstanceRef.current = cy;
      return () => {
        cyInstanceRef.current = null;
        cy.destroy();
      };
    } catch {
      // Headless / test environment fallback when canvas layout is unavailable
    }
  }, [neighborhoodQ.data, theme]);

  if (!canRead) {
    return (
      <PermissionGuard user={currentUser} required="graph:read">
        <></>
      </PermissionGuard>
    );
  }

  const ov = overviewQ.data;
  const entities = entitiesQ.data?.items || [];
  const rec = (reconcileQ.data?.reconciliation || {}) as Record<string, unknown>;

  const erCols: DataColumn<EntityResolutionItem>[] = [
    { key: "code", header: "Link ID", mono: true, render: (i) => i.link_code },
    { key: "type", header: "Shared Attribute", mono: true, render: (i) => i.shared_attribute_type },
    { key: "reason", header: "Link Rationale", render: (i) => i.link_reason },
    { key: "ctx", header: "Legitimate Alternative", render: (i) => <span className="text-bs-secondary">{i.legitimate_context}</span> },
    { key: "conf", header: "Confidence", align: "right", mono: true, render: (i) => `${(i.confidence * 100).toFixed(0)}%` },
    { key: "status", header: "Review State", render: (i) => <StatusBadge status={i.status} /> },
    {
      key: "review",
      header: "Analyst Action",
      align: "right",
      render: (item) =>
        canWrite ? (
          <div className="inline-flex gap-1.5">
            <button
              type="button"
              onClick={() => erReviewMut.mutate({ id: item.id, decision: "CONFIRMED" })}
              className="rounded bg-bs-high px-2 py-0.5 text-[11px] font-medium text-white"
            >
              Confirm Link
            </button>
            <button
              type="button"
              onClick={() => erReviewMut.mutate({ id: item.id, decision: "REJECTED_LEGITIMATE" })}
              className="rounded bg-bs-success px-2 py-0.5 text-[11px] font-medium text-white"
            >
              Legitimate
            </button>
          </div>
        ) : null,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Mule Account Intelligence & Financial Graph"
        subtitle="Bounded Cytoscape.js network investigation workspace powered by NetworkX (Profile A) and optional Neo4j CE (Profile B). Solid edges = observed ledger transfers; dashed edges = inferred shared attributes."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex flex-wrap gap-2 text-xs">
            {canWrite && (
              <>
                <button
                  type="button"
                  onClick={() => syncMut.mutate(false)}
                  disabled={syncMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 text-white px-3 py-1.5 font-semibold"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Incremental Sync
                </button>
                <button
                  type="button"
                  onClick={() => syncMut.mutate(true)}
                  disabled={syncMut.isPending}
                  className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 hover:bg-bs-hover text-bs-primary"
                >
                  Rebuild Graph
                </button>
                <button
                  type="button"
                  onClick={() => runJobMut.mutate(false)}
                  disabled={runJobMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded bg-bs-success hover:opacity-90 text-white px-3 py-1.5 font-semibold"
                >
                  <Play className="w-3.5 h-3.5" />
                  Run 15-Rule Analytics
                </button>
              </>
            )}
            {canAdmin && (
              <button
                type="button"
                onClick={() => runJobMut.mutate(true)}
                className="rounded border border-bs-medium/40 bg-bs-medium/10 text-bs-medium px-2.5 py-1.5"
              >
                Simulate Graph Outage
              </button>
            )}
          </div>
        }
      />

      {statusMsg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {statusMsg}
        </div>
      )}

      {ov && (
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          <MetricCard
            label="Entities / Edges"
            value={`${ov.total_entities} / ${ov.total_relationships}`}
            icon={<Network className="w-4 h-4" />}
          />
          <MetricCard label="Analysed Accounts" value={ov.analysed_accounts} />
          <MetricCard
            label="High-Risk Accounts"
            value={ov.accounts_requiring_investigation}
            tone={ov.accounts_requiring_investigation > 0 ? "critical" : "default"}
          />
          <MetricCard label="Suspicious Clusters" value={ov.suspicious_communities} tone="high" />
          <MetricCard label="Open AML Cases" value={ov.open_aml_cases} tone="accent" />
          <MetricCard
            label="Ledger Parity / Neo4j"
            value={rec.is_reconciled ? "RECONCILED" : "PENDING"}
            subvalue={`Neo4j: ${ov.neo4j_status}`}
            tone={rec.is_reconciled ? "success" : "medium"}
          />
        </div>
      )}

      {/* 3-Column Investigation Workspace (§14): Left Search | Center Graph | Right Entity Details */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <DashboardPanel
          className="xl:col-span-3"
          title="Search & Graph Filters"
          headerActions={<Search className="w-4 h-4 text-bs-accent" />}
        >
          <div className="space-y-2.5 text-xs">
            <select
              aria-label="Entity type filter"
              value={entityType}
              onChange={(e) => setEntityType(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
            >
              <option value="ACCOUNT">ACCOUNT</option>
              <option value="CUSTOMER">CUSTOMER</option>
              <option value="DEVICE">DEVICE</option>
              <option value="IP_ADDRESS">IP_ADDRESS</option>
              <option value="BENEFICIARY">BENEFICIARY</option>
              <option value="SECURITY_ALERT">SECURITY_ALERT</option>
            </select>
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter label or ID..."
              className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
            />
            <div className="max-h-72 overflow-y-auto divide-y divide-bs-border/60">
              {entities.length === 0 ? (
                <div className="py-4 text-center text-bs-muted">
                  No graph entities matched. Click Incremental Sync.
                </div>
              ) : (
                entities.map((ent) => (
                  <button
                    key={ent.id}
                    type="button"
                    onClick={() => {
                      setSelectedEntityId(ent.id);
                      setSelectedNodeMeta({
                        id: ent.id,
                        label: ent.label,
                        entity_type: ent.entity_type,
                        risk_score: ent.risk_score,
                      });
                    }}
                    className={`w-full text-left py-2 px-2 rounded flex justify-between items-center transition ${
                      selectedEntityId === ent.id ? "bg-bs-navSelected" : "hover:bg-bs-hover"
                    }`}
                  >
                    <div className="truncate pr-2">
                      <div className="font-mono font-semibold text-bs-primary truncate">{ent.label}</div>
                      <div className="text-[10px] text-bs-muted">
                        {ent.entity_type} · {formatTimestamp(ent.last_seen_at, timezone)}
                      </div>
                    </div>
                    <RiskIndicator score={ent.risk_score} />
                  </button>
                ))
              )}
            </div>
          </div>
        </DashboardPanel>

        <DashboardPanel
          className="xl:col-span-6"
          title="Interactive Financial Graph (Bounded &lt;= 80 Nodes)"
          headerActions={
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <select
                aria-label="Hop depth"
                value={depth}
                onChange={(e) => setDepth(Number(e.target.value))}
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-bs-primary"
              >
                <option value={1}>1 Hop</option>
                <option value={2}>2 Hops</option>
                <option value={3}>3 Hops</option>
              </select>
              <select
                aria-label="Relationship filter"
                value={relFilter}
                onChange={(e) => setRelFilter(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-bs-primary"
              >
                <option value="">All Edges</option>
                <option value="TRANSFERRED_TO">TRANSFERRED_TO</option>
                <option value="USED_DEVICE">USED_DEVICE</option>
                <option value="ACCESSED_FROM">ACCESSED_FROM</option>
                <option value="SHARES_IDENTIFIER">SHARES_IDENTIFIER</option>
                <option value="ASSOCIATED_WITH_ALERT">ASSOCIATED_WITH_ALERT</option>
              </select>
              <button
                type="button"
                aria-label="Zoom in"
                onClick={() => cyInstanceRef.current?.zoom((cyInstanceRef.current?.zoom() || 1) * 1.2)}
                className="rounded border border-bs-border bg-bs-elevated p-1 text-bs-primary hover:bg-bs-hover"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                aria-label="Zoom out"
                onClick={() => cyInstanceRef.current?.zoom((cyInstanceRef.current?.zoom() || 1) * 0.8)}
                className="rounded border border-bs-border bg-bs-elevated p-1 text-bs-primary hover:bg-bs-hover"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                aria-label="Reset graph zoom"
                onClick={() => cyInstanceRef.current?.fit()}
                className="rounded border border-bs-border bg-bs-elevated p-1 text-bs-primary hover:bg-bs-hover"
              >
                <Maximize2 className="w-3.5 h-3.5" />
              </button>
            </div>
          }
        >
          <div
            ref={cyContainerRef}
            className="w-full h-80 rounded border border-bs-border bg-bs-app"
          />
          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
            <GraphLegend
              items={[
                { label: "High Risk (>=70)", color: "#E53935" },
                { label: "Account Node", color: "#00A9E5" },
                { label: "Security Alert", color: "#F28C28", shape: "diamond" },
                { label: "Device / IP", color: "#EAC54F", shape: "square" },
                { label: "Customer / Bene", color: "#65A637" },
              ]}
            />
            {neighborhoodQ.data && (
              <span className="font-mono text-[11px] text-bs-muted">
                {neighborhoodQ.data.nodes.length} nodes · {neighborhoodQ.data.edges.length} edges
              </span>
            )}
          </div>
        </DashboardPanel>

        <DashboardPanel
          className="xl:col-span-3"
          title="Selected Entity Details"
          headerActions={<GitBranch className="w-4 h-4 text-bs-accent" />}
        >
          <div className="space-y-3 text-xs">
            {selectedNodeMeta ? (
              <EntityDetails
                entityType={selectedNodeMeta.entity_type}
                entityId={selectedNodeMeta.label}
                riskScore={selectedNodeMeta.risk_score}
                metadata={[
                  { label: "Graph UUID", value: selectedNodeMeta.id },
                  { label: "Depth Window", value: `${depth} hop(s)` },
                ]}
              />
            ) : (
              <div className="text-bs-muted">
                Select any entity on the left or click a graph node to inspect connections.
              </div>
            )}

            {selectedEntityId && (
              <div className="space-y-2 pt-2 border-t border-bs-border">
                <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                  Bounded Shortest Path (&lt;= 4 Hops)
                </div>
                <input
                  type="text"
                  value={targetEntityId}
                  onChange={(e) => setTargetEntityId(e.target.value)}
                  placeholder="Target Entity ID..."
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => pathMut.mutate()}
                    className="flex-1 rounded bg-bs-accent hover:opacity-90 px-2.5 py-1.5 text-white font-semibold"
                  >
                    Find Paths
                  </button>
                  {canExport && (
                    <button
                      type="button"
                      onClick={() => exportMut.mutate()}
                      className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary hover:bg-bs-hover"
                    >
                      <Download className="w-3.5 h-3.5" /> Export
                    </button>
                  )}
                </div>
              </div>
            )}

            {Boolean(exportedSnap) && <JsonViewer data={exportedSnap} title="Bounded Subgraph Snapshot" />}
          </div>
        </DashboardPanel>
      </div>

      <DashboardPanel
        title="Entity Resolution & Shared Infrastructure Queue (Never Auto-Merges Customers)"
        headerActions={<ShieldAlert className="w-4 h-4 text-bs-high" />}
        noPadding
      >
        <DataTable
          rows={erQ.data || []}
          columns={erCols}
          rowKey={(i) => i.id}
          emptyTitle="No Proposed Entity Resolution Links"
        />
      </DashboardPanel>
    </div>
  );
}
