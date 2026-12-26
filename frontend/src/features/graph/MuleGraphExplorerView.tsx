import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import { Download, GitBranch, Network, Play, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function MuleGraphExplorerView({ currentUser }: Props) {
  const qc = useQueryClient();
  const cyContainerRef = useRef<HTMLDivElement | null>(null);
  const [entityType, setEntityType] = useState("ACCOUNT");
  const [search, setSearch] = useState("");
  const [selectedEntityId, setSelectedEntityId] = useState("");
  const [depth, setDepth] = useState(2);
  const [relFilter, setRelFilter] = useState("");
  const [targetEntityId, setTargetEntityId] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [selectedNodeInfo, setSelectedNodeInfo] = useState<string | null>(null);
  const [exportedSnap, setExportedSnap] = useState<string | null>(null);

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
    onSuccess: (res) => setExportedSnap(JSON.stringify(res, null, 2)),
  });

  // Render Cytoscape.js interactive canvas whenever bounded neighborhood updates
  useEffect(() => {
    const container = cyContainerRef.current;
    const sub = neighborhoodQ.data;
    if (!container || !sub) return;

    try {
      const elements = [
        ...sub.nodes.map((n) => ({
          data: {
            id: n.id,
            label: `${n.entity_type === "ACCOUNT" ? "🏦 " : ""}${n.label}`,
            entity_type: n.entity_type,
            risk_score: n.risk_score,
          },
        })),
        ...sub.edges.map((e) => ({
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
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
                if (r >= 70) return "#f43f5e";
                if (t === "SECURITY_ALERT") return "#f59e0b";
                if (t === "DEVICE" || t === "IP_ADDRESS") return "#a855f7";
                if (t === "ACCOUNT") return "#0ea5e9";
                return "#64748b";
              },
              label: "data(label)",
              color: "#e2e8f0",
              "font-size": "10px",
              "text-valign": "bottom",
              "text-margin-y": 4,
              width: 28,
              height: 28,
            },
          },
          {
            selector: "edge",
            style: {
              width: 2,
              "line-color": "#475569",
              "target-arrow-color": "#38bdf8",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              label: "data(label)",
              "font-size": "8px",
              color: "#94a3b8",
            },
          },
        ],
        layout: { name: "cose", animate: false, padding: 20 },
      });

      cy.on("tap", "node", (evt) => {
        const d = evt.target.data();
        setSelectedNodeInfo(`${String(d.entity_type)}: ${String(d.label)} (risk ${String(d.risk_score)})`);
        setSelectedEntityId(String(d.id));
      });

      return () => cy.destroy();
    } catch {
      // Headless / test environment fallback when canvas layout is unavailable
    }
  }, [neighborhoodQ.data]);

  if (!canRead) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-300">
        Access denied: <code>graph:read</code> permission is required.
      </div>
    );
  }

  const ov = overviewQ.data;
  const entities = entitiesQ.data?.items || [];
  const rec = (reconcileQ.data?.reconciliation || {}) as Record<string, unknown>;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Network className="w-5 h-5 text-sky-400" />
            Mule Account Intelligence &amp; Interactive Financial Graph
          </h1>
          <p className="text-xs text-slate-400">
            Bounded Cytoscape.js investigation workspace powered by NetworkX (Profile A) and optional Neo4j CE (Profile B). Synthetic laboratory only.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          {canWrite && (
            <>
              <button
                onClick={() => syncMut.mutate(false)}
                disabled={syncMut.isPending}
                className="inline-flex items-center gap-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 font-medium"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Incremental Sync
              </button>
              <button
                onClick={() => syncMut.mutate(true)}
                disabled={syncMut.isPending}
                className="rounded border border-slate-300 dark:border-soc-border px-2.5 py-1.5 hover:bg-slate-100 dark:hover:bg-soc-panel"
              >
                Rebuild Graph
              </button>
              <button
                onClick={() => runJobMut.mutate(false)}
                disabled={runJobMut.isPending}
                className="inline-flex items-center gap-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 font-medium"
              >
                <Play className="w-3.5 h-3.5" />
                Run 15-Rule Analytics
              </button>
            </>
          )}
          {canAdmin && (
            <button
              onClick={() => runJobMut.mutate(true)}
              className="rounded border border-amber-500/40 text-amber-400 px-2.5 py-1.5 hover:bg-amber-500/10"
            >
              Simulate Graph Outage
            </button>
          )}
        </div>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-2 text-xs text-sky-200">
          {statusMsg}
        </div>
      )}

      {ov && (
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-6 gap-3 text-xs">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-slate-400">Graph Entities / Edges</div>
            <div className="text-lg font-bold mt-1">
              {ov.total_entities} / {ov.total_relationships}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-slate-400">Analysed Accounts</div>
            <div className="text-lg font-bold mt-1">{ov.analysed_accounts}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-slate-400">High-Risk Accounts</div>
            <div className="text-lg font-bold mt-1 text-rose-400">
              {ov.accounts_requiring_investigation}
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-slate-400">Suspicious Communities</div>
            <div className="text-lg font-bold mt-1 text-amber-400">{ov.suspicious_communities}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-slate-400">Open AML Cases</div>
            <div className="text-lg font-bold mt-1 text-sky-400">{ov.open_aml_cases}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3.5">
            <div className="text-slate-400">Reconcile / Neo4j</div>
            <div className="text-xs font-mono font-bold mt-1.5">
              {rec.is_reconciled ? "RECONCILED" : "PENDING"} · {ov.neo4j_status}
            </div>
          </div>
        </div>
      )}

      {/* Entity Browser + Interactive Cytoscape Canvas */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Search className="w-4 h-4 text-sky-400" />
            Graph Entity Search (Bounded)
          </h2>
          <div className="flex gap-2">
            <select
              aria-label="Entity type filter"
              value={entityType}
              onChange={(e) => setEntityType(e.target.value)}
              className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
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
              placeholder="Search label or ID..."
              className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
            />
          </div>

          <div className="max-h-80 overflow-y-auto divide-y divide-slate-200/60 dark:divide-soc-border/60">
            {entities.length === 0 ? (
              <div className="py-4 text-center text-slate-400">
                No graph entities yet. Click &quot;Incremental Sync&quot; to project stored banking records.
              </div>
            ) : (
              entities.map((ent) => (
                <button
                  key={ent.id}
                  onClick={() => setSelectedEntityId(ent.id)}
                  className={`w-full text-left py-2 px-2 hover:bg-slate-100 dark:hover:bg-soc-panel rounded flex justify-between items-center ${
                    selectedEntityId === ent.id ? "bg-sky-500/15" : ""
                  }`}
                >
                  <div className="truncate pr-2">
                    <div className="font-mono font-semibold truncate">{ent.label}</div>
                    <div className="text-[10px] text-slate-400">
                      {ent.entity_type} · {formatTimestamp(ent.last_seen_at)}
                    </div>
                  </div>
                  <span className="font-mono text-[11px] text-amber-400">{ent.risk_score}</span>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-1.5">
              <GitBranch className="w-4 h-4 text-sky-400" />
              Cytoscape.js Subgraph Explorer (Max 80 Nodes)
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Hop depth"
                value={depth}
                onChange={(e) => setDepth(Number(e.target.value))}
                className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
              >
                <option value={1}>1 Hop</option>
                <option value={2}>2 Hops</option>
                <option value={3}>3 Hops (Max)</option>
              </select>
              <select
                aria-label="Relationship filter"
                value={relFilter}
                onChange={(e) => setRelFilter(e.target.value)}
                className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
              >
                <option value="">All Relationships</option>
                <option value="TRANSFERRED_TO">TRANSFERRED_TO</option>
                <option value="USED_DEVICE">USED_DEVICE</option>
                <option value="ACCESSED_FROM">ACCESSED_FROM</option>
                <option value="SHARES_IDENTIFIER">SHARES_IDENTIFIER</option>
                <option value="ASSOCIATED_WITH_ALERT">ASSOCIATED_WITH_ALERT</option>
              </select>
              {canExport && selectedEntityId && (
                <button
                  onClick={() => exportMut.mutate()}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-soc-border px-2.5 py-1 hover:bg-slate-100 dark:hover:bg-soc-panel"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export Subgraph
                </button>
              )}
            </div>
          </div>

          <div
            ref={cyContainerRef}
            className="w-full h-80 rounded-lg border border-slate-200 dark:border-soc-border bg-slate-950/60"
          />

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
            <span>
              {selectedNodeInfo ||
                (neighborhoodQ.data
                  ? `Showing ${neighborhoodQ.data.nodes.length} nodes & ${neighborhoodQ.data.edges.length} directed edges`
                  : "Select an entity on the left to load its bounded neighborhood.")}
            </span>
            {selectedEntityId && (
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={targetEntityId}
                  onChange={(e) => setTargetEntityId(e.target.value)}
                  placeholder="Target Entity ID for Path Search..."
                  className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-0.5 font-mono w-52"
                />
                <button
                  onClick={() => pathMut.mutate()}
                  className="px-2 py-0.5 rounded bg-sky-600 text-white"
                >
                  Find Paths
                </button>
              </div>
            )}
          </div>
          {exportedSnap && (
            <pre className="max-h-36 overflow-auto rounded bg-slate-950 p-2 text-[10px] font-mono text-emerald-300">
              {exportedSnap}
            </pre>
          )}
        </div>
      </div>

      {/* Entity Resolution Shared Infrastructure Queue */}
      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
        <h2 className="text-sm font-semibold flex items-center gap-1.5">
          <ShieldAlert className="w-4 h-4 text-amber-400" />
          Entity Resolution &amp; Shared Infrastructure Review (Never Auto-Merges Customers)
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Link Code</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Reason</th>
                <th className="py-2 pr-3">Legitimate Context / Caveat</th>
                <th className="py-2 pr-3">Confidence</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 text-right">Review</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60">
              {(erQ.data || []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-4 text-center text-slate-400">
                    No entity resolution links proposed yet.
                  </td>
                </tr>
              ) : (
                (erQ.data || []).map((item) => (
                  <tr key={item.id}>
                    <td className="py-2 pr-3 font-mono">{item.link_code}</td>
                    <td className="py-2 pr-3 font-mono">{item.shared_attribute_type}</td>
                    <td className="py-2 pr-3">{item.link_reason}</td>
                    <td className="py-2 pr-3 text-slate-400">{item.legitimate_context}</td>
                    <td className="py-2 pr-3 font-mono">{(item.confidence * 100).toFixed(0)}%</td>
                    <td className="py-2 pr-3 font-mono">{item.status}</td>
                    <td className="py-2 text-right space-x-1.5">
                      {canWrite && (
                        <>
                          <button
                            onClick={() => erReviewMut.mutate({ id: item.id, decision: "CONFIRMED" })}
                            className="px-2 py-0.5 rounded bg-amber-600 text-white"
                          >
                            Confirm Link
                          </button>
                          <button
                            onClick={() =>
                              erReviewMut.mutate({ id: item.id, decision: "REJECTED_LEGITIMATE" })
                            }
                            className="px-2 py-0.5 rounded bg-emerald-600 text-white"
                          >
                            Legitimate
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
