import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import { FileSearch } from "lucide-react";
import {
  DashboardPanel,
  EmptyState,
  MetricCard,
  PageHeader,
  RiskIndicator,
  SimulationIndicator,
  StatusBadge,
  Timeline,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";

export function InvestigationsHubView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const { theme } = useSocWorkspace();
  const [selectedId, setSelectedId] = useState("");
  const [noteText, setNoteText] = useState("");
  const [clsValue, setClsValue] = useState("CONFIRMED_SYNTHETIC_FRAUD");
  const graphRef = useRef<HTMLDivElement | null>(null);

  const invListQ = useQuery({ queryKey: ["p7-investigations"], queryFn: api.listInvestigations });
  const activeId = selectedId || invListQ.data?.[0]?.id || "";

  const detailQ = useQuery({
    queryKey: ["p7-inv-detail", activeId],
    queryFn: () => api.getInvestigationDetail(activeId),
    enabled: Boolean(activeId),
  });
  const graphQ = useQuery({
    queryKey: ["p7-inv-graph", activeId],
    queryFn: () => api.getInvestigationGraph(activeId),
    enabled: Boolean(activeId),
  });

  useEffect(() => {
    if (!graphRef.current || !graphQ.data) return;
    const isDark = theme === "dark";
    try {
      const cy = cytoscape({
        container: graphRef.current,
        elements: [...graphQ.data.elements.nodes, ...graphQ.data.elements.edges],
        style: [
          {
            selector: "node",
            style: {
              label: "data(label)",
              "font-size": "9px",
              color: isDark ? "#E6EDF3" : "#1F2937",
              "background-color": "#00A9E5",
            },
          },
          {
            selector: 'node[node_type = "INVESTIGATION"]',
            style: { "background-color": "#E53935", width: 32, height: 32 },
          },
          {
            selector: "edge",
            style: {
              width: 1.5,
              "line-color": isDark ? "#4B5B70" : "#94A3B8",
              "target-arrow-color": isDark ? "#00A9E5" : "#007CA8",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
            },
          },
        ],
        layout: { name: "cose", animate: false },
      });
      return () => cy.destroy();
    } catch {
      // Headless fallback
    }
  }, [graphQ.data, theme]);

  const noteMut = useMutation({
    mutationFn: () => api.addInvestigationNote(activeId, noteText),
    onSuccess: () => {
      setNoteText("");
      qc.invalidateQueries({ queryKey: ["p7-inv-detail", activeId] });
    },
  });

  const classifyMut = useMutation({
    mutationFn: () =>
      api.classifyInvestigation(activeId, "RESOLVED", clsValue, "Classified from SOC Hub"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p7-investigations"] });
      qc.invalidateQueries({ queryKey: ["p7-inv-detail", activeId] });
    },
  });

  const canWrite = currentUser.permissions.includes("investigation:write");
  const canReview = currentUser.permissions.includes("investigation:review");
  const det = detailQ.data;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Unified Cyber-Fraud Investigations & Evidence Graph"
        subtitle="Consolidated cases unifying SIEM alerts, Fraud ML, ATO, UEBA, Mule Graph, timeline reconstruction, and governed Phase 8 SOAR hooks."
        badge={<SimulationIndicator />}
        actions={<FileSearch className="w-4 h-4 text-bs-accent" />}
      />

      <div className="grid lg:grid-cols-3 gap-4">
        <DashboardPanel title={`Priority Queue (${(invListQ.data ?? []).length})`}>
          {(invListQ.data ?? []).length === 0 ? (
            <EmptyState title="No Consolidated Cases" description="Run Cross-Domain Correlation to populate cases." />
          ) : (
            <div className="space-y-2 text-xs">
              {(invListQ.data ?? []).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedId(item.id)}
                  className={`w-full text-left rounded p-2.5 border transition ${
                    activeId === item.id
                      ? "bg-bs-navSelected border-bs-accent"
                      : "border-bs-border bg-bs-elevated hover:bg-bs-hover"
                  }`}
                >
                  <div className="flex justify-between items-center font-semibold text-bs-primary">
                    <span className="font-mono">{item.investigation_code}</span>
                    <RiskIndicator score={item.unified_risk_score} />
                  </div>
                  <div className="text-bs-secondary truncate mt-0.5">{item.title}</div>
                  <div className="text-[10px] font-mono text-bs-muted mt-1">
                    Conf {item.risk_confidence} ({item.confidence_tier}) · {item.status}
                  </div>
                </button>
              ))}
            </div>
          )}
        </DashboardPanel>

        <div className="lg:col-span-2 space-y-4">
          {det ? (
            <>
              <DashboardPanel
                title={det.investigation.title}
                headerActions={
                  <div className="flex items-center gap-2">
                    <StatusBadge status={det.investigation.status} />
                    <StatusBadge status={det.investigation.hard_control_decision} />
                  </div>
                }
              >
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <MetricCard
                    label="Suspicious Exposure"
                    value={formatInrFromPaise(det.exposure.total_suspicious_paise)}
                    tone="high"
                  />
                  <MetricCard
                    label="Executed Volume"
                    value={formatInrFromPaise(det.exposure.executed_paise)}
                  />
                  <MetricCard
                    label="Held Volume"
                    value={formatInrFromPaise(det.exposure.held_paise)}
                    tone="accent"
                  />
                  <MetricCard
                    label="Accts / Txns"
                    value={`${det.exposure.unique_account_count} / ${det.exposure.unique_txn_count}`}
                  />
                </div>
              </DashboardPanel>

              <DashboardPanel
                title={`Evidence Lineage Graph (${graphQ.data?.node_count ?? 0} nodes · ${graphQ.data?.edge_count ?? 0} edges)`}
                subtitle={graphQ.data?.disclaimer}
              >
                <div
                  ref={graphRef}
                  className="h-64 w-full rounded border border-bs-border bg-bs-app"
                />
              </DashboardPanel>

              <DashboardPanel title="Chronological Timeline & Phase 8 SOAR Recommendations">
                <Timeline
                  items={det.timeline.map((t, i) => ({
                    id: `${i}-${t.occurred_at}`,
                    timestamp: t.occurred_at,
                    title: `${t.stage_label}: ${t.observed_activity}`,
                    source: t.source_module,
                    mitre: t.mitre_technique,
                  }))}
                />
                {det.investigation.soar_recommendations.length > 0 && (
                  <div className="mt-3 pt-3 border-t border-bs-border text-xs space-y-1">
                    <div className="font-semibold text-bs-medium">
                      Phase 8 SOAR Recommendations (Human Approval Mandatory):
                    </div>
                    {det.investigation.soar_recommendations.map((rec, i) => (
                      <div key={i} className="text-bs-primary">
                        • <strong className="font-mono text-bs-accent">{rec.action}</strong> (
                        {rec.required_authorization}): {rec.rationale}
                      </div>
                    ))}
                  </div>
                )}
              </DashboardPanel>

              {(canWrite || canReview) && (
                <DashboardPanel title="Analyst Notes & Case Classification">
                  <div className="flex flex-wrap gap-2 text-xs">
                    {canWrite && (
                      <>
                        <input
                          value={noteText}
                          onChange={(e) => setNoteText(e.target.value)}
                          placeholder="Add analyst investigation note..."
                          className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                        />
                        <button
                          type="button"
                          disabled={!noteText.trim() || noteMut.isPending}
                          onClick={() => noteMut.mutate()}
                          className="rounded bg-bs-accent text-white px-3 py-1.5 font-semibold"
                        >
                          Add Note
                        </button>
                      </>
                    )}
                    {canReview && (
                      <>
                        <select
                          value={clsValue}
                          onChange={(e) => setClsValue(e.target.value)}
                          className="rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
                        >
                          <option value="CONFIRMED_SYNTHETIC_FRAUD">CONFIRMED_SYNTHETIC_FRAUD</option>
                          <option value="CONFIRMED_SYNTHETIC_SECURITY_INCIDENT">
                            CONFIRMED_SYNTHETIC_SECURITY_INCIDENT
                          </option>
                          <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                          <option value="BENIGN_POSITIVE">BENIGN_POSITIVE</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => classifyMut.mutate()}
                          className="rounded bg-bs-success text-white px-3 py-1.5 font-semibold"
                        >
                          Resolve & Classify
                        </button>
                      </>
                    )}
                  </div>
                </DashboardPanel>
              )}
            </>
          ) : (
            <EmptyState
              title="No Investigation Selected"
              description="Run Cross-Domain Correlation on Cyber-Fraud Correlation to populate consolidated cases."
            />
          )}
        </div>
      </div>
    </div>
  );
}
