import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import cytoscape from "cytoscape";
import { FileSearch } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";

export function InvestigationsHubView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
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
    const cy = cytoscape({
      container: graphRef.current,
      elements: [...graphQ.data.elements.nodes, ...graphQ.data.elements.edges],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "font-size": "9px",
            color: "#e2e8f0",
            "background-color": "#0284c7",
          },
        },
        {
          selector: 'node[node_type = "INVESTIGATION"]',
          style: { "background-color": "#e11d48", width: 34, height: 34 },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#64748b",
            "target-arrow-color": "#64748b",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
          },
        },
      ],
      layout: { name: "cose", animate: false },
    });
    return () => cy.destroy();
  }, [graphQ.data]);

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
      <div>
        <h1 className="text-xl font-bold flex items-center gap-2">
          <FileSearch className="w-5 h-5 text-sky-400" />
          Consolidated Cyber-Fraud Investigations & Evidence Graph
        </h1>
        <p className="text-xs text-slate-400">
          Priority queue, explainable risk & confidence separation, exact INR exposure, timeline
          reconstruction, interactive evidence graph, and Phase 8 SOAR action proposals.
        </p>
      </div>

      <div className="grid lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3 space-y-2 text-xs">
          <div className="font-semibold">Priority Queue ({(invListQ.data ?? []).length})</div>
          {(invListQ.data ?? []).map((item) => (
            <button
              key={item.id}
              onClick={() => setSelectedId(item.id)}
              className={`w-full text-left rounded-lg p-2.5 border transition ${
                activeId === item.id
                  ? "bg-sky-500/15 border-sky-500/40"
                  : "border-slate-200 dark:border-soc-border/60"
              }`}
            >
              <div className="flex justify-between font-semibold">
                <span>{item.investigation_code}</span>
                <span className="text-rose-400">{item.unified_risk_score}/100</span>
              </div>
              <div className="text-slate-400 truncate">{item.title}</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Conf {item.risk_confidence} ({item.confidence_tier}) · {item.status}
              </div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 space-y-4 text-xs">
          {det ? (
            <>
              <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                <div className="flex flex-wrap justify-between gap-2">
                  <div className="font-bold text-sm">{det.investigation.title}</div>
                  <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 font-semibold">
                    Policy Action: {det.investigation.hard_control_decision}
                  </span>
                </div>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 pt-2">
                  <div>
                    <span className="text-slate-400">Suspicious Exposure:</span>{" "}
                    <strong>{formatInrFromPaise(det.exposure.total_suspicious_paise)}</strong>
                  </div>
                  <div>
                    <span className="text-slate-400">Executed / Held:</span>{" "}
                    <strong>
                      {formatInrFromPaise(det.exposure.executed_paise)} /{" "}
                      {formatInrFromPaise(det.exposure.held_paise)}
                    </strong>
                  </div>
                  <div>
                    <span className="text-slate-400">Unique Accts/Txns:</span>{" "}
                    <strong>
                      {det.exposure.unique_account_count} / {det.exposure.unique_txn_count}
                    </strong>
                  </div>
                  <div>
                    <span className="text-slate-400">Status:</span>{" "}
                    <strong>{det.investigation.status}</strong>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                <div className="font-semibold">
                  Interactive Evidence Graph ({graphQ.data?.node_count ?? 0} nodes,{" "}
                  {graphQ.data?.edge_count ?? 0} edges)
                </div>
                <div
                  ref={graphRef}
                  className="h-64 w-full rounded-lg border border-slate-300 dark:border-soc-border bg-slate-950"
                />
                <div className="text-[11px] text-slate-400">{graphQ.data?.disclaimer}</div>
              </div>

              <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                <div className="font-semibold">Chronological Activity Sequence & Phase 8 SOAR Hooks</div>
                {det.timeline.map((t, i) => (
                  <div key={i} className="border-l-2 border-sky-500 pl-3 py-0.5">
                    <span className="font-mono text-slate-400">{t.occurred_at}</span> ·{" "}
                    <strong>{t.stage_label}</strong>: {t.observed_activity}
                  </div>
                ))}
                {det.investigation.soar_recommendations.length > 0 && (
                  <div className="pt-2 border-t border-slate-200/40 dark:border-soc-border/40">
                    <div className="font-semibold text-amber-400">
                      Phase 8 SOAR Recommendations (Human Approval Mandatory):
                    </div>
                    {det.investigation.soar_recommendations.map((rec, i) => (
                      <div key={i} className="text-slate-300">
                        • <strong>{rec.action}</strong> ({rec.required_authorization}): {rec.rationale}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {(canWrite || canReview) && (
                <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 flex flex-wrap gap-2">
                  {canWrite && (
                    <>
                      <input
                        value={noteText}
                        onChange={(e) => setNoteText(e.target.value)}
                        placeholder="Add analyst investigation note..."
                        className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
                      />
                      <button
                        disabled={!noteText.trim() || noteMut.isPending}
                        onClick={() => noteMut.mutate()}
                        className="rounded bg-sky-600 text-white px-3 py-1.5"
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
                        className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1.5"
                      >
                        <option value="CONFIRMED_SYNTHETIC_FRAUD">CONFIRMED_SYNTHETIC_FRAUD</option>
                        <option value="CONFIRMED_SYNTHETIC_SECURITY_INCIDENT">
                          CONFIRMED_SYNTHETIC_SECURITY_INCIDENT
                        </option>
                        <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                        <option value="BENIGN_POSITIVE">BENIGN_POSITIVE</option>
                      </select>
                      <button
                        onClick={() => classifyMut.mutate()}
                        className="rounded bg-emerald-600 text-white px-3 py-1.5"
                      >
                        Resolve & Classify
                      </button>
                    </>
                  )}
                </div>
              )}
            </>
          ) : (
            <div className="p-6 text-slate-400">
              Run Cross-Domain Correlation on the Cyber-Fraud Correlation page to populate cases.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
