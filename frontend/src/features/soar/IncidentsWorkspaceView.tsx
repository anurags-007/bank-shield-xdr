import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, FileText, ShieldAlert } from "lucide-react";
import { api } from "../../services/api";
import type { IncidentItem, UserSummary } from "../../types/api";

export function IncidentsWorkspaceView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string>("");
  const [newTitle, setNewTitle] = useState("Multi-Domain Synthetic Cyber-Fraud Incident");
  const [entityId, setEntityId] = useState("CUST-DEMO-MD01");
  const [rcaCause, setRcaCause] = useState("Unrecognized session followed by payout attempt.");
  const [pirSummary, setPirSummary] = useState("Containment applied in simulation mode.");
  const [errMsg, setErrMsg] = useState("");

  const listQuery = useQuery({
    queryKey: ["p8-incidents"],
    queryFn: () => api.listIncidents(),
  });
  const slaQuery = useQuery({
    queryKey: ["p8-sla"],
    queryFn: api.getSlaOverview,
  });
  const activeInc: IncidentItem | undefined =
    listQuery.data?.find((i) => i.id === selectedId) || listQuery.data?.[0];

  const detailQuery = useQuery({
    queryKey: ["p8-inc-detail", activeInc?.id],
    queryFn: () => api.getIncidentDetail(activeInc!.id),
    enabled: Boolean(activeInc?.id),
  });
  const timelineQuery = useQuery({
    queryKey: ["p8-inc-timeline", activeInc?.id],
    queryFn: () => api.getIncidentTimeline(activeInc!.id),
    enabled: Boolean(activeInc?.id),
  });
  const commQuery = useQuery({
    queryKey: ["p8-inc-comm", activeInc?.id],
    queryFn: () => api.getCommDraft(activeInc!.id, "COMPLIANCE_TEAM"),
    enabled: Boolean(activeInc?.id),
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createIncident({
        title: newTitle,
        category: "MULTI_DOMAIN_CYBER_FRAUD",
        severity: "HIGH",
        primary_entity_type: "CUSTOMER",
        primary_entity_id: entityId,
        summary: "Created via Incident Response Workspace",
        unified_risk_score: 82.0,
      }),
    onSuccess: (created) => {
      setSelectedId(created.id);
      setErrMsg("");
      qc.invalidateQueries({ queryKey: ["p8-incidents"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const transitionMut = useMutation({
    mutationFn: (target_status: string) =>
      api.transitionIncident(activeInc!.id, {
        target_status,
        reason: `Analyst transition to ${target_status}`,
      }),
    onSuccess: () => {
      setErrMsg("");
      qc.invalidateQueries({ queryKey: ["p8-incidents"] });
      qc.invalidateQueries({ queryKey: ["p8-inc-detail", activeInc?.id] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const taskDoneMut = useMutation({
    mutationFn: (taskId: string) =>
      api.updateIncidentTask(activeInc!.id, taskId, "VERIFIED", "Verified in IR Hub"),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p8-inc-detail", activeInc?.id] }),
  });

  const rcaMut = useMutation({
    mutationFn: () =>
      api.saveIncidentRca(activeInc!.id, {
        initial_detection_source: "UNIFIED_CORRELATION",
        confirmed_root_cause: rcaCause,
        five_whys: [rcaCause],
        control_failures: ["Simulated credential anomaly"],
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p8-inc-detail", activeInc?.id] }),
  });

  const pirMut = useMutation({
    mutationFn: () =>
      api.submitIncidentPir(activeInc!.id, {
        what_happened: pirSummary,
        what_worked: "SOAR dual-control approval & SHA-256 vault preservation.",
        what_failed: "None observed in simulation.",
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p8-inc-detail", activeInc?.id] }),
  });

  const tasks = (detailQuery.data?.tasks as Array<Record<string, unknown>>) || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-amber-400" />
            Incident Management & Response Lifecycle
          </h1>
          <p className="text-xs text-slate-400">
            NIST CSF 2.0 governed lifecycle, SLA tracking, financial impact (paise), RCA, and Post-Incident Review.
          </p>
        </div>
        <div className="text-xs text-slate-400">
          SLA Breaches:{" "}
          <span className="font-mono font-bold text-rose-400">
            {String(slaQuery.data?.total_breaches ?? 0)}
          </span>
        </div>
      </div>

      {errMsg && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
          {errMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Declare New Synthetic Incident
          </div>
          <input
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
            className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs"
            placeholder="Incident title"
          />
          <input
            value={entityId}
            onChange={(e) => setEntityId(e.target.value)}
            className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs font-mono"
            placeholder="Primary entity ID"
          />
          <button
            onClick={() => createMut.mutate()}
            disabled={!currentUser.permissions.includes("incidents:write") || createMut.isPending}
            className="w-full rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 py-1.5 text-xs font-semibold text-white"
          >
            Create Incident
          </button>

          <div className="pt-2 border-t border-slate-200 dark:border-soc-border text-xs font-semibold text-slate-400">
            Incident Queue ({listQuery.data?.length ?? 0})
          </div>
          <div className="space-y-1.5 max-h-96 overflow-y-auto">
            {(listQuery.data || []).map((i) => (
              <button
                key={i.id}
                onClick={() => setSelectedId(i.id)}
                className={`w-full text-left rounded-lg border p-2.5 text-xs transition ${
                  activeInc?.id === i.id
                    ? "border-sky-500 bg-sky-500/10"
                    : "border-slate-200 dark:border-soc-border hover:bg-slate-50 dark:hover:bg-soc-panel"
                }`}
              >
                <div className="flex justify-between font-mono text-[11px]">
                  <span>{i.incident_code}</span>
                  <span className="text-amber-400">{i.severity}</span>
                </div>
                <div className="font-semibold truncate mt-0.5">{i.title}</div>
                <div className="text-[11px] text-slate-400 flex justify-between mt-1">
                  <span>{i.status}</span>
                  <span>Risk {i.unified_risk_score}</span>
                </div>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-2 space-y-4">
          {activeInc ? (
            <>
              <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
                <div className="flex flex-wrap justify-between items-start gap-2">
                  <div>
                    <div className="text-xs font-mono text-sky-400">
                      {activeInc.incident_code} · NIST {activeInc.nist_csf_function} · {activeInc.disposition}
                    </div>
                    <h2 className="text-base font-bold">{activeInc.title}</h2>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {["TRIAGED", "DECLARED", "INVESTIGATING", "CONTAINED", "RECOVERY", "POST_INCIDENT_REVIEW"].map(
                      (st) => (
                        <button
                          key={st}
                          onClick={() => transitionMut.mutate(st)}
                          className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[10px] hover:bg-sky-500/10"
                        >
                          {st}
                        </button>
                      ),
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  <div className="rounded border border-slate-200 dark:border-soc-border p-2">
                    <div className="text-slate-400">Attempted Exposure</div>
                    <div className="font-mono font-bold">{activeInc.attempted_paise} paise</div>
                  </div>
                  <div className="rounded border border-slate-200 dark:border-soc-border p-2">
                    <div className="text-slate-400">Held (Simulated)</div>
                    <div className="font-mono font-bold text-amber-400">{activeInc.held_paise} paise</div>
                  </div>
                  <div className="rounded border border-slate-200 dark:border-soc-border p-2">
                    <div className="text-slate-400">Prevented (Simulated)</div>
                    <div className="font-mono font-bold text-emerald-400">
                      {activeInc.simulated_prevented_loss_paise} paise
                    </div>
                  </div>
                  <div className="rounded border border-slate-200 dark:border-soc-border p-2">
                    <div className="text-slate-400">Confirmed Synth Loss</div>
                    <div className="font-mono font-bold text-rose-400">
                      {activeInc.confirmed_synthetic_loss_paise} paise
                    </div>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="text-xs font-semibold text-slate-400">Mandatory Response Tasks</div>
                  {tasks.map((t) => (
                    <div
                      key={String(t.id)}
                      className="flex items-center justify-between rounded border border-slate-200 dark:border-soc-border px-2.5 py-1.5 text-xs"
                    >
                      <span>
                        <span className="font-mono text-slate-400 mr-2">{String(t.task_code)}</span>
                        {String(t.title)} ({String(t.status)})
                      </span>
                      {t.status !== "VERIFIED" && (
                        <button
                          onClick={() => taskDoneMut.mutate(String(t.id))}
                          className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-0.5 text-[11px] text-white"
                        >
                          <CheckCircle2 className="w-3 h-3" /> Verify Task
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                  <div className="text-xs font-semibold flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4 text-sky-400" /> Root Cause Analysis & Post-Incident Review
                  </div>
                  <textarea
                    value={rcaCause}
                    onChange={(e) => setRcaCause(e.target.value)}
                    rows={2}
                    className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent p-2 text-xs"
                  />
                  <button
                    onClick={() => rcaMut.mutate()}
                    className="rounded bg-slate-700 hover:bg-slate-600 px-2.5 py-1 text-xs text-white"
                  >
                    Save RCA
                  </button>
                  <textarea
                    value={pirSummary}
                    onChange={(e) => setPirSummary(e.target.value)}
                    rows={2}
                    className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent p-2 text-xs mt-2"
                  />
                  <button
                    onClick={() => pirMut.mutate()}
                    disabled={!currentUser.permissions.includes("incidents:review")}
                    className="rounded bg-indigo-600 disabled:opacity-40 px-2.5 py-1 text-xs text-white"
                  >
                    Submit Supervisor PIR
                  </button>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                  <div className="text-xs font-semibold flex items-center gap-1.5">
                    <FileText className="w-4 h-4 text-amber-400" /> Timeline & Compliance Communication Draft
                  </div>
                  <div className="text-[11px] font-mono bg-slate-950/50 rounded p-2 max-h-28 overflow-y-auto whitespace-pre-wrap">
                    {String(commQuery.data?.body || "Loading draft...")}
                  </div>
                  <div className="text-[10px] text-amber-300">
                    {String(commQuery.data?.regulatory_note || "")}
                  </div>
                  <div className="text-[11px] text-slate-400 pt-1">
                    Timeline Events ({timelineQuery.data?.events.length ?? 0})
                  </div>
                  <div className="space-y-1 max-h-24 overflow-y-auto text-[11px]">
                    {(timelineQuery.data?.events || []).map((ev, idx) => (
                      <div key={idx} className="truncate font-mono text-slate-300">
                        [{String(ev.source_module)}] {String(ev.stage)} — {String(ev.description)}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-soc-border p-8 text-center text-xs text-slate-400">
              No incidents found yet. Create a synthetic incident to test the lifecycle.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
