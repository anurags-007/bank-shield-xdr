import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, FileText, ShieldAlert } from "lucide-react";
import {
  DashboardPanel,
  EmptyState,
  ErrorState,
  MetricCard,
  PageHeader,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  Timeline,
} from "../../components/soc";
import { api } from "../../services/api";
import type { IncidentItem, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";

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
    <div className="space-y-4">
      <PageHeader
        title="Incident Management & Response Lifecycle"
        subtitle="NIST CSF 2.0 governed lifecycle, SLA tracking, integer-paise financial exposure, Root Cause Analysis, and Post-Incident Review."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex items-center gap-2 text-xs">
            <AlertTriangle className="w-4 h-4 text-bs-high" />
            <span className="text-bs-secondary">SLA Breaches:</span>
            <span className="font-mono font-bold text-bs-critical">
              {String(slaQuery.data?.total_breaches ?? 0)}
            </span>
          </div>
        }
      />

      {errMsg && <ErrorState error={errMsg} />}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <DashboardPanel title="Declare Incident & Active Queue">
          <div className="space-y-3 text-xs">
            <input
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              placeholder="Incident title"
            />
            <input
              value={entityId}
              onChange={(e) => setEntityId(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
              placeholder="Primary entity ID"
            />
            <button
              type="button"
              onClick={() => createMut.mutate()}
              disabled={!currentUser.permissions.includes("incidents:write") || createMut.isPending}
              className="w-full rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 py-1.5 font-semibold text-white"
            >
              Create Incident
            </button>

            <div className="pt-2 border-t border-bs-border text-[11px] font-semibold uppercase text-bs-secondary">
              Incident Queue ({listQuery.data?.length ?? 0})
            </div>
            <div className="space-y-1.5 max-h-96 overflow-y-auto">
              {(listQuery.data || []).map((i) => (
                <button
                  key={i.id}
                  type="button"
                  onClick={() => setSelectedId(i.id)}
                  className={`w-full text-left rounded border p-2.5 transition ${
                    activeInc?.id === i.id
                      ? "border-bs-accent bg-bs-navSelected"
                      : "border-bs-border bg-bs-elevated hover:bg-bs-hover"
                  }`}
                >
                  <div className="flex justify-between items-center font-mono text-[11px]">
                    <span className="font-semibold text-bs-primary">{i.incident_code}</span>
                    <SeverityBadge severity={i.severity} />
                  </div>
                  <div className="font-semibold text-bs-primary truncate mt-1">{i.title}</div>
                  <div className="text-[10px] text-bs-muted flex justify-between items-center mt-1">
                    <StatusBadge status={i.status} />
                    <span className="font-mono">Risk {i.unified_risk_score}</span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </DashboardPanel>

        <div className="lg:col-span-2 space-y-4">
          {activeInc ? (
            <>
              <DashboardPanel
                title={activeInc.title}
                subtitle={`${activeInc.incident_code} · NIST ${activeInc.nist_csf_function} · ${activeInc.disposition}`}
                headerActions={
                  <div className="flex flex-wrap gap-1">
                    {["TRIAGED", "DECLARED", "INVESTIGATING", "CONTAINED", "RECOVERY", "POST_INCIDENT_REVIEW"].map(
                      (st) => (
                        <button
                          key={st}
                          type="button"
                          onClick={() => transitionMut.mutate(st)}
                          className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                            activeInc.status === st
                              ? "border-bs-accent bg-bs-navSelected text-bs-primary font-semibold"
                              : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
                          }`}
                        >
                          {st}
                        </button>
                      ),
                    )}
                  </div>
                }
              >
                <div className="space-y-4">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <MetricCard
                      label="Attempted Exposure"
                      value={formatInrFromPaise(activeInc.attempted_paise)}
                    />
                    <MetricCard
                      label="Held (Simulated)"
                      value={formatInrFromPaise(activeInc.held_paise)}
                      tone="high"
                    />
                    <MetricCard
                      label="Prevented (Simulated)"
                      value={formatInrFromPaise(activeInc.simulated_prevented_loss_paise)}
                      tone="success"
                    />
                    <MetricCard
                      label="Confirmed Synth Loss"
                      value={formatInrFromPaise(activeInc.confirmed_synthetic_loss_paise)}
                      tone="critical"
                    />
                  </div>

                  <div className="space-y-1.5 text-xs">
                    <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                      Mandatory Response Tasks
                    </div>
                    {tasks.map((t) => (
                      <div
                        key={String(t.id)}
                        className="soc-panel-elevated flex items-center justify-between px-3 py-1.5"
                      >
                        <span className="text-bs-primary">
                          <span className="font-mono text-bs-muted mr-2">{String(t.task_code)}</span>
                          {String(t.title)}{" "}
                          <span className="ml-1">
                            <StatusBadge status={String(t.status)} />
                          </span>
                        </span>
                        {t.status !== "VERIFIED" && (
                          <button
                            type="button"
                            onClick={() => taskDoneMut.mutate(String(t.id))}
                            className="inline-flex items-center gap-1 rounded bg-bs-success px-2 py-0.5 text-[11px] font-semibold text-white"
                          >
                            <CheckCircle2 className="w-3 h-3" /> Verify Task
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </DashboardPanel>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <DashboardPanel
                  title="Root Cause Analysis & Post-Incident Review"
                  headerActions={<ShieldAlert className="w-4 h-4 text-bs-accent" />}
                >
                  <div className="space-y-2.5 text-xs">
                    <textarea
                      value={rcaCause}
                      onChange={(e) => setRcaCause(e.target.value)}
                      rows={2}
                      className="w-full rounded border border-bs-border bg-bs-elevated p-2 text-bs-primary"
                    />
                    <button
                      type="button"
                      onClick={() => rcaMut.mutate()}
                      className="rounded border border-bs-border bg-bs-elevated hover:bg-bs-hover px-2.5 py-1 font-semibold text-bs-primary"
                    >
                      Save RCA
                    </button>
                    <textarea
                      value={pirSummary}
                      onChange={(e) => setPirSummary(e.target.value)}
                      rows={2}
                      className="w-full rounded border border-bs-border bg-bs-elevated p-2 text-bs-primary"
                    />
                    <button
                      type="button"
                      onClick={() => pirMut.mutate()}
                      disabled={!currentUser.permissions.includes("incidents:review")}
                      className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-2.5 py-1 font-semibold text-white"
                    >
                      Submit Supervisor PIR
                    </button>
                  </div>
                </DashboardPanel>

                <DashboardPanel
                  title="Timeline & Compliance Communication Draft"
                  headerActions={<FileText className="w-4 h-4 text-bs-high" />}
                >
                  <div className="space-y-2.5 text-xs">
                    <div className="font-mono bg-bs-app border border-bs-border rounded p-2.5 max-h-28 overflow-y-auto whitespace-pre-wrap text-[11px] text-bs-primary">
                      {String(commQuery.data?.body || "Loading draft...")}
                    </div>
                    <div className="text-[11px] text-bs-medium">
                      {String(commQuery.data?.regulatory_note || "")}
                    </div>
                    <Timeline
                      items={(timelineQuery.data?.events || []).map((ev, idx) => ({
                        id: `${idx}-${String(ev.occurred_at || idx)}`,
                        timestamp: String(ev.occurred_at || new Date().toISOString()),
                        title: `${String(ev.stage)} — ${String(ev.description)}`,
                        source: String(ev.source_module || "IR"),
                      }))}
                    />
                  </div>
                </DashboardPanel>
              </div>
            </>
          ) : (
            <EmptyState
              title="No Incidents Found"
              description="Create a synthetic incident on the left to exercise the lifecycle workflow."
            />
          )}
        </div>
      </div>
    </div>
  );
}
