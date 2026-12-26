import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch, Lock, PackageCheck, ShieldCheck } from "lucide-react";
import {
  DashboardPanel,
  EmptyState,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  Timeline,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { AuditLogView } from "../forensics/AuditLogView";

export function ForensicsReportsView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"vault" | "audit">("vault");
  const [selectedEvId, setSelectedEvId] = useState("");
  const [incId, setIncId] = useState("");
  const [fileName, setFileName] = useState("siem_bundle_sim.json");
  const [contentText, setContentText] = useState('{"event":"BANKSHIELD_SIM_EVIDENCE"}');
  const [statusMsg, setStatusMsg] = useState("");

  const evQ = useQuery({ queryKey: ["p8-ev"], queryFn: api.listForensicEvidence });
  const rptQ = useQuery({ queryKey: ["p8-rpts"], queryFn: api.listReports });
  const incQ = useQuery({ queryKey: ["p8-inc-opt"], queryFn: () => api.listIncidents() });

  const activeEv = evQ.data?.find((e) => e.id === selectedEvId) || evQ.data?.[0];
  const activeIncId = incId || incQ.data?.[0]?.id || "";

  const custodyQ = useQuery({
    queryKey: ["p8-custody", activeEv?.id],
    queryFn: () => api.getEvidenceCustody(activeEv!.id),
    enabled: Boolean(activeEv?.id),
  });

  const regMut = useMutation({
    mutationFn: () =>
      api.registerForensicEvidence({
        incident_id: activeIncId || undefined,
        file_name: fileName,
        evidence_type: "SECURITY_LOG_BUNDLE",
        content_text: contentText,
      }),
    onSuccess: (res) => {
      setStatusMsg(`Registered SHA-256 ${String(res.sha256_hash)}`);
      qc.invalidateQueries({ queryKey: ["p8-ev"] });
    },
    onError: (e: Error) => setStatusMsg(e.message),
  });

  const verifyMut = useMutation({
    mutationFn: (id: string) => api.verifyEvidence(id),
    onSuccess: (res) => {
      setStatusMsg(`Integrity Status: ${String(res.status)}`);
      qc.invalidateQueries({ queryKey: ["p8-ev"] });
      qc.invalidateQueries({ queryKey: ["p8-custody", activeEv?.id] });
    },
  });

  const holdMut = useMutation({
    mutationFn: (id: string) => api.placeLegalHold(id, "Phase 8 Forensic Retention Hold"),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p8-ev"] }),
  });

  const rptMut = useMutation({
    mutationFn: (fmt: string) =>
      api.generateReport({
        incident_id: activeIncId,
        report_type: "TECHNICAL_INCIDENT",
        report_format: fmt,
      }),
    onSuccess: (res) => {
      setStatusMsg(`Generated report ${String(res.report_code)} (${String(res.report_format)})`);
      qc.invalidateQueries({ queryKey: ["p8-rpts"] });
    },
  });

  const pkgMut = useMutation({
    mutationFn: () => api.createExportPackage(activeIncId),
    onSuccess: (res) =>
      setStatusMsg(
        `Verified export bundle ${String(res.package_code)} SHA-256=${String(res.package_sha256).slice(0, 16)}...`,
      ),
    onError: (e: Error) => setStatusMsg(e.message),
  });

  return (
    <div className="space-y-4">
      <PageHeader
        title="Digital Forensics Vault, Custody Chain & Incident Reports"
        subtitle="AES-256-GCM encrypted evidence storage, SHA-256 verification, hash-chained custody timelines, legal holds, and verified export packages."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => setTab("vault")}
              className={`rounded px-3 py-1.5 font-medium border ${
                tab === "vault"
                  ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                  : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
              }`}
            >
              Forensics Vault & Reports
            </button>
            <button
              type="button"
              onClick={() => setTab("audit")}
              className={`rounded px-3 py-1.5 font-medium border ${
                tab === "audit"
                  ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                  : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
              }`}
            >
              Immutable Audit Chain
            </button>
          </div>
        }
      />

      {tab === "audit" ? (
        <AuditLogView currentUser={currentUser} />
      ) : (
        <>
          {statusMsg && (
            <div className="rounded border border-bs-success/40 bg-bs-success/10 px-3 py-2 text-xs text-bs-success">
              {statusMsg}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <DashboardPanel
              title="Acquire Synthetic Evidence"
              headerActions={<FileSearch className="w-4 h-4 text-bs-accent" />}
            >
              <div className="space-y-2.5 text-xs">
                <select
                  value={activeIncId}
                  onChange={(e) => setIncId(e.target.value)}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                >
                  {(incQ.data || []).map((i) => (
                    <option key={i.id} value={i.id}>
                      {i.incident_code} — {i.title.slice(0, 32)}
                    </option>
                  ))}
                </select>
                <input
                  value={fileName}
                  onChange={(e) => setFileName(e.target.value)}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <textarea
                  value={contentText}
                  onChange={(e) => setContentText(e.target.value)}
                  rows={3}
                  className="w-full rounded border border-bs-border bg-bs-elevated p-2 font-mono text-bs-primary"
                />
                <button
                  type="button"
                  onClick={() => regMut.mutate()}
                  disabled={!currentUser.permissions.includes("forensics:collect")}
                  className="w-full rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 py-1.5 font-semibold text-white"
                >
                  Hash & Store Evidence
                </button>

                <div className="pt-2 border-t border-bs-border space-y-1.5">
                  <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                    Reports & Export Package
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {["PDF", "JSON", "CSV", "HTML"].map((fmt) => (
                      <button
                        key={fmt}
                        type="button"
                        onClick={() => rptMut.mutate(fmt)}
                        disabled={!activeIncId || !currentUser.permissions.includes("report:generate")}
                        className="rounded border border-bs-border bg-bs-elevated hover:bg-bs-hover disabled:opacity-40 px-2.5 py-1 text-[11px] font-mono text-bs-primary"
                      >
                        {fmt}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => pkgMut.mutate()}
                      disabled={!activeIncId || !currentUser.permissions.includes("forensics:export")}
                      className="inline-flex items-center gap-1 rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-2.5 py-1 text-[11px] font-semibold text-white"
                    >
                      <PackageCheck className="w-3 h-3" /> Export ZIP
                    </button>
                  </div>
                </div>
              </div>
            </DashboardPanel>

            <div className="lg:col-span-2 space-y-4">
              <DashboardPanel title={`Vault Inventory (${evQ.data?.length ?? 0})`}>
                {(evQ.data || []).length === 0 ? (
                  <EmptyState title="Forensics Vault Empty" />
                ) : (
                  <div className="space-y-1.5 max-h-56 overflow-y-auto text-xs">
                    {(evQ.data || []).map((ev) => (
                      <div
                        key={ev.id}
                        onClick={() => setSelectedEvId(ev.id)}
                        className={`flex flex-wrap items-center justify-between gap-2 rounded border p-2.5 cursor-pointer ${
                          activeEv?.id === ev.id
                            ? "border-bs-accent bg-bs-navSelected"
                            : "border-bs-border bg-bs-elevated hover:bg-bs-hover"
                        }`}
                      >
                        <div>
                          <span className="font-mono font-bold text-bs-primary">
                            {ev.evidence_code}
                          </span>{" "}
                          · <span className="text-bs-primary">{ev.file_name}</span>
                          <div className="font-mono text-[10px] text-bs-muted mt-0.5">
                            SHA-256: {ev.sha256_hash.slice(0, 24)}...
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <StatusBadge status={ev.integrity_status} />
                          {ev.legal_hold && <StatusBadge status="ON_HOLD" />}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              verifyMut.mutate(ev.id);
                            }}
                            className="inline-flex items-center gap-1 rounded bg-bs-success px-2 py-0.5 text-[11px] font-semibold text-white"
                          >
                            <ShieldCheck className="w-3 h-3" /> Verify
                          </button>
                          {!ev.legal_hold && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                holdMut.mutate(ev.id);
                              }}
                              disabled={!currentUser.permissions.includes("forensics:retention_admin")}
                              className="inline-flex items-center gap-1 rounded bg-bs-high disabled:opacity-40 px-2 py-0.5 text-[11px] font-semibold text-white"
                            >
                              <Lock className="w-3 h-3" /> Hold
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </DashboardPanel>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <DashboardPanel
                  title={`Chain of Custody (${activeEv?.evidence_code || "Select item"})`}
                >
                  <Timeline
                    items={(custodyQ.data || []).map((c) => ({
                      id: String(c.sequence_no),
                      timestamp: String(c.created_at || new Date().toISOString()),
                      title: `#${String(c.sequence_no)} ${String(c.action)} by ${String(c.actor_identity)}`,
                      detail: `Record Hash: ${String(c.current_record_hash).slice(0, 24)}...`,
                    }))}
                  />
                </DashboardPanel>

                <DashboardPanel title={`Generated Incident Reports (${rptQ.data?.length ?? 0})`}>
                  {(rptQ.data || []).length === 0 ? (
                    <EmptyState title="No Reports Generated" />
                  ) : (
                    <div className="space-y-1.5 max-h-48 overflow-y-auto text-[11px] font-mono">
                      {(rptQ.data || []).map((r) => (
                        <div
                          key={r.id}
                          className="soc-panel-elevated flex justify-between px-2.5 py-1.5"
                        >
                          <span className="text-bs-primary">
                            {r.report_code} ({r.report_format})
                          </span>
                          <span className="text-bs-success">SHA {r.report_sha256.slice(0, 10)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </DashboardPanel>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
