import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch, Lock, PackageCheck, ShieldCheck } from "lucide-react";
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
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <FileSearch className="w-5 h-5 text-sky-400" />
            Digital Forensics Vault, Custody Chain & Incident Reports
          </h1>
          <p className="text-xs text-slate-400">
            SHA-256 evidence integrity, hash-chained custody records, legal holds, safe static analysis, and verified export bundles.
          </p>
        </div>
        <div className="flex gap-1.5 text-xs">
          <button
            onClick={() => setTab("vault")}
            className={`rounded-lg px-3 py-1.5 font-medium ${tab === "vault" ? "bg-sky-600 text-white" : "border border-slate-300 dark:border-soc-border"}`}
          >
            Forensics Vault & Reports
          </button>
          <button
            onClick={() => setTab("audit")}
            className={`rounded-lg px-3 py-1.5 font-medium ${tab === "audit" ? "bg-sky-600 text-white" : "border border-slate-300 dark:border-soc-border"}`}
          >
            Immutable Audit Chain
          </button>
        </div>
      </div>

      {tab === "audit" ? (
        <AuditLogView currentUser={currentUser} />
      ) : (
        <>
          {statusMsg && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
              {statusMsg}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                Acquire Synthetic Evidence
              </div>
              <select
                value={activeIncId}
                onChange={(e) => setIncId(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1.5 text-xs"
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
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1.5 text-xs font-mono"
              />
              <textarea
                value={contentText}
                onChange={(e) => setContentText(e.target.value)}
                rows={3}
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent p-2 text-xs font-mono"
              />
              <button
                onClick={() => regMut.mutate()}
                disabled={!currentUser.permissions.includes("forensics:collect")}
                className="w-full rounded bg-sky-600 disabled:opacity-40 py-1.5 text-xs font-semibold text-white"
              >
                Hash & Store Evidence
              </button>

              <div className="pt-2 border-t border-slate-200 dark:border-soc-border space-y-1.5">
                <div className="text-xs font-semibold text-slate-400">Reports & Export Package</div>
                <div className="flex flex-wrap gap-1.5">
                  {["PDF", "JSON", "CSV", "HTML"].map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => rptMut.mutate(fmt)}
                      disabled={!activeIncId || !currentUser.permissions.includes("report:generate")}
                      className="rounded bg-slate-700 disabled:opacity-40 px-2.5 py-1 text-[11px] text-white"
                    >
                      {fmt}
                    </button>
                  ))}
                  <button
                    onClick={() => pkgMut.mutate()}
                    disabled={!activeIncId || !currentUser.permissions.includes("forensics:export")}
                    className="inline-flex items-center gap-1 rounded bg-indigo-600 disabled:opacity-40 px-2.5 py-1 text-[11px] text-white"
                  >
                    <PackageCheck className="w-3 h-3" /> Export ZIP
                  </button>
                </div>
              </div>
            </div>

            <div className="lg:col-span-2 space-y-4">
              <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                <div className="text-xs font-semibold text-slate-400">
                  Vault Inventory ({evQ.data?.length ?? 0})
                </div>
                <div className="space-y-1.5 max-h-48 overflow-y-auto">
                  {(evQ.data || []).map((ev) => (
                    <div
                      key={ev.id}
                      onClick={() => setSelectedEvId(ev.id)}
                      className={`flex flex-wrap items-center justify-between gap-2 rounded border p-2 text-xs cursor-pointer ${
                        activeEv?.id === ev.id
                          ? "border-sky-500 bg-sky-500/10"
                          : "border-slate-200 dark:border-soc-border"
                      }`}
                    >
                      <div>
                        <span className="font-mono font-bold">{ev.evidence_code}</span> · {ev.file_name}
                        <div className="font-mono text-[10px] text-slate-400">
                          SHA-256: {ev.sha256_hash.slice(0, 24)}... ({ev.integrity_status})
                          {ev.legal_hold ? " · LEGAL_HOLD" : ""}
                        </div>
                      </div>
                      <div className="flex gap-1.5">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            verifyMut.mutate(ev.id);
                          }}
                          className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-0.5 text-[11px] text-white"
                        >
                          <ShieldCheck className="w-3 h-3" /> Verify
                        </button>
                        {!ev.legal_hold && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              holdMut.mutate(ev.id);
                            }}
                            disabled={!currentUser.permissions.includes("forensics:retention_admin")}
                            className="inline-flex items-center gap-1 rounded bg-amber-600 disabled:opacity-40 px-2 py-0.5 text-[11px] text-white"
                          >
                            <Lock className="w-3 h-3" /> Hold
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-400">
                    Chain of Custody ({activeEv?.evidence_code || "Select item"})
                  </div>
                  <div className="space-y-1 max-h-40 overflow-y-auto text-[11px] font-mono">
                    {(custodyQ.data || []).map((c) => (
                      <div key={String(c.sequence_no)} className="border-b border-slate-800 pb-1">
                        #{String(c.sequence_no)} {String(c.action)} by {String(c.actor_identity)}
                        <div className="text-[10px] text-slate-400">
                          Hash: {String(c.current_record_hash).slice(0, 20)}...
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-400">
                    Generated Incident Reports ({rptQ.data?.length ?? 0})
                  </div>
                  <div className="space-y-1 max-h-40 overflow-y-auto text-[11px] font-mono">
                    {(rptQ.data || []).map((r) => (
                      <div key={r.id} className="flex justify-between border-b border-slate-800 pb-1">
                        <span>
                          {r.report_code} ({r.report_format})
                        </span>
                        <span className="text-emerald-400">
                          SHA {r.report_sha256.slice(0, 10)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
