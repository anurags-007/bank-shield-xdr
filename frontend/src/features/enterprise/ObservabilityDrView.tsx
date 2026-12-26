import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, DatabaseBackup, FileCode2, ShieldCheck } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function ObservabilityDrView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [msg, setMsg] = useState("");

  const obsQ = useQuery({ queryKey: ["p9-obs"], queryFn: api.getObservabilityOverview });
  const bkpQ = useQuery({ queryKey: ["p9-backups"], queryFn: api.listBackupsAndRestores });
  const drQ = useQuery({ queryKey: ["p9-dr"], queryFn: api.getDrAndBcp });
  const sbomQ = useQuery({ queryKey: ["p9-sbom"], queryFn: api.listSbomAndScans });

  const createBkpMut = useMutation({
    mutationFn: () => api.createEncryptedBackup("FULL_SQLITE_AND_CONFIG"),
    onSuccess: (res) => {
      setMsg(
        `Created AES-256-GCM Backup ${String(res.backup_code)} (${String(res.size_bytes)} bytes)`,
      );
      qc.invalidateQueries({ queryKey: ["p9-backups"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const verifyBkpMut = useMutation({
    mutationFn: (id: string) => api.verifyBackupIntegrity(id),
    onSuccess: (res) =>
      setMsg(`Backup ${String(res.backup_code)} verification: passed=${String(res.passed)}`),
    onError: (e: Error) => setMsg(e.message),
  });

  const drillMut = useMutation({
    mutationFn: api.runDrDrillSuite,
    onSuccess: (res) => {
      setMsg(
        `DR Drill ${String(res.drill_code)} completed: passed=${String(res.passed)}, ledger_delta=${String(res.ledger_delta_paise)} paise, RTO=${String(res.rto_seconds)}s`,
      );
      qc.invalidateQueries({ queryKey: ["p9-dr"] });
      qc.invalidateQueries({ queryKey: ["p9-backups"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const sbomMut = useMutation({
    mutationFn: api.generateCyclonedxSbom,
    onSuccess: (res) => {
      setMsg(
        `Generated ${String(res.sbom_format)} SBOM with ${String(res.component_count)} components.`,
      );
      qc.invalidateQueries({ queryKey: ["p9-sbom"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const obs = obsQ.data as Record<string, unknown> | undefined;
  const slos = (obs?.slos as Array<Record<string, unknown>> | undefined) || [];
  const metrics = (obs?.metrics as Record<string, unknown> | undefined) || {};

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-bold flex items-center gap-2">
          <Activity className="w-5 h-5 text-sky-400" />
          Observability, Encrypted Backups, Isolated DR Drills & CycloneDX SBOM
        </h1>
        <p className="text-xs text-slate-400">
          Operator: {currentUser.full_name} · Prometheus exposition enabled · Isolated SQLite DR target
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs text-sky-300">
          {msg}
        </div>
      )}

      <div className="grid md:grid-cols-4 gap-3">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
          <div className="text-[11px] uppercase text-slate-400">Ledger Delta (Paise)</div>
          <div className="text-2xl font-bold mt-1 text-emerald-400">
            {String(metrics.ledger_delta_paise ?? 0)}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
          <div className="text-[11px] uppercase text-slate-400">Encrypted Backups</div>
          <div className="text-2xl font-bold mt-1">{bkpQ.data?.backups?.length ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
          <div className="text-[11px] uppercase text-slate-400">Isolated DR Drills</div>
          <div className="text-2xl font-bold mt-1">{drQ.data?.drills?.length ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
          <div className="text-[11px] uppercase text-slate-400">CycloneDX SBOMs</div>
          <div className="text-2xl font-bold mt-1">{sbomQ.data?.sboms?.length ?? 0}</div>
        </div>
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <DatabaseBackup className="w-4 h-4 text-sky-400" /> AES-256-GCM Backups & Isolated
              Restore
            </h2>
            <div className="flex gap-1.5">
              <button
                onClick={() => createBkpMut.mutate()}
                className="rounded-lg bg-sky-600 px-2.5 py-1 text-xs font-medium text-white"
              >
                Create Backup
              </button>
              <button
                onClick={() => drillMut.mutate()}
                className="rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white"
              >
                Run DR Drill
              </button>
            </div>
          </div>
          <div className="space-y-1.5 text-xs max-h-48 overflow-y-auto">
            {(bkpQ.data?.backups || []).map((b) => (
              <div
                key={b.id}
                className="flex items-center justify-between border-b border-slate-100 dark:border-soc-border/40 py-1.5"
              >
                <span>
                  <strong className="font-mono">{b.backup_code}</strong> · {b.scope}
                </span>
                <button
                  onClick={() => verifyBkpMut.mutate(b.id)}
                  className="rounded bg-slate-700 px-2 py-0.5 text-[11px] text-white"
                >
                  Verify AEAD
                </button>
              </div>
            ))}
          </div>
          <h3 className="text-xs font-semibold text-slate-400 pt-1">Recent DR Drills</h3>
          <div className="space-y-1 text-xs max-h-32 overflow-y-auto">
            {(drQ.data?.drills || []).map((d) => (
              <div key={d.id} className="rounded bg-slate-900/30 px-2.5 py-1.5">
                <div className="flex justify-between font-medium">
                  <span>{d.drill_code}</span>
                  <span className={d.passed ? "text-emerald-400" : "text-rose-400"}>
                    {d.passed ? "PASSED" : "FAILED"} ({d.rto_measured_seconds}s RTO)
                  </span>
                </div>
                <div className="text-[11px] text-slate-400">{d.findings}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-emerald-400" /> SLO Targets, BCP & CycloneDX SBOM
            </h2>
            <button
              onClick={() => sbomMut.mutate()}
              className="rounded-lg bg-sky-600 px-2.5 py-1 text-xs font-medium text-white"
            >
              Generate SBOM
            </button>
          </div>
          <div className="space-y-1 text-xs">
            {slos.map((s, idx) => (
              <div
                key={String(s.code ?? s.slo_name ?? idx)}
                className="flex justify-between gap-2 border-b border-slate-100 dark:border-soc-border/40 py-1"
              >
                <span className="font-mono">{String(s.name ?? s.code ?? "SLO")}</span>
                <span className={s.met === false ? "text-amber-400" : "text-emerald-400"}>
                  Target {String(s.target ?? s.target_value ?? "-")} · Cur {String(s.value ?? "-")}
                </span>
              </div>
            ))}
          </div>
          <h3 className="text-xs font-semibold text-slate-400 pt-1">
            Business Continuity Impact Functions ({drQ.data?.business_impact?.length ?? 0})
          </h3>
          <div className="space-y-1 text-xs max-h-36 overflow-y-auto">
            {(drQ.data?.business_impact || []).map((b) => (
              <div key={String(b.function_name)} className="flex justify-between py-0.5">
                <span>
                  <ShieldCheck className="w-3 h-3 inline mr-1 text-sky-400" />
                  {String(b.function_name)}
                </span>
                <span className="text-slate-400">
                  RPO {String(b.rpo_seconds)}s / RTO {String(b.rto_seconds)}s
                </span>
              </div>
            ))}
          </div>
          {(sbomQ.data?.sboms || []).length > 0 && (
            <div className="text-xs rounded bg-slate-900/30 p-2">
              Latest SBOM: {String(sbomQ.data?.sboms?.[0]?.sbom_format)} ·{" "}
              {String(sbomQ.data?.sboms?.[0]?.component_count)} components · SHA-256{" "}
              <span className="font-mono">
                {String(sbomQ.data?.sboms?.[0]?.sha256_hash).slice(0, 18)}...
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
