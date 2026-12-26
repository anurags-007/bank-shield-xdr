import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, DatabaseBackup, FileCode2, ShieldCheck } from "lucide-react";
import {
  DashboardPanel,
  MetricCard,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
} from "../../components/soc";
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
      <PageHeader
        title="Observability, Encrypted Backups, Isolated DR & SBOM"
        subtitle={`Operator: ${currentUser.full_name} · Prometheus exposition enabled · Isolated SQLite DR verification target`}
        badge={<SimulationIndicator />}
        actions={<Activity className="w-4 h-4 text-bs-accent" />}
      />

      {msg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {msg}
        </div>
      )}

      <div className="grid sm:grid-cols-2 md:grid-cols-4 gap-3">
        <MetricCard
          label="Ledger Delta (Paise)"
          value={String(metrics.ledger_delta_paise ?? 0)}
          tone={Number(metrics.ledger_delta_paise ?? 0) === 0 ? "success" : "critical"}
        />
        <MetricCard label="Encrypted Backups" value={bkpQ.data?.backups?.length ?? 0} tone="accent" />
        <MetricCard label="Isolated DR Drills" value={drQ.data?.drills?.length ?? 0} />
        <MetricCard label="CycloneDX SBOMs" value={sbomQ.data?.sboms?.length ?? 0} />
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <DashboardPanel
          title="AES-256-GCM Backups & Isolated Restore"
          headerActions={
            <div className="flex items-center gap-1.5">
              <DatabaseBackup className="w-4 h-4 text-bs-accent" />
              <button
                type="button"
                onClick={() => createBkpMut.mutate()}
                className="rounded bg-bs-accent px-2.5 py-1 text-xs font-semibold text-white"
              >
                Create Backup
              </button>
              <button
                type="button"
                onClick={() => drillMut.mutate()}
                className="rounded bg-bs-success px-2.5 py-1 text-xs font-semibold text-white"
              >
                Run DR Drill
              </button>
            </div>
          }
        >
          <div className="space-y-3 text-xs">
            <div className="space-y-1.5 max-h-48 overflow-y-auto">
              {(bkpQ.data?.backups || []).map((b) => (
                <div
                  key={b.id}
                  className="flex items-center justify-between border-b border-bs-border/50 py-1.5"
                >
                  <span className="text-bs-primary">
                    <strong className="font-mono text-bs-accent">{b.backup_code}</strong> · {b.scope}
                  </span>
                  <button
                    type="button"
                    onClick={() => verifyBkpMut.mutate(b.id)}
                    className="rounded border border-bs-border bg-bs-elevated hover:bg-bs-hover px-2 py-0.5 text-[11px] font-medium text-bs-primary"
                  >
                    Verify AEAD
                  </button>
                </div>
              ))}
            </div>
            <div className="text-[11px] font-semibold uppercase text-bs-muted pt-1">
              Recent DR Drills
            </div>
            <div className="space-y-1.5 max-h-32 overflow-y-auto">
              {(drQ.data?.drills || []).map((d) => (
                <div key={d.id} className="soc-panel-elevated px-2.5 py-1.5">
                  <div className="flex justify-between items-center font-medium">
                    <span className="font-mono text-bs-primary">{d.drill_code}</span>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={d.passed ? "VERIFIED" : "FAILED"} />
                      <span className="font-mono text-bs-muted">{d.rto_measured_seconds}s RTO</span>
                    </div>
                  </div>
                  <div className="text-[11px] text-bs-secondary mt-0.5">{d.findings}</div>
                </div>
              ))}
            </div>
          </div>
        </DashboardPanel>

        <DashboardPanel
          title="SLO Targets, BCP & CycloneDX SBOM"
          headerActions={
            <div className="flex items-center gap-1.5">
              <FileCode2 className="w-4 h-4 text-bs-success" />
              <button
                type="button"
                onClick={() => sbomMut.mutate()}
                className="rounded bg-bs-accent px-2.5 py-1 text-xs font-semibold text-white"
              >
                Generate SBOM
              </button>
            </div>
          }
        >
          <div className="space-y-3 text-xs">
            <div className="space-y-1">
              {slos.map((s, idx) => (
                <div
                  key={String(s.code ?? s.slo_name ?? idx)}
                  className="flex justify-between gap-2 border-b border-bs-border/50 py-1"
                >
                  <span className="font-mono text-bs-primary">
                    {String(s.name ?? s.code ?? "SLO")}
                  </span>
                  <span className={`font-mono ${s.met === false ? "text-bs-high" : "text-bs-success"}`}>
                    Target {String(s.target ?? s.target_value ?? "-")} · Cur {String(s.value ?? "-")}
                  </span>
                </div>
              ))}
            </div>

            <div className="text-[11px] font-semibold uppercase text-bs-muted pt-1">
              Business Continuity Impact Functions ({drQ.data?.business_impact?.length ?? 0})
            </div>
            <div className="space-y-1 max-h-36 overflow-y-auto">
              {(drQ.data?.business_impact || []).map((b) => (
                <div key={String(b.function_name)} className="flex justify-between py-0.5">
                  <span className="text-bs-primary">
                    <ShieldCheck className="w-3 h-3 inline mr-1 text-bs-accent" />
                    {String(b.function_name)}
                  </span>
                  <span className="font-mono text-bs-muted">
                    RPO {String(b.rpo_seconds)}s / RTO {String(b.rto_seconds)}s
                  </span>
                </div>
              ))}
            </div>

            {(sbomQ.data?.sboms || []).length > 0 && (
              <div className="soc-panel-elevated p-2.5 font-mono text-[11px] text-bs-primary">
                Latest SBOM: {String(sbomQ.data?.sboms?.[0]?.sbom_format)} ·{" "}
                {String(sbomQ.data?.sboms?.[0]?.component_count)} components · SHA-256{" "}
                {String(sbomQ.data?.sboms?.[0]?.sha256_hash).slice(0, 18)}...
              </div>
            )}
          </div>
        </DashboardPanel>
      </div>
    </div>
  );
}
