import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Radar } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  IntegrationStatus,
  PageHeader,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function NetworkThreatIntelView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"net" | "ti">("net");

  const netQ = useQuery({
    queryKey: ["p6-net-overview"],
    queryFn: api.getNetworkOverview,
  });
  const tiQ = useQuery({
    queryKey: ["p6-ti-sources"],
    queryFn: api.getThreatIntelSources,
  });

  const canAdmin = currentUser.permissions.includes("analytics:admin");
  const canTi = currentUser.permissions.includes("threat_intel:write");

  const genSimMut = useMutation({
    mutationFn: () => api.generatePhase6Telemetry("micro", 20261226),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p6-net-overview"] });
      qc.invalidateQueries({ queryKey: ["p6-endp-overview"] });
    },
  });

  const sweepMut = useMutation({
    mutationFn: api.runTiMatchSweep,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p6-ti-sources"] }),
  });

  const findingCols: DataColumn<NonNullable<typeof netQ.data>["findings"][number]>[] = [
    { key: "code", header: "Finding", mono: true, render: (f) => f.finding_code },
    { key: "cat", header: "Category", mono: true, render: (f) => f.category },
    { key: "sensor", header: "Sensor", mono: true, render: (f) => f.source_sensor },
    {
      key: "flow",
      header: "Source → Destination",
      mono: true,
      render: (f) => `${f.src_ip} → ${f.dst_ip_or_domain}`,
    },
    { key: "sev", header: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
    { key: "sum", header: "Summary", render: (f) => f.summary },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Network Security & Open Threat Intelligence"
        subtitle="Suricata EVE / Zeek JSON telemetry analytics, DNS tunneling/DGA checks, and local STIX 2.1 / MISP / Abuse.ch threat intel cache."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => setTab("net")}
              className={`rounded px-3 py-1.5 text-xs font-medium border ${
                tab === "net"
                  ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                  : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
              }`}
            >
              Suricata & Zeek Analytics
            </button>
            <button
              type="button"
              onClick={() => setTab("ti")}
              className={`rounded px-3 py-1.5 text-xs font-medium border ${
                tab === "ti"
                  ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                  : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
              }`}
            >
              Threat Intel Feeds
            </button>
            {canAdmin && (
              <button
                type="button"
                disabled={genSimMut.isPending}
                onClick={() => genSimMut.mutate()}
                className="inline-flex items-center gap-1 rounded bg-bs-accent hover:opacity-90 text-white px-3 py-1.5 text-xs font-semibold"
              >
                <Activity className="w-3.5 h-3.5" />
                {genSimMut.isPending ? "Generating..." : "Ingest Lab Sensor Fixtures"}
              </button>
            )}
          </div>
        }
      />

      {tab === "net" && (
        <div className="space-y-4">
          <div className="grid md:grid-cols-2 gap-3">
            {Object.entries(netQ.data?.adapter_status ?? {}).map(([k, v]) => (
              <IntegrationStatus key={k} name={k.toUpperCase()} status={String(v)} mode="Profile B" />
            ))}
          </div>
          <DashboardPanel title="Network Sensor Findings" noPadding>
            <DataTable
              rows={netQ.data?.findings ?? []}
              columns={findingCols}
              rowKey={(f) => f.finding_code}
            />
          </DashboardPanel>
        </div>
      )}

      {tab === "ti" && (
        <div className="space-y-4">
          <DashboardPanel
            title="Threat Intelligence Feed Sources"
            subtitle="External TI probes never transmit customer identifiers or internal auth logs."
            headerActions={
              <div className="flex items-center gap-2">
                <Radar className="w-4 h-4 text-bs-accent" />
                {canTi && (
                  <button
                    type="button"
                    disabled={sweepMut.isPending}
                    onClick={() => sweepMut.mutate()}
                    className="rounded bg-bs-accent hover:opacity-90 text-white px-3 py-1 text-xs font-semibold"
                  >
                    Run Local Indicator Match Sweep
                  </button>
                )}
              </div>
            }
          >
            <div className="grid md:grid-cols-2 gap-3 text-xs">
              {(tiQ.data?.sources ?? []).map((s) => (
                <div key={s.source_code} className="soc-panel-elevated p-3 space-y-1.5">
                  <div className="flex justify-between items-center font-semibold text-bs-primary">
                    <span>{s.name}</span>
                    <StatusBadge status={s.adapter_status} />
                  </div>
                  <div className="text-bs-secondary">{s.license_note}</div>
                  <div className="font-mono text-[11px] text-bs-muted">
                    Format: {s.feed_format} · Active IOCs: {s.indicator_count}
                  </div>
                </div>
              ))}
            </div>
          </DashboardPanel>
        </div>
      )}
    </div>
  );
}
