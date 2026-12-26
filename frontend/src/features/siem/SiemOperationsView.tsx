import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plug, RefreshCw, Shield } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  IntegrationStatus,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { EventSourceOut, ThreatIndicatorOut, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function SiemOperationsView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
  const [testMsg, setTestMsg] = useState<string | null>(null);
  const canWriteInt = currentUser.permissions.includes("integrations:write");

  const sourcesQ = useQuery({ queryKey: ["siem-sources"], queryFn: api.listEventSources });
  const intsQ = useQuery({ queryKey: ["integrations-health"], queryFn: api.listIntegrationsHealth });
  const regQ = useQuery({ queryKey: ["integration-registry"], queryFn: api.listIntegrationRegistry });
  const tiQ = useQuery({ queryKey: ["threat-indicators"], queryFn: api.listThreatIndicators });
  const metricsQ = useQuery({ queryKey: ["siem-metrics"], queryFn: api.getSiemMetrics });

  const testIntMut = useMutation({
    mutationFn: api.testIntegrationHealth,
    onSuccess: (res) => {
      setTestMsg(JSON.stringify(res));
      qc.invalidateQueries({ queryKey: ["integrations-health"] });
    },
  });

  const regItems = (regQ.data?.integrations || []) as Array<Record<string, unknown>>;

  const sourceCols: DataColumn<EventSourceOut>[] = [
    { key: "name", header: "Source Name", mono: true, render: (s) => s.source_name },
    { key: "type", header: "Adapter Type", mono: true, render: (s) => s.source_type },
    {
      key: "count",
      header: "Events Ingested",
      align: "right",
      mono: true,
      sortValue: (s) => s.events_ingested,
      render: (s) => s.events_ingested.toLocaleString(),
    },
    {
      key: "last",
      header: "Last Event",
      mono: true,
      render: (s) => (s.last_event_at ? formatTimestamp(s.last_event_at, timezone) : "—"),
    },
  ];

  const tiCols: DataColumn<ThreatIndicatorOut>[] = [
    { key: "type", header: "IOC Type", mono: true, render: (t) => t.indicator_type },
    { key: "val", header: "Indicator", mono: true, render: (t) => t.indicator_value },
    { key: "tag", header: "Threat Tag", render: (t) => t.threat_tag },
    {
      key: "conf",
      header: "Confidence",
      align: "right",
      mono: true,
      render: (t) => `${t.confidence}%`,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Integration & Infrastructure Health Dashboard"
        subtitle="Reports actual runtime verification status across core Profile A and Profile B adapters without presenting unconfigured services as healthy."
        badge={<SimulationIndicator />}
      />

      <DashboardPanel
        title={`Enterprise Infrastructure Matrix (${regItems.length})`}
        subtitle="Profile A (SQLite WAL + native Python) vs Profile B (PostgreSQL, Valkey, Wazuh, OpenSearch, Neo4j, Suricata, Zeek, MISP, Shuffle, Keycloak, OpenBao, Prometheus, Grafana, OpenTelemetry)"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
          {regItems.map((it) => (
            <IntegrationStatus
              key={String(it.integration_name)}
              name={String(it.integration_name)}
              status={String(it.verification_status)}
              mode={String(it.deployment_profile)}
            />
          ))}
        </div>
      </DashboardPanel>

      <DashboardPanel
        title="Configured SIEM Connectors (Wazuh & OpenSearch)"
        headerActions={<Plug className="w-4 h-4 text-bs-accent" />}
      >
        {testMsg && (
          <div className="mb-3 rounded border border-bs-border bg-bs-elevated p-2 font-mono text-[11px] text-bs-accent">
            {testMsg}
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(intsQ.data || []).map((i) => (
            <div
              key={i.id}
              className="rounded border border-bs-border bg-bs-elevated p-3 text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-bs-primary">
                  {i.name} ({i.integration_type})
                </span>
                <StatusBadge status={i.status} />
              </div>
              <div className="font-mono text-[11px] text-bs-secondary">{i.endpoint_url}</div>
              {i.last_error && <div className="text-[11px] text-bs-muted">{i.last_error}</div>}
              {canWriteInt && (
                <button
                  type="button"
                  onClick={() => testIntMut.mutate(i.id)}
                  className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-panel px-2 py-1 text-[11px] hover:bg-bs-hover"
                >
                  <RefreshCw className="w-3 h-3" /> Probe Connection
                </button>
              )}
            </div>
          ))}
        </div>
      </DashboardPanel>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <DashboardPanel
          title={`Ingested Log Sources (${sourcesQ.data?.length || 0})`}
          noPadding
        >
          <DataTable
            rows={sourcesQ.data || []}
            columns={sourceCols}
            rowKey={(s) => s.id}
          />
        </DashboardPanel>

        <DashboardPanel
          title={`Local Synthetic Threat Intel Cache (${tiQ.data?.length || 0})`}
          headerActions={<Shield className="w-4 h-4 text-bs-accent" />}
          noPadding
        >
          <DataTable
            rows={tiQ.data || []}
            columns={tiCols}
            rowKey={(t) => t.id}
          />
        </DashboardPanel>
      </div>

      {metricsQ.data && (
        <DashboardPanel title="Alert Deduplication Effectiveness">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            {metricsQ.data.dedup_effectiveness.map((d) => (
              <div
                key={d.rule_code}
                className="rounded border border-bs-border bg-bs-elevated p-2.5 font-mono text-[11px] text-bs-primary"
              >
                <span className="text-bs-accent font-semibold">{d.rule_code}</span>:{" "}
                {d.unique_alerts} unique / {d.total_occurrences} hits
              </div>
            ))}
          </div>
        </DashboardPanel>
      )}
    </div>
  );
}
