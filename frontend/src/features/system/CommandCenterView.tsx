import { useQuery } from "@tanstack/react-query";
import { Activity, Database, RefreshCw, Shield, Users } from "lucide-react";
import {
  ChartPanel,
  DashboardPanel,
  DataTable,
  DonutChart,
  ErrorState,
  HorizontalBarChart,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import { formatTimestamp } from "../../utils/time";

export function CommandCenterView({ onNavigate }: { onNavigate?: (mod: string) => void }) {
  const { timezone } = useSocWorkspace();
  const healthQuery = useQuery({
    queryKey: ["system-health-deep"],
    queryFn: api.getDeepHealth,
    refetchInterval: 15000,
  });
  const entQuery = useQuery({
    queryKey: ["enterprise-command-summary"],
    queryFn: api.getEnterpriseCommandSummary,
    refetchInterval: 30000,
  });
  const regQuery = useQuery({
    queryKey: ["integration-registry"],
    queryFn: api.listIntegrationRegistry,
    refetchInterval: 60000,
  });
  const opsQuery = useQuery({
    queryKey: ["system-operations-status"],
    queryFn: api.getOperationsStatus,
    refetchInterval: 15000,
  });

  if (healthQuery.isLoading) {
    return <LoadingSkeleton rows={6} />;
  }

  if (healthQuery.isError || !healthQuery.data) {
    return (
      <ErrorState
        title="Failed to Fetch Backend Command Telemetry"
        error={healthQuery.error}
        onRetry={() => healthQuery.refetch()}
      />
    );
  }

  const data = healthQuery.data;
  const obs = data.metrics_observed;
  const ent = entQuery.data as Record<string, unknown> | undefined;
  const regItems = (regQuery.data?.integrations || []) as Array<Record<string, unknown>>;
  const ops = opsQuery.data;

  const statusBuckets = regItems.reduce<Record<string, number>>((acc, item) => {
    const st = String(item.verification_status || "NOT_CONFIGURED");
    acc[st] = (acc[st] || 0) + 1;
    return acc;
  }, {});

  const compCols: DataColumn<(typeof data.components)[number]>[] = [
    { key: "component", header: "Subsystem", mono: true, render: (c) => c.component },
    { key: "status", header: "Health State", render: (c) => <StatusBadge status={c.status} /> },
    {
      key: "latency",
      header: "Probe Latency",
      align: "right",
      mono: true,
      sortValue: (c) => c.latency_ms,
      render: (c) => `${c.latency_ms} ms`,
    },
    {
      key: "details",
      header: "Observed Telemetry Metadata",
      mono: true,
      render: (c) => <span className="text-bs-secondary">{JSON.stringify(c.details)}</span>,
    },
  ];

  const regCols: DataColumn<Record<string, unknown>>[] = [
    {
      key: "name",
      header: "Integration",
      mono: true,
      render: (it) => String(it.integration_name),
    },
    {
      key: "profile",
      header: "Profile",
      mono: true,
      render: (it) => String(it.deployment_profile),
    },
    {
      key: "status",
      header: "Verification Status",
      render: (it) => <StatusBadge status={String(it.verification_status)} />,
    },
    {
      key: "method",
      header: "Verification Method",
      render: (it) => <span className="text-bs-secondary">{String(it.verification_method)}</span>,
    },
    {
      key: "limits",
      header: "Known Limitations / Blockers",
      render: (it) => <span className="text-bs-muted">{String(it.known_limitations)}</span>,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="SOC Command Center & System Health"
        subtitle={`Profile: ${data.deployment_profile} · Dialect: ${data.database_dialect} (${data.database_latency_ms} ms) · Last Probe (${timezone}): ${formatTimestamp(data.checked_at_utc, timezone)}`}
        badge={
          <SimulationIndicator
            label={
              ops ? `${ops.operating_mode} · ${ops.data_provenance.replace(/_/g, " ")}` : undefined
            }
          />
        }
        actions={
          <button
            type="button"
            onClick={() => {
              healthQuery.refetch();
              entQuery.refetch();
              regQuery.refetch();
              opsQuery.refetch();
            }}
            className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-xs font-medium text-bs-primary hover:bg-bs-hover"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh Telemetry
          </button>
        }
      />

      {ops && (
        <DashboardPanel
          title="Polyglot Engine & Live Operations Status"
          subtitle="Runtime operating mode, telemetry provenance, Rust SIEM engine, and Go collector health"
          headerActions={<StatusBadge status={ops.database_status} />}
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <MetricCard
              label="Operating Mode"
              value={ops.operating_mode}
              subvalue={ops.data_provenance}
              tone={ops.operating_mode === "LIVE" ? "success" : "accent"}
            />
            <MetricCard
              label="Rust Security Engine"
              value={ops.rust_engine.active ? ops.rust_engine.engine_version || "ACTIVE" : "FALLBACK"}
              subvalue={
                ops.rust_engine.abi_version
                  ? `ABI v${ops.rust_engine.abi_version} · PyO3`
                  : "Python reference mode"
              }
              tone={ops.rust_engine.active ? "success" : "medium"}
            />
            <MetricCard
              label="Go Telemetry Collector"
              value={ops.go_collector.status}
              subvalue="Non-invasive log & HTTP/Syslog collector"
              tone={ops.go_collector.status === "LIVE_VERIFIED" ? "success" : "accent"}
            />
            <MetricCard
              label="Ingested Telemetry"
              value={ops.telemetry.total_events.toLocaleString()}
              subvalue={`${ops.telemetry.total_alerts} alerts · ${ops.telemetry.open_incidents} open incidents`}
            />
          </div>
        </DashboardPanel>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard
          label="Registered Users"
          value={obs.users_total}
          subvalue="Live IAM directory count"
          icon={<Users className="w-4 h-4" />}
          tone="accent"
          onClick={onNavigate ? () => onNavigate("administration") : undefined}
        />
        <MetricCard
          label="Active RBAC Roles"
          value={obs.roles_total}
          subvalue="12-role separation matrix"
          icon={<Shield className="w-4 h-4" />}
        />
        <MetricCard
          label="Active Sessions"
          value={obs.active_sessions}
          subvalue="Revocation enforced per request"
          icon={<Activity className="w-4 h-4" />}
          tone="success"
        />
        <MetricCard
          label="Hash-Chained Audit Rows"
          value={obs.audit_logs_total.toLocaleString()}
          subvalue="Tamper-evident ledger + Ed25519"
          icon={<Database className="w-4 h-4" />}
        />
      </div>

      {ent && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <DashboardPanel
            className="lg:col-span-2"
            title="Consolidated Cyber-Fraud & Assurance Telemetry"
            subtitle="Live backend counters without synthetic padding"
            headerActions={
              <StatusBadge
                status={
                  Number(ent.ledger_parity_delta_paise ?? 0) === 0 ? "EXECUTED" : "FAILED"
                }
              />
            }
          >
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <MetricCard
                label="SIEM Events"
                value={Number(ent.security_events_total ?? 0).toLocaleString()}
                onClick={onNavigate ? () => onNavigate("siem-events") : undefined}
              />
              <MetricCard
                label="Active Alerts"
                value={Number(ent.active_alerts ?? 0).toLocaleString()}
                tone={Number(ent.active_alerts ?? 0) > 0 ? "high" : "default"}
                onClick={onNavigate ? () => onNavigate("security-alerts") : undefined}
              />
              <MetricCard
                label="Fraud Scored"
                value={Number(ent.fraud_predictions_total ?? 0).toLocaleString()}
                onClick={onNavigate ? () => onNavigate("fraud-intelligence") : undefined}
              />
              <MetricCard
                label="Active SIEM Rules"
                value={Number(ent.active_siem_rules ?? 0).toLocaleString()}
                onClick={onNavigate ? () => onNavigate("detection-rules") : undefined}
              />
              <MetricCard
                label="Evidence Coverage"
                value={`${String(ent.compliance_evidence_coverage_pct ?? 0)}%`}
                tone="accent"
                onClick={onNavigate ? () => onNavigate("compliance") : undefined}
              />
              <MetricCard
                label="Ledger Delta"
                value={`${String(ent.ledger_parity_delta_paise ?? 0)} p`}
                tone={Number(ent.ledger_parity_delta_paise ?? 0) === 0 ? "success" : "critical"}
                onClick={onNavigate ? () => onNavigate("ledger-explorer") : undefined}
              />
            </div>
          </DashboardPanel>

          <ChartPanel
            title="Integration Verification Breakdown"
            subtitle={`${regItems.length} tracked components`}
            empty={regItems.length === 0}
          >
            <DonutChart
              centerLabel="REGISTRY"
              slices={[
                { label: "LIVE_LAB_VERIFIED", value: statusBuckets.LIVE_LAB_VERIFIED || 0, colorVar: "--bs-success" },
                { label: "FIXTURE_VERIFIED", value: statusBuckets.FIXTURE_VERIFIED || 0, colorVar: "--bs-info" },
                { label: "BLOCKED", value: statusBuckets.BLOCKED || 0, colorVar: "--bs-critical" },
                { label: "NOT_CONFIGURED", value: statusBuckets.NOT_CONFIGURED || 0, colorVar: "--bs-text-muted" },
              ]}
            />
            <div className="mt-4 pt-3 border-t border-bs-border">
              <HorizontalBarChart
                items={data.components.map((c) => ({
                  label: `${c.component} (ms)`,
                  value: c.latency_ms,
                }))}
              />
            </div>
          </ChartPanel>
        </div>
      )}

      <DashboardPanel title="Platform Component Readiness" noPadding>
        <DataTable
          rows={data.components}
          columns={compCols}
          rowKey={(c) => c.component}
        />
      </DashboardPanel>

      {regItems.length > 0 && (
        <DashboardPanel
          title={`Integration Verification Registry (${regItems.length})`}
          subtitle="Truthful runtime state distinguishing live-tested vs fixture-verified vs blocked infrastructure"
          noPadding
        >
          <DataTable
            rows={regItems}
            columns={regCols}
            rowKey={(it) => String(it.integration_name)}
          />
        </DashboardPanel>
      )}
    </div>
  );
}
