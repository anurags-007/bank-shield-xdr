import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, Play, Radio, RefreshCw, ShieldAlert } from "lucide-react";
import {
  ChartPanel,
  DashboardPanel,
  DonutChart,
  ErrorState,
  HorizontalBarChart,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  PermissionGuard,
  SimulationIndicator,
  StatusBadge,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api, getStoredTokens } from "../../services/api";
import type { UserSummary } from "../../types/api";

interface Props {
  currentUser: UserSummary;
  onNavigate?: (mod: string) => void;
}

const LAB_SCENARIOS = [
  { id: "brute_force", label: "Scenario 1: Brute Force" },
  { id: "account_takeover", label: "Scenario 2: ATO Correlation" },
  { id: "maker_checker_violation", label: "Scenario 3: Maker-Checker" },
  { id: "ledger_integrity", label: "Scenario 4: Ledger Integrity" },
  { id: "insider_threat", label: "Scenario 5: Insider Threat" },
  { id: "api_abuse", label: "Scenario 6: API Abuse" },
];

export function SocOverviewView({ currentUser, onNavigate }: Props) {
  const qc = useQueryClient();
  const { getTimeWindow } = useSocWorkspace();
  const [sseConnected, setSseConnected] = useState(false);
  const [liveFeed, setLiveFeed] = useState<string[]>([]);
  const [labFeedback, setLabFeedback] = useState<string | null>(null);

  const canReadSiem = currentUser.permissions.includes("siem:read");
  const canIngest = currentUser.permissions.includes("siem:ingest");
  const canWriteSiem = currentUser.permissions.includes("siem:write");

  const overviewQ = useQuery({
    queryKey: ["siem-overview"],
    queryFn: api.getSiemOverview,
    enabled: canReadSiem,
    refetchInterval: 15000,
  });

  const siemMetricsQ = useQuery({
    queryKey: ["siem-metrics"],
    queryFn: api.getSiemMetrics,
    enabled: canReadSiem,
    refetchInterval: 30000,
  });

  useEffect(() => {
    const token = getStoredTokens().access;
    if (!token || !canReadSiem || typeof EventSource === "undefined") return;
    let cancelled = false;
    let es: EventSource | null = null;

    api
      .getSiemStreamTicket()
      .then(({ ticket }) => {
        if (cancelled) return;
        es = new EventSource(`/api/v1/siem/stream?ticket=${encodeURIComponent(ticket)}`);
        es.addEventListener("connected", () => setSseConnected(true));
        es.addEventListener("security_alert", (ev) => {
          setLiveFeed((prev) => [ev.data, ...prev].slice(0, 6));
          qc.invalidateQueries({ queryKey: ["siem-overview"] });
          qc.invalidateQueries({ queryKey: ["alerts"] });
        });
        es.onerror = () => setSseConnected(false);
      })
      .catch(() => setSseConnected(false));

    return () => {
      cancelled = true;
      if (es) es.close();
      setSseConnected(false);
    };
  }, [canReadSiem, qc]);

  const processMut = useMutation({
    mutationFn: api.processPendingSiem,
    onSuccess: (res) => {
      setLabFeedback(`Processed incremental events: ${JSON.stringify(res)}`);
      qc.invalidateQueries({ queryKey: ["siem-overview"] });
      qc.invalidateQueries({ queryKey: ["alerts"] });
    },
  });

  const labMut = useMutation({
    mutationFn: api.runLabScenario,
    onSuccess: (res) => {
      setLabFeedback(`Lab scenario executed: ${JSON.stringify(res)}`);
      qc.invalidateQueries({ queryKey: ["siem-overview"] });
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["security-events"] });
    },
  });

  if (!canReadSiem) {
    return (
      <PermissionGuard user={currentUser} required="siem:read">
        <></>
      </PermissionGuard>
    );
  }

  if (overviewQ.isLoading) return <LoadingSkeleton rows={6} />;
  if (overviewQ.isError || !overviewQ.data) {
    return (
      <ErrorState
        title="SOC Overview Query Failed"
        error={overviewQ.error}
        onRetry={() => overviewQ.refetch()}
      />
    );
  }

  const d = overviewQ.data;
  const dedupTop = (siemMetricsQ.data?.dedup_effectiveness || []).slice(0, 6);
  const win = getTimeWindow();

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security Operations & Real-Time SIEM Overview"
        subtitle={`Observed telemetry metrics (${win.label}). Unacknowledged or unclassified metrics report Unavailable cleanly without mock defaults.`}
        badge={<SimulationIndicator />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[11px] font-medium ${
                sseConnected
                  ? "border-bs-success/40 bg-bs-success/10 text-bs-success"
                  : "border-bs-border bg-bs-elevated text-bs-secondary"
              }`}
            >
              <Radio className="w-3 h-3" /> {sseConnected ? "SSE Live" : "SSE Standby"}
            </span>
            {canWriteSiem && (
              <button
                type="button"
                onClick={() => processMut.mutate()}
                disabled={processMut.isPending}
                className="inline-flex items-center gap-1 rounded bg-bs-accent hover:opacity-90 px-3 py-1.5 text-xs font-semibold text-white"
              >
                <Play className="w-3.5 h-3.5" /> Run Incremental Detection
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                overviewQ.refetch();
                siemMetricsQ.refetch();
              }}
              className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary hover:bg-bs-hover"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {d.events_total === 0 && (
          <div className="sm:col-span-2 lg:col-span-4 rounded-lg border border-bs-accent/35 bg-bs-elevated/80 px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div>
              <span className="font-mono font-semibold text-bs-accent uppercase">
                NO AGENTS CONNECTED · AWAITING TELEMETRY
              </span>
              <p className="text-bs-secondary mt-0.5">
                Zero telemetry events recorded in this namespace. Enroll a Go collector or ingest authorized events to populate live metrics.
              </p>
            </div>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate("endpoint-telemetry")}
                className="rounded border border-bs-accent/50 bg-bs-accent/15 px-3 py-1.5 font-semibold text-bs-accent hover:bg-bs-accent/25"
              >
                Onboard Live Agent
              </button>
            )}
          </div>
        )}
        <MetricCard
          label="Total Ingested Events"
          value={d.events_total.toLocaleString()}
          subvalue="ECS/OCSF normalized store"
          icon={<Activity className="w-4 h-4" />}
          tone="accent"
          onClick={onNavigate ? () => onNavigate("siem-events") : undefined}
        />
        <MetricCard
          label="Processing Backlog"
          value={d.processing_backlog.toLocaleString()}
          subvalue="Unprocessed checkpoint delta"
          tone={d.processing_backlog > 0 ? "medium" : "success"}
        />
        <MetricCard
          label="Total Security Alerts"
          value={d.alerts_total.toLocaleString()}
          subvalue={`Open ${d.open_alerts} · Assigned ${d.assigned_alerts} · Resolved ${d.resolved_alerts}`}
          icon={<ShieldAlert className="w-4 h-4" />}
          onClick={onNavigate ? () => onNavigate("security-alerts") : undefined}
        />
        <MetricCard
          label="Critical / High Alerts"
          value={`${d.critical_alerts} / ${d.high_alerts}`}
          subvalue="Deduplicated active triggers"
          icon={<AlertTriangle className="w-4 h-4" />}
          tone={d.critical_alerts > 0 ? "critical" : d.high_alerts > 0 ? "high" : "default"}
          onClick={onNavigate ? () => onNavigate("security-alerts") : undefined}
        />
        <MetricCard
          label="Detection Rule Coverage"
          value={`${d.rules_with_active_telemetry}/${d.rules_total}`}
          subvalue={`${d.detection_coverage_pct}% active telemetry sources`}
          onClick={onNavigate ? () => onNavigate("detection-rules") : undefined}
        />
        <MetricCard
          label="Mean Time to Acknowledge"
          value={
            d.mean_time_to_acknowledge_seconds !== null
              ? `${d.mean_time_to_acknowledge_seconds}s`
              : "Unavailable"
          }
          subvalue={d.mean_time_to_acknowledge_seconds !== null ? "Observed analyst MTTA" : "0 acknowledged alerts"}
        />
        <MetricCard
          label="True / False Positive Rate"
          value={
            d.true_positive_rate !== null
              ? `${(d.true_positive_rate * 100).toFixed(1)}% / ${((d.false_positive_rate || 0) * 100).toFixed(1)}%`
              : "Unavailable"
          }
          subvalue={d.true_positive_rate !== null ? "Classified alerts only" : "0 classified alerts"}
        />
        <MetricCard
          label="Rule Telemetry Health"
          value={`${d.detection_coverage_pct}%`}
          subvalue="Missing sources remain disabled"
          tone="accent"
          onClick={onNavigate ? () => onNavigate("mitre-coverage") : undefined}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ChartPanel
          title="Alert Severity & Lifecycle Distribution"
          subtitle="Click slice or bar in Alert Review to filter"
        >
          <DonutChart
            centerLabel="ALERTS"
            slices={[
              { label: "Critical", value: d.critical_alerts, colorVar: "--bs-critical" },
              { label: "High", value: d.high_alerts, colorVar: "--bs-high" },
              {
                label: "Medium / Low",
                value: Math.max(0, d.alerts_total - d.critical_alerts - d.high_alerts),
                colorVar: "--bs-medium",
              },
            ]}
            onSliceClick={onNavigate ? () => onNavigate("security-alerts") : undefined}
          />
        </ChartPanel>

        <ChartPanel
          title="Top Triggering Rules (Deduplicated Occurrences)"
          subtitle="Total matched occurrences vs deduplicated alert volume"
          empty={dedupTop.length === 0}
        >
          <HorizontalBarChart
            items={dedupTop.map((r) => ({
              label: `${r.rule_code} (${r.unique_alerts} alerts)`,
              value: r.total_occurrences,
            }))}
            onBarClick={onNavigate ? () => onNavigate("detection-rules") : undefined}
          />
        </ChartPanel>
      </div>

      {canIngest && (
        <DashboardPanel
          title="Detection Engineering Test Lab (Benign Synthetic Scenarios)"
          subtitle="Generates structured synthetic events in the local sandbox to verify end-to-end rule & correlation paths"
        >
          <div className="flex flex-wrap gap-2">
            {LAB_SCENARIOS.map((sc) => (
              <button
                key={sc.id}
                type="button"
                onClick={() => labMut.mutate(sc.id)}
                disabled={labMut.isPending}
                className="rounded border border-bs-accent/40 bg-bs-accent/10 hover:bg-bs-accent/20 px-3 py-1.5 text-xs font-medium text-bs-accent"
              >
                {sc.label}
              </button>
            ))}
          </div>
          {labFeedback && (
            <pre className="mt-3 rounded border border-bs-border bg-bs-app p-2.5 text-[11px] font-mono text-bs-success overflow-x-auto">
              {labFeedback}
            </pre>
          )}
        </DashboardPanel>
      )}

      {liveFeed.length > 0 && (
        <DashboardPanel
          title="Live Alert SSE Stream"
          headerActions={<StatusBadge status="ACTIVE" />}
        >
          <div className="space-y-1">
            {liveFeed.map((item, idx) => (
              <div key={idx} className="font-mono text-[11px] text-bs-primary truncate">
                {item}
              </div>
            ))}
          </div>
        </DashboardPanel>
      )}
    </div>
  );
}
