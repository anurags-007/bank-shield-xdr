import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, Play, Radio, RefreshCw, ShieldAlert } from "lucide-react";
import { api, getStoredTokens } from "../../services/api";
import type { UserSummary } from "../../types/api";

interface Props {
  currentUser: UserSummary;
}

const LAB_SCENARIOS = [
  { id: "brute_force", label: "Scenario 1: Brute Force" },
  { id: "account_takeover", label: "Scenario 2: ATO Correlation" },
  { id: "maker_checker_violation", label: "Scenario 3: Maker-Checker" },
  { id: "ledger_integrity", label: "Scenario 4: Ledger Integrity" },
  { id: "insider_threat", label: "Scenario 5: Insider Threat" },
  { id: "api_abuse", label: "Scenario 6: API Abuse" },
];

export function SocOverviewView({ currentUser }: Props) {
  const qc = useQueryClient();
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

  useEffect(() => {
    const token = getStoredTokens().access;
    if (!token || !canReadSiem || typeof EventSource === "undefined") return;
    const es = new EventSource(`/api/v1/siem/stream?token=${encodeURIComponent(token)}`);
    es.addEventListener("connected", () => setSseConnected(true));
    es.addEventListener("security_alert", (ev) => {
      setLiveFeed((prev) => [ev.data, ...prev].slice(0, 6));
      qc.invalidateQueries({ queryKey: ["siem-overview"] });
      qc.invalidateQueries({ queryKey: ["alerts"] });
    });
    es.onerror = () => setSseConnected(false);
    return () => {
      es.close();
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
      <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-xs text-amber-300">
        Access Restricted: <code className="mx-1">siem:read</code> permission required.
      </div>
    );
  }

  if (overviewQ.isLoading || !overviewQ.data) {
    return <div className="p-6 text-xs text-slate-400">Loading SOC & SIEM metrics...</div>;
  }

  const d = overviewQ.data;
  const metrics = [
    { label: "Total Ingested Events", value: d.events_total.toLocaleString(), icon: Activity },
    { label: "Event Processing Backlog", value: d.processing_backlog.toLocaleString(), icon: Activity },
    { label: "Total Security Alerts", value: d.alerts_total.toLocaleString(), icon: ShieldAlert },
    { label: "Critical / High Alerts", value: `${d.critical_alerts} / ${d.high_alerts}`, icon: AlertTriangle },
    { label: "Open / Assigned / Resolved", value: `${d.open_alerts} / ${d.assigned_alerts} / ${d.resolved_alerts}`, icon: ShieldAlert },
    {
      label: "Detection Rule Coverage",
      value: `${d.rules_with_active_telemetry}/${d.rules_total} (${d.detection_coverage_pct}%)`,
      icon: Activity,
    },
    {
      label: "Mean Time to Acknowledge",
      value: d.mean_time_to_acknowledge_seconds !== null ? `${d.mean_time_to_acknowledge_seconds}s` : "Unavailable (0 acked)",
      icon: Activity,
    },
    {
      label: "True / False Positive Rate",
      value:
        d.true_positive_rate !== null
          ? `${(d.true_positive_rate * 100).toFixed(1)}% / ${((d.false_positive_rate || 0) * 100).toFixed(1)}%`
          : "Unavailable (0 classified)",
      icon: Activity,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">SOC Overview & Real-Time SIEM Telemetry</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Observed database metrics only. Unclassified or unacknowledged rates display as Unavailable rather than fabricated defaults.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-semibold ${
              sseConnected ? "bg-emerald-500/15 text-emerald-400" : "bg-slate-500/15 text-slate-400"
            }`}
          >
            <Radio className="w-3 h-3" /> {sseConnected ? "SSE Live Stream Connected" : "SSE Standby"}
          </span>
          {canWriteSiem && (
            <button
              onClick={() => processMut.mutate()}
              disabled={processMut.isPending}
              className="inline-flex items-center gap-1 rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
            >
              <Play className="w-3.5 h-3.5" /> Run Incremental Detection
            </button>
          )}
          <button
            onClick={() => overviewQ.refetch()}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-soc-border px-3 py-1.5 text-xs"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {metrics.map((m) => {
          const Icon = m.icon;
          return (
            <div
              key={m.label}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4"
            >
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>{m.label}</span>
                <Icon className="w-4 h-4 text-sky-400" />
              </div>
              <div className="mt-2 text-lg font-bold tabular-nums">{m.value}</div>
            </div>
          );
        })}
      </div>

      {canIngest && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <div className="text-xs font-semibold">Detection Engineering Test Lab (Benign Synthetic Scenarios)</div>
          <div className="flex flex-wrap gap-2">
            {LAB_SCENARIOS.map((sc) => (
              <button
                key={sc.id}
                onClick={() => labMut.mutate(sc.id)}
                disabled={labMut.isPending}
                className="rounded-lg border border-sky-500/40 bg-sky-500/10 hover:bg-sky-500/20 px-3 py-1.5 text-xs text-sky-300"
              >
                {sc.label}
              </button>
            ))}
          </div>
          {labFeedback && (
            <pre className="rounded bg-slate-950/60 p-2.5 text-[11px] font-mono text-emerald-300 overflow-x-auto">
              {labFeedback}
            </pre>
          )}
        </div>
      )}

      {liveFeed.length > 0 && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 space-y-1.5 text-xs">
          <div className="font-semibold text-emerald-300">Live Alert Stream</div>
          {liveFeed.map((item, idx) => (
            <div key={idx} className="font-mono text-[11px] text-slate-300 truncate">
              {item}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
