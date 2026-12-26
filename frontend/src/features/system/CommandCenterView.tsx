import { useQuery } from "@tanstack/react-query";
import { Activity, Database, RefreshCw, Shield, Users } from "lucide-react";
import { api } from "../../services/api";
import { formatTimestamp } from "../../utils/time";

export function CommandCenterView() {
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

  if (healthQuery.isLoading) {
    return (
      <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
        Loading live backend telemetry...
      </div>
    );
  }

  if (healthQuery.isError || !healthQuery.data) {
    return (
      <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-400">
        Failed to fetch backend telemetry:{" "}
        {healthQuery.error instanceof Error ? healthQuery.error.message : "Unknown error"}
      </div>
    );
  }

  const data = healthQuery.data;
  const obs = data.metrics_observed;

  const cards = [
    { label: "Registered Users (Observed)", value: obs.users_total, icon: Users },
    { label: "RBAC Roles Active (Observed)", value: obs.roles_total, icon: Shield },
    { label: "Active Sessions (Observed)", value: obs.active_sessions, icon: Activity },
    { label: "Hash-Chained Audit Rows", value: obs.audit_logs_total, icon: Database },
  ];

  const ent = entQuery.data as Record<string, unknown> | undefined;
  const regItems = regQuery.data?.integrations || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">SOC Command Center & System Health</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Profile: <span className="font-mono">{data.deployment_profile}</span> · DB Dialect:{" "}
            <span className="font-mono">{data.database_dialect}</span> ({data.database_latency_ms} ms) ·
            Last Check ({data.display_timezone}): {formatTimestamp(data.checked_at_utc, data.display_timezone)}
          </p>
        </div>
        <button
          onClick={() => {
            healthQuery.refetch();
            entQuery.refetch();
            regQuery.refetch();
          }}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-soc-border px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-soc-panel"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Telemetry
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div
              key={c.label}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4"
            >
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>{c.label}</span>
                <Icon className="w-4 h-4 text-sky-400" />
              </div>
              <div className="mt-2 text-2xl font-bold tabular-nums">{c.value}</div>
            </div>
          );
        })}
      </div>

      {ent && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold">
              Consolidated Cyber-Fraud & Enterprise Assurance Telemetry
            </h3>
            <span className="text-[11px] font-mono text-emerald-400">
              Ledger Delta: {String(ent.ledger_parity_delta_paise ?? 0)} paise
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3 text-xs">
            <div>
              <div className="text-slate-400">SIEM Events</div>
              <div className="text-base font-bold tabular-nums">
                {String(ent.security_events_total ?? 0)}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Active Alerts</div>
              <div className="text-base font-bold tabular-nums">
                {String(ent.active_alerts ?? 0)}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Fraud Scored</div>
              <div className="text-base font-bold tabular-nums">
                {String(ent.fraud_predictions_total ?? 0)}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Active SIEM Rules</div>
              <div className="text-base font-bold tabular-nums">
                {String(ent.active_siem_rules ?? 0)}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Evidence Coverage</div>
              <div className="text-base font-bold tabular-nums text-sky-400">
                {String(ent.compliance_evidence_coverage_pct ?? 0)}%
              </div>
            </div>
            <div>
              <div className="text-slate-400">Audit Checkpoints</div>
              <div className="text-base font-bold tabular-nums">
                {String(ent.audit_checkpoints_total ?? 0)}
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5">
        <h3 className="text-sm font-semibold mb-3">Platform Component Readiness</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2 pr-4">Component</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Latency</th>
                <th className="py-2">Metadata</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-soc-border">
              {data.components.map((comp) => (
                <tr key={comp.component}>
                  <td className="py-2.5 pr-4 font-mono font-medium">{comp.component}</td>
                  <td className="py-2.5 pr-4">
                    <span
                      className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                        comp.status === "HEALTHY"
                          ? "bg-emerald-500/15 text-emerald-500"
                          : "bg-slate-500/15 text-slate-400"
                      }`}
                    >
                      {comp.status}
                    </span>
                  </td>
                  <td className="py-2.5 pr-4 tabular-nums">{comp.latency_ms} ms</td>
                  <td className="py-2.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {JSON.stringify(comp.details)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {regItems.length > 0 && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5">
          <h3 className="text-sm font-semibold mb-3">
            Integration Verification Registry ({regItems.length})
          </h3>
          <div className="overflow-x-auto max-h-80 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Integration</th>
                  <th className="py-2 pr-3">Profile</th>
                  <th className="py-2 pr-3">Verification Status</th>
                  <th className="py-2 pr-3">Method</th>
                  <th className="py-2">Known Limitations</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70 dark:divide-soc-border">
                {regItems.map((it) => {
                  const st = String(it.verification_status);
                  const cls =
                    st === "LIVE_LAB_VERIFIED"
                      ? "bg-emerald-500/15 text-emerald-400"
                      : st === "FIXTURE_VERIFIED"
                        ? "bg-amber-500/15 text-amber-400"
                        : "bg-slate-500/15 text-slate-400";
                  return (
                    <tr key={String(it.integration_name)}>
                      <td className="py-2 pr-3 font-mono font-medium">
                        {String(it.integration_name)}
                      </td>
                      <td className="py-2 pr-3">{String(it.deployment_profile)}</td>
                      <td className="py-2 pr-3">
                        <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${cls}`}>
                          {st}
                        </span>
                      </td>
                      <td className="py-2 pr-3 text-slate-400">{String(it.verification_method)}</td>
                      <td className="py-2 text-slate-400">{String(it.known_limitations)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
