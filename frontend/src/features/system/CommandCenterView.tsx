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
          onClick={() => healthQuery.refetch()}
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
    </div>
  );
}
