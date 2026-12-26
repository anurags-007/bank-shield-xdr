import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plug, RefreshCw, Shield } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function SiemOperationsView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [testMsg, setTestMsg] = useState<string | null>(null);
  const canWriteInt = currentUser.permissions.includes("integrations:write");

  const sourcesQ = useQuery({ queryKey: ["siem-sources"], queryFn: api.listEventSources });
  const intsQ = useQuery({ queryKey: ["integrations-health"], queryFn: api.listIntegrationsHealth });
  const tiQ = useQuery({ queryKey: ["threat-indicators"], queryFn: api.listThreatIndicators });
  const metricsQ = useQuery({ queryKey: ["siem-metrics"], queryFn: api.getSiemMetrics });

  const testIntMut = useMutation({
    mutationFn: api.testIntegrationHealth,
    onSuccess: (res) => {
      setTestMsg(JSON.stringify(res));
      qc.invalidateQueries({ queryKey: ["integrations-health"] });
    },
  });

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold">Log Sources, External Integrations & Threat Intel</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Wazuh and OpenSearch report actual connectivity (`NOT_CONFIGURED` / `UNREACHABLE` in lightweight local mode).
        </p>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Plug className="w-4 h-4 text-sky-400" /> External SIEM Integrations (Wazuh & OpenSearch)
        </h3>
        {testMsg && <div className="text-xs font-mono text-sky-400">{testMsg}</div>}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(intsQ.data || []).map((i) => (
            <div
              key={i.id}
              className="rounded-lg border border-slate-200 dark:border-soc-border p-3 text-xs space-y-1.5"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold">
                  {i.name} ({i.integration_type})
                </span>
                <span className="rounded-full bg-amber-500/15 text-amber-400 px-2 py-0.5 text-[10px] font-semibold">
                  {i.status}
                </span>
              </div>
              <div className="font-mono text-[11px] text-slate-400">{i.endpoint_url}</div>
              {i.last_error && <div className="text-[11px] text-slate-400">{i.last_error}</div>}
              {canWriteInt && (
                <button
                  onClick={() => testIntMut.mutate(i.id)}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px]"
                >
                  <RefreshCw className="w-3 h-3" /> Test Connection
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <h3 className="text-sm font-semibold">Ingested Log Sources ({sourcesQ.data?.length || 0})</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Source Name</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Events Ingested</th>
                <th className="py-2">Last Event (IST)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
              {(sourcesQ.data || []).map((s) => (
                <tr key={s.id}>
                  <td className="py-2 pr-3 font-mono">{s.source_name}</td>
                  <td className="py-2 pr-3">{s.source_type}</td>
                  <td className="py-2 pr-3 tabular-nums">{s.events_ingested}</td>
                  <td className="py-2">{s.last_event_at ? formatTimestamp(s.last_event_at) : "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Shield className="w-4 h-4 text-sky-400" /> Local Synthetic Threat Intelligence Cache (
          {tiQ.data?.length || 0})
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Indicator</th>
                <th className="py-2 pr-3">Threat Tag</th>
                <th className="py-2">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
              {(tiQ.data || []).map((t) => (
                <tr key={t.id}>
                  <td className="py-2 pr-3 font-mono">{t.indicator_type}</td>
                  <td className="py-2 pr-3 font-mono">{t.indicator_value}</td>
                  <td className="py-2 pr-3">{t.threat_tag}</td>
                  <td className="py-2">{t.confidence}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {metricsQ.data && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2 text-xs">
          <h3 className="text-sm font-semibold">Alert Deduplication Effectiveness</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            {metricsQ.data.dedup_effectiveness.map((d) => (
              <div key={d.rule_code} className="rounded border border-slate-200 dark:border-soc-border p-2 font-mono text-[11px]">
                {d.rule_code}: {d.unique_alerts} unique / {d.total_occurrences} occurrences
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
