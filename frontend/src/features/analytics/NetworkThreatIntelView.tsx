import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Radar } from "lucide-react";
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

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <Activity className="w-5 h-5 text-sky-400" />
            Network Security & Open Threat Intelligence
          </h1>
          <p className="text-xs text-slate-400">
            Suricata EVE / Zeek JSON telemetry, DNS tunneling/DGA detection, and local STIX
            2.1/MISP/Abuse.ch threat intel cache.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setTab("net")}
            className={`px-3 py-1.5 rounded-lg text-xs border ${
              tab === "net"
                ? "bg-sky-500/20 border-sky-500/40 text-sky-300"
                : "border-slate-300 dark:border-soc-border text-slate-400"
            }`}
          >
            Suricata & Zeek Analytics
          </button>
          <button
            onClick={() => setTab("ti")}
            className={`px-3 py-1.5 rounded-lg text-xs border ${
              tab === "ti"
                ? "bg-sky-500/20 border-sky-500/40 text-sky-300"
                : "border-slate-300 dark:border-soc-border text-slate-400"
            }`}
          >
            Threat Intel Feeds
          </button>
          {canAdmin && (
            <button
              disabled={genSimMut.isPending}
              onClick={() => genSimMut.mutate()}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 text-xs font-medium"
            >
              {genSimMut.isPending ? "Generating..." : "Ingest Lab Sensor Fixtures"}
            </button>
          )}
        </div>
      </div>

      {tab === "net" && (
        <div className="space-y-3 text-xs">
          <div className="grid md:grid-cols-2 gap-3">
            {Object.entries(netQ.data?.adapter_status ?? {}).map(([k, v]) => (
              <div
                key={k}
                className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3"
              >
                <div className="font-semibold uppercase">{k}</div>
                <div className="text-amber-400 mt-0.5">{v}</div>
              </div>
            ))}
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="p-3">Finding</th>
                  <th className="p-3">Category</th>
                  <th className="p-3">Sensor</th>
                  <th className="p-3">Source → Target</th>
                  <th className="p-3">Severity</th>
                  <th className="p-3">Summary</th>
                </tr>
              </thead>
              <tbody>
                {(netQ.data?.findings ?? []).map((f) => (
                  <tr key={f.finding_code} className="border-b border-slate-200/40 dark:border-soc-border/40">
                    <td className="p-3 font-mono">{f.finding_code}</td>
                    <td className="p-3">{f.category}</td>
                    <td className="p-3">{f.source_sensor}</td>
                    <td className="p-3 font-mono">
                      {f.src_ip} → {f.dst_ip_or_domain}
                    </td>
                    <td className="p-3 font-bold text-rose-400">{f.severity}</td>
                    <td className="p-3">{f.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "ti" && (
        <div className="space-y-3 text-xs">
          <div className="flex justify-between items-center">
            <span className="text-slate-400 flex items-center gap-1.5">
              <Radar className="w-4 h-4 text-sky-400" />
              External TI probes never send customer identifiers or internal auth logs.
            </span>
            {canTi && (
              <button
                disabled={sweepMut.isPending}
                onClick={() => sweepMut.mutate()}
                className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 text-xs"
              >
                Run Local Indicator Match Sweep
              </button>
            )}
          </div>
          <div className="grid md:grid-cols-2 gap-3">
            {(tiQ.data?.sources ?? []).map((s) => (
              <div
                key={s.source_code}
                className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3 space-y-1"
              >
                <div className="flex justify-between font-semibold">
                  <span>{s.name}</span>
                  <span className="text-amber-400">{s.adapter_status}</span>
                </div>
                <div className="text-slate-400">{s.license_note}</div>
                <div>
                  Format: {s.feed_format} · Active indicators: {s.indicator_count}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
