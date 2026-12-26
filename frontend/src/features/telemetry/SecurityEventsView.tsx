import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { api, getStoredTokens } from "../../services/api";
import { formatTimestamp } from "../../utils/time";

export function SecurityEventsView() {
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");

  const eventsQ = useQuery({
    queryKey: ["security-events", page, severity, category, search],
    queryFn: () =>
      api.listSecurityEvents({ page, pageSize: 20, severity, category, search }),
  });

  async function handleExportCsv() {
    const token = getStoredTokens().access;
    const qs = new URLSearchParams({ limit: "500" });
    if (severity) qs.set("severity", severity);
    const res = await fetch(`/api/v1/security-events/export?${qs}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) return;
    const csv = await res.text();
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "bankshield_security_events.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  const sevBadge = (sev: string) => {
    switch (sev) {
      case "CRITICAL":
        return "bg-rose-500/20 text-rose-400 border border-rose-500/40";
      case "HIGH":
        return "bg-orange-500/20 text-orange-400 border border-orange-500/40";
      case "MEDIUM":
        return "bg-amber-500/20 text-amber-400 border border-amber-500/40";
      default:
        return "bg-sky-500/15 text-sky-400 border border-sky-500/30";
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl font-semibold">SIEM Event Explorer (ECS/OCSF Schema v2.0)</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Normalized telemetry across banking, auth, API, Wazuh, Suricata, and Zeek adapters.
          </p>
        </div>
        <button
          onClick={handleExportCsv}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-soc-border px-3 py-1.5 text-xs hover:bg-slate-100 dark:hover:bg-soc-panel"
        >
          <Download className="w-3.5 h-3.5" /> Export Safe CSV
        </button>
      </div>

      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
          placeholder="Search event type, IP, or summary..."
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-1.5 text-xs"
        />
        <select
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
        >
          <option value="">All Severities</option>
          {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          value={category}
          onChange={(e) => {
            setPage(1);
            setCategory(e.target.value);
          }}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
        >
          <option value="">All Categories</option>
          {[
            "BANKING",
            "LEDGER",
            "APPROVAL",
            "ACCOUNT",
            "AUTH",
            "DEVICE",
            "FRAUD_INDICATOR",
            "INSIDER",
            "API",
            "NETWORK",
            "ENDPOINT",
          ].map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        {eventsQ.isLoading ? (
          <p className="text-xs text-slate-400">Loading security events...</p>
        ) : (
          <>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Occurred (IST)</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Event Type</th>
                  <th className="py-2 pr-3">IP</th>
                  <th className="py-2">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
                {(eventsQ.data?.items || []).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-3 whitespace-nowrap">{formatTimestamp(ev.occurred_at)}</td>
                    <td className="py-2 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${sevBadge(ev.severity)}`}
                      >
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono">{ev.category}</td>
                    <td className="py-2 pr-3 font-mono">{ev.event_type}</td>
                    <td className="py-2 pr-3 font-mono text-[11px]">{ev.ip_address}</td>
                    <td className="py-2">{ev.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {eventsQ.data && (
              <div className="mt-3 flex justify-between text-xs text-slate-400">
                <span>Total Events: {eventsQ.data.total}</span>
                <div className="flex gap-2">
                  <button
                    disabled={page <= 1}
                    onClick={() => setPage((p) => p - 1)}
                    className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <button
                    disabled={page * 20 >= eventsQ.data.total}
                    onClick={() => setPage((p) => p + 1)}
                    className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
