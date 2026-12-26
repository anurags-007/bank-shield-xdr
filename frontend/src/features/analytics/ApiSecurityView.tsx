import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, ShieldCheck } from "lucide-react";
import { api } from "../../services/api";

export function ApiSecurityView() {
  const qc = useQueryClient();
  const [ssrfUrl, setSsrfUrl] = useState("http://169.254.169.254/latest/meta-data/");
  const [ssrfResult, setSsrfResult] = useState<{ allowed: boolean; reason: string } | null>(null);

  const apiSecQ = useQuery({
    queryKey: ["p6-api-sec"],
    queryFn: api.getApiSecurityInventory,
  });

  const analyzeMut = useMutation({
    mutationFn: () => api.analyzeApiSecurity(60),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p6-api-sec"] }),
  });

  const ssrfMut = useMutation({
    mutationFn: () => api.checkSsrfUrl(ssrfUrl),
    onSuccess: (res) => setSsrfResult(res),
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <Globe className="w-5 h-5 text-sky-400" />
            API Security Monitoring (OWASP API Top 10 · 2023)
          </h1>
          <p className="text-xs text-slate-400">
            Separates backend preventive controls from telemetry-based abuse detection.
          </p>
        </div>
        <button
          disabled={analyzeMut.isPending}
          onClick={() => analyzeMut.mutate()}
          className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 text-xs font-medium"
        >
          {analyzeMut.isPending ? "Scanning Telemetry..." : "Analyze Redacted API Telemetry"}
        </button>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2 text-xs">
        <div className="font-semibold flex items-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          OWASP API7:2023 SSRF Preventive URL Guard Verifier
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={ssrfUrl}
            onChange={(e) => setSsrfUrl(e.target.value)}
            className="flex-1 rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5"
          />
          <button
            onClick={() => ssrfMut.mutate()}
            className="rounded-lg bg-slate-700 hover:bg-slate-600 text-white px-3 py-1.5"
          >
            Test URL Against SSRF Guard
          </button>
        </div>
        {ssrfResult && (
          <div className={ssrfResult.allowed ? "text-emerald-400" : "text-rose-400"}>
            {ssrfResult.allowed ? "ALLOWED" : "BLOCKED"}: {ssrfResult.reason}
          </div>
        )}
      </div>

      <div className="grid md:grid-cols-2 gap-3 text-xs">
        {Object.entries(apiSecQ.data?.owasp_top_10_2023 ?? {}).map(([id, item]) => (
          <div
            key={id}
            className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3 space-y-1"
          >
            <div className="font-bold text-sky-400">
              {id} — {item.title}
            </div>
            <div>
              <span className="text-emerald-400 font-semibold">Preventive:</span> {item.preventive}
            </div>
            <div>
              <span className="text-amber-400 font-semibold">Detection:</span> {item.detection}
            </div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="p-3">Method</th>
              <th className="p-3">Endpoint Template</th>
              <th className="p-3">Requests</th>
              <th className="p-3">4xx / 5xx</th>
              <th className="p-3">OWASP Tags</th>
            </tr>
          </thead>
          <tbody>
            {(apiSecQ.data?.inventory ?? []).slice(0, 30).map((row) => (
              <tr key={row.id} className="border-b border-slate-200/40 dark:border-soc-border/40">
                <td className="p-3 font-mono font-bold">{row.method}</td>
                <td className="p-3 font-mono">{row.path_template}</td>
                <td className="p-3">{row.request_count}</td>
                <td className="p-3">
                  {row.error_4xx_count} / {row.error_5xx_count}
                </td>
                <td className="p-3 text-slate-400">{row.owasp_categories.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
