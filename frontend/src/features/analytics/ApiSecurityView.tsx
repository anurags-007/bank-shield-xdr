import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe, ShieldCheck } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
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

  const invCols: DataColumn<NonNullable<typeof apiSecQ.data>["inventory"][number]>[] = [
    { key: "method", header: "Method", mono: true, render: (r) => <strong>{r.method}</strong> },
    { key: "path", header: "Endpoint Template", mono: true, render: (r) => r.path_template },
    { key: "req", header: "Requests", align: "right", mono: true, render: (r) => r.request_count.toLocaleString() },
    {
      key: "err",
      header: "4xx / 5xx",
      align: "right",
      mono: true,
      render: (r) => `${r.error_4xx_count} / ${r.error_5xx_count}`,
    },
    { key: "owasp", header: "OWASP Tags", mono: true, render: (r) => r.owasp_categories.join(", ") },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="API Security Monitoring (OWASP API Top 10 · 2023)"
        subtitle="Separates backend preventive controls from redacted telemetry-based abuse detection and DNS-pinned SSRF verification."
        badge={<SimulationIndicator />}
        actions={
          <button
            type="button"
            disabled={analyzeMut.isPending}
            onClick={() => analyzeMut.mutate()}
            className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 text-white px-3 py-1.5 text-xs font-semibold"
          >
            <Globe className="w-3.5 h-3.5" />
            {analyzeMut.isPending ? "Scanning Telemetry..." : "Analyze Redacted API Telemetry"}
          </button>
        }
      />

      <DashboardPanel
        title="OWASP API7:2023 SSRF Preventive URL Guard Verifier"
        headerActions={<ShieldCheck className="w-4 h-4 text-bs-success" />}
      >
        <div className="space-y-2 text-xs">
          <div className="flex flex-wrap gap-2">
            <input
              value={ssrfUrl}
              onChange={(e) => setSsrfUrl(e.target.value)}
              className="flex-1 rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
            />
            <button
              type="button"
              onClick={() => ssrfMut.mutate()}
              className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-semibold text-bs-primary hover:bg-bs-hover"
            >
              Test URL Against SSRF Guard
            </button>
          </div>
          {ssrfResult && (
            <div className="flex items-center gap-2">
              <StatusBadge status={ssrfResult.allowed ? "ACTIVE" : "BLOCKED"} />
              <span className="font-mono text-bs-secondary">{ssrfResult.reason}</span>
            </div>
          )}
        </div>
      </DashboardPanel>

      <div className="grid md:grid-cols-2 gap-3">
        {Object.entries(apiSecQ.data?.owasp_top_10_2023 ?? {}).map(([id, item]) => (
          <DashboardPanel key={id} title={`${id} — ${item.title}`}>
            <div className="space-y-1.5 text-xs">
              <div>
                <span className="font-semibold text-bs-success">Preventive Control:</span>{" "}
                <span className="text-bs-primary">{item.preventive}</span>
              </div>
              <div>
                <span className="font-semibold text-bs-high">Detection Signal:</span>{" "}
                <span className="text-bs-secondary">{item.detection}</span>
              </div>
            </div>
          </DashboardPanel>
        ))}
      </div>

      <DashboardPanel title="Monitored API Endpoint Inventory" noPadding>
        <DataTable
          rows={(apiSecQ.data?.inventory ?? []).slice(0, 30)}
          columns={invCols}
          rowKey={(r) => r.id}
        />
      </DashboardPanel>
    </div>
  );
}
