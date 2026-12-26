import { useQuery } from "@tanstack/react-query";
import { Server } from "lucide-react";
import { api } from "../../services/api";

export function EndpointVulnView() {
  const epQ = useQuery({
    queryKey: ["p6-endp-overview"],
    queryFn: api.getEndpointOverview,
  });

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold flex items-center gap-2">
          <Server className="w-5 h-5 text-sky-400" />
          Endpoint Security, FIM & Vulnerability Intelligence
        </h1>
        <p className="text-xs text-slate-400">
          Windows Security/Sysmon, Linux auditd, Wazuh host telemetry fixtures, and CISA KEV / CVSS /
          EPSS vulnerability risk context.
        </p>
      </div>

      <div className="grid md:grid-cols-4 gap-3 text-xs">
        {Object.entries(epQ.data?.adapter_status ?? {}).map(([k, v]) => (
          <div
            key={k}
            className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3"
          >
            <div className="font-semibold uppercase">{k}</div>
            <div className="text-amber-400 mt-0.5">{v}</div>
          </div>
        ))}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto text-xs">
        <table className="w-full text-left">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="p-3">Hostname</th>
              <th className="p-3">OS / Agent</th>
              <th className="p-3">IP</th>
              <th className="p-3">Findings</th>
              <th className="p-3">Open CVEs</th>
              <th className="p-3">Risk Score</th>
            </tr>
          </thead>
          <tbody>
            {(epQ.data?.endpoints ?? []).map((e) => (
              <tr key={e.id} className="border-b border-slate-200/40 dark:border-soc-border/40">
                <td className="p-3 font-mono font-semibold">{e.hostname}</td>
                <td className="p-3">
                  {e.os_family} · {e.agent_status}
                </td>
                <td className="p-3 font-mono">{e.ip_address}</td>
                <td className="p-3">{e.open_findings_count}</td>
                <td className="p-3">{e.open_vuln_count}</td>
                <td className="p-3 font-bold text-amber-400">{e.risk_score}/100</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto text-xs">
        <div className="p-3 border-b border-slate-200 dark:border-soc-border font-semibold">
          Vulnerability Intelligence (CVE · CVSS · EPSS · CISA KEV Fixtures)
        </div>
        <table className="w-full text-left">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="p-3">CVE</th>
              <th className="p-3">Package</th>
              <th className="p-3">CVSS / EPSS</th>
              <th className="p-3">KEV</th>
              <th className="p-3">Summary & Remediation</th>
            </tr>
          </thead>
          <tbody>
            {(epQ.data?.vulnerabilities ?? []).map((v) => (
              <tr key={v.cve_id} className="border-b border-slate-200/40 dark:border-soc-border/40">
                <td className="p-3 font-mono font-bold text-rose-400">{v.cve_id}</td>
                <td className="p-3 font-mono">
                  {v.package_name} ({v.affected_version})
                </td>
                <td className="p-3">
                  {v.cvss_score} / {v.epss_score}
                </td>
                <td className="p-3">{v.is_kev ? "KEV_LISTED" : "No"}</td>
                <td className="p-3">
                  <div>{v.summary}</div>
                  <div className="text-slate-400">{v.remediation}</div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
