import { useQuery } from "@tanstack/react-query";
import { Server } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  IntegrationStatus,
  PageHeader,
  RiskIndicator,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";

export function EndpointVulnView() {
  const epQ = useQuery({
    queryKey: ["p6-endp-overview"],
    queryFn: api.getEndpointOverview,
  });

  const epCols: DataColumn<NonNullable<typeof epQ.data>["endpoints"][number]>[] = [
    { key: "host", header: "Hostname", mono: true, render: (e) => <strong>{e.hostname}</strong> },
    {
      key: "os",
      header: "OS / Agent Status",
      render: (e) => (
        <span className="inline-flex items-center gap-2">
          <span className="font-mono">{e.os_family}</span>
          <StatusBadge status={e.agent_status} />
        </span>
      ),
    },
    { key: "ip", header: "IP Address", mono: true, render: (e) => e.ip_address },
    { key: "findings", header: "Findings", align: "right", mono: true, render: (e) => e.open_findings_count },
    { key: "cves", header: "Open CVEs", align: "right", mono: true, render: (e) => e.open_vuln_count },
    { key: "risk", header: "Risk Score", sortValue: (e) => e.risk_score, render: (e) => <RiskIndicator score={e.risk_score} /> },
  ];

  const vulnCols: DataColumn<NonNullable<typeof epQ.data>["vulnerabilities"][number]>[] = [
    { key: "cve", header: "CVE ID", mono: true, render: (v) => <span className="font-bold text-bs-critical">{v.cve_id}</span> },
    { key: "pkg", header: "Affected Package", mono: true, render: (v) => `${v.package_name} (${v.affected_version})` },
    { key: "cvss", header: "CVSS / EPSS", mono: true, render: (v) => `${v.cvss_score} / ${v.epss_score}` },
    {
      key: "kev",
      header: "CISA KEV",
      render: (v) => <StatusBadge status={v.is_kev ? "CRITICAL" : "CLOSED"} />,
    },
    {
      key: "rem",
      header: "Summary & Remediation",
      render: (v) => (
        <div>
          <div className="text-bs-primary">{v.summary}</div>
          <div className="text-[11px] text-bs-muted">{v.remediation}</div>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Endpoint Security, FIM & Vulnerability Intelligence"
        subtitle="Windows Security/Sysmon, Linux auditd, Wazuh host telemetry fixtures, and CISA KEV / CVSS / EPSS exposure context."
        badge={<SimulationIndicator />}
        actions={<Server className="w-4 h-4 text-bs-accent" />}
      />

      <div className="grid sm:grid-cols-2 md:grid-cols-4 gap-3">
        {Object.entries(epQ.data?.adapter_status ?? {}).map(([k, v]) => (
          <IntegrationStatus key={k} name={k.toUpperCase()} status={String(v)} mode="Endpoint" />
        ))}
      </div>

      <DashboardPanel title="Monitored Endpoint Inventory" noPadding>
        <DataTable
          rows={epQ.data?.endpoints ?? []}
          columns={epCols}
          rowKey={(e) => e.id}
        />
      </DashboardPanel>

      <DashboardPanel title="Vulnerability Intelligence (CVE · CVSS · EPSS · CISA KEV Fixtures)" noPadding>
        <DataTable
          rows={epQ.data?.vulnerabilities ?? []}
          columns={vulnCols}
          rowKey={(v) => v.cve_id}
        />
      </DashboardPanel>
    </div>
  );
}
