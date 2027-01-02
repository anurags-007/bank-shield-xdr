import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileCheck2, KeyRound, RefreshCw, Server, Shield, ShieldOff } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  IntegrationStatus,
  JsonViewer,
  MetricCard,
  PageHeader,
  RiskIndicator,
  RuntimeModeBadge,
  SeverityBadge,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { EndpointAgentSummary } from "../../types/api";

type TabId = "agents" | "fim" | "vuln" | "posture";

export function EndpointVulnView() {
  const qc = useQueryClient();
  const [tab, setTab] = useState<TabId>("agents");
  const [notice, setNotice] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [sbomPreview, setSbomPreview] = useState<Record<string, unknown> | null>(null);
  const [agentIdHint, setAgentIdHint] = useState("");
  const [ttlMinutes, setTtlMinutes] = useState(15);
  const [issuedEnrollTok, setIssuedEnrollTok] = useState<{
    id: string;
    enrollment_token: string;
    agent_id_hint: string | null;
    expires_at: string;
  } | null>(null);

  const epQ = useQuery({
    queryKey: ["p6-endp-overview"],
    queryFn: api.getEndpointOverview,
  });
  const agentsQ = useQuery({
    queryKey: ["v21-live-agents"],
    queryFn: api.listAgents,
    retry: false,
  });
  const enrollTokensQ = useQuery({
    queryKey: ["v21-enroll-tokens"],
    queryFn: api.listAgentEnrollmentTokens,
    retry: false,
  });
  const fimQ = useQuery({
    queryKey: ["v21-fim-overview"],
    queryFn: api.getFimOverview,
    retry: false,
  });
  const vulnQ = useQuery({
    queryKey: ["v21-assets-vuln"],
    queryFn: api.getAssetsVulnOverview,
    retry: false,
  });

  const fimScanMut = useMutation({
    mutationFn: (policyId: string) => api.runFimScan(policyId),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`FIM scan finished: ${JSON.stringify(res)}`);
      qc.invalidateQueries({ queryKey: ["v21-fim-overview"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const fimApproveMut = useMutation({
    mutationFn: (eventId: string) => api.approveFimBaseline(eventId),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`FIM baseline approved for event ${String(res.id)}`);
      qc.invalidateQueries({ queryKey: ["v21-fim-overview"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const vulnScanMut = useMutation({
    mutationFn: () => api.runVulnScan(),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`Vulnerability scan completed: ${JSON.stringify(res)}`);
      qc.invalidateQueries({ queryKey: ["v21-assets-vuln"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const kevSyncMut = useMutation({
    mutationFn: () => api.syncKevAdvisories(50),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`CISA KEV sync result: ${JSON.stringify(res)}`);
      qc.invalidateQueries({ queryKey: ["v21-assets-vuln"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const lifecycleMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.updateVulnLifecycle(id, status, `Updated via SOC UI to ${status}`),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["v21-assets-vuln"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const sbomMut = useMutation({
    mutationFn: (hostname: string) => api.getAssetSbom(hostname),
    onSuccess: (res) => {
      setErrMsg(null);
      setSbomPreview(res);
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const issueTokenMut = useMutation({
    mutationFn: () =>
      api.createAgentEnrollmentToken({
        ...(agentIdHint.trim() ? { agent_id_hint: agentIdHint.trim() } : {}),
        ttl_minutes: ttlMinutes,
      }),
    onSuccess: (res) => {
      setErrMsg(null);
      setIssuedEnrollTok(res);
      setAgentIdHint("");
      qc.invalidateQueries({ queryKey: ["v21-enroll-tokens"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const revokeEnrollMut = useMutation({
    mutationFn: (tokenId: string) => api.revokeAgentEnrollmentToken(tokenId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["v21-enroll-tokens"] }),
    onError: (e: Error) => setErrMsg(e.message),
  });

  const revokeAgentMut = useMutation({
    mutationFn: (agentId: string) => api.revokeAgent(agentId, "REVOKED_FROM_SOC_CONSOLE"),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`Agent ${res.agent_id} credential revoked.`);
      qc.invalidateQueries({ queryKey: ["v21-live-agents"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const agentCols: DataColumn<EndpointAgentSummary>[] = [
    {
      key: "host",
      header: "Hostname / Agent",
      mono: true,
      render: (a) => (
        <div>
          <strong className="text-bs-primary">{a.hostname}</strong>
          <div className="text-[10px] text-bs-muted">{a.agent_id}</div>
        </div>
      ),
    },
    {
      key: "status",
      header: "Live Status",
      render: (a) => <StatusBadge status={a.status} />,
    },
    {
      key: "os",
      header: "OS / Arch",
      mono: true,
      render: (a) => `${a.os_family} (${a.arch}) · ${a.agent_version}`,
    },
    {
      key: "sw",
      header: "Software",
      align: "right",
      mono: true,
      render: (a) => a.software_count,
    },
    {
      key: "fwd",
      header: "Queue / Forwarded",
      mono: true,
      render: (a) => `${a.queue_depth} q / ${a.forwarded_total} fwd / ${a.dlq_total} dlq`,
    },
    {
      key: "caps",
      header: "Channel Capabilities",
      render: (a) => (
        <div className="flex flex-wrap gap-1">
          {a.capabilities.slice(0, 6).map((c) => (
            <span
              key={c.channel}
              className="rounded border border-bs-border bg-bs-elevated px-1.5 py-0.5 font-mono text-[10px]"
            >
              {c.channel.split("/")[0]}: {c.status}
            </span>
          ))}
        </div>
      ),
    },
    {
      key: "actions",
      header: "Credential",
      align: "right",
      render: (a) =>
        !a.is_revoked && a.status !== "REVOKED" ? (
          <button
            type="button"
            onClick={() => revokeAgentMut.mutate(a.agent_id)}
            disabled={revokeAgentMut.isPending}
            className="inline-flex items-center gap-1 rounded border border-bs-critical/40 bg-bs-critical/10 px-2 py-0.5 text-[11px] text-bs-critical hover:bg-bs-critical/20"
          >
            <ShieldOff className="w-3 h-3" /> Revoke
          </button>
        ) : (
          <span className="font-mono text-[11px] text-bs-muted">Revoked</span>
        ),
    },
  ];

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

  const agentsSummary = agentsQ.data?.summary ?? { total: 0, online: 0, stale: 0, offline: 0 };
  const fimSummary = fimQ.data?.summary ?? {
    policies_total: 0,
    baseline_files_total: 0,
    baseline_approved: 0,
    open_change_events: 0,
  };
  const vulnSummary = vulnQ.data?.summary ?? {
    assets_total: 0,
    advisories_total: 0,
    findings_total: 0,
    open_kev_findings: 0,
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Endpoint Telemetry, FIM & Vulnerability Intelligence"
        subtitle="Go telemetry collectors, file integrity monitoring with separation-of-duties baseline approval, strict SemVer CVE/KEV/EPSS matching, and per-asset SBOMs."
        badge={<RuntimeModeBadge />}
        actions={
          <button
            type="button"
            onClick={() => {
              epQ.refetch();
              agentsQ.refetch();
              fimQ.refetch();
              vulnQ.refetch();
            }}
            className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-xs hover:bg-bs-hover"
          >
            <RefreshCw className="w-3.5 h-3.5 text-bs-accent" /> Refresh
          </button>
        }
      />

      {errMsg && <ErrorState title="Endpoint Operation Notice" error={errMsg} />}
      {notice && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs font-mono text-bs-primary">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard
          label="Registered Collectors"
          value={agentsSummary.total}
          subvalue={`${agentsSummary.online} ONLINE · ${agentsSummary.stale} STALE · ${agentsSummary.offline} OFFLINE`}
          tone={agentsSummary.online > 0 ? "success" : "default"}
          icon={<Server className="w-4 h-4" />}
        />
        <MetricCard
          label="FIM Open Changes"
          value={fimSummary.open_change_events}
          subvalue={`${fimSummary.baseline_approved}/${fimSummary.baseline_files_total} baselines approved`}
          tone={fimSummary.open_change_events > 0 ? "high" : "success"}
          icon={<FileCheck2 className="w-4 h-4" />}
        />
        <MetricCard
          label="Strict CVE Findings"
          value={vulnSummary.findings_total}
          subvalue={`${vulnSummary.open_kev_findings} open CISA KEV · ${vulnSummary.advisories_total} advisories`}
          tone={vulnSummary.open_kev_findings > 0 ? "critical" : "accent"}
          icon={<Shield className="w-4 h-4" />}
        />
        <MetricCard
          label="Asset SBOM Profiles"
          value={vulnSummary.assets_total}
          subvalue="CycloneDX per-host software BOMs"
          icon={<CheckCircle2 className="w-4 h-4" />}
        />
      </div>

      <div className="flex flex-wrap gap-1.5 border-b border-bs-border pb-2 text-xs">
        {(
          [
            ["agents", `Live Go Agents (${agentsSummary.total})`],
            ["fim", `File Integrity Monitoring (${fimSummary.open_change_events})`],
            ["vuln", `Assets, CVEs & SBOMs (${vulnSummary.findings_total})`],
            ["posture", "Endpoint Adapters & Posture"],
          ] as Array<[TabId, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`rounded px-3 py-1.5 font-medium border transition-colors ${
              tab === id
                ? "border-bs-accent bg-bs-accent/15 text-bs-accent"
                : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "agents" && (
        <div className="space-y-4">
          <DashboardPanel
            title="Live Agent Onboarding Wizard (Single-Use Enrollment Credential)"
            subtitle="Authorize an endpoint collector with a short-lived single-use enrollment token; never share admin passwords or JWTs."
            headerActions={<KeyRound className="w-4 h-4 text-bs-accent" />}
          >
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={agentIdHint}
                  onChange={(e) => setAgentIdHint(e.target.value)}
                  placeholder="Optional strict agent_id bind (e.g. win-soc-01)"
                  className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary min-w-[240px]"
                />
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={ttlMinutes}
                  onChange={(e) => setTtlMinutes(Number(e.target.value) || 15)}
                  className="w-24 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <span className="text-bs-muted">minutes TTL</span>
                <button
                  type="button"
                  onClick={() => issueTokenMut.mutate()}
                  disabled={issueTokenMut.isPending}
                  className="rounded bg-bs-accent px-3 py-1.5 font-semibold text-white hover:opacity-90"
                >
                  {issueTokenMut.isPending ? "Generating..." : "Issue Single-Use Enrollment Token"}
                </button>
              </div>

              {issuedEnrollTok && (
                <div className="rounded border border-bs-low/40 bg-bs-low/10 p-3 space-y-1.5 font-mono text-[11px]">
                  <div className="font-semibold text-bs-low">
                    Single-Use Enrollment Token Issued (shown once · expires {issuedEnrollTok.expires_at}):
                  </div>
                  <div className="break-all bg-bs-panel p-2 rounded border border-bs-border text-bs-primary">
                    {issuedEnrollTok.enrollment_token}
                  </div>
                  <div className="text-bs-secondary">
                    Run Go collector with:{" "}
                    <code>
                      BSX_GO_ENROLLMENT_TOKEN=&quot;{issuedEnrollTok.enrollment_token}&quot;
                      {" "}BSX_GO_ENABLE_AGENT=true ./collector
                    </code>
                  </div>
                </div>
              )}

              {(enrollTokensQ.data?.length ?? 0) > 0 && (
                <DataTable
                  rows={enrollTokensQ.data ?? []}
                  rowKey={(t) => t.id}
                  columns={[
                    { key: "hint", header: "Bound Agent ID", mono: true, render: (t) => t.agent_id_hint || "Any authorized agent" },
                    { key: "st", header: "Status", render: (t) => <StatusBadge status={t.status} /> },
                    { key: "used", header: "Enrolled Agent", mono: true, render: (t) => t.used_by_agent_id || "—" },
                    { key: "exp", header: "Expires", mono: true, render: (t) => t.expires_at },
                    {
                      key: "rev",
                      header: "Action",
                      align: "right",
                      render: (t) =>
                        t.status === "ACTIVE" ? (
                          <button
                            type="button"
                            onClick={() => revokeEnrollMut.mutate(t.id)}
                            className="rounded border border-bs-critical/40 bg-bs-critical/10 px-2 py-0.5 text-[11px] text-bs-critical"
                          >
                            Revoke
                          </button>
                        ) : null,
                    },
                  ]}
                />
              )}
            </div>
          </DashboardPanel>

          {(agentsQ.data?.agents?.length ?? 0) === 0 ? (
            <div className="soc-panel p-5 text-xs text-bs-secondary space-y-1.5">
              <div className="font-semibold text-bs-primary uppercase tracking-wider font-mono">
                NO AGENTS CONNECTED · AWAITING TELEMETRY
              </div>
              <p>
                Zero endpoint collectors are currently enrolled in this namespace. Issue a
                single-use enrollment token above and start the Go collector on an authorized host
                to stream real Windows/Linux telemetry.
              </p>
            </div>
          ) : (
            <DashboardPanel
              title="Live Telemetry Collectors & Host Capabilities"
              subtitle="Truthful ONLINE (<=90s) / STALE (>90s) / OFFLINE (>300s) / REVOKED state from Go collector heartbeats"
              noPadding
            >
              <DataTable
                rows={agentsQ.data?.agents ?? []}
                columns={agentCols}
                rowKey={(a) => a.agent_id}
                renderExpandedRow={(a) => (
                  <JsonViewer data={a} title={`Agent Telemetry (${a.hostname})`} />
                )}
              />
            </DashboardPanel>
          )}
        </div>
      )}

      {tab === "fim" && (
        <div className="space-y-4">
          <DashboardPanel title="FIM Watch Policies" noPadding>
            <DataTable
              rows={fimQ.data?.policies ?? []}
              rowKey={(p) => p.id}
              columns={[
                { key: "name", header: "Policy Name", mono: true, render: (p) => p.policy_name },
                { key: "os", header: "Target OS", mono: true, render: (p) => p.os_target },
                { key: "paths", header: "Watch Paths", mono: true, render: (p) => p.watch_paths.join(", ") },
                { key: "excl", header: "Exclusions", mono: true, render: (p) => p.exclusions.join(", ") || "—" },
                {
                  key: "act",
                  header: "Scan",
                  render: (p) => (
                    <button
                      type="button"
                      onClick={() => fimScanMut.mutate(p.id)}
                      disabled={fimScanMut.isPending}
                      className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] hover:bg-bs-hover"
                    >
                      Run Scan
                    </button>
                  ),
                },
              ]}
            />
          </DashboardPanel>

          <DashboardPanel
            title="FIM Change Events (Separation-of-Duties Baseline Approval)"
            subtitle="Requires soc_manager (config:approve) permission to accept file integrity changes into approved baseline"
            noPadding
          >
            <DataTable
              rows={fimQ.data?.events ?? []}
              rowKey={(e) => e.id}
              columns={[
                { key: "host", header: "Hostname", mono: true, render: (e) => e.hostname },
                { key: "path", header: "File Path", mono: true, render: (e) => e.file_path },
                { key: "chg", header: "Change", mono: true, render: (e) => e.change_type },
                { key: "sev", header: "Severity", render: (e) => <SeverityBadge severity={e.severity} /> },
                { key: "st", header: "Status", render: (e) => <StatusBadge status={e.status} /> },
                { key: "occ", header: "Count", align: "right", mono: true, render: (e) => e.occurrence_count },
                {
                  key: "app",
                  header: "Governance",
                  render: (e) =>
                    e.status === "OPEN" ? (
                      <button
                        type="button"
                        onClick={() => fimApproveMut.mutate(e.id)}
                        disabled={fimApproveMut.isPending}
                        className="rounded border border-bs-accent/50 bg-bs-accent/15 px-2 py-1 text-[11px] text-bs-accent hover:opacity-90"
                      >
                        Approve Baseline
                      </button>
                    ) : (
                      <span className="text-[11px] text-bs-muted">{e.status}</span>
                    ),
                },
              ]}
            />
          </DashboardPanel>
        </div>
      )}

      {tab === "vuln" && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => kevSyncMut.mutate()}
              disabled={kevSyncMut.isPending}
              className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-xs font-medium hover:bg-bs-hover"
            >
              Sync CISA KEV Feed
            </button>
            <button
              type="button"
              onClick={() => vulnScanMut.mutate()}
              disabled={vulnScanMut.isPending}
              className="rounded bg-bs-accent px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90"
            >
              Run Strict SemVer Vulnerability Scan
            </button>
          </div>

          {sbomPreview && (
            <JsonViewer data={sbomPreview} title="Per-Asset CycloneDX SBOM Output" />
          )}

          <DashboardPanel title="Managed Assets & SBOMs" noPadding>
            <DataTable
              rows={vulnQ.data?.assets ?? []}
              rowKey={(a) => a.hostname}
              columns={[
                { key: "host", header: "Hostname", mono: true, render: (a) => <strong>{a.hostname}</strong> },
                { key: "crit", header: "Criticality", render: (a) => <SeverityBadge severity={a.asset_criticality} /> },
                { key: "tier", header: "Exposure", mono: true, render: (a) => a.exposure_tier },
                { key: "sw", header: "Packages", align: "right", mono: true, render: (a) => a.software_count },
                {
                  key: "sbom",
                  header: "CycloneDX SBOM",
                  render: (a) => (
                    <button
                      type="button"
                      onClick={() => sbomMut.mutate(a.hostname)}
                      className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] hover:bg-bs-hover"
                    >
                      Generate / View SBOM
                    </button>
                  ),
                },
              ]}
            />
          </DashboardPanel>

          <DashboardPanel
            title="Verified Asset Vulnerability Findings (Strict Package + Version Range Match)"
            noPadding
          >
            <DataTable
              rows={vulnQ.data?.findings ?? []}
              rowKey={(f) => f.id}
              columns={[
                { key: "host", header: "Host", mono: true, render: (f) => f.hostname },
                { key: "cve", header: "CVE", mono: true, render: (f) => <strong className="text-bs-critical">{f.cve_id}</strong> },
                {
                  key: "pkg",
                  header: "Package -> Fixed",
                  mono: true,
                  render: (f) => `${f.package_name} ${f.installed_version} -> ${f.fixed_version || "N/A"}`,
                },
                { key: "prio", header: "Priority", align: "right", mono: true, render: (f) => f.priority_score.toFixed(1) },
                { key: "st", header: "Lifecycle", render: (f) => <StatusBadge status={f.lifecycle_status} /> },
                {
                  key: "act",
                  header: "Update Lifecycle",
                  render: (f) => (
                    <select
                      aria-label={`Lifecycle for ${f.cve_id}`}
                      value={f.lifecycle_status}
                      onChange={(e) => lifecycleMut.mutate({ id: f.id, status: e.target.value })}
                      className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px]"
                    >
                      {["OPEN", "IN_REMEDIATION", "PATCHED", "RISK_ACCEPTED", "FALSE_POSITIVE"].map((st) => (
                        <option key={st} value={st}>
                          {st}
                        </option>
                      ))}
                    </select>
                  ),
                },
              ]}
            />
          </DashboardPanel>
        </div>
      )}

      {tab === "posture" && (
        <div className="space-y-4">
          <div className="grid sm:grid-cols-2 md:grid-cols-4 gap-3">
            {Object.entries(epQ.data?.adapter_status ?? {}).map(([k, v]) => (
              <IntegrationStatus key={k} name={k.toUpperCase()} status={String(v)} mode="Endpoint" />
            ))}
          </div>

          <DashboardPanel title="Endpoint Security Posture Inventory" noPadding>
            <DataTable
              rows={epQ.data?.endpoints ?? []}
              columns={epCols}
              rowKey={(e) => e.id}
            />
          </DashboardPanel>

          <DashboardPanel title="Legacy Baseline Vulnerability Intelligence Fixtures" noPadding>
            <DataTable
              rows={epQ.data?.vulnerabilities ?? []}
              columns={vulnCols}
              rowKey={(v) => v.cve_id}
            />
          </DashboardPanel>
        </div>
      )}
    </div>
  );
}
