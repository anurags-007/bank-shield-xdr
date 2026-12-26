import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileText, RefreshCw, Scale, ShieldAlert } from "lucide-react";
import {
  ChartPanel,
  DashboardPanel,
  DataTable,
  DonutChart,
  MetricCard,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function EnterpriseOverviewGrcView({
  currentUser,
  initialTab = "ciso",
}: {
  currentUser: UserSummary;
  initialTab?: "ciso" | "controls" | "risks" | "regulatory";
}) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"ciso" | "controls" | "risks" | "regulatory">(initialTab);
  const [domainFilter, setDomainFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const [riskTitle, setRiskTitle] = useState("");
  const [riskAssets, setRiskAssets] = useState("Core Banking Ledger");

  const cisoQ = useQuery({ queryKey: ["p9-ciso"], queryFn: api.getCisoOverview });
  const compQ = useQuery({ queryKey: ["p9-comp"], queryFn: api.getComplianceOverview });
  const fwQ = useQuery({ queryKey: ["p9-fws"], queryFn: api.listComplianceFrameworks });
  const ctrlQ = useQuery({
    queryKey: ["p9-ctrls", domainFilter, statusFilter],
    queryFn: () =>
      api.listComplianceControls(domainFilter || undefined, statusFilter || undefined),
  });
  const riskQ = useQuery({ queryKey: ["p9-risks"], queryFn: api.listEnterpriseRisks });
  const polQ = useQuery({ queryKey: ["p9-pols"], queryFn: api.listSecurityPolicies });
  const regQ = useQuery({ queryKey: ["p9-reg"], queryFn: api.listRegulatoryObligations });

  const collectMut = useMutation({
    mutationFn: api.collectComplianceEvidence,
    onSuccess: (res) => {
      setStatusMsg(
        `Collected ${String(res.evidence_links_created)} control evidence links (ledger delta=${String(res.ledger_delta_paise)} paise).`,
      );
      qc.invalidateQueries({ queryKey: ["p9-comp"] });
      qc.invalidateQueries({ queryKey: ["p9-ctrls"] });
      qc.invalidateQueries({ queryKey: ["p9-ciso"] });
    },
    onError: (e: Error) => setStatusMsg(e.message),
  });

  const assessMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.assessComplianceControl(id, {
        status,
        findings: "Technical assessment verified in authorized laboratory environment.",
      }),
    onSuccess: (res) => {
      setStatusMsg(`Updated ${String(res.control_code)} -> ${String(res.assessment_status)}`);
      qc.invalidateQueries({ queryKey: ["p9-comp"] });
      qc.invalidateQueries({ queryKey: ["p9-ctrls"] });
    },
    onError: (e: Error) => setStatusMsg(e.message),
  });

  const createRiskMut = useMutation({
    mutationFn: () =>
      api.createEnterpriseRisk({
        title: riskTitle || "Simulated Operational Risk Entry",
        description: "Created from Enterprise GRC Workspace",
        affected_assets: riskAssets,
        threat: "Cyber-fraud lateral pivot",
        vulnerability: "Elevated control exception window",
        inherent_likelihood: 4,
        inherent_impact: 4,
        residual_likelihood: 2,
        residual_impact: 3,
        treatment: "MITIGATE",
      }),
    onSuccess: (res) => {
      setStatusMsg(`Created ${String(res.risk_code)} (residual score=${String(res.residual_score)})`);
      setRiskTitle("");
      qc.invalidateQueries({ queryKey: ["p9-risks"] });
    },
    onError: (e: Error) => setStatusMsg(e.message),
  });

  const draftRegMut = useMutation({
    mutationFn: (code: string) => api.generateRegulatoryDraft(code),
    onSuccess: (res) => {
      setStatusMsg(`Generated human-review draft ${String(res.draft_code)} (${String(res.status)})`);
      qc.invalidateQueries({ queryKey: ["p9-reg"] });
    },
    onError: (e: Error) => setStatusMsg(e.message),
  });

  const comp = compQ.data;
  const ciso = cisoQ.data as Record<string, Record<string, unknown>> | undefined;

  const fwCols: DataColumn<Record<string, unknown>>[] = [
    { key: "code", header: "Code", mono: true, render: (fw) => <span className="text-bs-accent font-semibold">{String(fw.framework_code)}</span> },
    { key: "name", header: "Framework", render: (fw) => String(fw.name) },
    { key: "auth", header: "Authority", render: (fw) => String(fw.authority) },
    { key: "ver", header: "Version", mono: true, render: (fw) => String(fw.version) },
    { key: "note", header: "Applicability Note", render: (fw) => <span className="text-bs-secondary">{String(fw.applicability_note)}</span> },
  ];

  const ctrlCols: DataColumn<NonNullable<typeof ctrlQ.data>["controls"][number]>[] = [
    { key: "code", header: "Control ID", mono: true, render: (c) => c.control_code },
    { key: "dom", header: "Domain", mono: true, render: (c) => c.domain },
    { key: "title", header: "Control Title", render: (c) => c.title },
    { key: "nat", header: "Nature", mono: true, render: (c) => c.control_nature },
    { key: "stat", header: "Lab / Technical Status", render: (c) => <StatusBadge status={c.assessment_status} /> },
    {
      key: "formal",
      header: "Formal Certification",
      render: () => <StatusBadge status="NOT_CERTIFIED_LAB_ONLY" />,
    },
    {
      key: "act",
      header: "Action",
      align: "right",
      render: (c) => (
        <button
          type="button"
          onClick={() => assessMut.mutate({ id: c.id, status: "VERIFIED_IN_LAB" })}
          className="inline-flex items-center gap-1 rounded bg-bs-success/15 border border-bs-success/40 px-2 py-0.5 text-[11px] font-medium text-bs-success hover:bg-bs-success/25"
        >
          <CheckCircle2 className="w-3 h-3" /> Verify Lab
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Enterprise Compliance, GRC & CISO Governance"
        subtitle={`Operator: ${currentUser.full_name} · Profile A Assurance · Technical & lab statuses strictly separated from formal regulatory certification.`}
        badge={<SimulationIndicator label="NOT CERTIFIED · LABORATORY ASSESSMENT ONLY" />}
        actions={
          <div className="flex flex-wrap gap-1.5">
            {(["ciso", "controls", "risks", "regulatory"] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTab(t)}
                className={`rounded px-3 py-1.5 text-xs font-medium capitalize border ${
                  tab === t
                    ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                    : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
                }`}
              >
                {t === "ciso" ? "CISO Overview" : t}
              </button>
            ))}
          </div>
        }
      />

      {comp?.disclaimer && (
        <div className="rounded border border-bs-medium/40 bg-bs-medium/10 px-3 py-2 text-xs text-bs-medium">
          {comp.disclaimer}
        </div>
      )}

      {statusMsg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {statusMsg}
        </div>
      )}

      {tab === "ciso" && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <MetricCard
              label="Controls Mapped"
              value={comp?.total_controls ?? "—"}
              subvalue={`${comp?.evidence_coverage_pct ?? 0}% automated evidence linked`}
              icon={<Scale className="w-4 h-4" />}
              tone="accent"
            />
            <MetricCard
              label="Lab-Verified Controls"
              value={comp?.verified_in_lab_controls ?? 0}
              subvalue={`Assessed ${comp?.assessed_controls ?? 0} / ${comp?.total_controls ?? 0}`}
              tone="success"
            />
            <MetricCard
              label="Open Enterprise Risks"
              value={String(ciso?.risk_posture?.open_risks ?? riskQ.data?.total ?? 0)}
              subvalue={`High residual: ${String(ciso?.risk_posture?.high_residual_risks ?? 0)}`}
              tone="high"
            />
            <MetricCard
              label="Resilience & DR Drills"
              value={`${String(ciso?.resilience?.encrypted_backups ?? 0)} backups`}
              subvalue={`${String(ciso?.resilience?.isolated_dr_drills ?? 0)} isolated DR drills`}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <ChartPanel title="Control Assessment Track" subtitle="Lab verification vs unassessed">
              <DonutChart
                centerLabel="CONTROLS"
                slices={[
                  { label: "Verified in Lab", value: comp?.verified_in_lab_controls ?? 0, colorVar: "--bs-success" },
                  {
                    label: "Assessed / Evidence",
                    value: Math.max(0, (comp?.assessed_controls ?? 0) - (comp?.verified_in_lab_controls ?? 0)),
                    colorVar: "--bs-info",
                  },
                  {
                    label: "Not Assessed",
                    value: Math.max(0, (comp?.total_controls ?? 0) - (comp?.assessed_controls ?? 0)),
                    colorVar: "--bs-text-muted",
                  },
                ]}
              />
            </ChartPanel>

            <DashboardPanel
              className="lg:col-span-2"
              title={`Regulatory & Security Frameworks (${fwQ.data?.total ?? 0})`}
              headerActions={
                <button
                  type="button"
                  onClick={() => collectMut.mutate()}
                  disabled={collectMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 px-3 py-1 text-xs font-semibold text-white"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> Collect Automated Evidence
                </button>
              }
              noPadding
            >
              <DataTable
                rows={(fwQ.data?.frameworks || []) as Array<Record<string, unknown>>}
                columns={fwCols}
                rowKey={(fw) => String(fw.id)}
              />
            </DashboardPanel>
          </div>
        </div>
      )}

      {tab === "controls" && (
        <DashboardPanel
          title={`Compliance Controls Catalog (${ctrlQ.data?.total ?? 0} Controls)`}
          headerActions={
            <div className="flex flex-wrap gap-2 text-xs">
              <input
                placeholder="Filter domain (e.g. IAM)"
                value={domainFilter}
                onChange={(e) => setDomainFilter(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-bs-primary"
              />
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-bs-primary"
              >
                <option value="">All Statuses</option>
                <option value="NOT_ASSESSED">NOT_ASSESSED</option>
                <option value="EVIDENCE_AVAILABLE">EVIDENCE_AVAILABLE</option>
                <option value="VERIFIED_IN_LAB">VERIFIED_IN_LAB</option>
                <option value="NON_COMPLIANT">NON_COMPLIANT</option>
              </select>
              <button
                type="button"
                onClick={() => collectMut.mutate()}
                className="rounded bg-bs-accent px-3 py-1 font-semibold text-white"
              >
                Refresh Evidence
              </button>
            </div>
          }
          noPadding
        >
          <DataTable
            rows={ctrlQ.data?.controls || []}
            columns={ctrlCols}
            rowKey={(c) => c.id}
            columnSelector
          />
        </DashboardPanel>
      )}

      {tab === "risks" && (
        <div className="space-y-4">
          <DashboardPanel
            title={`Enterprise 5x5 Risk Register (${riskQ.data?.total ?? 0})`}
            headerActions={<ShieldAlert className="w-4 h-4 text-bs-high" />}
          >
            <div className="flex flex-wrap gap-2 mb-3 text-xs">
              <input
                value={riskTitle}
                onChange={(e) => setRiskTitle(e.target.value)}
                placeholder="New risk title"
                className="flex-1 min-w-48 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              />
              <input
                value={riskAssets}
                onChange={(e) => setRiskAssets(e.target.value)}
                placeholder="Affected assets"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              />
              <button
                type="button"
                onClick={() => createRiskMut.mutate()}
                className="rounded bg-bs-accent px-3 py-1.5 font-semibold text-white"
              >
                Register Risk
              </button>
            </div>
            <DataTable
              rows={riskQ.data?.risks || []}
              columns={[
                { key: "code", header: "Code", mono: true, render: (r) => r.risk_code },
                { key: "title", header: "Risk Title", render: (r) => r.title },
                { key: "assets", header: "Affected Assets", render: (r) => r.affected_assets },
                { key: "inh", header: "Inherent", align: "right", mono: true, render: (r) => r.inherent_score },
                {
                  key: "res",
                  header: "Residual",
                  align: "right",
                  mono: true,
                  render: (r) => <strong className="text-bs-high">{r.residual_score}</strong>,
                },
                { key: "stat", header: "Status", render: (r) => <StatusBadge status={r.status} /> },
              ]}
              rowKey={(r) => r.id}
            />
          </DashboardPanel>

          <div className="grid md:grid-cols-2 gap-4">
            <DashboardPanel title={`Security Policies (${polQ.data?.policies?.length ?? 0})`}>
              <ul className="space-y-1.5 text-xs max-h-60 overflow-y-auto">
                {(polQ.data?.policies || []).map((p) => (
                  <li
                    key={String(p.id)}
                    className="flex items-center justify-between border-b border-bs-border/50 pb-1.5"
                  >
                    <span className="text-bs-primary">
                      <strong className="font-mono text-bs-accent">{String(p.policy_code)}</strong>{" "}
                      {String(p.title)}
                    </span>
                    <StatusBadge status={String(p.status)} />
                  </li>
                ))}
              </ul>
            </DashboardPanel>
            <DashboardPanel title={`Third-Party & OSS Dependencies (${polQ.data?.third_parties?.length ?? 0})`}>
              <ul className="space-y-1.5 text-xs max-h-60 overflow-y-auto">
                {(polQ.data?.third_parties || []).map((t) => (
                  <li
                    key={String(t.id)}
                    className="flex items-center justify-between border-b border-bs-border/50 pb-1.5"
                  >
                    <span className="font-mono text-bs-primary">{String(t.component)}</span>
                    <span className="font-mono text-[11px] text-bs-accent">
                      {String(t.license_type)} · {String(t.integration_status)}
                    </span>
                  </li>
                ))}
              </ul>
            </DashboardPanel>
          </div>
        </div>
      )}

      {tab === "regulatory" && (
        <DashboardPanel
          title="Regulatory Reporting Obligations & Human-Reviewed Drafts"
          headerActions={<FileText className="w-4 h-4 text-bs-accent" />}
        >
          <div className="grid md:grid-cols-2 gap-3 text-xs">
            {(regQ.data?.obligations || []).map((o) => (
              <div key={String(o.obligation_code)} className="soc-panel-elevated p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-bs-accent">
                    {String(o.obligation_code)}
                  </span>
                  <StatusBadge status={`${String(o.deadline_hours)}H SLA`} />
                </div>
                <div className="font-semibold text-bs-primary">{String(o.regulation)}</div>
                <div className="text-bs-secondary">{String(o.notes)}</div>
                <button
                  type="button"
                  onClick={() => draftRegMut.mutate(String(o.obligation_code))}
                  className="rounded bg-bs-accent px-2.5 py-1 text-[11px] font-semibold text-white"
                >
                  Generate Draft (Human Review Required)
                </button>
              </div>
            ))}
          </div>
          {(regQ.data?.drafts || []).length > 0 && (
            <div className="mt-4 pt-3 border-t border-bs-border">
              <h3 className="text-[11px] font-semibold uppercase text-bs-secondary mb-2">
                Recent Drafts (Auto-Submit Disabled)
              </h3>
              <ul className="space-y-1.5 text-xs">
                {(regQ.data?.drafts || []).map((d) => (
                  <li key={String(d.id)} className="soc-panel-elevated flex justify-between px-3 py-1.5">
                    <span className="font-mono text-bs-primary">
                      <strong>{String(d.draft_code)}</strong> · {String(d.obligation_code)}
                    </span>
                    <StatusBadge status={String(d.status)} />
                  </li>
                ))}
              </ul>
            </div>
          )}
        </DashboardPanel>
      )}
    </div>
  );
}
