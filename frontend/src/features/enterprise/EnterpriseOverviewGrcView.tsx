import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileText, RefreshCw, Scale, ShieldAlert } from "lucide-react";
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

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold flex items-center gap-2">
            <Scale className="w-5 h-5 text-sky-400" />
            Enterprise Compliance, GRC & CISO Governance
          </h1>
          <p className="text-xs text-slate-400">
            Operator: {currentUser.full_name} · Profile A Self-Hosted Assurance
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(["ciso", "controls", "risks", "regulatory"] as const).map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize ${
                tab === t
                  ? "bg-sky-600 text-white"
                  : "bg-white dark:bg-soc-surface border border-slate-200 dark:border-soc-border"
              }`}
            >
              {t === "ciso" ? "CISO Overview" : t}
            </button>
          ))}
        </div>
      </div>

      {comp?.disclaimer && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
          {comp.disclaimer}
        </div>
      )}

      {statusMsg && (
        <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs text-sky-300">
          {statusMsg}
        </div>
      )}

      {tab === "ciso" && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
              <div className="text-[11px] uppercase text-slate-400">Controls Mapped</div>
              <div className="text-2xl font-bold mt-1">{comp?.total_controls ?? "—"}</div>
              <div className="text-xs text-emerald-400 mt-1">
                {comp?.evidence_coverage_pct ?? 0}% evidence linked
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
              <div className="text-[11px] uppercase text-slate-400">Lab-Verified Controls</div>
              <div className="text-2xl font-bold mt-1">{comp?.verified_in_lab_controls ?? 0}</div>
              <div className="text-xs text-slate-400 mt-1">
                Assessed: {comp?.assessed_controls ?? 0} / {comp?.total_controls ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
              <div className="text-[11px] uppercase text-slate-400">Open Enterprise Risks</div>
              <div className="text-2xl font-bold mt-1">
                {String(ciso?.risk_posture?.open_risks ?? riskQ.data?.total ?? 0)}
              </div>
              <div className="text-xs text-amber-400 mt-1">
                High residual: {String(ciso?.risk_posture?.high_residual_risks ?? 0)}
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
              <div className="text-[11px] uppercase text-slate-400">Resilience & DR Drills</div>
              <div className="text-2xl font-bold mt-1">
                {String(ciso?.resilience?.encrypted_backups ?? 0)} backups
              </div>
              <div className="text-xs text-sky-400 mt-1">
                {String(ciso?.resilience?.isolated_dr_drills ?? 0)} isolated DR drills
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold">
                Regulatory & Security Frameworks ({fwQ.data?.total ?? 0})
              </h2>
              <button
                onClick={() => collectMut.mutate()}
                disabled={collectMut.isPending}
                className="flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
              >
                <RefreshCw className="w-3.5 h-3.5" /> Collect Automated Evidence
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-soc-border text-left text-slate-400">
                    <th className="py-2 pr-3">Code</th>
                    <th className="py-2 pr-3">Framework</th>
                    <th className="py-2 pr-3">Authority</th>
                    <th className="py-2 pr-3">Version</th>
                    <th className="py-2">Applicability Note</th>
                  </tr>
                </thead>
                <tbody>
                  {(fwQ.data?.frameworks || []).map((fw) => (
                    <tr
                      key={String(fw.id)}
                      className="border-b border-slate-100 dark:border-soc-border/50"
                    >
                      <td className="py-2 pr-3 font-mono text-sky-400">
                        {String(fw.framework_code)}
                      </td>
                      <td className="py-2 pr-3 font-medium">{String(fw.name)}</td>
                      <td className="py-2 pr-3">{String(fw.authority)}</td>
                      <td className="py-2 pr-3">{String(fw.version)}</td>
                      <td className="py-2 text-slate-400">{String(fw.applicability_note)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === "controls" && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-2 justify-between">
            <h2 className="text-sm font-semibold">
              Compliance Controls Catalog ({ctrlQ.data?.total ?? 0} Controls)
            </h2>
            <div className="flex flex-wrap gap-2">
              <input
                placeholder="Filter domain (e.g. IAM)"
                value={domainFilter}
                onChange={(e) => setDomainFilter(e.target.value)}
                className="rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1 text-xs"
              />
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1 text-xs"
              >
                <option value="">All Statuses</option>
                <option value="NOT_ASSESSED">NOT_ASSESSED</option>
                <option value="EVIDENCE_AVAILABLE">EVIDENCE_AVAILABLE</option>
                <option value="VERIFIED_IN_LAB">VERIFIED_IN_LAB</option>
                <option value="NON_COMPLIANT">NON_COMPLIANT</option>
              </select>
              <button
                onClick={() => collectMut.mutate()}
                className="rounded-lg bg-sky-600 px-3 py-1 text-xs font-medium text-white"
              >
                Refresh Evidence
              </button>
            </div>
          </div>
          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-soc-border text-left text-slate-400">
                  <th className="py-2 pr-2">Code</th>
                  <th className="py-2 pr-2">Domain</th>
                  <th className="py-2 pr-2">Title</th>
                  <th className="py-2 pr-2">Nature</th>
                  <th className="py-2 pr-2">Status</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {(ctrlQ.data?.controls || []).map((c) => (
                  <tr key={c.id} className="border-b border-slate-100 dark:border-soc-border/40">
                    <td className="py-2 pr-2 font-mono">{c.control_code}</td>
                    <td className="py-2 pr-2">{c.domain}</td>
                    <td className="py-2 pr-2 font-medium">{c.title}</td>
                    <td className="py-2 pr-2 text-slate-400">{c.control_nature}</td>
                    <td className="py-2 pr-2">
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-sky-300">
                        {c.assessment_status}
                      </span>
                    </td>
                    <td className="py-2">
                      <button
                        onClick={() => assessMut.mutate({ id: c.id, status: "VERIFIED_IN_LAB" })}
                        className="inline-flex items-center gap-1 rounded bg-emerald-600/20 px-2 py-0.5 text-[11px] text-emerald-300 hover:bg-emerald-600/30"
                      >
                        <CheckCircle2 className="w-3 h-3" /> Verify Lab
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "risks" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" /> Enterprise 5x5 Risk Register (
              {riskQ.data?.total ?? 0})
            </h2>
            <div className="flex flex-wrap gap-2">
              <input
                value={riskTitle}
                onChange={(e) => setRiskTitle(e.target.value)}
                placeholder="New risk title"
                className="flex-1 min-w-48 rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs"
              />
              <input
                value={riskAssets}
                onChange={(e) => setRiskAssets(e.target.value)}
                placeholder="Affected assets"
                className="rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs"
              />
              <button
                onClick={() => createRiskMut.mutate()}
                className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
              >
                Register Risk
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-soc-border text-left text-slate-400">
                    <th className="py-2 pr-2">Code</th>
                    <th className="py-2 pr-2">Title</th>
                    <th className="py-2 pr-2">Assets</th>
                    <th className="py-2 pr-2">Inherent</th>
                    <th className="py-2 pr-2">Residual</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(riskQ.data?.risks || []).map((r) => (
                    <tr key={r.id} className="border-b border-slate-100 dark:border-soc-border/40">
                      <td className="py-2 pr-2 font-mono">{r.risk_code}</td>
                      <td className="py-2 pr-2 font-medium">{r.title}</td>
                      <td className="py-2 pr-2">{r.affected_assets}</td>
                      <td className="py-2 pr-2">{r.inherent_score}</td>
                      <td className="py-2 pr-2 font-bold text-amber-300">{r.residual_score}</td>
                      <td className="py-2">{r.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid md:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
              <h3 className="text-sm font-semibold mb-2">
                Security Policies ({polQ.data?.policies?.length ?? 0})
              </h3>
              <ul className="space-y-1.5 text-xs max-h-60 overflow-y-auto">
                {(polQ.data?.policies || []).map((p) => (
                  <li
                    key={String(p.id)}
                    className="flex items-center justify-between border-b border-slate-100 dark:border-soc-border/40 pb-1"
                  >
                    <span>
                      <strong className="font-mono">{String(p.policy_code)}</strong> {String(p.title)}
                    </span>
                    <span className="text-[10px] text-emerald-400">{String(p.status)}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4">
              <h3 className="text-sm font-semibold mb-2">
                Third-Party & OSS Dependencies ({polQ.data?.third_parties?.length ?? 0})
              </h3>
              <ul className="space-y-1.5 text-xs max-h-60 overflow-y-auto">
                {(polQ.data?.third_parties || []).map((t) => (
                  <li
                    key={String(t.id)}
                    className="flex items-center justify-between border-b border-slate-100 dark:border-soc-border/40 pb-1"
                  >
                    <span>{String(t.component)}</span>
                    <span className="text-[10px] text-sky-400">
                      {String(t.license_type)} · {String(t.integration_status)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {tab === "regulatory" && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-4">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <FileText className="w-4 h-4 text-sky-400" /> Regulatory Reporting Obligations & Human-Reviewed Drafts
          </h2>
          <div className="grid md:grid-cols-2 gap-3">
            {(regQ.data?.obligations || []).map((o) => (
              <div
                key={String(o.obligation_code)}
                className="rounded-lg border border-slate-200 dark:border-soc-border p-3 space-y-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-sky-400">
                    {String(o.obligation_code)}
                  </span>
                  <span className="text-amber-400">{String(o.deadline_hours)}h SLA</span>
                </div>
                <div className="font-medium">{String(o.regulation)}</div>
                <div className="text-slate-400">{String(o.notes)}</div>
                <button
                  onClick={() => draftRegMut.mutate(String(o.obligation_code))}
                  className="rounded bg-sky-600 px-2.5 py-1 text-[11px] text-white"
                >
                  Generate Draft (Human Review Required)
                </button>
              </div>
            ))}
          </div>
          {(regQ.data?.drafts || []).length > 0 && (
            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">
                Recent Drafts (Auto-Submit Disabled)
              </h3>
              <ul className="space-y-1 text-xs">
                {(regQ.data?.drafts || []).map((d) => (
                  <li
                    key={String(d.id)}
                    className="flex justify-between rounded bg-slate-900/40 px-3 py-1.5"
                  >
                    <span>
                      <strong>{String(d.draft_code)}</strong> · {String(d.obligation_code)}
                    </span>
                    <span className="text-amber-300">{String(d.status)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
