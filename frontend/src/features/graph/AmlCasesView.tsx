import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileText, FolderKanban, MessageSquare, ShieldAlert } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  EmptyState,
  JsonViewer,
  PageHeader,
  PermissionGuard,
  RiskIndicator,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { MuleAccountRiskItem, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function AmlCasesView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [title, setTitle] = useState("");
  const [accountId, setAccountId] = useState("");
  const [findings, setFindings] = useState("");
  const [alternatives, setAlternatives] = useState("Potential merchant or family shared infrastructure.");
  const [noteText, setNoteText] = useState("");
  const [actionReason, setActionReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [reportJson, setReportJson] = useState<unknown | null>(null);

  const canReadAml = currentUser.permissions.includes("aml:read");
  const canWriteAml = currentUser.permissions.includes("aml:write");
  const canReviewAml = currentUser.permissions.includes("aml:review");
  const canReadGraph = currentUser.permissions.includes("graph:read");

  const muleAcctsQ = useQuery({
    queryKey: ["mule-accounts-list"],
    queryFn: api.listMuleAccounts,
    enabled: canReadGraph,
  });

  const casesQ = useQuery({
    queryKey: ["aml-cases"],
    queryFn: api.listAmlCases,
    enabled: canReadAml,
  });

  const detailQ = useQuery({
    queryKey: ["aml-case-detail", selectedCaseId],
    queryFn: () => api.getAmlCaseDetail(selectedCaseId),
    enabled: canReadAml && Boolean(selectedCaseId),
  });

  const createMut = useMutation({
    mutationFn: (e: FormEvent) => {
      e.preventDefault();
      return api.createAmlCase({
        title,
        primary_account_id: accountId.trim() || null,
        priority: "HIGH",
        risk_score: 78.0,
        findings_summary: findings,
        alternative_explanations: alternatives,
      });
    },
    onSuccess: (res) => {
      setMsg(`AML case ${String(res.case_code)} created with hashed graph evidence.`);
      setTitle("");
      setFindings("");
      setSelectedCaseId(String(res.id));
      qc.invalidateQueries({ queryKey: ["aml-cases"] });
    },
    onError: (err: Error) => setMsg(`Create failed: ${err.message}`),
  });

  const noteMut = useMutation({
    mutationFn: () => api.addAmlNote(selectedCaseId, noteText),
    onSuccess: () => {
      setNoteText("");
      qc.invalidateQueries({ queryKey: ["aml-case-detail", selectedCaseId] });
    },
  });

  const transitionMut = useMutation({
    mutationFn: (action: "assign" | "escalate" | "submit-review" | "approve" | "close" | "reopen") =>
      api.transitionAmlCase(
        selectedCaseId,
        action,
        actionReason.trim() || `Transitioned via SOC AML workspace (${action})`,
      ),
    onSuccess: (res) => {
      setMsg(`AML case updated -> status ${String(res.status)}`);
      setActionReason("");
      qc.invalidateQueries({ queryKey: ["aml-cases"] });
      qc.invalidateQueries({ queryKey: ["aml-case-detail", selectedCaseId] });
    },
    onError: (err: Error) => setMsg(`Transition blocked: ${err.message}`),
  });

  const reportMut = useMutation({
    mutationFn: () => api.generateAmlReport(selectedCaseId),
    onSuccess: (res) => {
      setReportJson(res);
      qc.invalidateQueries({ queryKey: ["aml-case-detail", selectedCaseId] });
    },
    onError: (err: Error) => setMsg(`Report error: ${err.message}`),
  });

  if (!canReadAml) {
    return (
      <PermissionGuard user={currentUser} required="aml:read">
        <></>
      </PermissionGuard>
    );
  }

  const muleCols: DataColumn<MuleAccountRiskItem>[] = [
    { key: "acct", header: "Account Number", mono: true, render: (a) => a.account_number },
    { key: "type", header: "Account Type", mono: true, render: (a) => a.account_type },
    {
      key: "risk",
      header: "Graph Risk",
      sortValue: (a) => a.graph_risk_score,
      render: (a) => <RiskIndicator score={a.graph_risk_score} />,
    },
    { key: "lvl", header: "Severity", render: (a) => <SeverityBadge severity={a.risk_level} /> },
    {
      key: "cats",
      header: "Triggered Rule Categories",
      mono: true,
      render: (a) => a.triggered_categories.join(", ") || "NONE",
    },
    {
      key: "act",
      header: "Case Action",
      align: "right",
      render: (a) =>
        canWriteAml ? (
          <button
            type="button"
            onClick={() => {
              setAccountId(a.account_id);
              setTitle(`Mule Investigation: ${a.account_number}`);
            }}
            className="rounded border border-bs-accent/40 bg-bs-accent/10 px-2 py-0.5 text-[11px] font-medium text-bs-accent"
          >
            Prefill AML Case
          </button>
        ) : null,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Suspected Mule Monitor & Simulated AML Cases"
        subtitle="Suspected mule networks remain unconfirmed until analyst review. Generated outputs carry SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION."
        badge={<SimulationIndicator label="SIMULATION ONLY · NOT FOR FIU SUBMISSION" />}
      />

      {msg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {msg}
        </div>
      )}

      {canReadGraph && (
        <DashboardPanel
          title="Scored Account Graph Risk Profiles"
          headerActions={<ShieldAlert className="w-4 h-4 text-bs-critical" />}
          noPadding
        >
          <DataTable
            rows={muleAcctsQ.data || []}
            columns={muleCols}
            rowKey={(a) => `${a.account_id}-${a.created_at}`}
            emptyTitle="No Account Graph Risk Scores Persisted"
          />
        </DashboardPanel>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="space-y-4">
          {canWriteAml && (
            <DashboardPanel
              title="Open Simulated AML Case"
              headerActions={<FolderKanban className="w-4 h-4 text-bs-accent" />}
            >
              <form onSubmit={(e) => createMut.mutate(e)} className="space-y-2.5 text-xs">
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Case title..."
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                />
                <input
                  type="text"
                  value={accountId}
                  onChange={(e) => setAccountId(e.target.value)}
                  placeholder="Primary Account UUID (optional)"
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <textarea
                  rows={2}
                  required
                  value={findings}
                  onChange={(e) => setFindings(e.target.value)}
                  placeholder="Network findings summary..."
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                />
                <textarea
                  rows={2}
                  value={alternatives}
                  onChange={(e) => setAlternatives(e.target.value)}
                  placeholder="Legitimate alternative explanations..."
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                />
                <button
                  type="submit"
                  disabled={createMut.isPending}
                  className="w-full rounded bg-bs-accent hover:opacity-90 text-white py-1.5 font-semibold"
                >
                  Create AML Case
                </button>
              </form>
            </DashboardPanel>
          )}

          <DashboardPanel title="AML Case Queue">
            {(casesQ.data || []).length === 0 ? (
              <EmptyState title="No AML Cases Opened" />
            ) : (
              <div className="divide-y divide-bs-border/60 text-xs">
                {(casesQ.data || []).map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setSelectedCaseId(c.id)}
                    className={`w-full text-left py-2 px-2 rounded flex justify-between items-center ${
                      selectedCaseId === c.id ? "bg-bs-navSelected" : "hover:bg-bs-hover"
                    }`}
                  >
                    <div className="min-w-0 pr-2">
                      <div className="font-mono font-semibold text-bs-primary">{c.case_code}</div>
                      <div className="text-bs-secondary truncate">{c.title}</div>
                    </div>
                    <StatusBadge status={c.status} />
                  </button>
                ))}
              </div>
            )}
          </DashboardPanel>
        </div>

        <DashboardPanel
          className="lg:col-span-2"
          title={
            detailQ.data
              ? `${detailQ.data.case.case_code} · ${detailQ.data.case.title}`
              : "AML Case Inspector"
          }
          subtitle={
            detailQ.data
              ? `Opened ${formatTimestamp(detailQ.data.case.created_at, timezone)} · Priority ${detailQ.data.case.priority}`
              : undefined
          }
          headerActions={
            detailQ.data && canWriteAml ? (
              <button
                type="button"
                onClick={() => reportMut.mutate()}
                className="inline-flex items-center gap-1.5 rounded bg-bs-high hover:opacity-90 text-white px-3 py-1 text-xs font-semibold"
              >
                <FileText className="w-3.5 h-3.5" />
                Generate Simulated Report
              </button>
            ) : undefined
          }
        >
          {!detailQ.data ? (
            <EmptyState
              title="Select an AML Case"
              description="Inspect attached hashed graph evidence, legitimate alternative assessments, and audit history."
            />
          ) : (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="soc-panel-elevated p-3">
                  <div className="text-[10px] font-semibold uppercase text-bs-muted mb-1">Findings</div>
                  <div className="text-bs-primary">{detailQ.data.case.findings_summary}</div>
                </div>
                <div className="soc-panel-elevated p-3">
                  <div className="text-[10px] font-semibold uppercase text-bs-muted mb-1">
                    Alternative Explanations
                  </div>
                  <div className="text-bs-primary">{detailQ.data.case.alternative_explanations}</div>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                  Attached Graph Evidence ({detailQ.data.evidence.length})
                </div>
                {detailQ.data.evidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 flex justify-between font-mono text-[11px]"
                  >
                    <span className="text-bs-primary">
                      [{ev.type}] {ev.summary}
                    </span>
                    <span className="text-bs-muted">SHA256: {ev.sha256.slice(0, 12)}...</span>
                  </div>
                ))}
              </div>

              {(canWriteAml || canReviewAml) && (
                <div className="space-y-2 border-t border-bs-border pt-3">
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      value={actionReason}
                      onChange={(e) => setActionReason(e.target.value)}
                      placeholder="Transition reason..."
                      className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-bs-primary"
                    />
                    {canWriteAml && (
                      <>
                        <button
                          type="button"
                          onClick={() => transitionMut.mutate("assign")}
                          className="rounded bg-bs-accent px-2.5 py-1 text-white font-medium"
                        >
                          Assign Me
                        </button>
                        <button
                          type="button"
                          onClick={() => transitionMut.mutate("submit-review")}
                          className="rounded bg-bs-high px-2.5 py-1 text-white font-medium"
                        >
                          Submit Review
                        </button>
                        <button
                          type="button"
                          onClick={() => transitionMut.mutate("escalate")}
                          className="rounded bg-bs-critical px-2.5 py-1 text-white font-medium"
                        >
                          Escalate
                        </button>
                      </>
                    )}
                    {canReviewAml && (
                      <button
                        type="button"
                        onClick={() => transitionMut.mutate("approve")}
                        className="inline-flex items-center gap-1 rounded bg-bs-success px-2.5 py-1 text-white font-medium"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Approve Case
                      </button>
                    )}
                  </div>

                  {canWriteAml && (
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={noteText}
                        onChange={(e) => setNoteText(e.target.value)}
                        placeholder="Add investigator note..."
                        className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-bs-primary"
                      />
                      <button
                        type="button"
                        onClick={() => noteMut.mutate()}
                        className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-3 py-1 text-bs-primary hover:bg-bs-hover"
                      >
                        <MessageSquare className="w-3.5 h-3.5" />
                        Add Note
                      </button>
                    </div>
                  )}
                </div>
              )}

              {Boolean(reportJson) && (
                <JsonViewer
                  data={reportJson}
                  title="SIMULATION ONLY — AML Case Report (NOT FOR REGULATORY SUBMISSION)"
                />
              )}
            </div>
          )}
        </DashboardPanel>
      </div>
    </div>
  );
}
