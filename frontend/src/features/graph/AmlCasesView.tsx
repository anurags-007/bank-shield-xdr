import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileText, FolderKanban, MessageSquare, ShieldAlert } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function AmlCasesView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [title, setTitle] = useState("");
  const [accountId, setAccountId] = useState("");
  const [findings, setFindings] = useState("");
  const [alternatives, setAlternatives] = useState("Potential merchant or family shared infrastructure.");
  const [noteText, setNoteText] = useState("");
  const [actionReason, setActionReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [reportJson, setReportJson] = useState<string | null>(null);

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
      setReportJson(JSON.stringify(res, null, 2));
      qc.invalidateQueries({ queryKey: ["aml-case-detail", selectedCaseId] });
    },
    onError: (err: Error) => setMsg(`Report error: ${err.message}`),
  });

  if (!canReadAml) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-300">
        Access denied: <code>aml:read</code> permission is required.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <FolderKanban className="w-5 h-5 text-sky-400" />
          Suspected Mule Monitor &amp; Simulated AML Case Management
        </h1>
        <p className="text-xs text-slate-400">
          Suspected mule accounts remain unconfirmed until analyst investigation. Generated reports are marked SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION.
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-2 text-xs text-sky-200">
          {msg}
        </div>
      )}

      {/* Suspected Mule Accounts Monitor */}
      {canReadGraph && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            Scored Account Graph Risk Profiles
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Account</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Graph Risk</th>
                  <th className="py-2 pr-3">Level</th>
                  <th className="py-2 pr-3">Triggered Categories</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60">
                {(muleAcctsQ.data || []).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-4 text-center text-slate-400">
                      No account graph risk scores persisted yet.
                    </td>
                  </tr>
                ) : (
                  (muleAcctsQ.data || []).map((a) => (
                    <tr key={`${a.account_id}-${a.created_at}`}>
                      <td className="py-2 pr-3 font-mono font-semibold">{a.account_number}</td>
                      <td className="py-2 pr-3 font-mono">{a.account_type}</td>
                      <td className="py-2 pr-3 font-mono font-bold">{a.graph_risk_score}/100</td>
                      <td className="py-2 pr-3 font-semibold text-amber-400">{a.risk_level}</td>
                      <td className="py-2 pr-3 font-mono text-[11px]">
                        {a.triggered_categories.join(", ") || "NONE"}
                      </td>
                      <td className="py-2 text-right">
                        {canWriteAml && (
                          <button
                            onClick={() => {
                              setAccountId(a.account_id);
                              setTitle(`Mule Investigation: ${a.account_number}`);
                            }}
                            className="px-2 py-0.5 rounded bg-sky-500/15 text-sky-400"
                          >
                            Prefill AML Case
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Case List + Creation + Investigation Detail */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
        <div className="space-y-4">
          {canWriteAml && (
            <form
              onSubmit={(e) => createMut.mutate(e)}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2.5"
            >
              <h2 className="text-sm font-semibold">Open Simulated AML Case</h2>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Case title..."
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
              />
              <input
                type="text"
                value={accountId}
                onChange={(e) => setAccountId(e.target.value)}
                placeholder="Primary Account UUID (optional)"
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 font-mono"
              />
              <textarea
                rows={2}
                required
                value={findings}
                onChange={(e) => setFindings(e.target.value)}
                placeholder="Network findings summary..."
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
              />
              <textarea
                rows={2}
                value={alternatives}
                onChange={(e) => setAlternatives(e.target.value)}
                placeholder="Legitimate alternative explanations..."
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
              />
              <button
                type="submit"
                disabled={createMut.isPending}
                className="w-full rounded bg-sky-600 hover:bg-sky-500 text-white py-1.5 font-medium"
              >
                Create AML Case
              </button>
            </form>
          )}

          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
            <h2 className="text-sm font-semibold">AML Case Queue</h2>
            <div className="divide-y divide-slate-200/60 dark:divide-soc-border/60">
              {(casesQ.data || []).length === 0 ? (
                <div className="py-4 text-center text-slate-400">No AML cases opened yet.</div>
              ) : (
                (casesQ.data || []).map((c) => (
                  <button
                    key={c.id}
                    onClick={() => setSelectedCaseId(c.id)}
                    className={`w-full text-left py-2 px-2 rounded hover:bg-slate-100 dark:hover:bg-soc-panel flex justify-between items-center ${
                      selectedCaseId === c.id ? "bg-sky-500/15" : ""
                    }`}
                  >
                    <div>
                      <div className="font-mono font-semibold">{c.case_code}</div>
                      <div className="text-slate-400 truncate max-w-44">{c.title}</div>
                    </div>
                    <span className="px-1.5 py-0.5 rounded bg-slate-200 dark:bg-soc-bg font-mono text-[10px]">
                      {c.status}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>

        <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-4">
          {!detailQ.data ? (
            <div className="py-12 text-center text-slate-400">
              Select an AML case to inspect evidence, workflow audit history, and generate a simulated report.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-soc-border pb-3">
                <div>
                  <h2 className="text-sm font-bold">
                    {detailQ.data.case.case_code} · {detailQ.data.case.title}
                  </h2>
                  <div className="text-[11px] text-slate-400">
                    Status: <strong>{detailQ.data.case.status}</strong> · Priority:{" "}
                    {detailQ.data.case.priority} · Opened {formatTimestamp(detailQ.data.case.created_at)}
                  </div>
                </div>
                {canWriteAml && (
                  <button
                    onClick={() => reportMut.mutate()}
                    className="inline-flex items-center gap-1.5 rounded bg-amber-600 hover:bg-amber-500 text-white px-3 py-1.5 font-medium"
                  >
                    <FileText className="w-3.5 h-3.5" />
                    Generate Simulated Report
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="rounded bg-slate-100 dark:bg-soc-bg p-3">
                  <div className="font-semibold text-slate-400 mb-1">Findings</div>
                  <div>{detailQ.data.case.findings_summary}</div>
                </div>
                <div className="rounded bg-slate-100 dark:bg-soc-bg p-3">
                  <div className="font-semibold text-slate-400 mb-1">Alternative Explanations</div>
                  <div>{detailQ.data.case.alternative_explanations}</div>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="font-semibold text-slate-400">
                  Attached Graph Evidence ({detailQ.data.evidence.length})
                </div>
                {detailQ.data.evidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded border border-slate-200 dark:border-soc-border px-3 py-1.5 flex justify-between font-mono text-[11px]"
                  >
                    <span>
                      [{ev.type}] {ev.summary}
                    </span>
                    <span className="text-slate-400">SHA256: {ev.sha256.slice(0, 12)}...</span>
                  </div>
                ))}
              </div>

              {/* Workflow transitions & notes */}
              {(canWriteAml || canReviewAml) && (
                <div className="space-y-2 border-t border-slate-200 dark:border-soc-border pt-3">
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      value={actionReason}
                      onChange={(e) => setActionReason(e.target.value)}
                      placeholder="Transition reason..."
                      className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1"
                    />
                    {canWriteAml && (
                      <>
                        <button
                          onClick={() => transitionMut.mutate("assign")}
                          className="px-2.5 py-1 rounded bg-sky-600 text-white"
                        >
                          Assign Me
                        </button>
                        <button
                          onClick={() => transitionMut.mutate("submit-review")}
                          className="px-2.5 py-1 rounded bg-amber-600 text-white"
                        >
                          Submit Review
                        </button>
                        <button
                          onClick={() => transitionMut.mutate("escalate")}
                          className="px-2.5 py-1 rounded bg-rose-600 text-white"
                        >
                          Escalate
                        </button>
                      </>
                    )}
                    {canReviewAml && (
                      <button
                        onClick={() => transitionMut.mutate("approve")}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 text-white"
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
                        className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1"
                      />
                      <button
                        onClick={() => noteMut.mutate()}
                        className="inline-flex items-center gap-1 px-3 py-1 rounded border border-slate-300 dark:border-soc-border"
                      >
                        <MessageSquare className="w-3.5 h-3.5" />
                        Add Note
                      </button>
                    </div>
                  )}
                </div>
              )}

              {reportJson && (
                <div className="space-y-1">
                  <div className="text-[11px] font-bold text-amber-400">
                    SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION
                  </div>
                  <pre className="max-h-56 overflow-auto rounded bg-slate-950 p-3 text-[10px] font-mono text-sky-200">
                    {reportJson}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
