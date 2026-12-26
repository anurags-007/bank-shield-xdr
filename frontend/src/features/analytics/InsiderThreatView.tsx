import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Users } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function InsiderThreatView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [empId, setEmpId] = useState("");
  const [caseTitle, setCaseTitle] = useState("Employee Off-Hours Access Review");
  const [caseNotes, setCaseNotes] = useState("Reviewing peer deviation & RBAC telemetry.");
  const [reviewClassification, setReviewClassification] = useState("AUTHORIZED_ACTIVITY");
  const [reviewNotes, setReviewNotes] = useState("Verified legitimate maintenance schedule.");

  const casesQ = useQuery({
    queryKey: ["p6-insider-cases"],
    queryFn: api.listInsiderCases,
  });
  const catQ = useQuery({
    queryKey: ["p6-insider-catalog"],
    queryFn: api.getInsiderCatalog,
  });
  const entitiesQ = useQuery({
    queryKey: ["p6-emp-entities"],
    queryFn: () => api.listSecurityEntities("EMPLOYEE"),
  });

  const canWrite = currentUser.permissions.includes("insider:write");
  const canReview = currentUser.permissions.includes("insider:review");

  const evalMut = useMutation({
    mutationFn: () => api.evaluateInsiderRisk(empId || (entitiesQ.data?.[0]?.external_id ?? "")),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p6-insider-cases"] }),
  });

  const openMut = useMutation({
    mutationFn: () =>
      api.openInsiderCase({
        employee_id: empId || (entitiesQ.data?.[0]?.external_id ?? ""),
        title: caseTitle,
        notes: caseNotes,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p6-insider-cases"] }),
  });

  const reviewMut = useMutation({
    mutationFn: (caseId: string) =>
      api.reviewInsiderCase(caseId, reviewClassification, reviewNotes),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p6-insider-cases"] }),
  });

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold flex items-center gap-2">
          <Users className="w-5 h-5 text-amber-400" />
          Insider Threat Analytics & Restricted Investigations
        </h1>
        <p className="text-xs text-slate-400">
          18 privacy-minimized indicators (zero keystroke or personal communication monitoring) with
          supervisor dual-control closure.
        </p>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 grid md:grid-cols-2 gap-3">
        <div className="space-y-2">
          <div className="text-xs font-semibold">Evaluate Employee Peer Deviation</div>
          <select
            value={empId}
            onChange={(e) => setEmpId(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5 text-xs"
          >
            <option value="">Select Employee Profile...</option>
            {(entitiesQ.data ?? []).map((e) => (
              <option key={e.id} value={e.external_id}>
                {e.display_label} ({e.department})
              </option>
            ))}
          </select>
          <button
            disabled={!canWrite || evalMut.isPending}
            onClick={() => evalMut.mutate()}
            className="rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-medium"
          >
            {evalMut.isPending ? "Evaluating..." : "Run 18-Indicator Insider Risk Check"}
          </button>
        </div>

        <div className="space-y-2">
          <div className="text-xs font-semibold">Open Restricted Investigation Case</div>
          <input
            value={caseTitle}
            onChange={(e) => setCaseTitle(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5 text-xs"
            placeholder="Case title"
          />
          <input
            value={caseNotes}
            onChange={(e) => setCaseNotes(e.target.value)}
            className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5 text-xs"
            placeholder="Investigator notes"
          />
          <button
            disabled={!canWrite || openMut.isPending}
            onClick={() => openMut.mutate()}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-medium"
          >
            Open Restricted Case
          </button>
        </div>
      </div>

      <div className="space-y-2">
        {(casesQ.data?.cases ?? []).map((c) => (
          <div
            key={c.id}
            className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2 text-xs"
          >
            <div className="flex flex-wrap justify-between items-center gap-2">
              <div>
                <strong>{c.case_code}</strong> — {c.title}{" "}
                <span className="text-slate-400">
                  ({c.role_context} · {c.department_context})
                </span>
              </div>
              <span className="px-2 py-0.5 rounded bg-sky-500/20 text-sky-300 font-semibold">
                {c.status} {c.classification ? `· ${c.classification}` : ""}
              </span>
            </div>
            <div className="text-slate-400">{c.investigator_notes}</div>
            {c.status === "OPEN" && canReview && (
              <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-200/40 dark:border-soc-border/40">
                <select
                  value={reviewClassification}
                  onChange={(e) => setReviewClassification(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
                >
                  {(catQ.data?.classifications ?? []).map((cl) => (
                    <option key={cl} value={cl}>
                      {cl}
                    </option>
                  ))}
                </select>
                <input
                  value={reviewNotes}
                  onChange={(e) => setReviewNotes(e.target.value)}
                  className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
                />
                <button
                  disabled={reviewMut.isPending}
                  onClick={() => reviewMut.mutate(c.id)}
                  className="rounded bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-1 text-xs"
                >
                  Supervisor Review
                </button>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
