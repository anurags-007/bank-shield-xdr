import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Users } from "lucide-react";
import {
  DashboardPanel,
  EmptyState,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
} from "../../components/soc";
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
      <PageHeader
        title="Insider Threat Analytics & Restricted Investigations"
        subtitle="18 privacy-minimized indicators (zero keystroke or personal messaging capture) with supervisor dual-control closure."
        badge={<SimulationIndicator />}
      />

      <div className="grid md:grid-cols-2 gap-4">
        <DashboardPanel
          title="Evaluate Employee Peer Deviation"
          headerActions={<Users className="w-4 h-4 text-bs-high" />}
        >
          <div className="space-y-2.5 text-xs">
            <select
              value={empId}
              onChange={(e) => setEmpId(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
            >
              <option value="">Select Employee Profile...</option>
              {(entitiesQ.data ?? []).map((e) => (
                <option key={e.id} value={e.external_id}>
                  {e.display_label} ({e.department})
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={!canWrite || evalMut.isPending}
              onClick={() => evalMut.mutate()}
              className="rounded bg-bs-high hover:opacity-90 disabled:opacity-50 text-white px-3 py-1.5 font-semibold"
            >
              {evalMut.isPending ? "Evaluating..." : "Run 18-Indicator Insider Risk Check"}
            </button>
          </div>
        </DashboardPanel>

        <DashboardPanel title="Open Restricted Investigation Case">
          <div className="space-y-2.5 text-xs">
            <input
              value={caseTitle}
              onChange={(e) => setCaseTitle(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
              placeholder="Case title"
            />
            <input
              value={caseNotes}
              onChange={(e) => setCaseNotes(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
              placeholder="Investigator notes"
            />
            <button
              type="button"
              disabled={!canWrite || openMut.isPending}
              onClick={() => openMut.mutate()}
              className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-50 text-white px-3 py-1.5 font-semibold"
            >
              Open Restricted Case
            </button>
          </div>
        </DashboardPanel>
      </div>

      {(casesQ.data?.cases ?? []).length === 0 ? (
        <EmptyState title="No Restricted Insider Cases Opened" />
      ) : (
        <div className="space-y-3">
          {(casesQ.data?.cases ?? []).map((c) => (
            <DashboardPanel
              key={c.id}
              title={`${c.case_code} — ${c.title}`}
              subtitle={`${c.role_context} · ${c.department_context}`}
              headerActions={
                <div className="flex items-center gap-2">
                  <StatusBadge status={c.status} />
                  {c.classification && <StatusBadge status={c.classification} />}
                </div>
              }
            >
              <div className="space-y-3 text-xs">
                <div className="text-bs-secondary">{c.investigator_notes}</div>
                {c.status === "OPEN" && canReview && (
                  <div className="flex flex-wrap gap-2 pt-2 border-t border-bs-border">
                    <select
                      value={reviewClassification}
                      onChange={(e) => setReviewClassification(e.target.value)}
                      className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-bs-primary"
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
                      className="flex-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-bs-primary"
                    />
                    <button
                      type="button"
                      disabled={reviewMut.isPending}
                      onClick={() => reviewMut.mutate(c.id)}
                      className="rounded bg-bs-success hover:opacity-90 text-white px-2.5 py-1 font-semibold"
                    >
                      Supervisor Review
                    </button>
                  </div>
                )}
              </div>
            </DashboardPanel>
          ))}
        </div>
      )}
    </div>
  );
}
