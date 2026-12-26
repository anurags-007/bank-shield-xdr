import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, ShieldCheck, X } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function MakerCheckerQueueView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [totp, setTotp] = useState("");
  const [reason, setReason] = useState("Verified synthetic business justification");
  const [msg, setMsg] = useState<string | null>(null);

  const canApprove = currentUser.permissions.includes("transactions:approve");
  const canRiskReview = currentUser.permissions.includes("transactions:risk_review");

  const pendingQ = useQuery({
    queryKey: ["approvals-pending"],
    queryFn: () => api.listPendingApprovals(1, 30),
  });

  const approveMut = useMutation({
    mutationFn: ({ id, hash }: { id: string; hash: string }) =>
      api.approveTransaction(id, reason, hash, totp || undefined),
    onSuccess: () => {
      setMsg("Approval recorded.");
      qc.invalidateQueries({ queryKey: ["approvals-pending"] });
      qc.invalidateQueries({ queryKey: ["transactions"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const rejectMut = useMutation({
    mutationFn: ({ id, hash }: { id: string; hash: string }) =>
      api.rejectTransaction(id, reason, hash),
    onSuccess: () => {
      setMsg("Transaction rejected.");
      qc.invalidateQueries({ queryKey: ["approvals-pending"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const riskMut = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "CLEAR_AND_EXECUTE" | "HOLD" }) =>
      api.riskReviewTransaction(id, decision, reason),
    onSuccess: () => {
      setMsg("DEV-ONLY Phase 2 risk review decision applied.");
      qc.invalidateQueries({ queryKey: ["approvals-pending"] });
      qc.invalidateQueries({ queryKey: ["transactions"] });
      qc.invalidateQueries({ queryKey: ["banking-overview"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold">Maker-Checker Approval & DEV Risk Review Queue</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Dual-control enforcement: Makers cannot self-approve; high-value transfers (&gt;= ₹2,00,000) require dual checkers and MFA step-up.
        </p>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Decision reason / audit note"
          className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2"
        />
        <input
          value={totp}
          onChange={(e) => setTotp(e.target.value)}
          maxLength={6}
          placeholder="Optional TOTP step-up code (required if high-value & not MFA-logged-in)"
          className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2"
        />
      </div>

      {msg && (
        <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 text-xs text-sky-300">
          {msg}
        </div>
      )}

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        {!pendingQ.data?.items.length ? (
          <p className="text-xs text-slate-400">No transactions currently awaiting approval or risk review.</p>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Reference</th>
                <th className="py-2 pr-3">Channel</th>
                <th className="py-2 pr-3">Amount</th>
                <th className="py-2 pr-3">State</th>
                <th className="py-2 pr-3">Levels</th>
                <th className="py-2 pr-3">Submitted (IST)</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
              {pendingQ.data.items.map((t) => (
                <tr key={t.id}>
                  <td className="py-2 pr-3 font-mono">{t.txn_reference}</td>
                  <td className="py-2 pr-3">{t.channel}</td>
                  <td className="py-2 pr-3 font-mono font-semibold">
                    {formatInrFromPaise(t.amount_paise)}
                  </td>
                  <td className="py-2 pr-3 font-semibold">{t.status}</td>
                  <td className="py-2 pr-3">
                    {t.current_approval_level}/{t.required_approval_levels}
                  </td>
                  <td className="py-2 pr-3">
                    {t.submitted_at ? formatTimestamp(t.submitted_at) : "-"}
                  </td>
                  <td className="py-2 flex flex-wrap gap-1.5">
                    {canApprove && t.status === "PENDING_APPROVAL" && (
                      <>
                        <button
                          onClick={() => approveMut.mutate({ id: t.id, hash: t.payload_hash })}
                          className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-1 text-[11px] text-white"
                        >
                          <Check className="w-3 h-3" /> Approve
                        </button>
                        <button
                          onClick={() => rejectMut.mutate({ id: t.id, hash: t.payload_hash })}
                          className="inline-flex items-center gap-1 rounded bg-rose-600 px-2 py-1 text-[11px] text-white"
                        >
                          <X className="w-3 h-3" /> Reject
                        </button>
                      </>
                    )}
                    {canRiskReview && t.status === "RISK_REVIEW" && (
                      <>
                        <button
                          onClick={() =>
                            riskMut.mutate({ id: t.id, decision: "CLEAR_AND_EXECUTE" })
                          }
                          className="inline-flex items-center gap-1 rounded bg-sky-600 px-2 py-1 text-[11px] text-white"
                        >
                          <ShieldCheck className="w-3 h-3" /> Clear & Execute (Dev Gate)
                        </button>
                        <button
                          onClick={() => riskMut.mutate({ id: t.id, decision: "HOLD" })}
                          className="inline-flex items-center gap-1 rounded border border-amber-500/40 px-2 py-1 text-[11px] text-amber-400"
                        >
                          Hold
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
