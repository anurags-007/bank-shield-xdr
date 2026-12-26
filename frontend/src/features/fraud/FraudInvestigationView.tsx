import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileSearch, MessageSquare, ShieldAlert, XCircle } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
  initialTxnId?: string;
}

export function FraudInvestigationView({ currentUser, initialTxnId = "" }: Props) {
  const qc = useQueryClient();
  const [txnId, setTxnId] = useState(initialTxnId);
  const [decisionReason, setDecisionReason] = useState("");
  const [fbClass, setFbClass] = useState("CONFIRMED_SYNTHETIC_FRAUD");
  const [fbComment, setFbComment] = useState("");
  const [fbApproved, setFbApproved] = useState(false);
  const [selectedReviewId, setSelectedReviewId] = useState<string>("");
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  useEffect(() => {
    if (initialTxnId) setTxnId(initialTxnId);
  }, [initialTxnId]);

  const canRead = currentUser.permissions.includes("fraud:read");
  const canReview = currentUser.permissions.includes("fraud:review");

  const reviewsQ = useQuery({
    queryKey: ["pending-fraud-reviews"],
    queryFn: api.listPendingFraudReviews,
    enabled: canRead,
    refetchInterval: 15000,
  });

  const detailQ = useQuery({
    queryKey: ["fraud-txn-detail", txnId],
    queryFn: () => api.getFraudTxnDetail(txnId.trim()),
    enabled: canRead && Boolean(txnId.trim()),
    retry: false,
  });

  const scoreMut = useMutation({
    mutationFn: ({ id, simulateFail }: { id: string; simulateFail: boolean }) =>
      api.scoreTransactionFraud(id, simulateFail),
    onSuccess: () => {
      setActionMsg("Real-time fraud risk scoring completed and stored.");
      qc.invalidateQueries({ queryKey: ["fraud-txn-detail", txnId] });
      qc.invalidateQueries({ queryKey: ["pending-fraud-reviews"] });
      qc.invalidateQueries({ queryKey: ["fraud-overview"] });
    },
    onError: (err: Error) => setActionMsg(`Scoring error: ${err.message}`),
  });

  const reviewMut = useMutation({
    mutationFn: ({
      reviewId,
      decision,
      reason,
    }: {
      reviewId: string;
      decision: "approve" | "reject";
      reason: string;
    }) => api.decideFraudReview(reviewId, decision, reason),
    onSuccess: (_res, vars) => {
      setActionMsg(`Fraud review ${vars.decision.toUpperCase()} recorded in ledger & audit log.`);
      setDecisionReason("");
      qc.invalidateQueries({ queryKey: ["pending-fraud-reviews"] });
      qc.invalidateQueries({ queryKey: ["fraud-txn-detail", txnId] });
      qc.invalidateQueries({ queryKey: ["fraud-overview"] });
    },
    onError: (err: Error) => setActionMsg(`Review action blocked: ${err.message}`),
  });

  const feedbackMut = useMutation({
    mutationFn: (e: FormEvent) => {
      e.preventDefault();
      return api.submitFraudFeedback(selectedReviewId, fbClass, fbComment, fbApproved);
    },
    onSuccess: () => {
      setActionMsg("Analyst feedback recorded separately from synthetic ground truth.");
      setFbComment("");
      qc.invalidateQueries({ queryKey: ["fraud-txn-detail", txnId] });
    },
    onError: (err: Error) => setActionMsg(`Feedback failed: ${err.message}`),
  });

  if (!canRead) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-300">
        Access denied: <code>fraud:read</code> required.
      </div>
    );
  }

  const pendingReviews = reviewsQ.data || [];
  const detail = detailQ.data;
  const shapVals = detail?.explanation?.shap_values || [];
  const maxAbsShap = Math.max(0.001, ...shapVals.map((s) => Math.abs(s.shap_value)));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <FileSearch className="w-5 h-5 text-sky-400" />
          Explainable AI Workspace & Fraud Review Queue
        </h1>
        <p className="text-xs text-slate-400">
          Inspect SHAP feature contributions, deterministic rule matches, correlated SIEM alerts, and adjudicate held or high-risk transactions.
        </p>
      </div>

      {actionMsg && (
        <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-4 py-2 text-xs text-sky-200">
          {actionMsg}
        </div>
      )}

      {/* Pending Fraud Analyst Review Queue */}
      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            Fraud Analyst Review Queue ({pendingReviews.length} Pending)
          </h2>
          <div className="flex gap-2">
            <input
              type="text"
              value={txnId}
              onChange={(e) => setTxnId(e.target.value)}
              placeholder="Enter Transaction UUID..."
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1 text-xs font-mono w-64"
            />
            {txnId.trim() && (
              <>
                <button
                  onClick={() => scoreMut.mutate({ id: txnId.trim(), simulateFail: false })}
                  className="px-2.5 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
                >
                  Run Real-Time Score
                </button>
                {currentUser.permissions.includes("models:admin") && (
                  <button
                    onClick={() => scoreMut.mutate({ id: txnId.trim(), simulateFail: true })}
                    className="px-2.5 py-1 rounded border border-amber-500/40 text-amber-400 hover:bg-amber-500/10 text-xs"
                  >
                    Test Fail-Safe
                  </button>
                )}
              </>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="py-2 pr-3">Reference</th>
                <th className="py-2 pr-3">Channel</th>
                <th className="py-2 pr-3">Amount</th>
                <th className="py-2 pr-3">Composite Risk</th>
                <th className="py-2 pr-3">Level</th>
                <th className="py-2 pr-3">Created</th>
                <th className="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border/60">
              {pendingReviews.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-4 text-center text-slate-400">
                    No transactions currently awaiting fraud analyst review.
                  </td>
                </tr>
              ) : (
                pendingReviews.map((rev) => (
                  <tr key={rev.review_id} className="hover:bg-slate-50 dark:hover:bg-soc-panel/40">
                    <td className="py-2 pr-3 font-mono">{rev.txn_reference}</td>
                    <td className="py-2 pr-3 font-mono">{rev.channel}</td>
                    <td className="py-2 pr-3 font-mono">{formatInrFromPaise(rev.amount_paise)}</td>
                    <td className="py-2 pr-3 font-mono font-bold">{rev.composite_score.toFixed(1)}/100</td>
                    <td className="py-2 pr-3 font-semibold text-rose-400">{rev.risk_level}</td>
                    <td className="py-2 pr-3 text-slate-400">{formatTimestamp(rev.created_at)}</td>
                    <td className="py-2 text-right space-x-2">
                      <button
                        onClick={() => {
                          setTxnId(rev.transaction_id);
                          setSelectedReviewId(rev.review_id);
                        }}
                        className="px-2 py-1 rounded bg-sky-500/15 text-sky-400 text-[11px]"
                      >
                        Investigate XAI
                      </button>
                      {canReview && (
                        <>
                          <button
                            onClick={() =>
                              reviewMut.mutate({
                                reviewId: rev.review_id,
                                decision: "approve",
                                reason: decisionReason || "Verified legitimate after SHAP & SIEM review",
                              })
                            }
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-[11px]"
                          >
                            <CheckCircle2 className="w-3 h-3" /> Clear
                          </button>
                          <button
                            onClick={() =>
                              reviewMut.mutate({
                                reviewId: rev.review_id,
                                decision: "reject",
                                reason: decisionReason || "Blocked as suspected synthetic fraud",
                              })
                            }
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-[11px]"
                          >
                            <XCircle className="w-3 h-3" /> Reject
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {canReview && pendingReviews.length > 0 && (
          <div className="flex items-center gap-2 pt-1">
            <input
              type="text"
              value={decisionReason}
              onChange={(e) => setDecisionReason(e.target.value)}
              placeholder="Optional analyst decision justification (applied to Clear/Reject buttons)..."
              className="flex-1 rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5 text-xs"
            />
          </div>
        )}
      </div>

      {/* SHAP Explainable AI & Evidence Workspace */}
      {detail && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-soc-border pb-3">
              <div>
                <h2 className="text-sm font-semibold">
                  SHAP Feature Attribution · {detail.explanation?.model_name || "Rule/Anomaly Fallback"} v
                  {detail.explanation?.model_version || "N/A"}
                </h2>
                <div className="text-[11px] text-slate-400">
                  Payload Hash: <code className="font-mono">{detail.risk_score.payload_hash_bound.slice(0, 16)}...</code> ·{" "}
                  Confidence: {(detail.risk_score.confidence * 100).toFixed(0)}%
                </div>
              </div>
              <div className="text-right">
                <div className="text-lg font-bold font-mono text-rose-400">
                  {detail.risk_score.composite_score.toFixed(1)}/100 ({detail.risk_score.risk_level})
                </div>
                <div className="text-[11px] text-slate-400">
                  ML Fraud Prob:{" "}
                  {detail.prediction?.fraud_probability !== null && detail.prediction?.fraud_probability !== undefined
                    ? detail.prediction.fraud_probability.toFixed(4)
                    : "UNAVAILABLE"}
                </div>
              </div>
            </div>

            {shapVals.length === 0 ? (
              <div className="text-xs text-slate-400">
                SHAP vector unavailable for this scoring mode (rule-only / model failure safe state).
              </div>
            ) : (
              <div className="space-y-2">
                {shapVals.slice(0, 10).map((s) => {
                  const pct = Math.min(100, Math.round((Math.abs(s.shap_value) / maxAbsShap) * 100));
                  const pos = s.shap_value >= 0;
                  return (
                    <div key={s.feature} className="grid grid-cols-12 items-center gap-2 text-xs">
                      <div className="col-span-4 truncate" title={s.feature}>
                        <span className="font-medium">{s.label}</span>
                        <span className="ml-1 font-mono text-[10px] text-slate-400">({s.value.toFixed(2)})</span>
                      </div>
                      <div className="col-span-6 h-3 rounded bg-slate-200 dark:bg-soc-bg overflow-hidden flex items-center">
                        <div
                          className={`h-full ${pos ? "bg-rose-500" : "bg-emerald-500"}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <div
                        className={`col-span-2 text-right font-mono text-[11px] ${
                          pos ? "text-rose-400" : "text-emerald-400"
                        }`}
                      >
                        {pos ? "+" : ""}
                        {s.shap_value.toFixed(4)}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {detail.explanation?.causation_disclaimer && (
              <div className="rounded bg-amber-500/10 border border-amber-500/30 p-2.5 text-[11px] text-amber-200">
                {detail.explanation.causation_disclaimer}
              </div>
            )}
          </div>

          {/* Right Column: Rules, SIEM Refs & Analyst Feedback */}
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
              <h3 className="font-semibold text-sm">Matched Rules & SIEM Evidence</h3>
              {detail.rule_matches.length === 0 ? (
                <div className="text-slate-400">No deterministic fraud rules triggered.</div>
              ) : (
                <ul className="space-y-1">
                  {detail.rule_matches.map((m) => (
                    <li key={m.rule_code} className="flex justify-between font-mono text-[11px]">
                      <span className="text-amber-400">{m.rule_code}</span>
                      <span>+{m.points_awarded} pts</span>
                    </li>
                  ))}
                </ul>
              )}
              {detail.explanation?.recommended_actions && (
                <div className="pt-2 border-t border-slate-200 dark:border-soc-border">
                  <div className="text-slate-400 font-semibold mb-1">Recommended Actions</div>
                  <ul className="list-disc pl-4 space-y-1 text-slate-300">
                    {detail.explanation.recommended_actions.map((a, idx) => (
                      <li key={idx}>{a}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {canReview && selectedReviewId && (
              <form
                onSubmit={(e) => feedbackMut.mutate(e)}
                className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2.5 text-xs"
              >
                <h3 className="font-semibold text-sm flex items-center gap-1.5">
                  <MessageSquare className="w-4 h-4 text-sky-400" />
                  Submit Analyst Feedback
                </h3>
                <select
                  aria-label="Feedback classification"
                  value={fbClass}
                  onChange={(e) => setFbClass(e.target.value)}
                  className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1.5"
                >
                  <option value="CONFIRMED_SYNTHETIC_FRAUD">Confirmed Synthetic Fraud</option>
                  <option value="LEGITIMATE">Legitimate Transaction</option>
                  <option value="SUSPICIOUS_UNCONFIRMED">Suspicious but Unconfirmed</option>
                  <option value="FALSE_POSITIVE">False Positive</option>
                  <option value="INCONCLUSIVE">Inconclusive</option>
                </select>
                <textarea
                  rows={2}
                  required
                  value={fbComment}
                  onChange={(e) => setFbComment(e.target.value)}
                  placeholder="Investigation findings..."
                  className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1.5"
                />
                <label className="flex items-center gap-2 text-[11px] text-slate-300">
                  <input
                    type="checkbox"
                    checked={fbApproved}
                    onChange={(e) => setFbApproved(e.target.checked)}
                  />
                  Approve label for future governed retraining
                </label>
                <button
                  type="submit"
                  disabled={feedbackMut.isPending}
                  className="w-full rounded bg-sky-600 hover:bg-sky-500 text-white py-1.5 font-medium"
                >
                  Record Analyst Feedback
                </button>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
