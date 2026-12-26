import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileSearch, MessageSquare, ShieldAlert, XCircle } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  EmptyState,
  PageHeader,
  PermissionGuard,
  RiskIndicator,
  SeverityBadge,
  SimulationIndicator,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { PendingFraudReview, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
  initialTxnId?: string;
}

export function FraudInvestigationView({ currentUser, initialTxnId = "" }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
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
      <PermissionGuard user={currentUser} required="fraud:read">
        <></>
      </PermissionGuard>
    );
  }

  const pendingReviews = reviewsQ.data || [];
  const detail = detailQ.data;
  const shapVals = detail?.explanation?.shap_values || [];
  const maxAbsShap = Math.max(0.001, ...shapVals.map((s) => Math.abs(s.shap_value)));

  const reviewCols: DataColumn<PendingFraudReview>[] = [
    { key: "ref", header: "Transaction Ref", mono: true, render: (r) => r.txn_reference },
    { key: "ch", header: "Channel", mono: true, render: (r) => r.channel },
    {
      key: "amt",
      header: "Amount",
      align: "right",
      mono: true,
      sortValue: (r) => r.amount_paise,
      render: (r) => formatInrFromPaise(r.amount_paise),
    },
    {
      key: "risk",
      header: "Composite Risk",
      sortValue: (r) => r.composite_score,
      render: (r) => <RiskIndicator score={r.composite_score} />,
    },
    { key: "lvl", header: "Severity", render: (r) => <SeverityBadge severity={r.risk_level} /> },
    {
      key: "created",
      header: "Created",
      mono: true,
      render: (r) => formatTimestamp(r.created_at, timezone),
    },
    {
      key: "act",
      header: "Adjudicate",
      align: "right",
      render: (rev) => (
        <div className="inline-flex gap-1.5">
          <button
            type="button"
            onClick={() => {
              setTxnId(rev.transaction_id);
              setSelectedReviewId(rev.review_id);
            }}
            className="rounded border border-bs-accent/40 bg-bs-accent/10 px-2 py-0.5 text-[11px] font-medium text-bs-accent hover:bg-bs-accent/20"
          >
            Investigate XAI
          </button>
          {canReview && (
            <>
              <button
                type="button"
                onClick={() =>
                  reviewMut.mutate({
                    reviewId: rev.review_id,
                    decision: "approve",
                    reason: decisionReason || "Verified legitimate after SHAP & SIEM review",
                  })
                }
                className="inline-flex items-center gap-1 rounded bg-bs-success px-2 py-0.5 text-[11px] font-semibold text-white"
              >
                <CheckCircle2 className="w-3 h-3" /> Clear
              </button>
              <button
                type="button"
                onClick={() =>
                  reviewMut.mutate({
                    reviewId: rev.review_id,
                    decision: "reject",
                    reason: decisionReason || "Blocked as suspected synthetic fraud",
                  })
                }
                className="inline-flex items-center gap-1 rounded bg-bs-critical px-2 py-0.5 text-[11px] font-semibold text-white"
              >
                <XCircle className="w-3 h-3" /> Reject
              </button>
            </>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Explainable AI Workspace & Fraud Review Queue"
        subtitle="Inspect SHAP feature attributions, deterministic rule matches, correlated SIEM signals, and adjudicate held transactions."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={txnId}
              onChange={(e) => setTxnId(e.target.value)}
              placeholder="Transaction UUID..."
              className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-xs font-mono text-bs-primary w-60"
            />
            {txnId.trim() && (
              <>
                <button
                  type="button"
                  onClick={() => scoreMut.mutate({ id: txnId.trim(), simulateFail: false })}
                  className="rounded bg-bs-accent hover:opacity-90 px-2.5 py-1 text-xs font-semibold text-white"
                >
                  Run Real-Time Score
                </button>
                {currentUser.permissions.includes("models:admin") && (
                  <button
                    type="button"
                    onClick={() => scoreMut.mutate({ id: txnId.trim(), simulateFail: true })}
                    className="rounded border border-bs-medium/40 bg-bs-medium/10 px-2.5 py-1 text-xs font-medium text-bs-medium"
                  >
                    Test Fail-Safe
                  </button>
                )}
              </>
            )}
          </div>
        }
      />

      {actionMsg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {actionMsg}
        </div>
      )}

      <DashboardPanel
        title={`Fraud Analyst Review Queue (${pendingReviews.length} Pending)`}
        headerActions={<ShieldAlert className="w-4 h-4 text-bs-critical" />}
        noPadding
      >
        <DataTable
          rows={pendingReviews}
          columns={reviewCols}
          rowKey={(r) => r.review_id}
          emptyTitle="Review Queue Clear"
          emptyDescription="No transactions are currently awaiting manual fraud analyst adjudication."
        />
        {canReview && pendingReviews.length > 0 && (
          <div className="p-3 border-t border-bs-border bg-bs-elevated/30">
            <input
              type="text"
              value={decisionReason}
              onChange={(e) => setDecisionReason(e.target.value)}
              placeholder="Analyst decision justification applied to Clear/Reject actions..."
              className="w-full rounded border border-bs-border bg-bs-panel px-3 py-1.5 text-xs text-bs-primary"
            />
          </div>
        )}
      </DashboardPanel>

      {detail ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <DashboardPanel
            className="lg:col-span-2"
            title={`SHAP Feature Attribution · ${detail.explanation?.model_name || "Rule/Anomaly Fallback"} v${detail.explanation?.model_version || "N/A"}`}
            subtitle={`Payload Hash: ${detail.risk_score.payload_hash_bound.slice(0, 16)}... · Confidence ${(detail.risk_score.confidence * 100).toFixed(0)}%`}
            headerActions={
              <div className="flex items-center gap-2">
                <RiskIndicator score={detail.risk_score.composite_score} />
                <SeverityBadge severity={detail.risk_score.risk_level} />
              </div>
            }
          >
            {shapVals.length === 0 ? (
              <EmptyState
                title="SHAP Vector Unavailable"
                description="Transaction scored in rule-only or model-failure fail-safe mode."
              />
            ) : (
              <div className="space-y-2 text-xs">
                {shapVals.slice(0, 10).map((s) => {
                  const pct = Math.min(100, Math.round((Math.abs(s.shap_value) / maxAbsShap) * 100));
                  const pos = s.shap_value >= 0;
                  return (
                    <div key={s.feature} className="grid grid-cols-12 items-center gap-2">
                      <div className="col-span-5 truncate" title={s.feature}>
                        <span className="font-medium text-bs-primary">{s.label}</span>
                        <span className="ml-1 font-mono text-[10px] text-bs-muted">
                          ({s.value.toFixed(2)})
                        </span>
                      </div>
                      <div className="col-span-5 h-2.5 rounded-sm bg-bs-elevated border border-bs-border/50 overflow-hidden flex items-center">
                        <div
                          className={`h-full ${pos ? "bg-bs-critical" : "bg-bs-success"}`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                      <div
                        className={`col-span-2 text-right font-mono text-[11px] ${
                          pos ? "text-bs-critical" : "text-bs-success"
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
              <div className="mt-4 rounded border border-bs-medium/40 bg-bs-medium/10 p-2.5 text-[11px] text-bs-medium">
                {detail.explanation.causation_disclaimer}
              </div>
            )}
          </DashboardPanel>

          <div className="space-y-4">
            <DashboardPanel
              title="Matched Rules & Recommended Actions"
              headerActions={<FileSearch className="w-4 h-4 text-bs-accent" />}
            >
              {detail.rule_matches.length === 0 ? (
                <div className="text-xs text-bs-muted">No deterministic fraud rules triggered.</div>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {detail.rule_matches.map((m) => (
                    <li
                      key={m.rule_code}
                      className="flex justify-between font-mono text-[11px] rounded border border-bs-border bg-bs-elevated px-2 py-1"
                    >
                      <span className="text-bs-high">{m.rule_code}</span>
                      <span className="text-bs-primary">+{m.points_awarded} pts</span>
                    </li>
                  ))}
                </ul>
              )}
              {detail.explanation?.recommended_actions && (
                <div className="mt-3 pt-3 border-t border-bs-border text-xs">
                  <div className="text-[11px] font-semibold uppercase text-bs-secondary mb-1">
                    Recommended Actions
                  </div>
                  <ul className="list-disc pl-4 space-y-1 text-bs-primary">
                    {detail.explanation.recommended_actions.map((a, idx) => (
                      <li key={idx}>{a}</li>
                    ))}
                  </ul>
                </div>
              )}
            </DashboardPanel>

            {canReview && selectedReviewId && (
              <DashboardPanel
                title="Analyst Feedback (Isolated from Ground Truth)"
                headerActions={<MessageSquare className="w-4 h-4 text-bs-accent" />}
              >
                <form onSubmit={(e) => feedbackMut.mutate(e)} className="space-y-2.5 text-xs">
                  <select
                    aria-label="Feedback classification"
                    value={fbClass}
                    onChange={(e) => setFbClass(e.target.value)}
                    className="w-full rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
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
                    className="w-full rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
                  />
                  <label className="flex items-center gap-2 text-[11px] text-bs-secondary">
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
                    className="w-full rounded bg-bs-accent hover:opacity-90 text-white py-1.5 font-semibold"
                  >
                    Record Analyst Feedback
                  </button>
                </form>
              </DashboardPanel>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
