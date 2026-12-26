import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, ShieldCheck, X } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { TransactionOut, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function MakerCheckerQueueView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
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

  const cols: DataColumn<TransactionOut>[] = [
    { key: "ref", header: "Reference", mono: true, render: (t) => t.txn_reference },
    { key: "ch", header: "Channel", mono: true, render: (t) => t.channel },
    {
      key: "amt",
      header: "Amount (INR)",
      align: "right",
      mono: true,
      sortValue: (t) => t.amount_paise,
      render: (t) => <strong>{formatInrFromPaise(t.amount_paise)}</strong>,
    },
    { key: "state", header: "State", render: (t) => <StatusBadge status={t.status} /> },
    {
      key: "lvl",
      header: "Levels",
      mono: true,
      render: (t) => `${t.current_approval_level}/${t.required_approval_levels}`,
    },
    {
      key: "sub",
      header: "Submitted",
      mono: true,
      render: (t) => (t.submitted_at ? formatTimestamp(t.submitted_at, timezone) : "—"),
    },
    {
      key: "act",
      header: "Dual-Control Actions",
      align: "right",
      render: (t) => (
        <div className="inline-flex flex-wrap gap-1.5">
          {canApprove && t.status === "PENDING_APPROVAL" && (
            <>
              <button
                type="button"
                onClick={() => approveMut.mutate({ id: t.id, hash: t.payload_hash })}
                className="inline-flex items-center gap-1 rounded bg-bs-success px-2 py-0.5 text-[11px] font-semibold text-white"
              >
                <Check className="w-3 h-3" /> Approve
              </button>
              <button
                type="button"
                onClick={() => rejectMut.mutate({ id: t.id, hash: t.payload_hash })}
                className="inline-flex items-center gap-1 rounded bg-bs-critical px-2 py-0.5 text-[11px] font-semibold text-white"
              >
                <X className="w-3 h-3" /> Reject
              </button>
            </>
          )}
          {canRiskReview && t.status === "RISK_REVIEW" && (
            <>
              <button
                type="button"
                onClick={() => riskMut.mutate({ id: t.id, decision: "CLEAR_AND_EXECUTE" })}
                className="inline-flex items-center gap-1 rounded bg-bs-accent px-2 py-0.5 text-[11px] font-semibold text-white"
              >
                <ShieldCheck className="w-3 h-3" /> Clear & Execute (Dev Gate)
              </button>
              <button
                type="button"
                onClick={() => riskMut.mutate({ id: t.id, decision: "HOLD" })}
                className="rounded border border-bs-medium/40 bg-bs-medium/10 px-2 py-0.5 text-[11px] text-bs-medium"
              >
                Hold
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
        title="Maker-Checker Approval & DEV Risk Review Queue"
        subtitle="Backend dual-control enforcement: Makers cannot self-approve; high-value transfers (>= ₹2,00,000) require dual checkers and TOTP MFA step-up."
        badge={<SimulationIndicator />}
      />

      <DashboardPanel title="Approver Decision Context & Step-Up MFA">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Decision reason / audit note"
            className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
          />
          <input
            value={totp}
            onChange={(e) => setTotp(e.target.value)}
            maxLength={6}
            placeholder="Optional TOTP step-up code (required if high-value & not MFA-logged-in)"
            className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
          />
        </div>
      </DashboardPanel>

      {msg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {msg}
        </div>
      )}

      <DataTable
        rows={pendingQ.data?.items || []}
        columns={cols}
        rowKey={(t) => t.id}
        emptyTitle="Approval Queue Empty"
        emptyDescription="No transactions are currently awaiting maker-checker approval or risk review."
      />
    </div>
  );
}
