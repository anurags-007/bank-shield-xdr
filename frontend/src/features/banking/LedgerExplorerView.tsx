import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Scale, ShieldAlert } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function LedgerExplorerView({ currentUser }: Props) {
  const [page, setPage] = useState(1);
  const [entryType, setEntryType] = useState("");
  const canRead = currentUser.permissions.includes("ledger:read");
  const canReconcile = currentUser.permissions.includes("ledger:reconcile");

  const entriesQ = useQuery({
    queryKey: ["ledger-entries", page, entryType],
    queryFn: () => api.listLedgerEntries(page, 20, entryType),
    enabled: canRead,
  });

  const reconcileMut = useMutation({
    mutationFn: api.reconcileLedger,
  });

  if (!canRead) {
    return (
      <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-xs text-amber-300">
        Access Restricted: <code className="mx-1">ledger:read</code> permission required.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Double-Entry Ledger & Reconciliation</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Immutable integer-paise journal postings with real-time DEBIT = CREDIT parity checks.
          </p>
        </div>
        {canReconcile && (
          <button
            onClick={() => reconcileMut.mutate()}
            disabled={reconcileMut.isPending}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white"
          >
            <Scale className="w-4 h-4" />
            {reconcileMut.isPending ? "Reconciling..." : "Run Ledger Reconciliation"}
          </button>
        )}
      </div>

      {reconcileMut.data && (
        <div
          className={`rounded-xl border p-4 text-xs flex items-center gap-3 ${
            reconcileMut.data.balanced
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
              : "border-rose-500/40 bg-rose-500/10 text-rose-300"
          }`}
        >
          {reconcileMut.data.balanced ? (
            <CheckCircle2 className="w-5 h-5 shrink-0" />
          ) : (
            <ShieldAlert className="w-5 h-5 shrink-0" />
          )}
          <div>
            <div className="font-semibold">
              {reconcileMut.data.balanced
                ? "LEDGER BALANCED (DEBITS == CREDITS)"
                : "RECONCILIATION MISMATCH DETECTED"}
            </div>
            <div>
              Debits: {formatInrFromPaise(reconcileMut.data.total_debits_paise)} · Credits:{" "}
              {formatInrFromPaise(reconcileMut.data.total_credits_paise)} · Batches:{" "}
              {reconcileMut.data.batches_checked} · Accounts: {reconcileMut.data.accounts_checked}
            </div>
          </div>
        </div>
      )}

      <select
        value={entryType}
        onChange={(e) => {
          setPage(1);
          setEntryType(e.target.value);
        }}
        className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-1.5 text-xs"
      >
        <option value="">All Entry Types (DEBIT & CREDIT)</option>
        <option value="DEBIT">DEBIT Only</option>
        <option value="CREDIT">CREDIT Only</option>
      </select>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="py-2 pr-3">Timestamp (IST)</th>
              <th className="py-2 pr-3">Type</th>
              <th className="py-2 pr-3">Amount</th>
              <th className="py-2 pr-3">Running Balance</th>
              <th className="py-2 pr-3">Batch</th>
              <th className="py-2">Description</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
            {(entriesQ.data?.items || []).map((e) => (
              <tr key={e.id}>
                <td className="py-2 pr-3 whitespace-nowrap">{formatTimestamp(e.created_at)}</td>
                <td className="py-2 pr-3 font-mono font-semibold">{e.entry_type}</td>
                <td className="py-2 pr-3 font-mono">{formatInrFromPaise(e.amount_paise)}</td>
                <td className="py-2 pr-3 font-mono">
                  {formatInrFromPaise(e.running_balance_paise)}
                </td>
                <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                  {e.journal_batch_id.slice(0, 8)}
                </td>
                <td className="py-2">{e.description}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
