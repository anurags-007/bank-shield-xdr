import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Scale, ShieldAlert } from "lucide-react";
import {
  DataTable,
  FilterBar,
  PageHeader,
  PermissionGuard,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { LedgerEntryOut, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function LedgerExplorerView({ currentUser }: Props) {
  const { timezone } = useSocWorkspace();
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
      <PermissionGuard user={currentUser} required="ledger:read">
        <></>
      </PermissionGuard>
    );
  }

  const cols: DataColumn<LedgerEntryOut>[] = [
    {
      key: "time",
      header: `Timestamp (${timezone === "Asia/Kolkata" ? "IST" : "UTC"})`,
      mono: true,
      render: (e) => formatTimestamp(e.created_at, timezone),
    },
    { key: "type", header: "Entry Type", render: (e) => <StatusBadge status={e.entry_type} /> },
    {
      key: "amt",
      header: "Amount",
      align: "right",
      mono: true,
      render: (e) => formatInrFromPaise(e.amount_paise),
    },
    {
      key: "run",
      header: "Running Balance",
      align: "right",
      mono: true,
      render: (e) => formatInrFromPaise(e.running_balance_paise),
    },
    {
      key: "batch",
      header: "Batch ID",
      mono: true,
      render: (e) => (e.journal_batch_id ? `${e.journal_batch_id.slice(0, 12)}...` : "—"),
    },
    { key: "desc", header: "Narration", render: (e) => e.description },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Double-Entry Financial Ledger & Reconciliation"
        subtitle="Immutable integer-paise journal postings with real-time DEBIT = CREDIT parity verification."
        badge={<SimulationIndicator />}
        actions={
          canReconcile && (
            <button
              type="button"
              onClick={() => reconcileMut.mutate()}
              disabled={reconcileMut.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-bs-success hover:opacity-90 px-3.5 py-1.5 text-xs font-semibold text-white"
            >
              <Scale className="w-4 h-4" />
              {reconcileMut.isPending ? "Reconciling..." : "Run Ledger Reconciliation"}
            </button>
          )
        }
      />

      {reconcileMut.data && (
        <div
          className={`rounded border p-3.5 text-xs flex items-center gap-3 ${
            reconcileMut.data.balanced
              ? "border-bs-success/40 bg-bs-success/10 text-bs-success"
              : "border-bs-critical/40 bg-bs-critical/10 text-bs-critical"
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
            <div className="font-mono text-[11px]">
              Debits: {formatInrFromPaise(reconcileMut.data.total_debits_paise)} · Credits:{" "}
              {formatInrFromPaise(reconcileMut.data.total_credits_paise)} · Batches:{" "}
              {reconcileMut.data.batches_checked} · Accounts: {reconcileMut.data.accounts_checked}
            </div>
          </div>
        </div>
      )}

      <FilterBar densityToggle>
        <select
          aria-label="Filter entry type"
          value={entryType}
          onChange={(e) => {
            setPage(1);
            setEntryType(e.target.value);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Entry Types (DEBIT & CREDIT)</option>
          <option value="DEBIT">DEBIT Only</option>
          <option value="CREDIT">CREDIT Only</option>
        </select>
      </FilterBar>

      <DataTable
        rows={entriesQ.data?.items || []}
        columns={cols}
        rowKey={(e) => e.id}
        pagination={
          entriesQ.data
            ? {
                page,
                total: entriesQ.data.total,
                pageSize: 20,
                onPageChange: setPage,
              }
            : undefined
        }
      />
    </div>
  );
}
