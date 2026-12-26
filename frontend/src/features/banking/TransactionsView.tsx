import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, PlusCircle, Send } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  FilterBar,
  InvestigationDrawer,
  PageHeader,
  SearchBar,
  SimulationIndicator,
  StatusBadge,
  Timeline,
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

export function TransactionsView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState("");
  const [channel, setChannel] = useState("");
  const [search, setSearch] = useState("");
  const [selectedTxnId, setSelectedTxnId] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const [srcId, setSrcId] = useState("");
  const [dstId, setDstId] = useState("");
  const [txnChannel, setTxnChannel] = useState("IMPS");
  const [amountRs, setAmountRs] = useState("1500");
  const [purpose, setPurpose] = useState("Synthetic vendor transfer");

  const canCreate = currentUser.permissions.includes("transactions:create");
  const canSubmit = currentUser.permissions.includes("transactions:submit");

  const txnsQ = useQuery({
    queryKey: ["transactions", page, status, channel, search],
    queryFn: () =>
      api.listTransactions({ page, pageSize: 15, status, channel, search }),
  });

  const accountsQ = useQuery({
    queryKey: ["accounts-for-txn"],
    queryFn: () => api.listAccounts(1, 50),
    enabled: canCreate,
  });

  const detailQ = useQuery({
    queryKey: ["transaction-detail", selectedTxnId],
    queryFn: () => api.getTransactionDetail(selectedTxnId!),
    enabled: Boolean(selectedTxnId),
  });

  const createMut = useMutation({
    mutationFn: api.createTransaction,
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["transactions"] });
      qc.invalidateQueries({ queryKey: ["banking-overview"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const submitMut = useMutation({
    mutationFn: api.submitTransaction,
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["transactions"] });
      qc.invalidateQueries({ queryKey: ["approvals-pending"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const activeAccts = (accountsQ.data?.items || []).filter(
    (a) => a.account_type !== "INTERNAL_SYSTEM",
  );

  function handleCreate(e: FormEvent) {
    e.preventDefault();
    const s = srcId || activeAccts[0]?.id;
    const d = dstId || activeAccts[1]?.id || activeAccts[0]?.id;
    if (!s || !d) return;
    createMut.mutate({
      source_account_id: s,
      destination_account_id: d,
      channel: txnChannel,
      amount_paise: Math.round(Number(amountRs || "0") * 100),
      purpose,
      idempotency_key: crypto.randomUUID(),
    });
  }

  const cols: DataColumn<TransactionOut>[] = [
    { key: "ref", header: "Transaction Ref", mono: true, render: (t) => t.txn_reference },
    { key: "ch", header: "Channel", mono: true, render: (t) => t.channel },
    {
      key: "amt",
      header: "Amount (INR)",
      align: "right",
      mono: true,
      sortValue: (t) => t.amount_paise,
      render: (t) => <strong>{formatInrFromPaise(t.amount_paise)}</strong>,
    },
    { key: "stat", header: "State", render: (t) => <StatusBadge status={t.status} /> },
    { key: "lbl", header: "Synthetic Label", mono: true, render: (t) => t.synthetic_label || "—" },
    {
      key: "time",
      header: "Created",
      mono: true,
      render: (t) => formatTimestamp(t.created_at, timezone),
    },
    {
      key: "act",
      header: "Actions",
      align: "right",
      render: (t) => (
        <div className="inline-flex gap-1.5">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setSelectedTxnId(t.id);
            }}
            className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-0.5 text-[11px] hover:bg-bs-hover"
          >
            <Eye className="w-3 h-3 text-bs-accent" /> Inspect
          </button>
          {canSubmit && t.status === "CREATED" && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                submitMut.mutate(t.id);
              }}
              className="inline-flex items-center gap-1 rounded bg-bs-accent px-2 py-0.5 text-[11px] font-semibold text-white"
            >
              <Send className="w-3 h-3" /> Submit
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Live Transactions & Investigation"
        subtitle="Backend state machine enforced: CREATED → PENDING_APPROVAL → APPROVED → RISK_REVIEW → EXECUTED."
        badge={<SimulationIndicator />}
      />

      {errMsg && <ErrorState error={errMsg} />}

      {canCreate && activeAccts.length >= 2 && (
        <DashboardPanel
          title="Create Transaction Draft (Maker)"
          headerActions={<PlusCircle className="w-4 h-4 text-bs-accent" />}
        >
          <form onSubmit={handleCreate} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-5 gap-2">
              <select
                value={srcId || activeAccts[0]?.id || ""}
                onChange={(e) => setSrcId(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
              >
                {activeAccts.map((a) => (
                  <option key={a.id} value={a.id}>
                    From: {a.account_number} ({formatInrFromPaise(a.balance_paise)})
                  </option>
                ))}
              </select>
              <select
                value={dstId || activeAccts[1]?.id || ""}
                onChange={(e) => setDstId(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
              >
                {activeAccts.map((a) => (
                  <option key={a.id} value={a.id}>
                    To: {a.account_number}
                  </option>
                ))}
              </select>
              <select
                value={txnChannel}
                onChange={(e) => setTxnChannel(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
              >
                {["UPI", "IMPS", "NEFT", "RTGS", "INTERNAL", "CORPORATE", "ATM"].map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
              <input
                type="number"
                min={1}
                step="0.01"
                required
                value={amountRs}
                onChange={(e) => setAmountRs(e.target.value)}
                placeholder="Amount (INR)"
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1.5 font-mono text-bs-primary"
              />
              <input
                required
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                placeholder="Purpose"
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1.5 text-bs-primary"
              />
            </div>
            <button
              type="submit"
              disabled={createMut.isPending}
              className="rounded bg-bs-accent hover:opacity-90 px-3 py-1.5 font-semibold text-white"
            >
              Create Draft
            </button>
          </form>
        </DashboardPanel>
      )}

      <FilterBar densityToggle>
        <SearchBar
          value={search}
          onChange={(v) => {
            setPage(1);
            setSearch(v);
          }}
          placeholder="Search reference or purpose..."
          className="w-60"
        />
        <select
          aria-label="Filter status"
          value={status}
          onChange={(e) => {
            setPage(1);
            setStatus(e.target.value);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Statuses</option>
          {[
            "CREATED",
            "PENDING_APPROVAL",
            "RISK_REVIEW",
            "EXECUTED",
            "ON_HOLD",
            "REJECTED",
            "REVERSED",
            "FAILED",
          ].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter channel"
          value={channel}
          onChange={(e) => {
            setPage(1);
            setChannel(e.target.value);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Channels</option>
          {["UPI", "IMPS", "NEFT", "RTGS", "INTERNAL", "CORPORATE", "ATM"].map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </FilterBar>

      <DataTable
        rows={txnsQ.data?.items || []}
        columns={cols}
        rowKey={(t) => t.id}
        selectedRowId={selectedTxnId}
        onRowClick={(t) => setSelectedTxnId(t.id)}
        columnSelector
        pagination={
          txnsQ.data
            ? {
                page,
                total: txnsQ.data.total,
                pageSize: 15,
                onPageChange: setPage,
              }
            : undefined
        }
      />

      <InvestigationDrawer
        open={Boolean(selectedTxnId && detailQ.data)}
        onClose={() => setSelectedTxnId(null)}
        title={
          detailQ.data
            ? `Transaction Investigation: ${detailQ.data.transaction.txn_reference}`
            : "Transaction Investigation"
        }
        subtitle={
          detailQ.data ? `SHA-256: ${detailQ.data.transaction.payload_hash}` : undefined
        }
        badges={
          detailQ.data && <StatusBadge status={detailQ.data.transaction.status} />
        }
      >
        {detailQ.data && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3 soc-panel-elevated p-3">
              <div>
                <div className="text-[10px] text-bs-muted uppercase">Approval Progress</div>
                <div className="font-mono font-semibold">
                  Level {detailQ.data.transaction.current_approval_level} /{" "}
                  {detailQ.data.transaction.required_approval_levels}
                </div>
              </div>
              <div>
                <div className="text-[10px] text-bs-muted uppercase">Purpose</div>
                <div className="text-bs-primary">{detailQ.data.transaction.purpose}</div>
              </div>
            </div>

            <div>
              <div className="text-[11px] font-semibold uppercase text-bs-secondary mb-1.5">
                Approval Timeline ({detailQ.data.approvals.length})
              </div>
              <Timeline
                items={detailQ.data.approvals.map((a) => ({
                  id: a.id,
                  timestamp: a.created_at,
                  title: `Level ${a.approval_level} · ${a.decision} (MFA=${String(a.mfa_verified_at_action)})`,
                  detail: a.reason || undefined,
                }))}
              />
            </div>

            <div>
              <div className="text-[11px] font-semibold uppercase text-bs-secondary mb-1.5">
                Double-Entry Ledger Postings ({detailQ.data.ledger_entries.length})
              </div>
              <div className="space-y-1">
                {detailQ.data.ledger_entries.map((le) => (
                  <div
                    key={le.id}
                    className="soc-panel-elevated px-2.5 py-1.5 font-mono text-[11px] text-bs-success"
                  >
                    {le.entry_type} {formatInrFromPaise(le.amount_paise)} | Running:{" "}
                    {formatInrFromPaise(le.running_balance_paise)} | {le.description}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </InvestigationDrawer>
    </div>
  );
}
