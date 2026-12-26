import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, PlusCircle, Send } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function TransactionsView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState("");
  const [channel, setChannel] = useState("");
  const [search, setSearch] = useState("");
  const [selectedTxnId, setSelectedTxnId] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // Draft creation form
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

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold">Live Transactions & Investigation</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          State machine enforced on backend: CREATED -&gt; PENDING_APPROVAL -&gt; APPROVED -&gt; RISK_REVIEW -&gt; EXECUTED.
        </p>
      </div>

      {errMsg && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-400">
          {errMsg}
        </div>
      )}

      {canCreate && activeAccts.length >= 2 && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3"
        >
          <div className="text-xs font-semibold flex items-center gap-1.5">
            <PlusCircle className="w-4 h-4 text-sky-400" /> Create Transaction Draft (Maker)
          </div>
          <div className="grid grid-cols-1 md:grid-cols-5 gap-2">
            <select
              value={srcId || activeAccts[0]?.id || ""}
              onChange={(e) => setSrcId(e.target.value)}
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2 py-1.5 text-xs"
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
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2 py-1.5 text-xs"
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
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2 py-1.5 text-xs"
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
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2 py-1.5 text-xs"
            />
            <input
              required
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              placeholder="Purpose"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2 py-1.5 text-xs"
            />
          </div>
          <button
            type="submit"
            disabled={createMut.isPending}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
          >
            Create Draft
          </button>
        </form>
      )}

      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
          placeholder="Search reference or purpose..."
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-1.5 text-xs"
        />
        <select
          value={status}
          onChange={(e) => {
            setPage(1);
            setStatus(e.target.value);
          }}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
        >
          <option value="">All Statuses</option>
          {[
            "CREATED",
            "PENDING_APPROVAL",
            "RISK_REVIEW",
            "EXECUTED",
            "ON_HOLD",
            "REJECTED",
            "FAILED",
          ].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          value={channel}
          onChange={(e) => {
            setPage(1);
            setChannel(e.target.value);
          }}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
        >
          <option value="">All Channels</option>
          {["UPI", "IMPS", "NEFT", "RTGS", "INTERNAL", "CORPORATE", "ATM"].map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="py-2 pr-3">Reference</th>
              <th className="py-2 pr-3">Channel</th>
              <th className="py-2 pr-3">Amount (INR)</th>
              <th className="py-2 pr-3">Status</th>
              <th className="py-2 pr-3">Label</th>
              <th className="py-2 pr-3">Created (IST)</th>
              <th className="py-2">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
            {(txnsQ.data?.items || []).map((t) => (
              <tr key={t.id}>
                <td className="py-2 pr-3 font-mono">{t.txn_reference}</td>
                <td className="py-2 pr-3">{t.channel}</td>
                <td className="py-2 pr-3 font-mono font-semibold">
                  {formatInrFromPaise(t.amount_paise)}
                </td>
                <td className="py-2 pr-3">
                  <span className="rounded-full bg-sky-500/15 text-sky-400 px-2 py-0.5 text-[11px] font-semibold">
                    {t.status}
                  </span>
                </td>
                <td className="py-2 pr-3 font-mono text-[11px]">{t.synthetic_label || "-"}</td>
                <td className="py-2 pr-3 whitespace-nowrap">{formatTimestamp(t.created_at)}</td>
                <td className="py-2 flex gap-1.5">
                  <button
                    onClick={() => setSelectedTxnId(t.id)}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px]"
                  >
                    <Eye className="w-3 h-3" /> Inspect
                  </button>
                  {canSubmit && t.status === "CREATED" && (
                    <button
                      onClick={() => submitMut.mutate(t.id)}
                      className="inline-flex items-center gap-1 rounded bg-sky-600 px-2 py-1 text-[11px] text-white"
                    >
                      <Send className="w-3 h-3" /> Submit
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {txnsQ.data && (
          <div className="mt-3 flex justify-between text-xs text-slate-400">
            <span>Total: {txnsQ.data.total}</span>
            <div className="flex gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 disabled:opacity-40"
              >
                Prev
              </button>
              <button
                disabled={page * 15 >= txnsQ.data.total}
                onClick={() => setPage((p) => p + 1)}
                className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {selectedTxnId && detailQ.data && (
        <div className="rounded-xl border border-sky-500/40 bg-white dark:bg-soc-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold">
              Transaction Investigation: {detailQ.data.transaction.txn_reference}
            </h3>
            <button
              onClick={() => setSelectedTxnId(null)}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Close
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div>
              <div className="text-slate-400">Payload Hash (SHA-256)</div>
              <div className="font-mono break-all text-[11px]">
                {detailQ.data.transaction.payload_hash}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Approval Progress</div>
              <div>
                Level {detailQ.data.transaction.current_approval_level} /{" "}
                {detailQ.data.transaction.required_approval_levels}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Purpose</div>
              <div>{detailQ.data.transaction.purpose}</div>
            </div>
          </div>
          <div className="text-xs">
            <div className="font-semibold mb-1">Approval Timeline ({detailQ.data.approvals.length})</div>
            {detailQ.data.approvals.map((a) => (
              <div key={a.id} className="font-mono text-[11px] text-slate-400">
                [{formatTimestamp(a.created_at)}] L{a.approval_level} {a.decision} (MFA=
                {String(a.mfa_verified_at_action)}) — {a.reason || "-"}
              </div>
            ))}
          </div>
          <div className="text-xs">
            <div className="font-semibold mb-1">
              Double-Entry Ledger Postings ({detailQ.data.ledger_entries.length})
            </div>
            {detailQ.data.ledger_entries.map((le) => (
              <div key={le.id} className="font-mono text-[11px] text-emerald-400">
                {le.entry_type} {formatInrFromPaise(le.amount_paise)} | Running:{" "}
                {formatInrFromPaise(le.running_balance_paise)} | {le.description}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
