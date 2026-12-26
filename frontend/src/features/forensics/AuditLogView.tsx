import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, FileSearch, ShieldAlert } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface AuditLogViewProps {
  currentUser: UserSummary;
}

export function AuditLogView({ currentUser }: AuditLogViewProps) {
  const canRead = currentUser.permissions.includes("audit:read");
  const canVerify = currentUser.permissions.includes("audit:verify");
  const [page, setPage] = useState(1);
  const [actionFilter, setActionFilter] = useState("");

  const logsQuery = useQuery({
    queryKey: ["audit-logs", page, actionFilter],
    queryFn: () => api.listAuditLogs(page, 15, actionFilter),
    enabled: canRead,
  });

  const verifyMutation = useMutation({
    mutationFn: api.verifyAuditChain,
    onSuccess: () => logsQuery.refetch(),
  });

  if (!canRead) {
    return (
      <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-sm text-amber-300">
        Access Restricted: <code className="mx-1">audit:read</code> permission required.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Digital Forensics — Tamper-Evident Audit Chain</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            SHA-256 hash-chained records (detects row modification or sequence gaps).
          </p>
        </div>
        {canVerify && (
          <button
            onClick={() => verifyMutation.mutate()}
            disabled={verifyMutation.isPending}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white"
          >
            <FileSearch className="w-4 h-4" />
            {verifyMutation.isPending ? "Verifying Chain..." : "Verify SHA-256 Hash Chain"}
          </button>
        )}
      </div>

      {verifyMutation.data && (
        <div
          className={`rounded-xl border p-4 text-xs flex items-center gap-3 ${
            verifyMutation.data.valid
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
              : "border-rose-500/40 bg-rose-500/10 text-rose-300"
          }`}
        >
          {verifyMutation.data.valid ? (
            <CheckCircle2 className="w-5 h-5 shrink-0" />
          ) : (
            <ShieldAlert className="w-5 h-5 shrink-0" />
          )}
          <div>
            <div className="font-semibold">
              {verifyMutation.data.valid ? "INTEGRITY VERIFIED" : "TAMPERING DETECTED"} (
              {verifyMutation.data.total_checked} records checked)
            </div>
            <div>{verifyMutation.data.reason}</div>
          </div>
        </div>
      )}

      <div className="flex items-center gap-3">
        <input
          type="text"
          value={actionFilter}
          onChange={(e) => {
            setPage(1);
            setActionFilter(e.target.value);
          }}
          placeholder="Filter by action (e.g. AUTH_LOGIN, USER_CREATED)..."
          className="w-full max-w-sm rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-2 text-xs"
        />
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5">
        {logsQuery.isLoading ? (
          <p className="text-xs text-slate-400">Loading audit chain...</p>
        ) : !logsQuery.data?.items.length ? (
          <p className="text-xs text-slate-400">No audit records match the current filter.</p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 dark:border-soc-border text-slate-500 dark:text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Seq</th>
                    <th className="py-2 pr-3">Timestamp (IST)</th>
                    <th className="py-2 pr-3">Actor</th>
                    <th className="py-2 pr-3">Action</th>
                    <th className="py-2 pr-3">Outcome</th>
                    <th className="py-2">Entry Hash (SHA-256)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-soc-border">
                  {logsQuery.data.items.map((row) => (
                    <tr key={row.id}>
                      <td className="py-2 pr-3 font-mono">#{row.sequence_no}</td>
                      <td className="py-2 pr-3 whitespace-nowrap">{formatTimestamp(row.created_at)}</td>
                      <td className="py-2 pr-3 font-mono">{row.actor_email}</td>
                      <td className="py-2 pr-3 font-semibold">{row.action}</td>
                      <td className="py-2 pr-3">{row.outcome}</td>
                      <td className="py-2 font-mono text-[11px] text-slate-400">
                        {row.entry_hash.slice(0, 20)}...
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-4 flex items-center justify-between text-xs text-slate-400">
              <span>Total: {logsQuery.data.total}</span>
              <div className="flex gap-2">
                <button
                  disabled={page <= 1}
                  onClick={() => setPage((p) => p - 1)}
                  className="rounded border border-slate-300 dark:border-soc-border px-2.5 py-1 disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  disabled={page * 15 >= logsQuery.data.total}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded border border-slate-300 dark:border-soc-border px-2.5 py-1 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
