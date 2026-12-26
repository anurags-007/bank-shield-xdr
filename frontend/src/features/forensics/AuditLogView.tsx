import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, FileSearch, ShieldAlert } from "lucide-react";
import {
  DataTable,
  FilterBar,
  PageHeader,
  PermissionGuard,
  SearchBar,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { AuditLogEntry, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface AuditLogViewProps {
  currentUser: UserSummary;
}

export function AuditLogView({ currentUser }: AuditLogViewProps) {
  const { timezone } = useSocWorkspace();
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
      <PermissionGuard user={currentUser} required="audit:read">
        <></>
      </PermissionGuard>
    );
  }

  const cols: DataColumn<AuditLogEntry>[] = [
    { key: "seq", header: "Seq", mono: true, render: (r) => `#${r.sequence_no}` },
    {
      key: "time",
      header: `Timestamp (${timezone === "Asia/Kolkata" ? "IST" : "UTC"})`,
      mono: true,
      render: (r) => formatTimestamp(r.created_at, timezone),
    },
    { key: "actor", header: "Actor", mono: true, render: (r) => r.actor_email },
    { key: "action", header: "Action", mono: true, render: (r) => <strong>{r.action}</strong> },
    { key: "outcome", header: "Outcome", render: (r) => <StatusBadge status={r.outcome} /> },
    {
      key: "hash",
      header: "Entry Hash (SHA-256)",
      mono: true,
      render: (r) => `${r.entry_hash.slice(0, 20)}...`,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Digital Forensics — Tamper-Evident Audit Chain"
        subtitle="SHA-256 hash-chained records detecting row modification or sequence gaps."
        badge={<SimulationIndicator />}
        actions={
          canVerify && (
            <button
              type="button"
              onClick={() => verifyMutation.mutate()}
              disabled={verifyMutation.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-bs-success hover:opacity-90 px-3 py-1.5 text-xs font-semibold text-white"
            >
              <FileSearch className="w-4 h-4" />
              {verifyMutation.isPending ? "Verifying Chain..." : "Verify SHA-256 Hash Chain"}
            </button>
          )
        }
      />

      {verifyMutation.data && (
        <div
          className={`rounded border p-3.5 text-xs flex items-center gap-3 ${
            verifyMutation.data.valid
              ? "border-bs-success/40 bg-bs-success/10 text-bs-success"
              : "border-bs-critical/40 bg-bs-critical/10 text-bs-critical"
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

      <FilterBar densityToggle>
        <SearchBar
          value={actionFilter}
          onChange={(v) => {
            setPage(1);
            setActionFilter(v);
          }}
          placeholder="Filter by action (e.g. AUTH_LOGIN, USER_CREATED)..."
          className="w-72"
        />
      </FilterBar>

      <DataTable
        rows={logsQuery.data?.items || []}
        columns={cols}
        rowKey={(r) => r.id}
        pagination={
          logsQuery.data
            ? {
                page,
                total: logsQuery.data.total,
                pageSize: 15,
                onPageChange: setPage,
              }
            : undefined
        }
      />
    </div>
  );
}
