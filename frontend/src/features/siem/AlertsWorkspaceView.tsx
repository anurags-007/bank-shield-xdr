import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Eye, ShieldOff } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  FilterBar,
  InvestigationDrawer,
  JsonViewer,
  LoadingSkeleton,
  PageHeader,
  PermissionGuard,
  SearchBar,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  Timeline,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { SecurityAlertOut, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function AlertsWorkspaceView({ currentUser }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [includeSuppressed, setIncludeSuppressed] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [noteText, setNoteText] = useState("");
  const [supRule, setSupRule] = useState("BS-AUTH-001");
  const [supVal, setSupVal] = useState("");
  const [supReason, setSupReason] = useState("");

  const canRead = currentUser.permissions.includes("alerts:read");
  const canTriage = currentUser.permissions.includes("alerts:triage");
  const canSuppress = currentUser.permissions.includes("siem:suppress");

  const alertsQ = useQuery({
    queryKey: ["alerts", page, severity, status, includeSuppressed, search],
    queryFn: () =>
      api.listAlerts({ page, severity, status, include_suppressed: includeSuppressed, search }),
    enabled: canRead,
  });

  const detailQ = useQuery({
    queryKey: ["alert-detail", selectedId],
    queryFn: () => api.getAlertDetail(selectedId!),
    enabled: Boolean(selectedId),
  });
  const evidenceQ = useQuery({
    queryKey: ["alert-evidence", selectedId],
    queryFn: () => api.getAlertEvidence(selectedId!),
    enabled: Boolean(selectedId),
  });
  const timelineQ = useQuery({
    queryKey: ["alert-timeline", selectedId],
    queryFn: () => api.getAlertTimeline(selectedId!),
    enabled: Boolean(selectedId),
  });
  const supsQ = useQuery({
    queryKey: ["alert-suppressions"],
    queryFn: api.listSuppressions,
    enabled: canRead,
  });

  const actionMut = useMutation({
    mutationFn: ({
      id,
      action,
    }: {
      id: string;
      action: "acknowledge" | "escalate" | "resolve" | "close" | "reopen";
    }) => api.alertAction(id, action, `SOC ${action} action`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["alert-detail", selectedId] });
      qc.invalidateQueries({ queryKey: ["alert-timeline", selectedId] });
      qc.invalidateQueries({ queryKey: ["siem-overview"] });
    },
  });

  const classifyMut = useMutation({
    mutationFn: ({ id, cls }: { id: string; cls: string }) =>
      api.classifyAlert(id, cls, "Analyst classification"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["alert-detail", selectedId] });
      qc.invalidateQueries({ queryKey: ["siem-overview"] });
    },
  });

  const noteMut = useMutation({
    mutationFn: ({ id, note }: { id: string; note: string }) => api.addAlertNote(id, note),
    onSuccess: () => {
      setNoteText("");
      qc.invalidateQueries({ queryKey: ["alert-detail", selectedId] });
    },
  });

  const supMut = useMutation({
    mutationFn: api.createSuppression,
    onSuccess: () => {
      setSupVal("");
      setSupReason("");
      qc.invalidateQueries({ queryKey: ["alert-suppressions"] });
    },
  });

  if (!canRead) {
    return (
      <PermissionGuard user={currentUser} required="alerts:read">
        <></>
      </PermissionGuard>
    );
  }

  function onAddNote(e: FormEvent) {
    e.preventDefault();
    if (!selectedId || !noteText.trim()) return;
    noteMut.mutate({ id: selectedId, note: noteText });
  }

  function onCreateSup(e: FormEvent) {
    e.preventDefault();
    supMut.mutate({
      rule_code: supRule,
      field_name: "ip_address",
      field_value: supVal,
      reason: supReason,
      duration_hours: 24,
    });
  }

  const columns: DataColumn<SecurityAlertOut>[] = [
    { key: "code", header: "Alert ID", mono: true, render: (a) => a.alert_code },
    {
      key: "severity",
      header: "Severity",
      sortValue: (a) => a.severity,
      render: (a) => <SeverityBadge severity={a.severity} />,
    },
    { key: "rule", header: "Rule ID", mono: true, render: (a) => a.rule_code },
    { key: "title", header: "Rule Name / Title", render: (a) => a.title },
    {
      key: "count",
      header: "Hits",
      align: "right",
      mono: true,
      sortValue: (a) => a.occurrence_count,
      render: (a) => `${a.occurrence_count}x`,
    },
    {
      key: "status",
      header: "Investigation Status",
      render: (a) => <StatusBadge status={a.status} />,
    },
    {
      key: "classification",
      header: "Classification",
      mono: true,
      render: (a) => a.classification || "UNCLASSIFIED",
    },
    {
      key: "seen",
      header: "Last Seen",
      mono: true,
      sortValue: (a) => a.last_seen_at || "",
      render: (a) => (a.last_seen_at ? formatTimestamp(a.last_seen_at, timezone) : "—"),
    },
    {
      key: "inspect",
      header: "Triage",
      render: (a) => (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            setSelectedId(a.id);
          }}
          className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] text-bs-primary hover:bg-bs-hover"
        >
          <Eye className="w-3 h-3 text-bs-accent" /> Investigate
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security Alerts & Incident Review"
        subtitle="Deduplicated alerts with occurrence counts, MITRE ATT&CK provenance, evidence chains, and authorized triage controls."
        badge={<SimulationIndicator />}
      />

      <FilterBar densityToggle>
        <SearchBar
          value={search}
          onChange={(v) => {
            setPage(1);
            setSearch(v);
          }}
          placeholder="Search alert code, rule, or title..."
          className="w-64"
        />
        <select
          aria-label="Filter by alert severity"
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Severities</option>
          {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by alert status"
          value={status}
          onChange={(e) => {
            setPage(1);
            setStatus(e.target.value);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Statuses</option>
          {["NEW", "ACKNOWLEDGED", "ASSIGNED", "INVESTIGATING", "ESCALATED", "RESOLVED", "CLOSED"].map(
            (s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ),
          )}
        </select>
        <label className="inline-flex items-center gap-1.5 text-xs text-bs-secondary cursor-pointer ml-1">
          <input
            type="checkbox"
            checked={includeSuppressed}
            onChange={(e) => setIncludeSuppressed(e.target.checked)}
          />
          Include Suppressed
        </label>
      </FilterBar>

      {alertsQ.isLoading ? (
        <LoadingSkeleton rows={6} />
      ) : alertsQ.isError ? (
        <ErrorState error={alertsQ.error} onRetry={() => alertsQ.refetch()} />
      ) : (
        <DataTable
          rows={alertsQ.data?.items || []}
          columns={columns}
          rowKey={(a) => a.id}
          selectedRowId={selectedId}
          onRowClick={(a) => setSelectedId(a.id)}
          columnSelector
          pagination={
            alertsQ.data
              ? {
                  page,
                  total: alertsQ.data.total,
                  pageSize: 20,
                  onPageChange: setPage,
                }
              : undefined
          }
        />
      )}

      <InvestigationDrawer
        open={Boolean(selectedId && detailQ.data)}
        onClose={() => setSelectedId(null)}
        title={
          detailQ.data
            ? `${detailQ.data.alert.alert_code} — ${detailQ.data.alert.title}`
            : "Alert Investigation"
        }
        subtitle={detailQ.data?.alert.rule_code}
        badges={
          detailQ.data && (
            <>
              <SeverityBadge severity={detailQ.data.alert.severity} />
              <StatusBadge status={detailQ.data.alert.status} />
            </>
          )
        }
      >
        {detailQ.data && (
          <div className="space-y-4">
            <div className="soc-panel-elevated p-3 text-bs-primary">
              <div className="text-[10px] uppercase tracking-wide text-bs-muted mb-1">
                Detection Rationale
              </div>
              <p>{detailQ.data.alert.description}</p>
            </div>

            {canTriage && (
              <div className="space-y-2">
                <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                  Authorized Triage Actions
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(["acknowledge", "escalate", "resolve", "close", "reopen"] as const).map(
                    (act) => (
                      <button
                        key={act}
                        type="button"
                        onClick={() => actionMut.mutate({ id: selectedId!, action: act })}
                        className="inline-flex items-center gap-1 rounded bg-bs-accent hover:opacity-90 px-2.5 py-1 text-xs font-medium text-white capitalize"
                      >
                        <Check className="w-3 h-3" /> {act}
                      </button>
                    ),
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {(["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_POSITIVE", "INCONCLUSIVE"] as const).map(
                    (cls) => (
                      <button
                        key={cls}
                        type="button"
                        onClick={() => classifyMut.mutate({ id: selectedId!, cls })}
                        className="rounded border border-bs-border bg-bs-elevated px-2 py-1 font-mono text-[10px] text-bs-primary hover:bg-bs-hover"
                      >
                        {cls}
                      </button>
                    ),
                  )}
                </div>
              </div>
            )}

            <div>
              <div className="text-[11px] font-semibold uppercase text-bs-secondary mb-1.5">
                Linked Security Evidence ({evidenceQ.data?.length || 0})
              </div>
              <JsonViewer data={evidenceQ.data || []} title="Correlated Evidence Events" />
            </div>

            <div>
              <div className="text-[11px] font-semibold uppercase text-bs-secondary mb-1.5">
                Investigation Timeline
              </div>
              <Timeline
                items={(timelineQ.data || []).map((tl, idx) => ({
                  id: `${idx}-${tl.created_at}`,
                  timestamp: String(tl.created_at),
                  title: `${String(tl.from_status)} → ${String(tl.to_status)}`,
                  detail: String(tl.reason || ""),
                }))}
              />
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase text-bs-secondary">
                Analyst Notes ({detailQ.data.notes.length})
              </div>
              {detailQ.data.notes.map((n) => (
                <div key={n.id} className="soc-panel-elevated p-2">
                  <span className="font-mono text-bs-accent">{n.author_email}</span>: {n.note}
                </div>
              ))}
              {canTriage && (
                <form onSubmit={onAddNote} className="flex gap-2">
                  <input
                    value={noteText}
                    onChange={(e) => setNoteText(e.target.value)}
                    placeholder="Add investigation note..."
                    className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
                  />
                  <button
                    type="submit"
                    className="rounded bg-bs-success px-3 py-1.5 text-white font-semibold"
                  >
                    Save Note
                  </button>
                </form>
              )}
            </div>
          </div>
        )}
      </InvestigationDrawer>

      {canSuppress && (
        <DashboardPanel
          title="Alert Suppression Policy (24h TTL)"
          subtitle={`Active suppressions stored: ${(supsQ.data || []).length} (critical security controls cannot be silenced)`}
          headerActions={<ShieldOff className="w-4 h-4 text-bs-medium" />}
        >
          <form onSubmit={onCreateSup} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
              <input
                required
                value={supRule}
                onChange={(e) => setSupRule(e.target.value)}
                placeholder="Rule Code (e.g. BS-AUTH-001)"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
              />
              <input
                required
                value={supVal}
                onChange={(e) => setSupVal(e.target.value)}
                placeholder="IP Address to suppress"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
              />
              <input
                required
                value={supReason}
                onChange={(e) => setSupReason(e.target.value)}
                placeholder="Justification reason"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              />
            </div>
            <button
              type="submit"
              className="rounded bg-bs-high px-3 py-1.5 text-white font-semibold"
            >
              Create Suppression
            </button>
          </form>
        </DashboardPanel>
      )}
    </div>
  );
}
