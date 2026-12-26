import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Eye, ShieldOff } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
}

export function AlertsWorkspaceView({ currentUser }: Props) {
  const qc = useQueryClient();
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
      <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-xs text-amber-300">
        Access Restricted: <code className="mx-1">alerts:read</code> permission required.
      </div>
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

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold">Security Alerts & Investigation Workspace</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Deduplicated alerts with occurrence counts, MITRE ATT&CK tags, immutable evidence links, and full triage audit history.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <input
          type="text"
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
          placeholder="Search alert code, rule, or title..."
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-1.5 text-xs"
        />
        <select
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
        >
          <option value="">All Severities</option>
          {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          value={status}
          onChange={(e) => {
            setPage(1);
            setStatus(e.target.value);
          }}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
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
        <label className="inline-flex items-center gap-1.5 text-xs text-slate-400 ml-2">
          <input
            type="checkbox"
            checked={includeSuppressed}
            onChange={(e) => setIncludeSuppressed(e.target.checked)}
          />
          Include Suppressed
        </label>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="py-2 pr-3">Alert</th>
              <th className="py-2 pr-3">Severity</th>
              <th className="py-2 pr-3">Rule</th>
              <th className="py-2 pr-3">Title</th>
              <th className="py-2 pr-3">Count</th>
              <th className="py-2 pr-3">Status</th>
              <th className="py-2 pr-3">Class</th>
              <th className="py-2">Inspect</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
            {(alertsQ.data?.items || []).map((a) => (
              <tr key={a.id}>
                <td className="py-2 pr-3 font-mono">{a.alert_code}</td>
                <td className="py-2 pr-3 font-semibold">{a.severity}</td>
                <td className="py-2 pr-3 font-mono text-[11px]">{a.rule_code}</td>
                <td className="py-2 pr-3">{a.title}</td>
                <td className="py-2 pr-3 tabular-nums">{a.occurrence_count}x</td>
                <td className="py-2 pr-3">{a.status}</td>
                <td className="py-2 pr-3 text-[11px]">{a.classification}</td>
                <td className="py-2">
                  <button
                    onClick={() => setSelectedId(a.id)}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px]"
                  >
                    <Eye className="w-3 h-3" /> Investigate
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selectedId && detailQ.data && (
        <div className="rounded-xl border border-sky-500/40 bg-white dark:bg-soc-surface p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold">
                {detailQ.data.alert.alert_code} — {detailQ.data.alert.title}
              </h3>
              <p className="text-xs text-slate-400">{detailQ.data.alert.description}</p>
            </div>
            <button onClick={() => setSelectedId(null)} className="text-xs text-slate-400">
              Close
            </button>
          </div>

          {canTriage && (
            <div className="flex flex-wrap gap-2">
              {(["acknowledge", "escalate", "resolve", "close", "reopen"] as const).map((act) => (
                <button
                  key={act}
                  onClick={() => actionMut.mutate({ id: selectedId, action: act })}
                  className="inline-flex items-center gap-1 rounded bg-sky-600 hover:bg-sky-500 px-2.5 py-1 text-xs font-medium text-white capitalize"
                >
                  <Check className="w-3 h-3" /> {act}
                </button>
              ))}
              {(["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_POSITIVE", "INCONCLUSIVE"] as const).map(
                (cls) => (
                  <button
                    key={cls}
                    onClick={() => classifyMut.mutate({ id: selectedId, cls })}
                    className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px]"
                  >
                    {cls}
                  </button>
                ),
              )}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <div className="font-semibold mb-1">
                Linked Security Evidence ({evidenceQ.data?.length || 0})
              </div>
              <div className="space-y-1 max-h-40 overflow-y-auto">
                {(evidenceQ.data || []).map((ev, i) => (
                  <div key={i} className="rounded bg-slate-950/40 p-2 font-mono text-[11px]">
                    {String(ev.event_type)} | {String(ev.ip_address)} | {String(ev.summary)}
                  </div>
                ))}
              </div>
            </div>
            <div>
              <div className="font-semibold mb-1">Status & Escalation Timeline</div>
              <div className="space-y-1 max-h-40 overflow-y-auto">
                {(timelineQ.data || []).map((tl, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-400">
                    [{formatTimestamp(String(tl.created_at))}] {String(tl.from_status)} -&gt;{" "}
                    {String(tl.to_status)} ({String(tl.reason)})
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="space-y-2 text-xs">
            <div className="font-semibold">Analyst Notes ({detailQ.data.notes.length})</div>
            {detailQ.data.notes.map((n) => (
              <div key={n.id} className="rounded border border-slate-200 dark:border-soc-border p-2">
                <span className="font-mono text-sky-400">{n.author_email}</span>: {n.note}
              </div>
            ))}
            {canTriage && (
              <form onSubmit={onAddNote} className="flex gap-2">
                <input
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  placeholder="Add investigation note..."
                  className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
                />
                <button
                  type="submit"
                  className="rounded bg-emerald-600 px-3 py-1.5 text-white font-semibold"
                >
                  Save Note
                </button>
              </form>
            )}
          </div>
        </div>
      )}

      {canSuppress && (
        <form
          onSubmit={onCreateSup}
          className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs"
        >
          <div className="font-semibold flex items-center gap-1.5">
            <ShieldOff className="w-4 h-4 text-amber-400" /> Alert Suppression Management (24h TTL)
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            <input
              required
              value={supRule}
              onChange={(e) => setSupRule(e.target.value)}
              placeholder="Rule Code (e.g. BS-AUTH-001)"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
            />
            <input
              required
              value={supVal}
              onChange={(e) => setSupVal(e.target.value)}
              placeholder="IP Address to suppress"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
            />
            <input
              required
              value={supReason}
              onChange={(e) => setSupReason(e.target.value)}
              placeholder="Justification reason"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
            />
          </div>
          <button type="submit" className="rounded bg-amber-600 px-3 py-1.5 text-white font-semibold">
            Create Suppression
          </button>
          <div className="text-[11px] text-slate-400">
            Active suppressions stored: {(supsQ.data || []).length} (critical security controls cannot be silenced).
          </div>
        </form>
      )}
    </div>
  );
}
