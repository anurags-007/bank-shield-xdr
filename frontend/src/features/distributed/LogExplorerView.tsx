import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bookmark, Search } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  LoadingSkeleton,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { formatTimestamp } from "../../utils/time";

export function LogExplorerView() {
  const { timezone } = useSocWorkspace();
  const queryClient = useQueryClient();
  const [queryText, setQueryText] = useState("");
  const [submittedQ, setSubmittedQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [huntName, setHuntName] = useState("");

  const searchQuery = useQuery({
    queryKey: ["distributed-log-explorer", submittedQ, severity],
    queryFn: () =>
      api.exploreDistributedLogs({
        q: submittedQ,
        severity: severity || undefined,
        limit: 50,
      }),
  });

  const savedQuery = useQuery({
    queryKey: ["distributed-saved-searches"],
    queryFn: api.listSavedSearches,
  });

  const saveHuntMut = useMutation({
    mutationFn: () =>
      api.createSavedSearch({
        name: huntName.trim() || `Hunt ${submittedQ || "all"}`,
        query_params: { q: submittedQ, severity: severity || null },
      }),
    onSuccess: () => {
      setHuntName("");
      queryClient.invalidateQueries({ queryKey: ["distributed-saved-searches"] });
    },
  });

  const cols: DataColumn<{
    event_id: string;
    org_id: string;
    source_type: string;
    event_type: string;
    severity: string;
    ip_address: string;
    ocsf_class_uid?: number | null;
    summary: string;
    "@timestamp": string;
  }>[] = [
    {
      key: "ts",
      header: "Timestamp",
      render: (r) => formatTimestamp(r["@timestamp"], timezone),
    },
    { key: "sev", header: "Severity", render: (r) => <SeverityBadge severity={r.severity} /> },
    { key: "src", header: "Source", mono: true, render: (r) => r.source_type },
    {
      key: "ocsf",
      header: "OCSF Class",
      mono: true,
      render: (r) => (r.ocsf_class_uid ? String(r.ocsf_class_uid) : "-"),
    },
    { key: "type", header: "Event Type", mono: true, render: (r) => r.event_type },
    { key: "ip", header: "Source IP", mono: true, render: (r) => r.ip_address },
    { key: "sum", header: "Summary", render: (r) => r.summary },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="OCSF Live Log Explorer & Saved Hunts"
        subtitle={
          searchQuery.data
            ? `Search Backend: ${searchQuery.data.search_backend} · Org: ${searchQuery.data.org_id} · ${searchQuery.data.took_ms} ms`
            : "Organization-isolated OCSF structured telemetry search"
        }
        actions={
          searchQuery.data ? <StatusBadge status={searchQuery.data.search_backend} /> : undefined
        }
      />

      <DashboardPanel title="Structured Search & Threat-Hunting Query">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-bs-muted" />
            <input
              type="text"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              placeholder="Search OCSF summary, event_type, IP, or hostname..."
              className="soc-input w-full pl-8 text-xs"
            />
          </div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="soc-input text-xs"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
          <button
            onClick={() => setSubmittedQ(queryText)}
            className="soc-btn-primary text-xs"
          >
            Search Logs
          </button>
          <input
            type="text"
            value={huntName}
            onChange={(e) => setHuntName(e.target.value)}
            placeholder="Save search name..."
            className="soc-input w-44 text-xs"
          />
          <button
            onClick={() => saveHuntMut.mutate()}
            disabled={saveHuntMut.isPending}
            className="soc-btn-secondary inline-flex items-center gap-1 text-xs"
          >
            <Bookmark className="h-3.5 w-3.5" />
            Save Search
          </button>
        </div>
      </DashboardPanel>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-4">
        <div className="lg:col-span-3">
          <DashboardPanel
            title="Matched Security Events"
            subtitle={`Total matching events: ${searchQuery.data?.total ?? 0}`}
          >
            {searchQuery.isLoading ? (
              <LoadingSkeleton rows={5} />
            ) : searchQuery.isError ? (
              <ErrorState
                title="Log Search Failed"
                error={searchQuery.error}
                onRetry={() => searchQuery.refetch()}
              />
            ) : (searchQuery.data?.items?.length ?? 0) === 0 ? (
              <div className="rounded border border-bs-border/60 bg-bs-elevated/40 p-4 text-xs text-bs-secondary">
                No matching security events found for this organization and filter criteria.
              </div>
            ) : (
              <DataTable
                rows={searchQuery.data!.items}
                columns={cols}
                rowKey={(r) => r.event_id}
              />
            )}
          </DashboardPanel>
        </div>

        <DashboardPanel title="Saved Org Searches">
          <div className="space-y-2 text-xs">
            {(savedQuery.data || []).length === 0 ? (
              <p className="text-bs-muted">No saved queries for this organization yet.</p>
            ) : (
              (savedQuery.data || []).map((q) => (
                <button
                  key={q.id}
                  onClick={() => {
                    const p = q.query_params || {};
                    const nextQ = String(p.q || "");
                    setQueryText(nextQ);
                    setSubmittedQ(nextQ);
                    setSeverity(p.severity ? String(p.severity) : "");
                  }}
                  className="block w-full rounded border border-bs-border/60 bg-bs-elevated/40 p-2 text-left hover:border-bs-accent/50"
                >
                  <div className="font-semibold text-bs-primary">{q.name}</div>
                  <div className="font-mono text-[10px] text-bs-muted">{q.org_id}</div>
                </button>
              ))
            )}
          </div>
        </DashboardPanel>
      </div>
    </div>
  );
}
