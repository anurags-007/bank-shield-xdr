import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookmarkPlus, Download, History, Play, Shield } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  EventInspector,
  HistogramChart,
  HorizontalBarChart,
  MetricCard,
  PageHeader,
  RiskIndicator,
  SearchBar,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  TimeRangePicker,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface SignalHit {
  id: string;
  signal_code: string;
  source_module: string;
  category: string;
  severity: string;
  source_risk_score: number;
  customer_id?: string | null;
  bank_account_id?: string | null;
  transaction_id?: string | null;
  employee_id?: string | null;
  endpoint_id?: string | null;
  root_event_id: string;
  occurred_at: string;
}

export function ThreatHuntingPolicyView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const { globalSearch, timezone, getTimeWindow } = useSocWorkspace();
  const [queryText, setQueryText] = useState(globalSearch || "");
  const [severityFilter, setSeverityFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [saveName, setSaveName] = useState("");
  const [searchHistory, setSearchHistory] = useState<string[]>([]);
  const [viewMode, setViewMode] = useState<"table" | "raw">("table");
  const [huntError, setHuntError] = useState<string | null>(null);

  const [policyCode, setPolicyCode] = useState("POLICY_BALANCED_V2");
  const [policyName, setPolicyName] = useState("Balanced Fraud + Identity Shadow Policy");
  const [huntResults, setHuntResults] = useState<{
    signals_matched: SignalHit[];
    related_investigations: Array<{
      id: string;
      investigation_code: string;
      title: string;
      severity: string;
      unified_risk_score: number;
      status: string;
    }>;
    total_matched?: number;
    query_time_ms?: number;
    grammar_notice?: string;
    histogram_buckets?: Array<{ label: string; count: number }>;
    field_stats?: {
      by_severity: Array<{ label: string; value: number }>;
      by_source_module: Array<{ label: string; value: number }>;
      by_category: Array<{ label: string; value: number }>;
    };
  } | null>(null);

  useEffect(() => {
    if (globalSearch) setQueryText(globalSearch);
  }, [globalSearch]);

  const policiesQ = useQuery({ queryKey: ["p7-policies"], queryFn: api.listUnifiedPolicies });
  const savedQ = useQuery({ queryKey: ["p7-saved-hunts"], queryFn: api.listSavedHuntQueries });

  const canWritePol = currentUser.permissions.includes("unified_risk:policy_write");
  const canReviewPol = currentUser.permissions.includes("unified_risk:policy_review");

  const huntMut = useMutation({
    mutationFn: (overrideQuery?: string) => {
      const expr = (overrideQuery ?? queryText).trim();
      const hasOperator = /(!=|>=|<=|=|>|<|\s+AND\s+|\s+OR\s+)/i.test(expr);
      const win = getTimeWindow();
      return api.searchThreatHunting({
        entity_query: !hasOperator && expr ? expr : undefined,
        structured_query: hasOperator ? expr : undefined,
        severity: severityFilter || undefined,
        source_module: sourceFilter || undefined,
        from_iso: win.fromIso,
        to_iso: win.toIso,
        limit: 50,
      });
    },
    onSuccess: (res) => {
      setHuntError(null);
      setHuntResults(res);
      if (queryText.trim()) {
        setSearchHistory((prev) => [queryText.trim(), ...prev.filter((x) => x !== queryText.trim())].slice(0, 8));
      }
    },
    onError: (err: Error) => setHuntError(err.message),
  });

  const saveHuntMut = useMutation({
    mutationFn: () =>
      api.saveHuntQuery(saveName.trim(), {
        query: queryText,
        severity: severityFilter,
        source_module: sourceFilter,
      }),
    onSuccess: () => {
      setSaveName("");
      qc.invalidateQueries({ queryKey: ["p7-saved-hunts"] });
    },
  });

  const draftMut = useMutation({
    mutationFn: () =>
      api.createUnifiedPolicyDraft({
        policy_code: policyCode,
        name: policyName,
        weights: {
          financial_fraud: 0.28,
          identity_ato: 0.22,
          mule_graph: 0.15,
          insider_approval: 0.1,
          api_security: 0.08,
          endpoint: 0.07,
          network: 0.05,
          threat_intel: 0.05,
        },
        thresholds: { low_max: 29, medium_max: 59, high_max: 79, critical_min: 80 },
        change_reason: "Lab policy sensitivity comparison",
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p7-policies"] }),
  });

  const shadowMut = useMutation({
    mutationFn: (id: string) => api.shadowEvalUnifiedPolicy(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p7-policies"] }),
  });

  const activateMut = useMutation({
    mutationFn: (id: string) => api.activateUnifiedPolicy(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p7-policies"] }),
  });

  function exportHuntJson() {
    if (!huntResults) return;
    const blob = new Blob([JSON.stringify(huntResults.signals_matched, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "bankshield_threat_hunt_results.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  const signalCols: DataColumn<SignalHit>[] = [
    { key: "time", header: "Occurred", mono: true, render: (s) => formatTimestamp(s.occurred_at, timezone) },
    { key: "code", header: "Signal ID", mono: true, render: (s) => s.signal_code },
    { key: "mod", header: "Module", mono: true, render: (s) => s.source_module },
    { key: "cat", header: "Category", mono: true, render: (s) => s.category },
    { key: "sev", header: "Severity", render: (s) => <SeverityBadge severity={s.severity} /> },
    { key: "risk", header: "Risk", sortValue: (s) => s.source_risk_score, render: (s) => <RiskIndicator score={s.source_risk_score} /> },
    { key: "root", header: "Root Event", mono: true, render: (s) => s.root_event_id },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Threat Hunting Search & Unified Risk Policy"
        subtitle="Splunk-inspired structured hunting console backed by restricted grammar validation (field=val, !=, >=, <=, AND/OR; NOT Splunk SPL) plus dual-control risk policy governance."
        badge={<SimulationIndicator />}
        actions={<Shield className="w-4 h-4 text-bs-accent" />}
      />

      {/* Restricted Search Console */}
      <DashboardPanel
        title="Cross-Domain Threat Hunting Console"
        subtitle="Syntax examples: severity=CRITICAL AND risk>=70 · source=FRAUD OR source=ATO · CUST-001"
        headerActions={<TimeRangePicker compact />}
      >
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap gap-2">
            <SearchBar
              value={queryText}
              onChange={setQueryText}
              onSubmit={() => huntMut.mutate(undefined)}
              placeholder="Enter entity ID or structured hunt clause (e.g. severity=HIGH AND risk>=60)..."
              ariaLabel="Threat hunting structured query"
              className="flex-1 min-w-[260px]"
            />
            <select
              aria-label="Filter hunt severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
            >
              <option value="">All Severities</option>
              {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <select
              aria-label="Filter hunt source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
            >
              <option value="">All Modules</option>
              {["SIEM", "FRAUD", "ATO", "UEBA", "INSIDER", "API", "NETWORK", "ENDPOINT", "MULE_GRAPH"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => huntMut.mutate(undefined)}
              className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 text-white px-3.5 py-1.5 font-semibold"
            >
              <Play className="w-3.5 h-3.5" />
              {huntMut.isPending ? "Searching..." : "Execute Bounded Hunt"}
            </button>
          </div>

          {/* Saved Searches + History Row */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-bs-border/60">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-bs-muted flex items-center gap-1">
                <History className="w-3 h-3" /> Saved ({savedQ.data?.length ?? 0}):
              </span>
              {(savedQ.data ?? []).slice(0, 4).map((sq) => (
                <button
                  key={sq.id}
                  type="button"
                  onClick={() => {
                    const q = String(sq.query_params.query || "");
                    setQueryText(q);
                    huntMut.mutate(q);
                  }}
                  className="rounded border border-bs-border bg-bs-elevated px-2 py-0.5 font-mono text-[10px] text-bs-accent hover:bg-bs-hover"
                >
                  {sq.name}
                </button>
              ))}
              {searchHistory.slice(0, 3).map((h) => (
                <button
                  key={h}
                  type="button"
                  onClick={() => {
                    setQueryText(h);
                    huntMut.mutate(h);
                  }}
                  className="rounded border border-bs-border bg-bs-panel px-2 py-0.5 font-mono text-[10px] text-bs-secondary hover:bg-bs-hover"
                >
                  {h}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-1.5">
              <input
                value={saveName}
                onChange={(e) => setSaveName(e.target.value)}
                placeholder="Save query as..."
                className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] text-bs-primary w-36"
              />
              <button
                type="button"
                disabled={!saveName.trim() || saveHuntMut.isPending}
                onClick={() => saveHuntMut.mutate()}
                className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] hover:bg-bs-hover disabled:opacity-40"
              >
                <BookmarkPlus className="w-3 h-3 text-bs-accent" /> Save
              </button>
            </div>
          </div>

          {huntError && <ErrorState title="Query Validation Error" error={huntError} />}
        </div>
      </DashboardPanel>

      {huntResults && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <MetricCard label="Matched Signals" value={huntResults.total_matched ?? huntResults.signals_matched.length} tone="accent" />
            <MetricCard label="Shown (Bounded <=50)" value={huntResults.signals_matched.length} />
            <MetricCard label="Related Investigations" value={huntResults.related_investigations.length} />
            <MetricCard label="Query Execution Time" value={`${huntResults.query_time_ms ?? 0} ms`} tone="success" />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <DashboardPanel title="Signal Timeline Histogram" className="lg:col-span-2">
              {huntResults.histogram_buckets && huntResults.histogram_buckets.length > 0 ? (
                <HistogramChart buckets={huntResults.histogram_buckets} height={110} />
              ) : (
                <div className="text-xs text-bs-muted py-4">No timestamp histogram buckets in window.</div>
              )}
            </DashboardPanel>
            <DashboardPanel title="Field Frequency Stats">
              <div className="space-y-3">
                <HorizontalBarChart items={huntResults.field_stats?.by_severity || []} />
                <HorizontalBarChart items={huntResults.field_stats?.by_source_module || []} />
              </div>
            </DashboardPanel>
          </div>

          <DashboardPanel
            title="Hunt Results Explorer"
            subtitle={huntResults.grammar_notice}
            headerActions={
              <div className="flex items-center gap-1.5 text-xs">
                <button
                  type="button"
                  onClick={() => setViewMode("table")}
                  className={`rounded px-2 py-0.5 border ${viewMode === "table" ? "bg-bs-navSelected border-bs-accent text-bs-primary" : "border-bs-border text-bs-secondary"}`}
                >
                  Table
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode("raw")}
                  className={`rounded px-2 py-0.5 border ${viewMode === "raw" ? "bg-bs-navSelected border-bs-accent text-bs-primary" : "border-bs-border text-bs-secondary"}`}
                >
                  Raw JSON
                </button>
                <button
                  type="button"
                  onClick={exportHuntJson}
                  className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-0.5 hover:bg-bs-hover"
                >
                  <Download className="w-3 h-3" /> Export
                </button>
              </div>
            }
            noPadding={viewMode === "table"}
          >
            {viewMode === "table" ? (
              <DataTable
                rows={huntResults.signals_matched}
                columns={signalCols}
                rowKey={(s) => s.id}
                renderExpandedRow={(s) => (
                  <EventInspector
                    fields={[
                      { label: "Signal Code", value: s.signal_code, mono: true, copyable: true },
                      { label: "Customer", value: s.customer_id, mono: true, copyable: true },
                      { label: "Account", value: s.bank_account_id, mono: true, copyable: true },
                      { label: "Transaction", value: s.transaction_id, mono: true, copyable: true },
                      { label: "Employee", value: s.employee_id, mono: true, copyable: true },
                      { label: "Endpoint", value: s.endpoint_id, mono: true, copyable: true },
                    ]}
                    rawJson={s}
                  />
                )}
              />
            ) : (
              <pre className="p-3 rounded bg-bs-app border border-bs-border font-mono text-[11px] max-h-80 overflow-auto">
                {JSON.stringify(huntResults.signals_matched, null, 2)}
              </pre>
            )}
          </DashboardPanel>
        </div>
      )}

      <DashboardPanel title="Unified Risk Policy Governance (Dual Control)">
        <div className="space-y-3 text-xs">
          {canWritePol && (
            <div className="flex flex-wrap gap-2">
              <input
                value={policyCode}
                onChange={(e) => setPolicyCode(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
              />
              <input
                value={policyName}
                onChange={(e) => setPolicyName(e.target.value)}
                className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              />
              <button
                type="button"
                onClick={() => draftMut.mutate()}
                className="rounded bg-bs-high hover:opacity-90 text-white px-3 py-1.5 font-semibold"
              >
                Create Draft Policy
              </button>
            </div>
          )}

          <div className="space-y-2">
            {(policiesQ.data ?? []).map((p) => (
              <div
                key={p.id}
                className="soc-panel-elevated p-3 flex flex-wrap justify-between items-center gap-2"
              >
                <div>
                  <strong className="font-mono text-bs-primary">{p.policy_code}</strong> — {p.name}{" "}
                  <StatusBadge status={p.status} />{" "}
                  <span className="font-mono text-[11px] text-bs-muted">v{p.active_version}</span>
                </div>
                <div className="flex gap-2">
                  {canWritePol && (
                    <button
                      type="button"
                      onClick={() => shadowMut.mutate(p.id)}
                      className="rounded border border-bs-border bg-bs-panel px-2.5 py-1 text-bs-primary hover:bg-bs-hover"
                    >
                      Shadow Evaluate
                    </button>
                  )}
                  {canReviewPol && p.status !== "ACTIVE" && (
                    <button
                      type="button"
                      onClick={() => activateMut.mutate(p.id)}
                      className="rounded bg-bs-success text-white px-2.5 py-1 font-semibold"
                    >
                      Approve & Activate
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </DashboardPanel>
    </div>
  );
}
