import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import {
  DataTable,
  ErrorState,
  EventInspector,
  FilterBar,
  LoadingSkeleton,
  PageHeader,
  SearchBar,
  SeverityBadge,
  SimulationIndicator,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api, getStoredTokens } from "../../services/api";
import type { SecurityEventOut } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

export function SecurityEventsView() {
  const { timezone } = useSocWorkspace();
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");

  const eventsQ = useQuery({
    queryKey: ["security-events", page, severity, category, search],
    queryFn: () =>
      api.listSecurityEvents({ page, pageSize: 20, severity, category, search }),
  });

  async function handleExportCsv() {
    const token = getStoredTokens().access;
    const qs = new URLSearchParams({ limit: "500" });
    if (severity) qs.set("severity", severity);
    const res = await fetch(`/api/v1/security-events/export?${qs}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) return;
    const csv = await res.text();
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "bankshield_security_events.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  const columns: DataColumn<SecurityEventOut>[] = [
    {
      key: "occurred_at",
      header: `Timestamp (${timezone === "Asia/Kolkata" ? "IST" : "UTC"})`,
      mono: true,
      sortValue: (ev) => ev.occurred_at,
      render: (ev) => (
        <span className="whitespace-nowrap">{formatTimestamp(ev.occurred_at, timezone)}</span>
      ),
    },
    {
      key: "severity",
      header: "Severity",
      sortValue: (ev) => ev.severity,
      render: (ev) => <SeverityBadge severity={ev.severity} />,
    },
    {
      key: "category",
      header: "Category",
      mono: true,
      render: (ev) => ev.category,
    },
    {
      key: "source",
      header: "Source",
      mono: true,
      render: (ev) => ev.source_type || "banking_app",
    },
    {
      key: "event_type",
      header: "Event Type",
      mono: true,
      render: (ev) => ev.event_type,
    },
    {
      key: "ip_address",
      header: "Source IP",
      mono: true,
      render: (ev) => ev.ip_address || "—",
    },
    {
      key: "destination_ip",
      header: "Dest IP",
      mono: true,
      defaultHidden: true,
      render: (ev) => ev.destination_ip || "—",
    },
    {
      key: "hostname",
      header: "Hostname",
      mono: true,
      defaultHidden: true,
      render: (ev) => ev.hostname || "—",
    },
    {
      key: "rule_id",
      header: "Rule ID",
      mono: true,
      defaultHidden: true,
      render: (ev) => ev.rule_id || "—",
    },
    {
      key: "correlation_id",
      header: "Correlation ID",
      mono: true,
      defaultHidden: true,
      render: (ev) => ev.correlation_id || "—",
    },
    {
      key: "summary",
      header: "Event Summary",
      render: (ev) => <span className="text-bs-primary">{ev.summary}</span>,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Security Events Explorer (ECS/OCSF v2.0)"
        subtitle="Normalized telemetry stream across banking transactions, auth, API, Wazuh, Suricata, and Zeek adapters. Click any chevron to inspect raw fields."
        badge={<SimulationIndicator />}
        actions={
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-xs font-medium text-bs-primary hover:bg-bs-hover"
          >
            <Download className="w-3.5 h-3.5" /> Export Safe CSV
          </button>
        }
      />

      <FilterBar densityToggle>
        <SearchBar
          value={search}
          onChange={(v) => {
            setPage(1);
            setSearch(v);
          }}
          placeholder="Search event type, IP, or summary..."
          className="w-64"
        />
        <select
          aria-label="Filter by severity"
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
          aria-label="Filter by category"
          value={category}
          onChange={(e) => {
            setPage(1);
            setCategory(e.target.value);
          }}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Categories</option>
          {[
            "BANKING",
            "LEDGER",
            "APPROVAL",
            "ACCOUNT",
            "AUTH",
            "DEVICE",
            "FRAUD_INDICATOR",
            "INSIDER",
            "API",
            "NETWORK",
            "ENDPOINT",
            "FIM",
            "MALWARE",
            "CREDENTIAL_ACCESS",
            "PRIVILEGE_ESCALATION",
            "DNS",
            "EXFILTRATION",
          ].map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </FilterBar>

      {eventsQ.isLoading ? (
        <LoadingSkeleton rows={8} />
      ) : eventsQ.isError ? (
        <ErrorState error={eventsQ.error} onRetry={() => eventsQ.refetch()} />
      ) : (
        <DataTable
          rows={eventsQ.data?.items || []}
          columns={columns}
          rowKey={(ev) => ev.id}
          columnSelector
          renderExpandedRow={(ev) => (
            <EventInspector
              fields={[
                { label: "Event ID", value: ev.id, mono: true, copyable: true },
                { label: "Source Type", value: ev.source_type || "banking_app", mono: true },
                { label: "Source Name", value: ev.source_name || "bankshield-core", mono: true },
                { label: "Hostname", value: ev.hostname, mono: true },
                { label: "Data Origin", value: ev.is_synthetic ? "SIMULATED" : "LIVE_INGESTED", mono: true },
                { label: "Category", value: ev.category, mono: true },
                { label: "Source IP", value: ev.ip_address, mono: true, copyable: true },
                { label: "Actor User", value: ev.actor_user_id, mono: true, copyable: true },
                { label: "Account ID", value: ev.bank_account_id, mono: true, copyable: true },
                { label: "Transaction ID", value: ev.transaction_id, mono: true, copyable: true },
                { label: "Correlation ID", value: ev.correlation_id, mono: true, copyable: true },
                { label: "Synthetic Label", value: ev.synthetic_label, mono: true },
              ]}
              rawJson={ev}
            />
          )}
          pagination={
            eventsQ.data
              ? {
                  page,
                  total: eventsQ.data.total,
                  pageSize: 20,
                  onPageChange: setPage,
                }
              : undefined
          }
        />
      )}
    </div>
  );
}
