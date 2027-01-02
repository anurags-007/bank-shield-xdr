import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, History, PlusCircle } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  FilterBar,
  JsonViewer,
  LoadingSkeleton,
  PageHeader,
  PermissionGuard,
  SearchBar,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { DetectionRuleOut, UserSummary } from "../../types/api";

interface Props {
  currentUser: UserSummary;
}

const DEFAULT_RULE_YAML = `conditions:
  field: event_type
  op: equals
  value: CUSTOM_LAB_SIGNAL`;

export function DetectionRulesView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");
  const [testOutput, setTestOutput] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const [ruleCode, setRuleCode] = useState("");
  const [ruleName, setRuleName] = useState("");
  const [ruleDesc, setRuleDesc] = useState("");
  const [ruleYaml, setRuleYaml] = useState(DEFAULT_RULE_YAML);

  const canRead = currentUser.permissions.includes("siem:read");
  const canWrite = currentUser.permissions.includes("siem:write");

  const rulesQ = useQuery({
    queryKey: ["detection-rules", category, search],
    queryFn: () => api.listDetectionRules({ category, search }),
    enabled: canRead,
  });

  const analyticsQ = useQuery({
    queryKey: ["detection-rule-analytics"],
    queryFn: api.getDetectionRuleAnalytics,
    enabled: canRead,
  });

  const analyticsByCode = new Map(
    (analyticsQ.data?.analytics ?? []).map((a) => [a.rule_code, a]),
  );

  const toggleMut = useMutation({
    mutationFn: ({ id, enable }: { id: string; enable: boolean }) =>
      api.toggleDetectionRule(id, enable),
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["detection-rules"] });
      qc.invalidateQueries({ queryKey: ["siem-overview"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const testMut = useMutation({
    mutationFn: api.testDetectionRule,
    onSuccess: (res) => setTestOutput(JSON.stringify(res, null, 2)),
    onError: (e: Error) => setErrMsg(e.message),
  });

  const replayMut = useMutation({
    mutationFn: () => api.replayDetectionRules(2000),
    onSuccess: (res) => setTestOutput(`Replay summary:\n${JSON.stringify(res, null, 2)}`),
    onError: (e: Error) => setErrMsg(e.message),
  });

  const createMut = useMutation({
    mutationFn: api.createDetectionRule,
    onSuccess: () => {
      setRuleCode("");
      setRuleName("");
      setRuleDesc("");
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["detection-rules"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  if (!canRead) {
    return (
      <PermissionGuard user={currentUser} required="siem:read">
        <></>
      </PermissionGuard>
    );
  }

  function onCreate(e: FormEvent) {
    e.preventDefault();
    createMut.mutate({
      rule_code: ruleCode,
      name: ruleName,
      description: ruleDesc,
      rule_format: "YAML",
      severity: "MEDIUM",
      category: "CUSTOM",
      raw_definition: ruleYaml,
    });
  }

  const columns: DataColumn<DetectionRuleOut>[] = [
    { key: "code", header: "Rule ID", mono: true, sortValue: (r) => r.rule_code, render: (r) => r.rule_code },
    { key: "name", header: "Rule Name", sortValue: (r) => r.name, render: (r) => r.name },
    { key: "cat", header: "Category", mono: true, render: (r) => r.category },
    { key: "sev", header: "Severity", sortValue: (r) => r.severity, render: (r) => <SeverityBadge severity={r.severity} /> },
    { key: "ver", header: "Version", mono: true, render: (r) => `v${r.current_version}` },
    {
      key: "tel",
      header: "Telemetry Status",
      render: (r) => (
        <StatusBadge status={r.telemetry_available ? "ACTIVE" : "NOT_CONFIGURED"} />
      ),
    },
    {
      key: "mitre",
      header: "MITRE ATT&CK",
      mono: true,
      render: (r) => r.mitre_techniques.join(", ") || "—",
    },
    {
      key: "analytics",
      header: "Executions / Precision / FP",
      mono: true,
      render: (r) => {
        const st = analyticsByCode.get(r.rule_code);
        if (!st) return "—";
        const prec = st.empirical_precision != null ? `${(st.empirical_precision * 100).toFixed(0)}%` : "unlabeled";
        return `${st.executions}x · ${st.alerts_total} alerts · ${prec}`;
      },
    },
    {
      key: "actions",
      header: "Actions",
      render: (r) => (
        <div className="flex gap-1.5">
          <button
            type="button"
            onClick={() => testMut.mutate(r.id)}
            className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] hover:bg-bs-hover"
          >
            <FlaskConical className="w-3 h-3 text-bs-accent" /> Test
          </button>
          {canWrite && (
            <button
              type="button"
              onClick={() => toggleMut.mutate({ id: r.id, enable: !r.is_enabled })}
              className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] hover:bg-bs-hover"
            >
              {r.is_enabled ? "Disable" : "Enable"}
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title={`Detection Rules (${rulesQ.data?.total ?? 0}) & Historical Replay`}
        subtitle="Safe YAML and Sigma-subset detection catalog with version control and critical-control lock."
        badge={<SimulationIndicator />}
        actions={
          canWrite && (
            <button
              type="button"
              onClick={() => replayMut.mutate()}
              disabled={replayMut.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-bs-accent hover:opacity-90 px-3 py-1.5 text-xs font-semibold text-white"
            >
              <History className="w-3.5 h-3.5" /> Replay Over Last 2,000 Events
            </button>
          )
        }
      />

      {errMsg && <ErrorState title="Rule Engine Notice" error={errMsg} />}
      {testOutput && (
        <JsonViewer data={testOutput} title="Rule Test / Historical Replay Output" />
      )}

      {canWrite && (
        <DashboardPanel
          title="Author Safe YAML Detection Rule"
          headerActions={<PlusCircle className="w-4 h-4 text-bs-accent" />}
        >
          <form onSubmit={onCreate} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
              <input
                required
                value={ruleCode}
                onChange={(e) => setRuleCode(e.target.value)}
                placeholder="Rule Code (e.g. BS-CUSTOM-001)"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
              />
              <input
                required
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="Rule Name"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              />
              <input
                required
                value={ruleDesc}
                onChange={(e) => setRuleDesc(e.target.value)}
                placeholder="Description"
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
              />
            </div>
            <textarea
              rows={4}
              value={ruleYaml}
              onChange={(e) => setRuleYaml(e.target.value)}
              className="w-full rounded border border-bs-border bg-bs-elevated p-2.5 font-mono text-[11px] text-bs-primary"
            />
            <button type="submit" className="rounded bg-bs-accent px-3 py-1.5 text-white font-semibold">
              Save Rule v1
            </button>
          </form>
        </DashboardPanel>
      )}

      <FilterBar densityToggle>
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder="Search rule code or name..."
          className="w-64"
        />
        <select
          aria-label="Filter by rule category"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs text-bs-primary"
        >
          <option value="">All Categories</option>
          {[
            "AUTH",
            "BANKING",
            "APPROVAL",
            "LEDGER",
            "ACCOUNT",
            "FRAUD_INDICATOR",
            "ADMIN",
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
            "THREAT_INTEL",
            "CUSTOM",
          ].map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </FilterBar>

      {rulesQ.isLoading ? (
        <LoadingSkeleton rows={6} />
      ) : (
        <DataTable
          rows={rulesQ.data?.items || []}
          columns={columns}
          rowKey={(r) => r.id}
          columnSelector
          renderExpandedRow={(r) => <JsonViewer data={r} title={`${r.rule_code} Definition`} />}
        />
      )}
    </div>
  );
}
