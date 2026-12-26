import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, History, PlusCircle } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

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
      <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-xs text-amber-300">
        Access Restricted: <code className="mx-1">siem:read</code> permission required.
      </div>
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

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xl font-semibold">
            Detection Rules ({rulesQ.data?.total ?? 0}) & Historical Replay
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Safe YAML / Sigma-subset rules with version history and critical-control protection.
          </p>
        </div>
        {canWrite && (
          <button
            onClick={() => replayMut.mutate()}
            disabled={replayMut.isPending}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
          >
            <History className="w-3.5 h-3.5" /> Replay Over Last 2,000 Events
          </button>
        )}
      </div>

      {errMsg && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-400">
          {errMsg}
        </div>
      )}
      {testOutput && (
        <pre className="rounded-xl border border-emerald-500/40 bg-emerald-500/5 p-3 text-[11px] font-mono text-emerald-300 overflow-x-auto">
          {testOutput}
        </pre>
      )}

      {canWrite && (
        <form
          onSubmit={onCreate}
          className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs"
        >
          <div className="font-semibold flex items-center gap-1.5">
            <PlusCircle className="w-4 h-4 text-sky-400" /> Author Safe YAML Detection Rule
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            <input
              required
              value={ruleCode}
              onChange={(e) => setRuleCode(e.target.value)}
              placeholder="Rule Code (e.g. BS-CUSTOM-001)"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
            />
            <input
              required
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="Rule Name"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
            />
            <input
              required
              value={ruleDesc}
              onChange={(e) => setRuleDesc(e.target.value)}
              placeholder="Description"
              className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5"
            />
          </div>
          <textarea
            rows={4}
            value={ruleYaml}
            onChange={(e) => setRuleYaml(e.target.value)}
            className="w-full rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel p-2.5 font-mono text-[11px]"
          />
          <button type="submit" className="rounded bg-sky-600 px-3 py-1.5 text-white font-semibold">
            Save Rule v1
          </button>
        </form>
      )}

      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search rule code or name..."
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-1.5 text-xs"
        />
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-2.5 py-1.5 text-xs"
        >
          <option value="">All Categories</option>
          {["AUTH", "BANKING", "APPROVAL", "LEDGER", "ACCOUNT", "FRAUD_INDICATOR", "ADMIN", "INSIDER", "API", "NETWORK", "THREAT_INTEL"].map(
            (c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ),
          )}
        </select>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
            <tr>
              <th className="py-2 pr-3">Code</th>
              <th className="py-2 pr-3">Name</th>
              <th className="py-2 pr-3">Severity</th>
              <th className="py-2 pr-3">Ver</th>
              <th className="py-2 pr-3">Telemetry</th>
              <th className="py-2 pr-3">MITRE</th>
              <th className="py-2">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
            {(rulesQ.data?.items || []).map((r) => (
              <tr key={r.id}>
                <td className="py-2 pr-3 font-mono">{r.rule_code}</td>
                <td className="py-2 pr-3">{r.name}</td>
                <td className="py-2 pr-3 font-semibold">{r.severity}</td>
                <td className="py-2 pr-3">v{r.current_version}</td>
                <td className="py-2 pr-3">
                  {r.telemetry_available ? (
                    <span className="text-emerald-400">Active</span>
                  ) : (
                    <span className="text-amber-400">Awaiting Source</span>
                  )}
                </td>
                <td className="py-2 pr-3 font-mono text-[11px]">
                  {r.mitre_techniques.join(", ") || "-"}
                </td>
                <td className="py-2 flex gap-1.5">
                  <button
                    onClick={() => testMut.mutate(r.id)}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px]"
                  >
                    <FlaskConical className="w-3 h-3" /> Test
                  </button>
                  {canWrite && (
                    <button
                      onClick={() => toggleMut.mutate({ id: r.id, enable: !r.is_enabled })}
                      className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px]"
                    >
                      {r.is_enabled ? "Disable" : "Enable"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
