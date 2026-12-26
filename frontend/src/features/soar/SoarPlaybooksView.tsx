import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Play, ShieldCheck, Workflow } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

const SAMPLE_YAML = `steps:
  - step_key: s1_logs
    name: Collect Synthetic Logs
    action_type: COLLECT_SECURITY_LOGS
    depends_on: []
    requires_approval: false
    timeout_seconds: 60
    max_retries: 1
  - step_key: s2_hold
    name: Request Simulated Hold
    action_type: HOLD_SYNTHETIC_TXN
    depends_on: [s1_logs]
    requires_approval: true
    timeout_seconds: 60
    max_retries: 1
`;

export function SoarPlaybooksView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [selectedPbId, setSelectedPbId] = useState("");
  const [targetId, setTargetId] = useState("CUST-DEMO-MD01");
  const [dryOut, setDryOut] = useState<string>("");
  const [yamlText, setYamlText] = useState(SAMPLE_YAML);
  const [draftCode, setDraftCode] = useState("PB-CUSTOM-01");

  const overviewQ = useQuery({ queryKey: ["p8-soar-ov"], queryFn: api.getSoarOverview });
  const pbsQ = useQuery({ queryKey: ["p8-pbs"], queryFn: api.listPlaybooks });
  const execsQ = useQuery({ queryKey: ["p8-execs"], queryFn: api.listSoarExecutions });
  const healthQ = useQuery({ queryKey: ["p8-soar-health"], queryFn: api.getSoarHealth });

  const activePb = pbsQ.data?.find((p) => p.id === selectedPbId) || pbsQ.data?.[0];
  const pbDetailQ = useQuery({
    queryKey: ["p8-pb-det", activePb?.id],
    queryFn: () => api.getPlaybookDetail(activePb!.id),
    enabled: Boolean(activePb?.id),
  });

  const dryRunMut = useMutation({
    mutationFn: () =>
      api.dryRunPlaybook(activePb!.id, {
        target_entity_type: "CUSTOMER",
        target_entity_id: targetId,
      }),
    onSuccess: (res) => setDryOut(JSON.stringify(res, null, 2)),
  });

  const execMut = useMutation({
    mutationFn: () =>
      api.executePlaybook(activePb!.id, {
        target_entity_type: "CUSTOMER",
        target_entity_id: targetId,
      }),
    onSuccess: (res) => {
      setDryOut(JSON.stringify(res, null, 2));
      qc.invalidateQueries({ queryKey: ["p8-execs"] });
      qc.invalidateQueries({ queryKey: ["p8-soar-ov"] });
    },
  });

  const draftMut = useMutation({
    mutationFn: () =>
      api.createDraftPlaybook({
        playbook_code: draftCode,
        name: `Custom Draft (${draftCode})`,
        description: "Validated YAML DAG workflow authored in designer",
        category: "MULTI_DOMAIN_CYBER_FRAUD",
        raw_definition: yamlText,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["p8-pbs"] }),
  });

  const benchMut = useMutation({
    mutationFn: api.runSoarBenchmark,
    onSuccess: (res) => setDryOut(JSON.stringify(res, null, 2)),
  });

  const ov = overviewQ.data;
  const steps = (pbDetailQ.data?.steps as Array<Record<string, unknown>>) || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <Workflow className="w-5 h-5 text-sky-400" />
            SOAR Playbook Catalog, DAG Designer & Durable Queue
          </h1>
          <p className="text-xs text-slate-400">
            15 banking DAG playbooks, dry-run validation, allowlisted actions, and simulation-default worker execution.
          </p>
        </div>
        <button
          onClick={() => benchMut.mutate()}
          disabled={!currentUser.permissions.includes("soar:execute") || benchMut.isPending}
          className="inline-flex items-center gap-1.5 rounded-lg bg-slate-700 hover:bg-slate-600 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white"
        >
          <Cpu className="w-3.5 h-3.5" /> Run 1k/5k/10k Benchmark
        </button>
      </div>

      {ov && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Active Playbooks</div>
            <div className="text-lg font-bold font-mono">{ov.active_playbooks}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Executions</div>
            <div className="text-lg font-bold font-mono">{ov.playbook_executions}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Pending Approvals</div>
            <div className="text-lg font-bold font-mono text-amber-400">{ov.pending_approvals}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Evidence Items</div>
            <div className="text-lg font-bold font-mono">{ov.evidence_items_collected}</div>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Native Worker</div>
            <div className="text-xs font-bold text-emerald-400 mt-1">
              {String(healthQ.data?.native_engine || "HEALTHY")}
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2 max-h-[32rem] overflow-y-auto">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Playbook Catalog ({pbsQ.data?.length ?? 0})
          </div>
          {(pbsQ.data || []).map((p) => (
            <button
              key={p.id}
              onClick={() => setSelectedPbId(p.id)}
              className={`w-full text-left rounded-lg border p-2.5 text-xs ${
                activePb?.id === p.id
                  ? "border-sky-500 bg-sky-500/10"
                  : "border-slate-200 dark:border-soc-border"
              }`}
            >
              <div className="flex justify-between font-mono text-[11px]">
                <span>{p.playbook_code}</span>
                <span className="text-emerald-400">{p.status}</span>
              </div>
              <div className="font-semibold">{p.name}</div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 space-y-4">
          {activePb && (
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
              <div className="flex flex-wrap justify-between items-center gap-2">
                <div>
                  <h2 className="text-sm font-bold">
                    {activePb.playbook_code} — {activePb.name} (v{activePb.active_version})
                  </h2>
                  <p className="text-xs text-slate-400">{activePb.description}</p>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                    className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs font-mono"
                  />
                  <button
                    onClick={() => dryRunMut.mutate()}
                    className="rounded bg-amber-600 hover:bg-amber-500 px-2.5 py-1 text-xs font-semibold text-white"
                  >
                    Dry-Run
                  </button>
                  <button
                    onClick={() => execMut.mutate()}
                    disabled={!currentUser.permissions.includes("soar:execute")}
                    className="inline-flex items-center gap-1 rounded bg-sky-600 hover:bg-sky-500 disabled:opacity-40 px-2.5 py-1 text-xs font-semibold text-white"
                  >
                    <Play className="w-3 h-3" /> Execute
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {steps.map((s) => (
                  <div
                    key={String(s.step_key)}
                    className="rounded border border-slate-200 dark:border-soc-border p-2 text-xs"
                  >
                    <div className="flex justify-between font-mono text-[11px]">
                      <span>{String(s.step_key)}</span>
                      {Boolean(s.requires_approval) && (
                        <span className="text-amber-400">DUAL APPROVAL</span>
                      )}
                    </div>
                    <div className="font-semibold">{String(s.name)}</div>
                    <div className="text-[11px] text-slate-400 font-mono">{String(s.action_type)}</div>
                  </div>
                ))}
              </div>

              {dryOut && (
                <pre className="rounded bg-slate-950/70 p-2.5 text-[11px] font-mono overflow-x-auto max-h-48">
                  {dryOut}
                </pre>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-400" /> Safe YAML Playbook Designer
              </div>
              <input
                value={draftCode}
                onChange={(e) => setDraftCode(e.target.value)}
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs font-mono"
              />
              <textarea
                value={yamlText}
                onChange={(e) => setYamlText(e.target.value)}
                rows={6}
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent p-2 text-[11px] font-mono"
              />
              <button
                onClick={() => draftMut.mutate()}
                disabled={!currentUser.permissions.includes("soar:playbook_write")}
                className="rounded bg-indigo-600 disabled:opacity-40 px-3 py-1 text-xs font-semibold text-white"
              >
                Validate & Save Draft
              </button>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2">
              <div className="text-xs font-semibold text-slate-400">Recent Playbook Executions</div>
              <div className="space-y-1.5 max-h-48 overflow-y-auto text-xs">
                {(execsQ.data || []).map((ex) => (
                  <div
                    key={String(ex.id)}
                    className="flex justify-between rounded border border-slate-200 dark:border-soc-border px-2 py-1 font-mono text-[11px]"
                  >
                    <span>
                      {String(ex.execution_code)} ({String(ex.playbook_code)})
                    </span>
                    <span className="text-sky-400">{String(ex.status)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
