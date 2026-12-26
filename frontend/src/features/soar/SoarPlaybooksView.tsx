import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Play, ShieldCheck, Workflow } from "lucide-react";
import {
  DashboardPanel,
  JsonViewer,
  MetricCard,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
} from "../../components/soc";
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
  const [dryOut, setDryOut] = useState<unknown | null>(null);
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
    onSuccess: (res) => setDryOut(res),
  });

  const execMut = useMutation({
    mutationFn: () =>
      api.executePlaybook(activePb!.id, {
        target_entity_type: "CUSTOMER",
        target_entity_id: targetId,
      }),
    onSuccess: (res) => {
      setDryOut(res);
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
    onSuccess: (res) => setDryOut(res),
  });

  const ov = overviewQ.data;
  const steps = (pbDetailQ.data?.steps as Array<Record<string, unknown>>) || [];

  return (
    <div className="space-y-4">
      <PageHeader
        title="SOAR Playbook Catalog, DAG Designer & Durable Queue"
        subtitle="15 banking DAG playbooks, dry-run validation, allowlisted actions, and simulation-default worker execution."
        badge={<SimulationIndicator label="SIMULATED CONTAINMENT · HUMAN APPROVAL REQUIRED" />}
        actions={
          <button
            type="button"
            onClick={() => benchMut.mutate()}
            disabled={!currentUser.permissions.includes("soar:execute") || benchMut.isPending}
            className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated hover:bg-bs-hover disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-bs-primary"
          >
            <Cpu className="w-3.5 h-3.5 text-bs-accent" /> Run 1k/5k/10k Benchmark
          </button>
        }
      />

      {ov && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <MetricCard label="Active Playbooks" value={ov.active_playbooks} icon={<Workflow className="w-4 h-4" />} />
          <MetricCard label="Executions" value={ov.playbook_executions} tone="accent" />
          <MetricCard
            label="Pending Approvals"
            value={ov.pending_approvals}
            tone={ov.pending_approvals > 0 ? "medium" : "default"}
          />
          <MetricCard label="Evidence Items" value={ov.evidence_items_collected} />
          <MetricCard
            label="Native Worker"
            value={String(healthQ.data?.native_engine || "HEALTHY")}
            tone="success"
          />
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <DashboardPanel title={`Playbook Catalog (${pbsQ.data?.length ?? 0})`}>
          <div className="space-y-1.5 max-h-[30rem] overflow-y-auto text-xs">
            {(pbsQ.data || []).map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setSelectedPbId(p.id)}
                className={`w-full text-left rounded border p-2.5 transition ${
                  activePb?.id === p.id
                    ? "border-bs-accent bg-bs-navSelected"
                    : "border-bs-border bg-bs-elevated hover:bg-bs-hover"
                }`}
              >
                <div className="flex justify-between items-center font-mono text-[11px]">
                  <span className="font-semibold text-bs-primary">{p.playbook_code}</span>
                  <StatusBadge status={p.status} />
                </div>
                <div className="font-semibold text-bs-primary mt-0.5">{p.name}</div>
              </button>
            ))}
          </div>
        </DashboardPanel>

        <div className="lg:col-span-2 space-y-4">
          {activePb && (
            <DashboardPanel
              title={`${activePb.playbook_code} — ${activePb.name} (v${activePb.active_version})`}
              subtitle={activePb.description}
              headerActions={
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <input
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2 py-1 font-mono text-bs-primary w-36"
                  />
                  <button
                    type="button"
                    onClick={() => dryRunMut.mutate()}
                    className="rounded bg-bs-high hover:opacity-90 px-2.5 py-1 font-semibold text-white"
                  >
                    Dry-Run
                  </button>
                  <button
                    type="button"
                    onClick={() => execMut.mutate()}
                    disabled={!currentUser.permissions.includes("soar:execute")}
                    className="inline-flex items-center gap-1 rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-2.5 py-1 font-semibold text-white"
                  >
                    <Play className="w-3 h-3" /> Execute
                  </button>
                </div>
              }
            >
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                  {steps.map((s, idx) => (
                    <div key={String(s.step_key)} className="soc-panel-elevated p-2.5 space-y-1">
                      <div className="flex justify-between items-center font-mono text-[11px]">
                        <span className="text-bs-accent font-semibold">
                          #{idx + 1} {String(s.step_key)}
                        </span>
                        <StatusBadge
                          status={s.requires_approval ? "PENDING_APPROVAL" : "SIMULATED"}
                        />
                      </div>
                      <div className="font-semibold text-bs-primary">{String(s.name)}</div>
                      <div className="text-[11px] text-bs-muted font-mono">
                        {String(s.action_type)}
                      </div>
                    </div>
                  ))}
                </div>
                {Boolean(dryOut) && (
                  <JsonViewer data={dryOut} title="Playbook Execution / Benchmark Output" />
                )}
              </div>
            </DashboardPanel>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <DashboardPanel
              title="Safe YAML Playbook Designer"
              headerActions={<ShieldCheck className="w-4 h-4 text-bs-success" />}
            >
              <div className="space-y-2 text-xs">
                <input
                  value={draftCode}
                  onChange={(e) => setDraftCode(e.target.value)}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <textarea
                  value={yamlText}
                  onChange={(e) => setYamlText(e.target.value)}
                  rows={6}
                  className="w-full rounded border border-bs-border bg-bs-elevated p-2 text-[11px] font-mono text-bs-primary"
                />
                <button
                  type="button"
                  onClick={() => draftMut.mutate()}
                  disabled={!currentUser.permissions.includes("soar:playbook_write")}
                  className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-3 py-1.5 font-semibold text-white"
                >
                  Validate & Save Draft
                </button>
              </div>
            </DashboardPanel>

            <DashboardPanel title="Recent Playbook Executions">
              <div className="space-y-1.5 max-h-56 overflow-y-auto text-xs">
                {(execsQ.data || []).map((ex) => (
                  <div
                    key={String(ex.id)}
                    className="soc-panel-elevated flex justify-between items-center px-2.5 py-1.5 font-mono text-[11px]"
                  >
                    <span className="text-bs-primary">
                      {String(ex.execution_code)} ({String(ex.playbook_code)})
                    </span>
                    <StatusBadge status={String(ex.status)} />
                  </div>
                ))}
              </div>
            </DashboardPanel>
          </div>
        </div>
      </div>
    </div>
  );
}
