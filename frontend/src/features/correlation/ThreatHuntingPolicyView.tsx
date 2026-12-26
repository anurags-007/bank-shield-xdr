import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Shield } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function ThreatHuntingPolicyView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [queryText, setQueryText] = useState("");
  const [policyCode, setPolicyCode] = useState("POLICY_BALANCED_V2");
  const [policyName, setPolicyName] = useState("Balanced Fraud + Identity Shadow Policy");
  const [huntResults, setHuntResults] = useState<{
    signals_matched: Array<Record<string, unknown>>;
    related_investigations: Array<Record<string, unknown>>;
  } | null>(null);

  const policiesQ = useQuery({ queryKey: ["p7-policies"], queryFn: api.listUnifiedPolicies });
  const canWritePol = currentUser.permissions.includes("unified_risk:policy_write");
  const canReviewPol = currentUser.permissions.includes("unified_risk:policy_review");

  const huntMut = useMutation({
    mutationFn: () => api.searchThreatHunting({ entity_query: queryText || undefined }),
    onSuccess: (res) => setHuntResults(res),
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

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold flex items-center gap-2">
          <Shield className="w-5 h-5 text-sky-400" />
          Cross-Domain Threat Hunting & Risk Policy Governance
        </h1>
        <p className="text-xs text-slate-400">
          Bounded cross-domain hunting across accounts/customers/endpoints plus dual-control unified
          risk policy lifecycle (Draft → Shadow Evaluation → Independent Approval).
        </p>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
        <div className="font-semibold">Cross-Domain Threat Hunting Search</div>
        <div className="flex flex-wrap gap-2">
          <input
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            placeholder="Filter by Customer ID, Account ID, Txn ID, Rule, or Endpoint..."
            className="flex-1 rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5"
          />
          <button
            onClick={() => huntMut.mutate()}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 font-medium"
          >
            {huntMut.isPending ? "Searching..." : "Execute Bounded Hunt"}
          </button>
        </div>
        {huntResults && (
          <div className="text-slate-300">
            Matched {huntResults.signals_matched.length} signal(s) &{" "}
            {huntResults.related_investigations.length} related investigation(s).
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3 text-xs">
        <div className="font-semibold">Unified Risk Policy Governance (Dual Control)</div>
        {canWritePol && (
          <div className="flex flex-wrap gap-2">
            <input
              value={policyCode}
              onChange={(e) => setPolicyCode(e.target.value)}
              className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
            />
            <input
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5"
            />
            <button
              onClick={() => draftMut.mutate()}
              className="rounded bg-amber-600 text-white px-3 py-1.5"
            >
              Create Draft Policy
            </button>
          </div>
        )}

        <div className="space-y-2">
          {(policiesQ.data ?? []).map((p) => (
            <div
              key={p.id}
              className="rounded-lg border border-slate-200 dark:border-soc-border/60 p-3 flex flex-wrap justify-between items-center gap-2"
            >
              <div>
                <strong>{p.policy_code}</strong> — {p.name}{" "}
                <span className="text-sky-400">({p.status} · v{p.active_version})</span>
              </div>
              <div className="flex gap-2">
                {canWritePol && (
                  <button
                    onClick={() => shadowMut.mutate(p.id)}
                    className="rounded bg-slate-700 text-white px-2.5 py-1"
                  >
                    Shadow Evaluate
                  </button>
                )}
                {canReviewPol && p.status !== "ACTIVE" && (
                  <button
                    onClick={() => activateMut.mutate(p.id)}
                    className="rounded bg-emerald-600 text-white px-2.5 py-1"
                  >
                    Approve & Activate
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
