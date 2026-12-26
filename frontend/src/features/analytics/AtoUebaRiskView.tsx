import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert, UserCheck } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function AtoUebaRiskView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"ato" | "entities" | "ueba" | "eval">("ato");
  const [custId, setCustId] = useState("");
  const [profileSize, setProfileSize] = useState<"micro" | "small">("micro");

  const overviewQ = useQuery({
    queryKey: ["p6-overview"],
    queryFn: api.getSecurityAnalyticsOverview,
  });
  const customersQ = useQuery({
    queryKey: ["customers-list-p6"],
    queryFn: () => api.listCustomers(50),
  });
  const atoQ = useQuery({
    queryKey: ["p6-ato-list"],
    queryFn: api.listAtoAssessments,
  });
  const entitiesQ = useQuery({
    queryKey: ["p6-entities"],
    queryFn: () => api.listSecurityEntities(),
  });
  const uebaQ = useQuery({
    queryKey: ["p6-ueba-baselines"],
    queryFn: api.listUebaBaselines,
  });
  const evalQ = useQuery({
    queryKey: ["p6-ueba-metrics"],
    queryFn: api.listUebaMetrics,
  });

  const canWriteAto = currentUser.permissions.includes("ato:write");
  const canWriteUeba = currentUser.permissions.includes("ueba:write");

  const assessAtoMut = useMutation({
    mutationFn: () => api.assessCustomerAto(custId || (customersQ.data?.items?.[0]?.id ?? ""), 24),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p6-ato-list"] });
      qc.invalidateQueries({ queryKey: ["p6-overview"] });
      qc.invalidateQueries({ queryKey: ["p6-entities"] });
    },
  });

  const computeBaseMut = useMutation({
    mutationFn: () => api.computeUebaBaselines(14),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p6-ueba-baselines"] });
      qc.invalidateQueries({ queryKey: ["p6-overview"] });
      qc.invalidateQueries({ queryKey: ["p6-entities"] });
    },
  });

  const entityRiskMut = useMutation({
    mutationFn: (profId: string) => api.assessEntityRisk(profId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p6-entities"] });
    },
  });

  const compareMut = useMutation({
    mutationFn: () => api.evaluateUebaAlgorithms(profileSize, 20261226),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["p6-ueba-metrics"] });
    },
  });

  const ov = overviewQ.data;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <UserCheck className="w-5 h-5 text-sky-400" />
            Account Takeover, UEBA & Unified Entity Risk
          </h1>
          <p className="text-xs text-slate-400">
            18 ATO indicators, privacy-minimized UEBA baselines, peer cohorts, and 0-100 entity risk
            scoring (no automatic permanent customer freezes).
          </p>
        </div>
        <div className="flex gap-1.5">
          {(
            [
              ["ato", "ATO Risk Assessments"],
              ["entities", "Unified Entity Profiles"],
              ["ueba", "UEBA & Peer Groups"],
              ["eval", "Algorithm Benchmark"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border ${
                tab === id
                  ? "bg-sky-500/20 border-sky-500/40 text-sky-300"
                  : "border-slate-300 dark:border-soc-border text-slate-400"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {ov && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Security Entities</div>
            <div className="text-lg font-bold">{ov.entity_profiles}</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">ATO Assessments</div>
            <div className="text-lg font-bold">{ov.ato_assessments}</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">High/Crit ATO</div>
            <div className="text-lg font-bold text-rose-400">{ov.ato_high_or_critical}</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">UEBA Baselines</div>
            <div className="text-lg font-bold">{ov.ueba_baselines}</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3">
            <div className="text-slate-400">Peer Groups</div>
            <div className="text-lg font-bold">{ov.peer_groups}</div>
          </div>
        </div>
      )}

      {tab === "ato" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 flex flex-wrap items-center gap-3">
            <select
              value={custId}
              onChange={(e) => setCustId(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5 text-xs"
            >
              <option value="">Select Synthetic Customer...</option>
              {(customersQ.data?.items ?? []).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.customer_code} — {c.full_name}
                </option>
              ))}
            </select>
            <button
              disabled={!canWriteAto || assessAtoMut.isPending}
              onClick={() => assessAtoMut.mutate()}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-medium"
            >
              {assessAtoMut.isPending ? "Scoring..." : "Run 18-Indicator ATO Risk Assessment"}
            </button>
            <span className="text-[11px] text-amber-400 flex items-center gap-1">
              <ShieldAlert className="w-3.5 h-3.5" />
              Risk score (0-100) only — not a calibrated compromise probability.
            </span>
          </div>

          <div className="space-y-2">
            {(atoQ.data ?? []).map((a) => (
              <div
                key={a.id}
                className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold">
                    {a.assessment_code} · Subject{" "}
                    <span className="font-mono text-slate-400">{a.subject_ref}</span>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                      a.risk_tier === "CRITICAL" || a.risk_tier === "HIGH"
                        ? "bg-rose-500/20 text-rose-300"
                        : "bg-emerald-500/20 text-emerald-300"
                    }`}
                  >
                    {a.ato_risk_score}/100 ({a.risk_tier}) · conf {a.confidence}
                  </span>
                </div>
                {a.indicators.length > 0 && (
                  <ul className="text-xs text-slate-300 list-disc pl-5 space-y-0.5">
                    {a.indicators.map((ind) => (
                      <li key={ind.code}>
                        <strong>{ind.code}</strong> ({ind.name}): {ind.summary}
                      </li>
                    ))}
                  </ul>
                )}
                <div className="text-[11px] text-slate-400">
                  Legitimate alternatives: {a.legitimate_alternatives.join(" | ")}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "entities" && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
              <tr>
                <th className="p-3">Entity</th>
                <th className="p-3">Type / Role</th>
                <th className="p-3">Alerts</th>
                <th className="p-3">Risk Score</th>
                <th className="p-3">Action</th>
              </tr>
            </thead>
            <tbody>
              {(entitiesQ.data ?? []).map((e) => (
                <tr key={e.id} className="border-b border-slate-200/50 dark:border-soc-border/40">
                  <td className="p-3 font-medium">{e.display_label}</td>
                  <td className="p-3 text-slate-400">
                    {e.entity_type} · {e.role_or_category}
                  </td>
                  <td className="p-3">{e.associated_alert_count}</td>
                  <td className="p-3 font-semibold">
                    {e.latest_risk_score}/100 ({e.latest_risk_tier})
                  </td>
                  <td className="p-3">
                    <button
                      disabled={!canWriteUeba || entityRiskMut.isPending}
                      onClick={() => entityRiskMut.mutate(e.id)}
                      className="px-2.5 py-1 rounded bg-sky-600/80 hover:bg-sky-500 text-white text-[11px]"
                    >
                      Recompute Unified Risk
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "ueba" && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400">
              Cold-start guard enforces min 5 observations; confirmed incident periods excluded.
            </span>
            <button
              disabled={!canWriteUeba || computeBaseMut.isPending}
              onClick={() => computeBaseMut.mutate()}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-medium"
            >
              {computeBaseMut.isPending ? "Building..." : "Recompute Rolling Baselines & Peers"}
            </button>
          </div>
          <div className="grid md:grid-cols-2 gap-3">
            {(uebaQ.data?.peer_groups ?? []).map((pg) => (
              <div
                key={pg.id}
                className="rounded-lg border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-3 flex justify-between text-xs"
              >
                <div>
                  <div className="font-semibold">{pg.name}</div>
                  <div className="text-slate-400">
                    {pg.group_code} · Scope {pg.scope}
                  </div>
                </div>
                <div className="font-bold text-sky-400">{pg.member_count} members</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "eval" && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 flex items-center gap-3">
            <select
              value={profileSize}
              onChange={(e) => setProfileSize(e.target.value as "micro" | "small")}
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-transparent px-3 py-1.5 text-xs"
            >
              <option value="micro">Micro (40 customers, 1,200 events)</option>
              <option value="small">Small (200 customers, 10,000 events)</option>
            </select>
            <button
              disabled={!canWriteUeba || compareMut.isPending}
              onClick={() => compareMut.mutate()}
              className="rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-medium"
            >
              {compareMut.isPending ? "Evaluating..." : "Compare Statistical & Experimental ML"}
            </button>
          </div>
          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="p-3">Algorithm</th>
                  <th className="p-3">Profile</th>
                  <th className="p-3">Precision</th>
                  <th className="p-3">Recall</th>
                  <th className="p-3">F1</th>
                  <th className="p-3">FPR</th>
                  <th className="p-3">Status</th>
                </tr>
              </thead>
              <tbody>
                {(evalQ.data?.metrics ?? []).map((m, idx) => (
                  <tr key={`${m.algorithm}-${idx}`} className="border-b border-slate-200/40 dark:border-soc-border/40">
                    <td className="p-3 font-medium">{m.algorithm}</td>
                    <td className="p-3">{m.dataset_profile}</td>
                    <td className="p-3">{m.precision}</td>
                    <td className="p-3">{m.recall}</td>
                    <td className="p-3">{m.f1_score}</td>
                    <td className="p-3">{m.false_positive_rate}</td>
                    <td className="p-3">
                      {m.is_experimental ? (
                        <span className="text-amber-400">EXPERIMENTAL_ML</span>
                      ) : (
                        <span className="text-emerald-400">STATISTICAL</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
