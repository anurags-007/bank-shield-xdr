import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert, UserCheck } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  EmptyState,
  MetricCard,
  PageHeader,
  RiskIndicator,
  SeverityBadge,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { SecurityEntityProfileItem, UserSummary } from "../../types/api";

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

  const entityCols: DataColumn<SecurityEntityProfileItem>[] = [
    { key: "lbl", header: "Entity Label", render: (e) => <span className="font-semibold">{e.display_label}</span> },
    { key: "type", header: "Type / Role", mono: true, render: (e) => `${e.entity_type} · ${e.role_or_category}` },
    { key: "alerts", header: "Alerts", align: "right", mono: true, render: (e) => e.associated_alert_count },
    {
      key: "risk",
      header: "Unified Risk",
      sortValue: (e) => e.latest_risk_score,
      render: (e) => <RiskIndicator score={e.latest_risk_score} />,
    },
    { key: "tier", header: "Tier", render: (e) => <SeverityBadge severity={e.latest_risk_tier} /> },
    {
      key: "act",
      header: "Action",
      align: "right",
      render: (e) => (
        <button
          type="button"
          disabled={!canWriteUeba || entityRiskMut.isPending}
          onClick={() => entityRiskMut.mutate(e.id)}
          className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-50 px-2.5 py-1 text-[11px] font-semibold text-white"
        >
          Recompute Risk
        </button>
      ),
    },
  ];

  const evalCols: DataColumn<NonNullable<typeof evalQ.data>["metrics"][number]>[] = [
    { key: "alg", header: "Algorithm", render: (m) => <span className="font-semibold">{m.algorithm}</span> },
    { key: "prof", header: "Profile", mono: true, render: (m) => m.dataset_profile },
    { key: "prec", header: "Precision", align: "right", mono: true, render: (m) => m.precision },
    { key: "rec", header: "Recall", align: "right", mono: true, render: (m) => m.recall },
    { key: "f1", header: "F1", align: "right", mono: true, render: (m) => m.f1_score },
    { key: "fpr", header: "FPR", align: "right", mono: true, render: (m) => m.false_positive_rate },
    {
      key: "stat",
      header: "Mode",
      render: (m) => <StatusBadge status={m.is_experimental ? "SIMULATED" : "ACTIVE"} />,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Account Takeover, UEBA & Unified Entity Risk"
        subtitle="18 ATO indicators, privacy-minimized UEBA rolling baselines, peer cohorts, and 0–100 entity risk scoring without automatic customer lockouts."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex flex-wrap gap-1.5">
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
                type="button"
                onClick={() => setTab(id)}
                className={`rounded px-3 py-1.5 text-xs font-medium border ${
                  tab === id
                    ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                    : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        }
      />

      {ov && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <MetricCard
            label="Security Entities"
            value={ov.entity_profiles}
            icon={<UserCheck className="w-4 h-4" />}
          />
          <MetricCard label="ATO Assessments" value={ov.ato_assessments} tone="accent" />
          <MetricCard
            label="High/Crit ATO"
            value={ov.ato_high_or_critical}
            tone={ov.ato_high_or_critical > 0 ? "critical" : "default"}
          />
          <MetricCard label="UEBA Baselines" value={ov.ueba_baselines} />
          <MetricCard label="Peer Groups" value={ov.peer_groups} />
        </div>
      )}

      {tab === "ato" && (
        <div className="space-y-4">
          <DashboardPanel title="Execute 18-Indicator ATO Risk Assessment">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <select
                value={custId}
                onChange={(e) => setCustId(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
              >
                <option value="">Select Synthetic Customer...</option>
                {(customersQ.data?.items ?? []).map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.customer_code} — {c.full_name}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={!canWriteAto || assessAtoMut.isPending}
                onClick={() => assessAtoMut.mutate()}
                className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-50 text-white px-3 py-1.5 font-semibold"
              >
                {assessAtoMut.isPending ? "Scoring..." : "Run 18-Indicator ATO Risk Assessment"}
              </button>
              <span className="text-[11px] text-bs-medium flex items-center gap-1">
                <ShieldAlert className="w-3.5 h-3.5" />
                Heuristic 0–100 risk score only — not a calibrated compromise probability.
              </span>
            </div>
          </DashboardPanel>

          {(atoQ.data ?? []).length === 0 ? (
            <EmptyState title="No ATO Assessments Recorded" />
          ) : (
            <div className="space-y-2.5">
              {(atoQ.data ?? []).map((a) => (
                <DashboardPanel
                  key={a.id}
                  title={`${a.assessment_code} · Subject ${a.subject_ref}`}
                  headerActions={
                    <div className="flex items-center gap-2">
                      <RiskIndicator score={a.ato_risk_score} label={`(conf ${a.confidence})`} />
                      <SeverityBadge severity={a.risk_tier} />
                    </div>
                  }
                >
                  {a.indicators.length > 0 && (
                    <ul className="text-xs text-bs-primary list-disc pl-5 space-y-1">
                      {a.indicators.map((ind) => (
                        <li key={ind.code}>
                          <strong className="font-mono text-bs-accent">{ind.code}</strong> ({ind.name}):{" "}
                          {ind.summary}
                        </li>
                      ))}
                    </ul>
                  )}
                  <div className="mt-2 text-[11px] text-bs-muted">
                    Legitimate alternatives: {a.legitimate_alternatives.join(" | ")}
                  </div>
                </DashboardPanel>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "entities" && (
        <DashboardPanel title="Unified Security Entity Profiles" noPadding>
          <DataTable
            rows={entitiesQ.data ?? []}
            columns={entityCols}
            rowKey={(e) => e.id}
          />
        </DashboardPanel>
      )}

      {tab === "ueba" && (
        <DashboardPanel
          title="UEBA Rolling Baselines & Peer Cohorts"
          subtitle="Cold-start guard enforces >= 5 observations; confirmed incident windows are excluded from baseline math."
          headerActions={
            <button
              type="button"
              disabled={!canWriteUeba || computeBaseMut.isPending}
              onClick={() => computeBaseMut.mutate()}
              className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-semibold"
            >
              {computeBaseMut.isPending ? "Building..." : "Recompute Rolling Baselines & Peers"}
            </button>
          }
        >
          <div className="grid md:grid-cols-2 gap-3 text-xs">
            {(uebaQ.data?.peer_groups ?? []).map((pg) => (
              <div key={pg.id} className="soc-panel-elevated p-3 flex justify-between items-center">
                <div>
                  <div className="font-semibold text-bs-primary">{pg.name}</div>
                  <div className="font-mono text-[11px] text-bs-muted">
                    {pg.group_code} · Scope {pg.scope}
                  </div>
                </div>
                <div className="font-mono font-bold text-bs-accent">{pg.member_count} members</div>
              </div>
            ))}
          </div>
        </DashboardPanel>
      )}

      {tab === "eval" && (
        <div className="space-y-4">
          <DashboardPanel title="Statistical vs Experimental ML UEBA Benchmark">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <select
                value={profileSize}
                onChange={(e) => setProfileSize(e.target.value as "micro" | "small")}
                className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
              >
                <option value="micro">Micro (40 customers, 1,200 events)</option>
                <option value="small">Small (200 customers, 10,000 events)</option>
              </select>
              <button
                type="button"
                disabled={!canWriteUeba || compareMut.isPending}
                onClick={() => compareMut.mutate()}
                className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-50 text-white px-3 py-1.5 font-semibold"
              >
                {compareMut.isPending ? "Evaluating..." : "Compare Statistical & Experimental ML"}
              </button>
            </div>
          </DashboardPanel>
          <DataTable
            rows={evalQ.data?.metrics ?? []}
            columns={evalCols}
            rowKey={(m, ) => `${m.algorithm}-${m.dataset_profile}-${m.precision}-${m.recall}`}
          />
        </div>
      )}
    </div>
  );
}
