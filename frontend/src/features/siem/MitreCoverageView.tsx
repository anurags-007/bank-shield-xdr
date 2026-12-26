import { useQuery } from "@tanstack/react-query";
import { Shield } from "lucide-react";
import {
  DashboardPanel,
  ErrorState,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  SimulationIndicator,
} from "../../components/soc";
import { api } from "../../services/api";

export function MitreCoverageView() {
  const mitreQ = useQuery({
    queryKey: ["mitre-coverage"],
    queryFn: api.getMitreCoverage,
  });

  if (mitreQ.isLoading) return <LoadingSkeleton rows={6} />;
  if (mitreQ.isError || !mitreQ.data) {
    return (
      <ErrorState
        title="Failed to Load MITRE ATT&CK Matrix"
        error={mitreQ.error}
        onRetry={() => mitreQ.refetch()}
      />
    );
  }

  const d = mitreQ.data;
  const byTactic = d.techniques.reduce<Record<string, typeof d.techniques>>((acc, tech) => {
    const key = `${tech.tactic_id} · ${tech.tactic_name}`;
    (acc[key] = acc[key] || []).push(tech);
    return acc;
  }, {});

  return (
    <div className="space-y-4">
      <PageHeader
        title={`MITRE ATT&CK v${d.attack_version} Detection Matrix`}
        subtitle="Distinguishes configured rules, enabled rules, and verified rule provenance. Single-rule mapping does not imply complete technique coverage."
        badge={<SimulationIndicator />}
      />

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <MetricCard
          label="Tracked Techniques"
          value={d.techniques_total}
          icon={<Shield className="w-4 h-4" />}
        />
        <MetricCard
          label="Configured Rule Mappings"
          value={d.techniques_covered}
          subvalue="Techniques with >= 1 mapped rule"
          tone="accent"
        />
        <MetricCard
          label="Covered Tactics"
          value={d.tactics_count}
          subvalue="Financial-only patterns intentionally excluded"
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
        {Object.entries(byTactic).map(([tacticHeader, techs]) => (
          <DashboardPanel
            key={tacticHeader}
            title={tacticHeader}
            subtitle={`${techs.length} technique(s)`}
          >
            <div className="space-y-2.5">
              {techs.map((tech) => (
                <div
                  key={tech.technique_id}
                  className="rounded border border-bs-border bg-bs-elevated p-2.5 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-bs-accent">
                      {tech.technique_id}
                    </span>
                    <span className="font-mono text-[10px] text-bs-muted">
                      {tech.mapped_rules.filter((r) => r.is_enabled).length}/
                      {tech.mapped_rules.length} active
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-bs-primary">{tech.name}</div>
                  <p className="text-[11px] text-bs-secondary leading-snug">{tech.description}</p>
                  <div className="flex flex-wrap gap-1 pt-1">
                    {tech.mapped_rules.map((mr) => (
                      <span
                        key={mr.rule_code}
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] border ${
                          mr.is_enabled
                            ? "border-bs-success/40 bg-bs-success/10 text-bs-success"
                            : "border-bs-border bg-bs-panel text-bs-muted"
                        }`}
                      >
                        {mr.rule_code}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </DashboardPanel>
        ))}
      </div>
    </div>
  );
}
