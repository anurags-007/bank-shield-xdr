import { useQuery } from "@tanstack/react-query";
import { api } from "../../services/api";

export function MitreCoverageView() {
  const mitreQ = useQuery({
    queryKey: ["mitre-coverage"],
    queryFn: api.getMitreCoverage,
  });

  if (mitreQ.isLoading || !mitreQ.data) {
    return <div className="p-6 text-xs text-slate-400">Loading MITRE ATT&CK coverage...</div>;
  }

  const d = mitreQ.data;
  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold">MITRE ATT&CK v{d.attack_version} Coverage Matrix</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {d.techniques_covered} of {d.techniques_total} tracked techniques mapped across {d.tactics_count} tactics (financial-only patterns are intentionally unmapped).
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {d.techniques.map((tech) => (
          <div
            key={tech.technique_id}
            className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-2"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs font-bold text-sky-400">{tech.technique_id}</span>
              <span className="rounded bg-slate-200 dark:bg-soc-panel px-2 py-0.5 text-[10px]">
                {tech.tactic_id} · {tech.tactic_name}
              </span>
            </div>
            <div className="text-sm font-semibold">{tech.name}</div>
            <p className="text-[11px] text-slate-400">{tech.description}</p>
            <div className="pt-1 flex flex-wrap gap-1">
              {tech.mapped_rules.map((mr) => (
                <span
                  key={mr.rule_code}
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                    mr.is_enabled
                      ? "bg-emerald-500/15 text-emerald-400"
                      : "bg-slate-500/15 text-slate-400"
                  }`}
                >
                  {mr.rule_code}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
