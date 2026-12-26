import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseZap } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

interface Props {
  currentUser: UserSummary;
}

export function SyntheticGeneratorView({ currentUser }: Props) {
  const qc = useQueryClient();
  const [profile, setProfile] = useState("micro");
  const [seed, setSeed] = useState("20261225");
  const canRun = currentUser.permissions.includes("simulation:run");

  const profilesQ = useQuery({
    queryKey: ["simulation-profiles"],
    queryFn: api.listSimulationProfiles,
  });

  const genMut = useMutation({
    mutationFn: ({ p, s }: { p: string; s: number }) => api.generateSimulationDataset(p, s),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["banking-overview"] });
      qc.invalidateQueries({ queryKey: ["customers"] });
      qc.invalidateQueries({ queryKey: ["accounts"] });
      qc.invalidateQueries({ queryKey: ["transactions"] });
      qc.invalidateQueries({ queryKey: ["security-events"] });
    },
  });

  function handleRun(e: FormEvent) {
    e.preventDefault();
    genMut.mutate({ p: profile, s: Number(seed || "20261225") });
  }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold">Reproducible Synthetic Data Generator</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Faker + NumPy dataset generator producing non-routable Indian banking records and labelled cyber-fraud scenarios with 100% double-entry ledger parity.
        </p>
      </div>

      {!canRun ? (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-300">
          Access Restricted: <code className="mx-1">simulation:run</code> permission required.
        </div>
      ) : (
        <form
          onSubmit={handleRun}
          className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5 space-y-4"
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium mb-1">Dataset Profile</label>
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-xs"
              >
                {(profilesQ.data || []).map((p) => (
                  <option key={p.name} value={p.name}>
                    {p.name.toUpperCase()} — {p.customers} customers, {p.transactions} txns,{" "}
                    {p.security_events} events
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Random Seed</label>
              <input
                type="number"
                min={1}
                value={seed}
                onChange={(e) => setSeed(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-xs"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={genMut.isPending}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white"
          >
            <DatabaseZap className="w-4 h-4" />
            {genMut.isPending ? "Generating Synthetic Dataset..." : "Generate Reproducible Dataset"}
          </button>
        </form>
      )}

      {genMut.isError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-400">
          {genMut.error instanceof Error ? genMut.error.message : "Generation failed"}
        </div>
      )}

      {genMut.data && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-5 space-y-2 text-xs">
          <div className="font-semibold text-emerald-300">
            Generated Run {genMut.data.run_tag} ({genMut.data.profile}) in{" "}
            {genMut.data.elapsed_seconds}s
          </div>
          <pre className="font-mono text-[11px] overflow-x-auto text-slate-200">
            {JSON.stringify(genMut.data, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
