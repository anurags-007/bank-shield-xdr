import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseZap } from "lucide-react";
import {
  DashboardPanel,
  ErrorState,
  JsonViewer,
  PageHeader,
  PermissionGuard,
  SimulationIndicator,
} from "../../components/soc";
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
    <div className="space-y-4">
      <PageHeader
        title="Reproducible Synthetic Data Generator"
        subtitle="Faker + NumPy dataset generator producing non-routable Indian banking records and labelled cyber-fraud scenarios with double-entry ledger parity."
        badge={<SimulationIndicator />}
      />

      {!canRun ? (
        <PermissionGuard user={currentUser} required="simulation:run">
          <></>
        </PermissionGuard>
      ) : (
        <DashboardPanel title="Dataset Profile & Deterministic Seed">
          <form onSubmit={handleRun} className="space-y-3 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-semibold text-bs-secondary mb-1">
                  Dataset Profile
                </label>
                <select
                  value={profile}
                  onChange={(e) => setProfile(e.target.value)}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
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
                <label className="block text-[11px] font-semibold text-bs-secondary mb-1">
                  Random Seed
                </label>
                <input
                  type="number"
                  min={1}
                  value={seed}
                  onChange={(e) => setSeed(e.target.value)}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={genMut.isPending}
              className="inline-flex items-center gap-2 rounded bg-bs-accent hover:opacity-90 disabled:opacity-50 px-4 py-1.5 font-semibold text-white"
            >
              <DatabaseZap className="w-4 h-4" />
              {genMut.isPending ? "Generating Synthetic Dataset..." : "Generate Reproducible Dataset"}
            </button>
          </form>
        </DashboardPanel>
      )}

      {genMut.isError && <ErrorState error={genMut.error} />}

      {genMut.data && (
        <JsonViewer
          data={genMut.data}
          title={`Generated Run ${genMut.data.run_tag} (${genMut.data.profile}) in ${genMut.data.elapsed_seconds}s`}
        />
      )}
    </div>
  );
}
