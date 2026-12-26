import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, Lock, ShieldCheck, UserCheck } from "lucide-react";
import {
  DashboardPanel,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function ZeroTrustCryptoPrivacyView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [msg, setMsg] = useState("");
  const [deviceTrust, setDeviceTrust] = useState(85);
  const [entityRisk, setEntityRisk] = useState(25);
  const [jitPriv, setJitPriv] = useState("forensics:export");
  const [subjectRef, setSubjectRef] = useState("CUST-SYN-0001");

  const pamQ = useQuery({ queryKey: ["p9-pam"], queryFn: api.listPrivilegedAccess });
  const cryptoQ = useQuery({ queryKey: ["p9-crypto"], queryFn: api.listKeysAndVault });
  const privQ = useQuery({ queryKey: ["p9-priv"], queryFn: api.getPrivacyOverview });
  const driftQ = useQuery({ queryKey: ["p9-drift"], queryFn: api.listAssetsAndDrift });

  const ztMut = useMutation({
    mutationFn: () =>
      api.evaluateZeroTrust({
        roles: currentUser.roles.length ? currentUser.roles : ["soc_manager"],
        mfa_verified: true,
        session_age_minutes: 30,
        device_trust_score: deviceTrust,
        entity_risk_score: entityRisk,
        resource_sensitivity: "HIGHLY_RESTRICTED",
        requested_action: "APPROVE",
      }),
    onSuccess: (res) =>
      setMsg(`Zero Trust Decision: ${res.decision} (${res.reasons.join("; ")})`),
    onError: (e: Error) => setMsg(e.message),
  });

  const jitMut = useMutation({
    mutationFn: () =>
      api.requestJitAccess({
        target_privilege: jitPriv,
        grant_type: "JIT_STANDARD",
        reason: "Authorized forensic vault inspection in lab",
        duration_minutes: 30,
      }),
    onSuccess: (res) => {
      setMsg(`JIT Request ${String(res.grant_code)} created (${String(res.status)})`);
      qc.invalidateQueries({ queryKey: ["p9-pam"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const reviewMut = useMutation({
    mutationFn: api.runAccessReview,
    onSuccess: (res) => {
      setMsg(
        `Access Review ${String(res.review_code)} complete: ${String(res.users_reviewed)} users reviewed.`,
      );
      qc.invalidateQueries({ queryKey: ["p9-pam"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const rotateMut = useMutation({
    mutationFn: () => api.rotateEncryptionKey("VAULT_AES_GCM"),
    onSuccess: (res) => {
      setMsg(`Rotated ${String(res.purpose)} -> ${String(res.key_id)} (v${String(res.version)})`);
      qc.invalidateQueries({ queryKey: ["p9-crypto"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const chkMut = useMutation({
    mutationFn: api.createAuditCheckpoint,
    onSuccess: (res) => {
      setMsg(
        `Signed Merkle Checkpoint ${String(res.checkpoint_code)} (root=${String(res.merkle_root_sha256).slice(0, 16)}...)`,
      );
      qc.invalidateQueries({ queryKey: ["p9-crypto"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const dpdpMut = useMutation({
    mutationFn: () => api.submitPrivacySubjectRequest("ERASURE", subjectRef),
    onSuccess: (res) => {
      setMsg(
        `DPDP Request ${String(res.request_code)}: ${String(res.status)} ${res.blocked_reason ? `— ${String(res.blocked_reason)}` : ""}`,
      );
      qc.invalidateQueries({ queryKey: ["p9-priv"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const driftMut = useMutation({
    mutationFn: api.runConfigDriftScan,
    onSuccess: (res) => {
      setMsg(`Configuration Drift Scan finished: ${String(res.drift_count)} findings.`);
      qc.invalidateQueries({ queryKey: ["p9-drift"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const testCtrlMut = useMutation({
    mutationFn: api.runControlTests,
    onSuccess: (res) => {
      setMsg(`Executed ${String(res.total)} automated security control assurance tests.`);
      qc.invalidateQueries({ queryKey: ["p9-drift"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  return (
    <div className="space-y-4">
      <PageHeader
        title="Zero Trust, PAM, AES-256-GCM Vault, Merkle Anchors & DPDP Privacy"
        subtitle="Deterministic Zero Trust policy gates · Authenticated AES-256-GCM vault & Ed25519 signed Merkle audit checkpoints."
        badge={<SimulationIndicator />}
        actions={<KeyRound className="w-4 h-4 text-bs-accent" />}
      />

      {msg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {msg}
        </div>
      )}

      <div className="grid lg:grid-cols-2 gap-4">
        <DashboardPanel
          title="Deterministic Zero Trust Policy Engine"
          headerActions={<ShieldCheck className="w-4 h-4 text-bs-success" />}
        >
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1">
                <span className="text-[11px] text-bs-muted">Device Trust (0–100)</span>
                <input
                  type="number"
                  step="5"
                  min="0"
                  max="100"
                  value={deviceTrust}
                  onChange={(e) => setDeviceTrust(Number(e.target.value))}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-bs-muted">Entity Risk (0–100)</span>
                <input
                  type="number"
                  min="0"
                  max="100"
                  value={entityRisk}
                  onChange={(e) => setEntityRisk(Number(e.target.value))}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                />
              </label>
            </div>
            <button
              type="button"
              onClick={() => ztMut.mutate()}
              className="rounded bg-bs-accent px-3 py-1.5 font-semibold text-white"
            >
              Evaluate Access Policy
            </button>

            <div className="pt-3 border-t border-bs-border space-y-2">
              <div className="text-xs font-semibold flex items-center gap-1.5 text-bs-primary">
                <UserCheck className="w-3.5 h-3.5 text-bs-accent" /> JIT Privileged Access & Reviews
              </div>
              <div className="flex flex-wrap gap-2">
                <input
                  value={jitPriv}
                  onChange={(e) => setJitPriv(e.target.value)}
                  className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1 font-mono text-bs-primary"
                />
                <button
                  type="button"
                  onClick={() => jitMut.mutate()}
                  className="rounded bg-bs-high px-2.5 py-1 font-semibold text-white"
                >
                  Request JIT
                </button>
                <button
                  type="button"
                  onClick={() => reviewMut.mutate()}
                  className="rounded border border-bs-border bg-bs-elevated hover:bg-bs-hover px-2.5 py-1 font-medium text-bs-primary"
                >
                  Run Access Review
                </button>
              </div>
              <div className="text-[11px] font-mono text-bs-muted">
                Active Grants: {pamQ.data?.grants?.length ?? 0} · Reviews: {pamQ.data?.reviews?.length ?? 0}
              </div>
            </div>
          </div>
        </DashboardPanel>

        <DashboardPanel
          title="Cryptographic Keys & Signed Merkle Audit Checkpoints"
          headerActions={<Lock className="w-4 h-4 text-bs-accent" />}
        >
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => rotateMut.mutate()}
                className="rounded bg-bs-high px-3 py-1.5 font-semibold text-white"
              >
                Rotate VAULT_AES_GCM Key
              </button>
              <button
                type="button"
                onClick={() => chkMut.mutate()}
                className="rounded bg-bs-success px-3 py-1.5 font-semibold text-white"
              >
                Create Signed Merkle Checkpoint
              </button>
            </div>
            <div className="space-y-1 max-h-40 overflow-y-auto">
              {(cryptoQ.data?.keys || []).map((k) => (
                <div
                  key={String(k.key_id)}
                  className="flex justify-between border-b border-bs-border/50 py-1"
                >
                  <span className="font-mono text-bs-primary">{String(k.key_id)}</span>
                  <span className="font-mono text-bs-muted">
                    {String(k.purpose)} · v{String(k.version)} · {String(k.status)}
                  </span>
                </div>
              ))}
            </div>
            <div className="font-mono text-[11px] text-bs-secondary">
              Signed Checkpoints: {cryptoQ.data?.checkpoints?.length ?? 0} · Encrypted Vault Blobs:{" "}
              {cryptoQ.data?.encrypted_evidence?.length ?? 0}
            </div>
          </div>
        </DashboardPanel>
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <DashboardPanel title="DPDP Act Data Privacy & Legal-Hold Governance">
          <div className="space-y-3 text-xs">
            <div className="flex gap-2">
              <input
                value={subjectRef}
                onChange={(e) => setSubjectRef(e.target.value)}
                className="flex-1 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                placeholder="Customer reference"
              />
              <button
                type="button"
                onClick={() => dpdpMut.mutate()}
                className="rounded bg-bs-accent px-3 py-1.5 font-semibold text-white"
              >
                Simulate Erasure Request
              </button>
            </div>
            <div className="space-y-1 max-h-36 overflow-y-auto">
              {(privQ.data?.subject_requests || []).map((q) => (
                <div key={String(q.id)} className="soc-panel-elevated flex justify-between px-2.5 py-1.5">
                  <span className="font-mono text-bs-primary">{String(q.request_code)}</span>
                  <StatusBadge status={String(q.status)} />
                </div>
              ))}
            </div>
          </div>
        </DashboardPanel>

        <DashboardPanel
          title="Assets, Config Drift & Automated Control Assurance"
          headerActions={
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => driftMut.mutate()}
                className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1 text-xs font-medium text-bs-primary hover:bg-bs-hover"
              >
                Scan Drift
              </button>
              <button
                type="button"
                onClick={() => testCtrlMut.mutate()}
                className="rounded bg-bs-success px-2.5 py-1 text-xs font-semibold text-white"
              >
                Run Control Tests
              </button>
            </div>
          }
        >
          <div className="space-y-2 text-xs">
            <div className="font-mono text-[11px] text-bs-muted">
              Assets Tracked: {driftQ.data?.assets?.length ?? 0} · Drift Findings:{" "}
              {driftQ.data?.drift_findings?.length ?? 0}
            </div>
            <div className="space-y-1 max-h-36 overflow-y-auto">
              {(driftQ.data?.control_tests || []).map((t) => (
                <div
                  key={String(t.test_code)}
                  className="flex items-center justify-between border-b border-bs-border/50 py-1"
                >
                  <span className="text-bs-primary">
                    <CheckCircle2 className="w-3 h-3 inline mr-1 text-bs-success" />
                    <strong className="font-mono">{String(t.test_code)}</strong>{" "}
                    {String(t.actual_result)}
                  </span>
                  <span className="text-[10px] text-bs-muted">{String(t.limitations)}</span>
                </div>
              ))}
            </div>
          </div>
        </DashboardPanel>
      </div>
    </div>
  );
}
