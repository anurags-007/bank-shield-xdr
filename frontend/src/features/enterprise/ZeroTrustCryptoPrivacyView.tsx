import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, Lock, ShieldCheck, UserCheck } from "lucide-react";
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
      <div>
        <h1 className="text-lg font-bold flex items-center gap-2">
          <KeyRound className="w-5 h-5 text-sky-400" />
          Zero Trust, PAM, AES-256-GCM Vault, Merkle Anchors & DPDP Privacy
        </h1>
        <p className="text-xs text-slate-400">
          Deterministic policy gates · Cryptography via AES-256-GCM & HMAC-SHA256
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs text-sky-300">
          {msg}
        </div>
      )}

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> Deterministic Zero Trust Policy
            Engine
          </h2>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <label className="space-y-1">
              <span className="text-slate-400">Device Trust (0-100)</span>
              <input
                type="number"
                step="5"
                min="0"
                max="100"
                value={deviceTrust}
                onChange={(e) => setDeviceTrust(Number(e.target.value))}
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-400">Entity Risk (0-100)</span>
              <input
                type="number"
                min="0"
                max="100"
                value={entityRisk}
                onChange={(e) => setEntityRisk(Number(e.target.value))}
                className="w-full rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1"
              />
            </label>
          </div>
          <button
            onClick={() => ztMut.mutate()}
            className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
          >
            Evaluate Access Policy
          </button>

          <hr className="border-slate-200 dark:border-soc-border" />
          <h3 className="text-xs font-semibold flex items-center gap-1.5">
            <UserCheck className="w-3.5 h-3.5 text-sky-400" /> JIT Privileged Access & Reviews
          </h3>
          <div className="flex flex-wrap gap-2">
            <input
              value={jitPriv}
              onChange={(e) => setJitPriv(e.target.value)}
              className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
            />
            <button
              onClick={() => jitMut.mutate()}
              className="rounded bg-amber-600 px-2.5 py-1 text-xs text-white"
            >
              Request JIT
            </button>
            <button
              onClick={() => reviewMut.mutate()}
              className="rounded bg-slate-700 px-2.5 py-1 text-xs text-white"
            >
              Run Access Review
            </button>
          </div>
          <div className="text-[11px] text-slate-400">
            Active Grants: {pamQ.data?.grants?.length ?? 0} · Reviews: {pamQ.data?.reviews?.length ?? 0}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <Lock className="w-4 h-4 text-sky-400" /> Cryptographic Keys & Signed Merkle Audit
            Checkpoints
          </h2>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => rotateMut.mutate()}
              className="rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-medium text-white"
            >
              Rotate VAULT_AES_GCM Key
            </button>
            <button
              onClick={() => chkMut.mutate()}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white"
            >
              Create Signed Merkle Checkpoint
            </button>
          </div>
          <div className="text-xs space-y-1 max-h-40 overflow-y-auto">
            {(cryptoQ.data?.keys || []).map((k) => (
              <div
                key={String(k.key_id)}
                className="flex justify-between border-b border-slate-100 dark:border-soc-border/40 py-1"
              >
                <span className="font-mono">{String(k.key_id)}</span>
                <span className="text-slate-400">
                  {String(k.purpose)} · v{String(k.version)} · {String(k.status)}
                </span>
              </div>
            ))}
          </div>
          <div className="text-xs">
            Signed Checkpoints ({cryptoQ.data?.checkpoints?.length ?? 0}) · Encrypted Vault Blobs:{" "}
            {cryptoQ.data?.encrypted_evidence?.length ?? 0}
          </div>
        </div>
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">DPDP Act Data Privacy & Legal-Hold Governance</h2>
          <div className="flex gap-2">
            <input
              value={subjectRef}
              onChange={(e) => setSubjectRef(e.target.value)}
              className="flex-1 rounded border border-slate-300 dark:border-soc-border bg-transparent px-2 py-1 text-xs"
              placeholder="Customer reference"
            />
            <button
              onClick={() => dpdpMut.mutate()}
              className="rounded bg-sky-600 px-3 py-1 text-xs text-white"
            >
              Simulate Erasure Request
            </button>
          </div>
          <div className="space-y-1 text-xs max-h-36 overflow-y-auto">
            {(privQ.data?.subject_requests || []).map((q) => (
              <div
                key={String(q.id)}
                className="flex justify-between rounded bg-slate-900/30 px-2 py-1"
              >
                <span className="font-mono">{String(q.request_code)}</span>
                <span className="text-amber-300">{String(q.status)}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Assets, Config Drift & Control Tests</h2>
            <div className="flex gap-1.5">
              <button
                onClick={() => driftMut.mutate()}
                className="rounded bg-slate-700 px-2.5 py-1 text-xs text-white"
              >
                Scan Drift
              </button>
              <button
                onClick={() => testCtrlMut.mutate()}
                className="rounded bg-emerald-600 px-2.5 py-1 text-xs text-white"
              >
                Run Control Tests
              </button>
            </div>
          </div>
          <div className="text-xs text-slate-400">
            Assets Tracked: {driftQ.data?.assets?.length ?? 0} · Drift Findings:{" "}
            {driftQ.data?.drift_findings?.length ?? 0}
          </div>
          <div className="space-y-1 text-xs max-h-36 overflow-y-auto">
            {(driftQ.data?.control_tests || []).map((t) => (
              <div
                key={String(t.test_code)}
                className="flex items-center justify-between border-b border-slate-100 dark:border-soc-border/40 py-1"
              >
                <span>
                  <CheckCircle2 className="w-3 h-3 inline mr-1 text-emerald-400" />
                  <strong className="font-mono">{String(t.test_code)}</strong>{" "}
                  {String(t.actual_result)}
                </span>
                <span className="text-[10px] text-slate-400">{String(t.limitations)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
