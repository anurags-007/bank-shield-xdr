import { useState, type FormEvent } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { KeyRound, Lock, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  RuntimeModeBadge,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { MfaSetupResponse, SessionSummary, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface MfaSettingsViewProps {
  currentUser: UserSummary;
  onUserUpdated: () => void;
}

export function MfaSettingsView({ currentUser, onUserUpdated }: MfaSettingsViewProps) {
  const { timezone } = useSocWorkspace();
  const [setupData, setSetupData] = useState<MfaSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [stepUpPassword, setStepUpPassword] = useState("");
  const [stepUpTotp, setStepUpTotp] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [curPassword, setCurPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwdStatus, setPwdStatus] = useState<string | null>(null);
  const [pwdError, setPwdError] = useState<string | null>(null);

  const [regenPassword, setRegenPassword] = useState("");
  const [regenTotp, setRegenTotp] = useState("");

  const sessionsQuery = useQuery({
    queryKey: ["my-sessions"],
    queryFn: api.listSessions,
  });

  const setupMutation = useMutation({
    mutationFn: () =>
      currentUser.mfa_enabled
        ? api.setupMfa({
            current_password: stepUpPassword || undefined,
            current_totp_code: stepUpTotp || undefined,
          })
        : api.setupMfa(),
    onSuccess: (data) => {
      setSetupData(data);
      setStatusMsg(null);
      setErrorMsg(null);
      setStepUpPassword("");
      setStepUpTotp("");
    },
    onError: (err: Error) => {
      setErrorMsg(err.message);
      setStatusMsg(null);
    },
  });

  const verifyMutation = useMutation({
    mutationFn: api.verifyMfa,
    onSuccess: (res) => {
      setStatusMsg(
        "TOTP MFA successfully enabled. Store the single-use recovery codes below in a secure vault.",
      );
      setErrorMsg(null);
      if (res.recovery_codes?.length) {
        setRecoveryCodes(res.recovery_codes);
      }
      setSetupData(null);
      setCode("");
      onUserUpdated();
    },
    onError: (err: Error) => {
      setErrorMsg(err.message);
      setStatusMsg(null);
    },
  });

  const regenMutation = useMutation({
    mutationFn: () =>
      api.regenerateRecoveryCodes({
        current_password: regenPassword,
        current_totp_code: regenTotp,
      }),
    onSuccess: (res) => {
      setRecoveryCodes(res.recovery_codes);
      setRegenPassword("");
      setRegenTotp("");
      setStatusMsg("New single-use MFA recovery codes generated. Prior recovery codes are invalidated.");
      setErrorMsg(null);
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const pwdMutation = useMutation({
    mutationFn: () =>
      api.changePassword({
        current_password: curPassword,
        new_password: newPassword,
      }),
    onSuccess: (res) => {
      setPwdStatus(
        res.password_changed
          ? "Password rotated successfully. Prior sibling sessions revoked."
          : "Password update submitted.",
      );
      setPwdError(null);
      setCurPassword("");
      setNewPassword("");
      setConfirmPassword("");
      sessionsQuery.refetch();
      onUserUpdated();
    },
    onError: (err: Error) => {
      setPwdError(err.message);
      setPwdStatus(null);
    },
  });

  const revokeMutation = useMutation({
    mutationFn: api.revokeSession,
    onSuccess: () => sessionsQuery.refetch(),
  });

  function handleVerify(e: FormEvent) {
    e.preventDefault();
    verifyMutation.mutate(code);
  }

  function handlePasswordChange(e: FormEvent) {
    e.preventDefault();
    setPwdError(null);
    setPwdStatus(null);
    if (newPassword !== confirmPassword) {
      setPwdError("New password and confirmation do not match.");
      return;
    }
    pwdMutation.mutate();
  }

  const sessCols: DataColumn<SessionSummary>[] = [
    { key: "ip", header: "IP Address", mono: true, render: (s) => s.ip_address },
    {
      key: "seen",
      header: `Last Seen (${timezone === "Asia/Kolkata" ? "IST" : "UTC"})`,
      mono: true,
      render: (s) => formatTimestamp(s.last_seen_at, timezone),
    },
    {
      key: "status",
      header: "Session Status",
      render: (s) => <StatusBadge status={s.is_revoked ? "REJECTED" : "ACTIVE"} />,
    },
    {
      key: "action",
      header: "Revocation",
      align: "right",
      render: (s) =>
        !s.is_revoked ? (
          <button
            type="button"
            onClick={() => revokeMutation.mutate(s.id)}
            className="inline-flex items-center gap-1 rounded border border-bs-critical/40 bg-bs-critical/10 px-2 py-0.5 text-[11px] text-bs-critical hover:bg-bs-critical/20"
          >
            <Trash2 className="w-3 h-3" /> Revoke
          </button>
        ) : (
          <span className="font-mono text-[11px] text-bs-muted">{s.revoked_reason || "Revoked"}</span>
        ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Operator Security — TOTP MFA, Recovery Codes & Sessions"
        subtitle="Manage RFC 6238 TOTP MFA enrollment, hashed single-use recovery codes, password rotation, and active refresh token families."
        badge={<RuntimeModeBadge />}
      />

      {(currentUser.must_rotate_password || !currentUser.mfa_enabled) && (
        <div className="rounded-lg border border-bs-high/50 bg-bs-high/10 p-3 text-xs text-bs-primary space-y-1">
          {currentUser.must_rotate_password && (
            <p className="font-semibold text-bs-high">
              Mandatory password rotation required before continuing full SOC operations.
            </p>
          )}
          {!currentUser.mfa_enabled && (
            <p className="text-bs-secondary">
              Privileged LIVE accounts require TOTP MFA enrollment before protected operations unlock.
            </p>
          )}
        </div>
      )}

      <DashboardPanel
        title="Multi-Factor Authentication (TOTP)"
        headerActions={
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-bs-accent" />
            <StatusBadge status={currentUser.mfa_enabled ? "ACTIVE" : "PENDING"} />
            {!currentUser.mfa_enabled && (
              <button
                type="button"
                onClick={() => setupMutation.mutate()}
                className="rounded bg-bs-accent hover:opacity-90 px-3 py-1 text-xs font-semibold text-white"
              >
                Enroll TOTP MFA
              </button>
            )}
          </div>
        }
      >
        {currentUser.mfa_enabled && !setupData && (
          <div className="mb-3 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="soc-panel-elevated p-3 space-y-2">
              <div className="font-semibold text-bs-primary flex items-center gap-1.5">
                <RefreshCw className="w-3.5 h-3.5 text-bs-accent" /> Rotate TOTP MFA Secret (Step-Up Required)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <input
                  type="password"
                  placeholder="Current password"
                  value={stepUpPassword}
                  onChange={(e) => setStepUpPassword(e.target.value)}
                  className="rounded border border-bs-border bg-bs-panel px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  placeholder="Current 6-digit TOTP"
                  value={stepUpTotp}
                  onChange={(e) => setStepUpTotp(e.target.value)}
                  className="rounded border border-bs-border bg-bs-panel px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <button
                  type="button"
                  onClick={() => setupMutation.mutate()}
                  disabled={setupMutation.isPending || !stepUpPassword || !stepUpTotp}
                  className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-3 py-1.5 font-semibold text-white"
                >
                  Rotate MFA Secret
                </button>
              </div>
            </div>

            <div className="soc-panel-elevated p-3 space-y-2">
              <div className="font-semibold text-bs-primary flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-bs-success" /> Regenerate Single-Use Recovery Codes
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <input
                  type="password"
                  placeholder="Current password"
                  value={regenPassword}
                  onChange={(e) => setRegenPassword(e.target.value)}
                  className="rounded border border-bs-border bg-bs-panel px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  placeholder="Current 6-digit TOTP"
                  value={regenTotp}
                  onChange={(e) => setRegenTotp(e.target.value)}
                  className="rounded border border-bs-border bg-bs-panel px-2.5 py-1.5 font-mono text-bs-primary"
                />
                <button
                  type="button"
                  onClick={() => regenMutation.mutate()}
                  disabled={regenMutation.isPending || !regenPassword || !regenTotp}
                  className="rounded border border-bs-accent/50 bg-bs-accent/15 hover:bg-bs-accent/25 disabled:opacity-40 px-3 py-1.5 font-semibold text-bs-accent"
                >
                  Regenerate Codes
                </button>
              </div>
            </div>
          </div>
        )}

        {setupData && (
          <form onSubmit={handleVerify} className="soc-panel-elevated p-3.5 space-y-2.5 text-xs">
            <p className="text-bs-primary">
              Add this Base32 secret to your authenticator app:{" "}
              <code className="font-mono font-bold text-bs-accent">{setupData.secret}</code>
            </p>
            <p className="text-[11px] font-mono break-all text-bs-muted">{setupData.provisioning_uri}</p>
            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="Enter 6-digit code"
                className="rounded border border-bs-border bg-bs-panel px-3 py-1.5 font-mono text-bs-primary"
              />
              <button
                type="submit"
                className="rounded bg-bs-success hover:opacity-90 px-3 py-1.5 font-semibold text-white"
              >
                Verify & Enable
              </button>
            </div>
          </form>
        )}

        {recoveryCodes && (
          <div className="mt-3 rounded border border-bs-high/50 bg-bs-elevated p-3.5 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-bs-high">
                Single-Use MFA Recovery Codes (Shown Once Only — Store Offline)
              </span>
              <button
                type="button"
                onClick={() => setRecoveryCodes(null)}
                className="text-[11px] text-bs-secondary hover:text-bs-primary"
              >
                Dismiss
              </button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-bs-accent">
              {recoveryCodes.map((rc) => (
                <div
                  key={rc}
                  className="rounded border border-bs-border bg-bs-panel px-2 py-1 text-center select-all"
                >
                  {rc}
                </div>
              ))}
            </div>
          </div>
        )}

        {statusMsg && <p className="mt-2 text-xs text-bs-success">{statusMsg}</p>}
        {errorMsg && <p className="mt-2 text-xs text-bs-critical">{errorMsg}</p>}
      </DashboardPanel>

      <DashboardPanel
        title="Password Rotation"
        subtitle="Minimum 12 characters, mixed character classes, no common or email-derived passwords"
        headerActions={<Lock className="w-4 h-4 text-bs-accent" />}
      >
        <form onSubmit={handlePasswordChange} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            <input
              type="password"
              required
              placeholder="Current password"
              value={curPassword}
              onChange={(e) => setCurPassword(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
            />
            <input
              type="password"
              required
              minLength={12}
              placeholder="New strong password (min 12 chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
            />
            <input
              type="password"
              required
              minLength={12}
              placeholder="Confirm new password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
            />
          </div>
          {pwdStatus && <p className="text-xs text-bs-success">{pwdStatus}</p>}
          {pwdError && <p className="text-xs text-bs-critical">{pwdError}</p>}
          <button
            type="submit"
            disabled={pwdMutation.isPending}
            className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-4 py-1.5 font-semibold text-white"
          >
            {pwdMutation.isPending ? "Rotating Password..." : "Rotate Password"}
          </button>
        </form>
      </DashboardPanel>

      <DashboardPanel title="Recent Operator Sessions" noPadding>
        <DataTable rows={sessionsQuery.data || []} columns={sessCols} rowKey={(s) => s.id} />
      </DashboardPanel>
    </div>
  );
}
