import { useState, type FormEvent } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { KeyRound, Trash2 } from "lucide-react";
import { api } from "../../services/api";
import type { MfaSetupResponse, UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";

interface MfaSettingsViewProps {
  currentUser: UserSummary;
  onUserUpdated: () => void;
}

export function MfaSettingsView({ currentUser, onUserUpdated }: MfaSettingsViewProps) {
  const [setupData, setSetupData] = useState<MfaSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const sessionsQuery = useQuery({
    queryKey: ["my-sessions"],
    queryFn: api.listSessions,
  });

  const setupMutation = useMutation({
    mutationFn: api.setupMfa,
    onSuccess: (data) => {
      setSetupData(data);
      setStatusMsg(null);
    },
  });

  const verifyMutation = useMutation({
    mutationFn: api.verifyMfa,
    onSuccess: () => {
      setStatusMsg("TOTP MFA successfully enabled on your account.");
      setSetupData(null);
      setCode("");
      onUserUpdated();
    },
    onError: (err: Error) => setStatusMsg(err.message),
  });

  const revokeMutation = useMutation({
    mutationFn: api.revokeSession,
    onSuccess: () => sessionsQuery.refetch(),
  });

  function handleVerify(e: FormEvent) {
    e.preventDefault();
    verifyMutation.mutate(code);
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold">Operator Security — TOTP MFA & Sessions</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Manage your multi-factor authentication secret and active refresh token families.
        </p>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <KeyRound className="w-4 h-4 text-sky-400" />
            TOTP MFA Status:{" "}
            <span className={currentUser.mfa_enabled ? "text-emerald-400" : "text-amber-400"}>
              {currentUser.mfa_enabled ? "ENABLED" : "NOT ENABLED"}
            </span>
          </div>
          <button
            onClick={() => setupMutation.mutate()}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
          >
            {currentUser.mfa_enabled ? "Rotate MFA Secret" : "Enroll TOTP MFA"}
          </button>
        </div>

        {setupData && (
          <form onSubmit={handleVerify} className="rounded-lg border border-sky-500/30 bg-sky-500/5 p-4 space-y-3">
            <p className="text-xs">
              Add this Base32 secret to your authenticator app:{" "}
              <code className="font-mono font-bold text-sky-400">{setupData.secret}</code>
            </p>
            <p className="text-[11px] font-mono break-all text-slate-400">{setupData.provisioning_uri}</p>
            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="Enter 6-digit code"
                className="rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-panel px-3 py-1.5 text-xs"
              />
              <button
                type="submit"
                className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                Verify & Enable
              </button>
            </div>
          </form>
        )}

        {statusMsg && <p className="text-xs text-sky-400">{statusMsg}</p>}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5">
        <h3 className="text-sm font-semibold mb-3">Recent Sessions</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-soc-border text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2 pr-3">IP Address</th>
                <th className="py-2 pr-3">Last Seen (IST)</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-soc-border">
              {(sessionsQuery.data || []).map((s) => (
                <tr key={s.id}>
                  <td className="py-2 pr-3 font-mono">{s.ip_address}</td>
                  <td className="py-2 pr-3">{formatTimestamp(s.last_seen_at)}</td>
                  <td className="py-2 pr-3">
                    {s.is_revoked ? `REVOKED (${s.revoked_reason || ""})` : "ACTIVE"}
                  </td>
                  <td className="py-2">
                    {!s.is_revoked && (
                      <button
                        onClick={() => revokeMutation.mutate(s.id)}
                        className="inline-flex items-center gap-1 rounded border border-rose-500/40 px-2 py-1 text-[11px] text-rose-400 hover:bg-rose-500/10"
                      >
                        <Trash2 className="w-3 h-3" /> Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
