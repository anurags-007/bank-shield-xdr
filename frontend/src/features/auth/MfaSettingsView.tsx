import { useState, type FormEvent } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { KeyRound, Trash2 } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  SimulationIndicator,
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
        title="Operator Security — TOTP MFA & Sessions"
        subtitle="Manage RFC 6238 TOTP MFA enrollment (with global monotonic step lock) and active refresh token families."
        badge={<SimulationIndicator />}
      />

      <DashboardPanel
        title="Multi-Factor Authentication (TOTP)"
        headerActions={
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-bs-accent" />
            <StatusBadge status={currentUser.mfa_enabled ? "ACTIVE" : "PENDING"} />
            <button
              type="button"
              onClick={() => setupMutation.mutate()}
              className="rounded bg-bs-accent hover:opacity-90 px-3 py-1 text-xs font-semibold text-white"
            >
              {currentUser.mfa_enabled ? "Rotate MFA Secret" : "Enroll TOTP MFA"}
            </button>
          </div>
        }
      >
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
        {statusMsg && <p className="mt-2 text-xs text-bs-accent">{statusMsg}</p>}
      </DashboardPanel>

      <DashboardPanel title="Recent Operator Sessions" noPadding>
        <DataTable rows={sessionsQuery.data || []} columns={sessCols} rowKey={(s) => s.id} />
      </DashboardPanel>
    </div>
  );
}
