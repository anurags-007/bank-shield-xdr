import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, CheckCircle2, KeyRound, Lock, LogOut, RefreshCw, Shield, Unlock, UserPlus } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  PermissionGuard,
  RuntimeModeBadge,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

interface AdminUsersViewProps {
  currentUser: UserSummary;
}

export function AdminUsersView({ currentUser }: AdminUsersViewProps) {
  const qc = useQueryClient();
  const canReadUsers = currentUser.permissions.includes("users:read");
  const canWriteUsers = currentUser.permissions.includes("users:write");
  const canReadRoles = currentUser.permissions.includes("roles:read");

  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [selectedRole, setSelectedRole] = useState("soc_analyst_l1");
  const [requireRotation, setRequireRotation] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  const [resetTarget, setResetTarget] = useState<UserSummary | null>(null);
  const [resetPasswordVal, setResetPasswordVal] = useState("");

  const usersQuery = useQuery({
    queryKey: ["users", 1],
    queryFn: () => api.listUsers(1, 50),
    enabled: canReadUsers,
  });

  const rolesQuery = useQuery({
    queryKey: ["roles"],
    queryFn: api.listRoles,
    enabled: canReadRoles,
  });

  const createMutation = useMutation({
    mutationFn: api.createUser,
    onSuccess: (created) => {
      setEmail("");
      setFullName("");
      setPassword("");
      setFormError(null);
      setActionBanner(`Operator account created: ${created.email}`);
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["system-health-deep"] });
    },
    onError: (err: Error) => setFormError(err.message),
  });

  const lockMutation = useMutation({
    mutationFn: ({ id, lock }: { id: string; lock: boolean }) =>
      lock ? api.lockUser(id) : api.unlockUser(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });

  const activeMutation = useMutation({
    mutationFn: ({ id, enable }: { id: string; enable: boolean }) =>
      enable ? api.enableUser(id) : api.disableUser(id),
    onSuccess: (u) => {
      setActionBanner(`Account ${u.email} ${u.is_active ? "enabled" : "disabled"}.`);
      qc.invalidateQueries({ queryKey: ["users"] });
    },
  });

  const revokeSessionsMutation = useMutation({
    mutationFn: (id: string) => api.revokeUserSessions(id),
    onSuccess: (res) => {
      setActionBanner(`Revoked ${res.sessions_revoked} active session(s).`);
      qc.invalidateQueries({ queryKey: ["users"] });
    },
  });

  const adminResetMutation = useMutation({
    mutationFn: ({ id, pwd }: { id: string; pwd: string }) =>
      api.adminResetPassword(id, pwd, true),
    onSuccess: (u) => {
      setActionBanner(
        `Password reset for ${u.email}. Rotation required on next login and prior sessions revoked.`,
      );
      setResetTarget(null);
      setResetPasswordVal("");
      setFormError(null);
      qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (err: Error) => setFormError(err.message),
  });

  const legacyRotationMutation = useMutation({
    mutationFn: api.enforceLegacySeededRotation,
    onSuccess: (res) => {
      setActionBanner(
        `Flagged ${res.flagged_users} legacy seeded account(s) for rotation and revoked ${res.revoked_sessions} session(s).`,
      );
      qc.invalidateQueries({ queryKey: ["users"] });
    },
  });

  if (!canReadUsers && !canReadRoles) {
    return (
      <PermissionGuard user={currentUser} required={["users:read", "roles:read"]}>
        <></>
      </PermissionGuard>
    );
  }

  function handleCreate(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    createMutation.mutate({
      email,
      full_name: fullName,
      password,
      role_names: [selectedRole],
      is_synthetic: false,
      require_password_rotation: requireRotation,
    });
  }

  const userCols: DataColumn<UserSummary>[] = [
    { key: "email", header: "Email", mono: true, render: (u) => u.email },
    { key: "name", header: "Full Name", render: (u) => u.full_name },
    { key: "roles", header: "Roles", mono: true, render: (u) => u.roles.join(", ") },
    {
      key: "mfa",
      header: "MFA",
      render: (u) => <StatusBadge status={u.mfa_enabled ? "ACTIVE" : "NOT_CONFIGURED"} />,
    },
    {
      key: "status",
      header: "Status",
      render: (u) => (
        <div className="flex flex-wrap items-center gap-1">
          <StatusBadge
            status={!u.is_active ? "REJECTED" : u.is_locked ? "BLOCKED" : "ACTIVE"}
          />
          {u.must_rotate_password && (
            <span className="rounded border border-bs-high/40 bg-bs-high/10 px-1.5 py-0.5 font-mono text-[10px] text-bs-high">
              ROTATE PWD
            </span>
          )}
        </div>
      ),
    },
    ...(canWriteUsers
      ? [
          {
            key: "actions",
            header: "Actions",
            align: "right" as const,
            render: (u: UserSummary) =>
              u.id !== currentUser.id ? (
                <div className="inline-flex flex-wrap items-center justify-end gap-1">
                  <button
                    type="button"
                    onClick={() => lockMutation.mutate({ id: u.id, lock: !u.is_locked })}
                    className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-0.5 text-[11px] hover:bg-bs-hover"
                  >
                    {u.is_locked ? (
                      <>
                        <Unlock className="w-3 h-3 text-bs-success" /> Unlock
                      </>
                    ) : (
                      <>
                        <Lock className="w-3 h-3 text-bs-high" /> Lock
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => activeMutation.mutate({ id: u.id, enable: !u.is_active })}
                    className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-0.5 text-[11px] hover:bg-bs-hover"
                  >
                    {u.is_active ? (
                      <>
                        <Ban className="w-3 h-3 text-bs-critical" /> Disable
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-bs-success" /> Enable
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => setResetTarget(u)}
                    className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-0.5 text-[11px] hover:bg-bs-hover"
                  >
                    <KeyRound className="w-3 h-3 text-bs-accent" /> Reset Pwd
                  </button>
                  <button
                    type="button"
                    onClick={() => revokeSessionsMutation.mutate(u.id)}
                    className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-0.5 text-[11px] hover:bg-bs-hover"
                  >
                    <LogOut className="w-3 h-3 text-bs-secondary" /> Revoke
                  </button>
                </div>
              ) : null,
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Administration — Identity & 12-Role RBAC"
        subtitle="Individual operator credentials, server-side Maker/Checker separation of duties, MFA enforcement, and session lifecycle governance."
        badge={<RuntimeModeBadge />}
        actions={
          canWriteUsers ? (
            <button
              type="button"
              onClick={() => legacyRotationMutation.mutate()}
              disabled={legacyRotationMutation.isPending}
              className="inline-flex items-center gap-1.5 rounded border border-bs-high/40 bg-bs-high/10 px-3 py-1.5 text-xs font-medium text-bs-high hover:bg-bs-high/20"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Flag Legacy Seeded Passwords for Rotation
            </button>
          ) : undefined
        }
      />

      {actionBanner && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-primary">
          {actionBanner}
        </div>
      )}

      {canWriteUsers && resetTarget && (
        <DashboardPanel
          title={`Reset Password — ${resetTarget.email}`}
          subtitle="Revokes all active sessions for the user and marks the account for rotation on next sign-in."
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              adminResetMutation.mutate({ id: resetTarget.id, pwd: resetPasswordVal });
            }}
            className="flex flex-wrap items-center gap-2 text-xs"
          >
            <input
              type="password"
              required
              minLength={12}
              placeholder="New temporary password (min 12 chars)"
              value={resetPasswordVal}
              onChange={(e) => setResetPasswordVal(e.target.value)}
              className="flex-1 min-w-[240px] rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
            />
            <button
              type="submit"
              disabled={adminResetMutation.isPending}
              className="rounded bg-bs-accent hover:opacity-90 px-4 py-1.5 font-semibold text-white"
            >
              Apply Reset
            </button>
            <button
              type="button"
              onClick={() => {
                setResetTarget(null);
                setResetPasswordVal("");
              }}
              className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-secondary"
            >
              Cancel
            </button>
          </form>
        </DashboardPanel>
      )}

      {canWriteUsers && (
        <DashboardPanel
          title="Create Individual Operator Account"
          headerActions={<UserPlus className="w-4 h-4 text-bs-accent" />}
        >
          <form onSubmit={handleCreate} className="space-y-3 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
              <input
                type="email"
                required
                placeholder="analyst@bankshield.local"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
              />
              <input
                type="text"
                required
                placeholder="Full Name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
              />
              <input
                type="password"
                required
                minLength={12}
                placeholder="Strong password (min 12 chars)"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 font-mono text-bs-primary"
              />
              <select
                value={selectedRole}
                onChange={(e) => setSelectedRole(e.target.value)}
                className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-bs-primary"
              >
                {(rolesQuery.data || []).map((r) => (
                  <option key={r.id} value={r.name}>
                    {r.display_name} ({r.name})
                  </option>
                ))}
              </select>
            </div>
            <label className="inline-flex items-center gap-2 text-xs text-bs-secondary">
              <input
                type="checkbox"
                checked={requireRotation}
                onChange={(e) => setRequireRotation(e.target.checked)}
              />
              Require operator password rotation on first login
            </label>
            {formError && <p className="text-xs text-bs-critical">{formError}</p>}
            <div>
              <button
                type="submit"
                disabled={createMutation.isPending}
                className="rounded bg-bs-accent hover:opacity-90 px-4 py-1.5 font-semibold text-white"
              >
                {createMutation.isPending ? "Creating..." : "Create Operator"}
              </button>
            </div>
          </form>
        </DashboardPanel>
      )}

      {canReadUsers && (
        <DashboardPanel
          title={`Registered Operator Accounts (${usersQuery.data?.total ?? 0})`}
          noPadding
        >
          <DataTable
            rows={usersQuery.data?.items || []}
            columns={userCols}
            rowKey={(u) => u.id}
          />
        </DashboardPanel>
      )}

      {canReadRoles && rolesQuery.data && (
        <DashboardPanel
          title={`12-Role RBAC Matrix (${rolesQuery.data.length} Roles)`}
          headerActions={<Shield className="w-4 h-4 text-bs-accent" />}
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            {rolesQuery.data.map((r) => (
              <div key={r.id} className="soc-panel-elevated p-3 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-bs-primary">{r.display_name}</span>
                  <span className="font-mono text-[11px] text-bs-accent">{r.name}</span>
                </div>
                <p className="text-[11px] text-bs-secondary">{r.description}</p>
                <div className="flex flex-wrap gap-1 pt-1">
                  {r.permissions.map((p) => (
                    <span
                      key={p}
                      className="rounded border border-bs-border bg-bs-panel px-1.5 py-0.5 font-mono text-[10px] text-bs-secondary"
                    >
                      {p}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </DashboardPanel>
      )}
    </div>
  );
}
