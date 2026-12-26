import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Shield, Unlock, UserPlus } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  PermissionGuard,
  SimulationIndicator,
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
  const [formError, setFormError] = useState<string | null>(null);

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
    onSuccess: () => {
      setEmail("");
      setFullName("");
      setPassword("");
      setFormError(null);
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
      render: (u) => <StatusBadge status={u.is_locked ? "BLOCKED" : "ACTIVE"} />,
    },
    ...(canWriteUsers
      ? [
          {
            key: "actions",
            header: "Actions",
            align: "right" as const,
            render: (u: UserSummary) =>
              u.id !== currentUser.id ? (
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
              ) : null,
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Administration — Identity & 12-Role RBAC"
        subtitle="Least-privilege governance with server-side Maker/Checker separation of duties and automatic RBAC cache invalidation."
        badge={<SimulationIndicator />}
      />

      {canWriteUsers && (
        <DashboardPanel
          title="Create Synthetic Lab User"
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
                placeholder="Min 12 chars password"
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
            {formError && <p className="text-xs text-bs-critical">{formError}</p>}
            <button
              type="submit"
              disabled={createMutation.isPending}
              className="rounded bg-bs-accent hover:opacity-90 px-4 py-1.5 font-semibold text-white"
            >
              {createMutation.isPending ? "Creating..." : "Create User"}
            </button>
          </form>
        </DashboardPanel>
      )}

      {canReadUsers && (
        <DashboardPanel
          title={`Registered Lab Accounts (${usersQuery.data?.total ?? 0})`}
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
