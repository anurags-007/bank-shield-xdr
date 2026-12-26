import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Shield, Unlock, UserPlus } from "lucide-react";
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
      <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-sm text-amber-300">
        Access Restricted: Your active role(s) ({currentUser.roles.join(", ")}) do not include
        <code className="mx-1">users:read</code> or <code>roles:read</code> permissions.
      </div>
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

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold">Administration — Identity & 12-Role RBAC</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Least-privilege governance with server-side Maker/Checker separation of duties.
        </p>
      </div>

      {canWriteUsers && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold">
            <UserPlus className="w-4 h-4 text-sky-400" />
            Create Synthetic Lab User
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="email"
              required
              placeholder="analyst@bankshield.local"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-xs"
            />
            <input
              type="text"
              required
              placeholder="Full Name"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-xs"
            />
            <input
              type="password"
              required
              minLength={12}
              placeholder="Min 12 chars password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-xs"
            />
            <select
              value={selectedRole}
              onChange={(e) => setSelectedRole(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-xs"
            >
              {(rolesQuery.data || []).map((r) => (
                <option key={r.id} value={r.name}>
                  {r.display_name} ({r.name})
                </option>
              ))}
            </select>
          </div>
          {formError && <p className="text-xs text-rose-400">{formError}</p>}
          <button
            type="submit"
            disabled={createMutation.isPending}
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
          >
            {createMutation.isPending ? "Creating..." : "Create User"}
          </button>
        </form>
      )}

      {canReadUsers && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5">
          <h3 className="text-sm font-semibold mb-3">
            Registered Lab Accounts ({usersQuery.data?.total ?? 0})
          </h3>
          {usersQuery.isLoading ? (
            <p className="text-xs text-slate-400">Loading users...</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 dark:border-soc-border text-slate-500 dark:text-slate-400">
                  <tr>
                    <th className="py-2 pr-4">Email</th>
                    <th className="py-2 pr-4">Name</th>
                    <th className="py-2 pr-4">Roles</th>
                    <th className="py-2 pr-4">MFA</th>
                    <th className="py-2 pr-4">Status</th>
                    {canWriteUsers && <th className="py-2">Actions</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-soc-border">
                  {(usersQuery.data?.items || []).map((u) => (
                    <tr key={u.id}>
                      <td className="py-2.5 pr-4 font-mono">{u.email}</td>
                      <td className="py-2.5 pr-4">{u.full_name}</td>
                      <td className="py-2.5 pr-4 font-mono text-[11px]">{u.roles.join(", ")}</td>
                      <td className="py-2.5 pr-4">{u.mfa_enabled ? "Enabled" : "Off"}</td>
                      <td className="py-2.5 pr-4">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            u.is_locked
                              ? "bg-rose-500/15 text-rose-400"
                              : "bg-emerald-500/15 text-emerald-400"
                          }`}
                        >
                          {u.is_locked ? "LOCKED" : "ACTIVE"}
                        </span>
                      </td>
                      {canWriteUsers && (
                        <td className="py-2.5">
                          {u.id !== currentUser.id && (
                            <button
                              onClick={() => lockMutation.mutate({ id: u.id, lock: !u.is_locked })}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-soc-panel"
                            >
                              {u.is_locked ? (
                                <>
                                  <Unlock className="w-3 h-3" /> Unlock
                                </>
                              ) : (
                                <>
                                  <Lock className="w-3 h-3" /> Lock
                                </>
                              )}
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {canReadRoles && rolesQuery.data && (
        <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-5">
          <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <Shield className="w-4 h-4 text-sky-400" />
            12-Role RBAC Matrix ({rolesQuery.data.length} Roles)
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {rolesQuery.data.map((r) => (
              <div
                key={r.id}
                className="rounded-lg border border-slate-200 dark:border-soc-border p-3 bg-slate-50/50 dark:bg-soc-panel/40"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold">{r.display_name}</span>
                  <span className="font-mono text-[11px] text-sky-400">{r.name}</span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{r.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  {r.permissions.map((p) => (
                    <span
                      key={p}
                      className="rounded bg-slate-200 dark:bg-soc-bg px-1.5 py-0.5 font-mono text-[10px]"
                    >
                      {p}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
