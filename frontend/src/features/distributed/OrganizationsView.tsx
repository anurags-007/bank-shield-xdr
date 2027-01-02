import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Plus } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  LoadingSkeleton,
  PageHeader,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatTimestamp } from "../../utils/time";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";

export function OrganizationsView({ currentUser }: { currentUser: UserSummary }) {
  const { timezone } = useSocWorkspace();
  const queryClient = useQueryClient();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [retentionDays, setRetentionDays] = useState(90);
  const [errMsg, setErrMsg] = useState("");

  const orgsQuery = useQuery({
    queryKey: ["distributed-organizations"],
    queryFn: api.listOrganizations,
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createOrganization({
        slug: slug.trim().toLowerCase(),
        name: name.trim(),
        retention_days: retentionDays,
      }),
    onSuccess: () => {
      setSlug("");
      setName("");
      setErrMsg("");
      queryClient.invalidateQueries({ queryKey: ["distributed-organizations"] });
    },
    onError: (err: unknown) => setErrMsg(err instanceof Error ? err.message : "Failed to create org"),
  });

  const isSuperAdmin = Boolean(currentUser?.roles?.includes("super_admin"));
  if (orgsQuery.isLoading) {
    return <LoadingSkeleton rows={4} />;
  }
  if (orgsQuery.isError) {
    return (
      <ErrorState
        title="Failed to Load Organizations"
        error={orgsQuery.error}
        onRetry={() => orgsQuery.refetch()}
      />
    );
  }

  const cols: DataColumn<(NonNullable<typeof orgsQuery.data>)[number]>[] = [
    { key: "id", header: "Org ID", mono: true, render: (o) => o.id },
    { key: "slug", header: "Slug", mono: true, render: (o) => o.slug },
    { key: "name", header: "Organization Name", render: (o) => o.name },
    { key: "tier", header: "Tier", render: (o) => o.plan_tier },
    {
      key: "ret",
      header: "Retention",
      mono: true,
      render: (o) => `${o.retention_days}d`,
    },
    { key: "status", header: "Status", render: (o) => <StatusBadge status={o.status} /> },
    {
      key: "created",
      header: "Created",
      render: (o) => formatTimestamp(o.created_at, timezone),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Multi-Tenant Organizations & Retention Policies"
        subtitle={`Server-scoped Organization Context: ${currentUser.org_id || "default-org"}`}
      />

      {isSuperAdmin && (
        <DashboardPanel title="Provision Organization Tenant">
          {errMsg && (
            <div className="mb-2 rounded border border-bs-critical/50 bg-bs-critical/10 p-2 text-xs text-bs-critical">
              {errMsg}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="org-slug (e.g. retail-bank-in)"
              className="soc-input w-56 text-xs"
            />
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Organization Display Name"
              className="soc-input min-w-[220px] flex-1 text-xs"
            />
            <input
              type="number"
              min={7}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value) || 90)}
              className="soc-input w-24 text-xs"
            />
            <button
              onClick={() => createMut.mutate()}
              disabled={createMut.isPending || !slug.trim() || !name.trim()}
              className="soc-btn-primary inline-flex items-center gap-1 text-xs"
            >
              <Plus className="h-3.5 w-3.5" />
              Create Tenant
            </button>
          </div>
        </DashboardPanel>
      )}

      <DashboardPanel
        title="Authorized Organizations"
        subtitle="Cross-tenant data access is strictly enforced via PostgreSQL RLS & server auth"
      >
        <div className="mb-2 flex items-center gap-1.5 text-xs text-bs-secondary">
          <Building2 className="h-3.5 w-3.5 text-bs-accent" />
          <span>Active organizations visible to your session:</span>
        </div>
        <DataTable rows={orgsQuery.data || []} columns={cols} rowKey={(o) => o.id} />
      </DashboardPanel>
    </div>
  );
}
