import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckSquare, RotateCcw, ShieldCheck } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  PageHeader,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";

export function ResponseApprovalsView({ currentUser }: { currentUser: UserSummary }) {
  const qc = useQueryClient();
  const [mfaCode, setMfaCode] = useState("");
  const [actionType, setActionType] = useState("REVOKE_SIMULATED_SESSION");
  const [targetId, setTargetId] = useState("CUST-DEMO-MD01");
  const [msg, setMsg] = useState("");

  const reqsQ = useQuery({
    queryKey: ["p8-resp-reqs"],
    queryFn: api.listResponseRequests,
  });

  const submitMut = useMutation({
    mutationFn: () =>
      api.submitResponseRequest({
        action_type: actionType,
        target_entity_type: actionType === "HOLD_SYNTHETIC_TXN" ? "TRANSACTION" : "CUSTOMER",
        target_entity_id: targetId,
        evidence_refs: ["INC-REF-LAB"],
        justification: "Containment requested via Response Approval Workspace",
      }),
    onSuccess: () => {
      setMsg("Submitted simulated containment request for dual-control review.");
      qc.invalidateQueries({ queryKey: ["p8-resp-reqs"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const approveMut = useMutation({
    mutationFn: (id: string) =>
      api.approveResponseRequest(id, mfaCode, "Verified dual-control approval"),
    onSuccess: () => {
      setMsg("Approved response request.");
      qc.invalidateQueries({ queryKey: ["p8-resp-reqs"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const execMut = useMutation({
    mutationFn: (id: string) => api.executeResponseRequest(id),
    onSuccess: (res) => {
      setMsg(`Executed & Verified: ${JSON.stringify(res)}`);
      qc.invalidateQueries({ queryKey: ["p8-resp-reqs"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const compMut = useMutation({
    mutationFn: (id: string) =>
      api.compensateResponseRequest(id, "Authorized simulated recovery/restoration"),
    onSuccess: () => {
      setMsg("Simulated containment compensated safely.");
      qc.invalidateQueries({ queryKey: ["p8-resp-reqs"] });
    },
    onError: (e: Error) => setMsg(e.message),
  });

  const reqCols: DataColumn<NonNullable<typeof reqsQ.data>[number]>[] = [
    { key: "code", header: "Request ID", mono: true, render: (r) => r.request_code },
    {
      key: "act",
      header: "Action (Simulated Only)",
      mono: true,
      render: (r) => <span className="text-bs-high font-semibold">{r.action_type}</span>,
    },
    {
      key: "tgt",
      header: "Target Entity",
      mono: true,
      render: (r) => `${r.target_entity_type}:${r.target_entity_id}`,
    },
    { key: "pol", header: "Policy", mono: true, render: (r) => r.policy_decision },
    { key: "stat", header: "Status", render: (r) => <StatusBadge status={r.status} /> },
    {
      key: "ctrl",
      header: "Dual-Control Actions",
      align: "right",
      render: (r) => (
        <div className="inline-flex gap-1.5">
          {r.status === "PENDING_APPROVAL" && (
            <button
              type="button"
              onClick={() => approveMut.mutate(r.id)}
              disabled={!currentUser.permissions.includes("response:approve")}
              className="inline-flex items-center gap-1 rounded bg-bs-success disabled:opacity-40 px-2 py-0.5 text-[11px] font-semibold text-white"
            >
              <ShieldCheck className="w-3 h-3" /> Approve
            </button>
          )}
          {r.status === "APPROVED" && (
            <button
              type="button"
              onClick={() => execMut.mutate(r.id)}
              disabled={!currentUser.permissions.includes("response:execute")}
              className="rounded bg-bs-accent disabled:opacity-40 px-2 py-0.5 text-[11px] font-semibold text-white"
            >
              Execute & Verify
            </button>
          )}
          {r.status === "EXECUTED" && r.reversibility !== "IRREVERSIBLE" && (
            <button
              type="button"
              onClick={() => compMut.mutate(r.id)}
              disabled={!currentUser.permissions.includes("response:compensate")}
              className="inline-flex items-center gap-1 rounded bg-bs-high disabled:opacity-40 px-2 py-0.5 text-[11px] font-semibold text-white"
            >
              <RotateCcw className="w-3 h-3" /> Recover / Compensate
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Dual-Control Response Approvals, Containment & Recovery"
        subtitle="Simulated containment queue enforcing requester != approver separation, monotonic TOTP MFA step-up, post-action state verification, and reversible compensation."
        badge={<SimulationIndicator label="SIMULATED ACTIONS ONLY · NO REAL HOST ISOLATION" />}
        actions={<CheckSquare className="w-4 h-4 text-bs-success" />}
      />

      {msg && (
        <div className="rounded border border-bs-accent/40 bg-bs-accent/10 px-3 py-2 text-xs text-bs-accent">
          {msg}
        </div>
      )}

      <DashboardPanel title="Submit Simulated Containment Request">
        <div className="flex flex-wrap items-end gap-3 text-xs">
          <div>
            <label className="block text-[11px] text-bs-muted mb-1">Simulated Action Type</label>
            <select
              value={actionType}
              onChange={(e) => setActionType(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
            >
              <option value="REVOKE_SIMULATED_SESSION">REVOKE_SIMULATED_SESSION</option>
              <option value="HOLD_SYNTHETIC_TXN">HOLD_SYNTHETIC_TXN</option>
              <option value="SIMULATE_ENDPOINT_ISOLATION">SIMULATE_ENDPOINT_ISOLATION</option>
              <option value="RESTRICT_SYNTHETIC_ACCOUNT">RESTRICT_SYNTHETIC_ACCOUNT</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-bs-muted mb-1">Target Entity ID</label>
            <input
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
            />
          </div>
          <button
            type="button"
            onClick={() => submitMut.mutate()}
            disabled={!currentUser.permissions.includes("response:request")}
            className="rounded bg-bs-accent hover:opacity-90 disabled:opacity-40 px-3 py-1.5 font-semibold text-white"
          >
            Request Containment
          </button>

          <div className="ml-auto">
            <label className="block text-[11px] text-bs-muted mb-1">Approver Step-Up TOTP Code</label>
            <input
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              placeholder="6-digit TOTP"
              className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono w-32 text-bs-primary"
            />
          </div>
        </div>
      </DashboardPanel>

      <DashboardPanel title="Containment Approval & Execution Queue" noPadding>
        <DataTable rows={reqsQ.data || []} columns={reqCols} rowKey={(r) => r.id} />
      </DashboardPanel>
    </div>
  );
}
