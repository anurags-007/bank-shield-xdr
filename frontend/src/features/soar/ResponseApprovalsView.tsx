import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckSquare, RotateCcw, ShieldCheck } from "lucide-react";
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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold flex items-center gap-2">
          <CheckSquare className="w-5 h-5 text-emerald-400" />
          Dual-Control Response Approvals, Containment & Recovery
        </h1>
        <p className="text-xs text-slate-400">
          Simulated containment queue enforcing requester != approver separation, TOTP MFA step-up, post-action state verification, and reversible compensation.
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 text-xs text-sky-200">
          {msg}
        </div>
      )}

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 flex flex-wrap items-end gap-3">
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Simulated Action Type</label>
          <select
            value={actionType}
            onChange={(e) => setActionType(e.target.value)}
            className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs"
          >
            <option value="REVOKE_SIMULATED_SESSION">REVOKE_SIMULATED_SESSION</option>
            <option value="HOLD_SYNTHETIC_TXN">HOLD_SYNTHETIC_TXN</option>
            <option value="SIMULATE_ENDPOINT_ISOLATION">SIMULATE_ENDPOINT_ISOLATION</option>
            <option value="RESTRICT_SYNTHETIC_ACCOUNT">RESTRICT_SYNTHETIC_ACCOUNT</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Target Entity ID</label>
          <input
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
            className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs font-mono"
          />
        </div>
        <button
          onClick={() => submitMut.mutate()}
          disabled={!currentUser.permissions.includes("response:request")}
          className="rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-white"
        >
          Request Containment
        </button>

        <div className="ml-auto">
          <label className="block text-[11px] text-slate-400 mb-1">Approver Step-Up TOTP Code</label>
          <input
            value={mfaCode}
            onChange={(e) => setMfaCode(e.target.value)}
            placeholder="6-digit TOTP"
            className="rounded border border-slate-300 dark:border-soc-border bg-transparent px-2.5 py-1.5 text-xs font-mono w-32"
          />
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-slate-400 border-b border-slate-200 dark:border-soc-border">
              <th className="py-2">Code</th>
              <th>Action (Simulated)</th>
              <th>Target</th>
              <th>Policy</th>
              <th>Status</th>
              <th className="text-right">Controls</th>
            </tr>
          </thead>
          <tbody>
            {(reqsQ.data || []).map((r) => (
              <tr key={r.id} className="border-b border-slate-100 dark:border-soc-border/50">
                <td className="py-2 font-mono">{r.request_code}</td>
                <td className="font-mono text-amber-400">{r.action_type}</td>
                <td className="font-mono">
                  {r.target_entity_type}:{r.target_entity_id}
                </td>
                <td>{r.policy_decision}</td>
                <td>{r.status}</td>
                <td className="text-right space-x-1.5 py-1.5">
                  {r.status === "PENDING_APPROVAL" && (
                    <button
                      onClick={() => approveMut.mutate(r.id)}
                      disabled={!currentUser.permissions.includes("response:approve")}
                      className="inline-flex items-center gap-1 rounded bg-emerald-600 disabled:opacity-40 px-2 py-0.5 text-[11px] text-white"
                    >
                      <ShieldCheck className="w-3 h-3" /> Approve
                    </button>
                  )}
                  {r.status === "APPROVED" && (
                    <button
                      onClick={() => execMut.mutate(r.id)}
                      disabled={!currentUser.permissions.includes("response:execute")}
                      className="rounded bg-sky-600 disabled:opacity-40 px-2 py-0.5 text-[11px] text-white"
                    >
                      Execute & Verify
                    </button>
                  )}
                  {r.status === "EXECUTED" && r.reversibility !== "IRREVERSIBLE" && (
                    <button
                      onClick={() => compMut.mutate(r.id)}
                      disabled={!currentUser.permissions.includes("response:compensate")}
                      className="inline-flex items-center gap-1 rounded bg-amber-600 disabled:opacity-40 px-2 py-0.5 text-[11px] text-white"
                    >
                      <RotateCcw className="w-3 h-3" /> Recover / Compensate
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
