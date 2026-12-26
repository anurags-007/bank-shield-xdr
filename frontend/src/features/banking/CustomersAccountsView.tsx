import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Landmark, PlusCircle, Users } from "lucide-react";
import { api } from "../../services/api";
import type { UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
  initialTab?: "customers" | "accounts" | "beneficiaries";
}

export function CustomersAccountsView({ currentUser, initialTab = "customers" }: Props) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"customers" | "accounts" | "beneficiaries">(initialTab);
  const [search, setSearch] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // Customer form
  const [cName, setCName] = useState("");
  const [cEmail, setCEmail] = useState("");
  const [cSegment, setCSegment] = useState("RETAIL");
  const [cCity, setCCity] = useState("Mumbai");

  // Account form
  const [aCustomerId, setACustomerId] = useState("");
  const [aType, setAType] = useState("SAVINGS");
  const [aInitialRs, setAInitialRs] = useState("50000");

  // Beneficiary form
  const [bCustomerId, setBCustomerId] = useState("");
  const [bName, setBName] = useState("");
  const [bAcctNum, setBAcctNum] = useState("SIM990000000101");
  const [bCooling, setBCooling] = useState("30");

  const canWriteCust = currentUser.permissions.includes("customers:write");
  const canWriteAcct = currentUser.permissions.includes("accounts:write");
  const canWriteBen = currentUser.permissions.includes("beneficiaries:write");
  const canApproveBen = currentUser.permissions.includes("beneficiaries:approve");

  const customersQ = useQuery({
    queryKey: ["customers", search],
    queryFn: () => api.listCustomers(1, 50, search),
    enabled: currentUser.permissions.includes("customers:read"),
  });

  const accountsQ = useQuery({
    queryKey: ["accounts", search],
    queryFn: () => api.listAccounts(1, 50, "", search),
    enabled: currentUser.permissions.includes("accounts:read"),
  });

  const beneficiariesQ = useQuery({
    queryKey: ["beneficiaries"],
    queryFn: () => api.listBeneficiaries(1, 50),
    enabled: currentUser.permissions.includes("beneficiaries:read"),
  });

  const createCustMut = useMutation({
    mutationFn: api.createCustomer,
    onSuccess: () => {
      setCName("");
      setCEmail("");
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["customers"] });
      qc.invalidateQueries({ queryKey: ["banking-overview"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const createAcctMut = useMutation({
    mutationFn: api.createAccount,
    onSuccess: () => {
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["accounts"] });
      qc.invalidateQueries({ queryKey: ["banking-overview"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const statusMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.updateAccountStatus(id, status, `SOC operator status transition to ${status}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["accounts"] }),
    onError: (e: Error) => setErrMsg(e.message),
  });

  const createBenMut = useMutation({
    mutationFn: api.createBeneficiary,
    onSuccess: () => {
      setBName("");
      setErrMsg(null);
      qc.invalidateQueries({ queryKey: ["beneficiaries"] });
    },
    onError: (e: Error) => setErrMsg(e.message),
  });

  const approveBenMut = useMutation({
    mutationFn: api.approveBeneficiary,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["beneficiaries"] }),
    onError: (e: Error) => setErrMsg(e.message),
  });

  function onCreateCustomer(e: FormEvent) {
    e.preventDefault();
    createCustMut.mutate({
      full_name: cName,
      email: cEmail,
      segment: cSegment,
      kyc_status: "VERIFIED",
      kyc_risk_tier: "LOW",
      city: cCity,
    });
  }

  function onCreateAccount(e: FormEvent) {
    e.preventDefault();
    const targetCust = aCustomerId || customersQ.data?.items[0]?.id;
    if (!targetCust) return;
    createAcctMut.mutate({
      customer_id: targetCust,
      account_type: aType,
      initial_deposit_paise: Math.round(Number(aInitialRs || "0") * 100),
    });
  }

  function onCreateBeneficiary(e: FormEvent) {
    e.preventDefault();
    const targetCust = bCustomerId || customersQ.data?.items[0]?.id;
    if (!targetCust) return;
    createBenMut.mutate({
      customer_id: targetCust,
      beneficiary_name: bName,
      account_number: bAcctNum,
      cooling_minutes: Number(bCooling || "30"),
    });
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Customers, Accounts & Beneficiaries</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Non-routable synthetic Indian banking records (`SIM...`) backed by double-entry ledger accounts.
          </p>
        </div>
        <div className="flex gap-2">
          {(["customers", "accounts", "beneficiaries"] as const).map((t) => (
            <button
              key={t}
              onClick={() => setTab(t)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium capitalize ${
                tab === t
                  ? "bg-sky-600 text-white"
                  : "border border-slate-300 dark:border-soc-border hover:bg-slate-100 dark:hover:bg-soc-panel"
              }`}
            >
              {t}
            </button>
          ))}
        </div>
      </div>

      {errMsg && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-400">
          {errMsg}
        </div>
      )}

      <input
        type="text"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        placeholder="Search by customer code, name, email, or account number..."
        className="w-full max-w-md rounded-lg border border-slate-300 dark:border-soc-border bg-white dark:bg-soc-surface px-3 py-2 text-xs"
      />

      {tab === "customers" && (
        <div className="space-y-4">
          {canWriteCust && (
            <form
              onSubmit={onCreateCustomer}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3"
            >
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <Users className="w-4 h-4 text-sky-400" /> Register Synthetic Customer
              </div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                <input
                  required
                  placeholder="Full Name"
                  value={cName}
                  onChange={(e) => setCName(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
                <input
                  required
                  type="email"
                  placeholder="synthetic@bankshield.local"
                  value={cEmail}
                  onChange={(e) => setCEmail(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
                <select
                  value={cSegment}
                  onChange={(e) => setCSegment(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                >
                  <option value="RETAIL">RETAIL</option>
                  <option value="CORPORATE">CORPORATE</option>
                </select>
                <input
                  required
                  placeholder="City"
                  value={cCity}
                  onChange={(e) => setCCity(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                className="inline-flex items-center gap-1 rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                <PlusCircle className="w-3.5 h-3.5" /> Create Customer
              </button>
            </form>
          )}

          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Code</th>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Email</th>
                  <th className="py-2 pr-3">Segment</th>
                  <th className="py-2 pr-3">KYC</th>
                  <th className="py-2">Risk Tier</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
                {(customersQ.data?.items || []).map((c) => (
                  <tr key={c.id}>
                    <td className="py-2 pr-3 font-mono">{c.customer_code}</td>
                    <td className="py-2 pr-3">{c.full_name}</td>
                    <td className="py-2 pr-3 font-mono">{c.email}</td>
                    <td className="py-2 pr-3">{c.segment}</td>
                    <td className="py-2 pr-3">{c.kyc_status}</td>
                    <td className="py-2">{c.kyc_risk_tier}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "accounts" && (
        <div className="space-y-4">
          {canWriteAcct && (
            <form
              onSubmit={onCreateAccount}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3"
            >
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <Landmark className="w-4 h-4 text-sky-400" /> Open Synthetic Bank Account
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <select
                  value={aCustomerId || customersQ.data?.items[0]?.id || ""}
                  onChange={(e) => setACustomerId(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                >
                  {(customersQ.data?.items || []).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.customer_code} — {c.full_name}
                    </option>
                  ))}
                </select>
                <select
                  value={aType}
                  onChange={(e) => setAType(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                >
                  <option value="SAVINGS">SAVINGS</option>
                  <option value="CURRENT">CURRENT</option>
                  <option value="CORPORATE">CORPORATE</option>
                </select>
                <input
                  type="number"
                  min={0}
                  step="1"
                  value={aInitialRs}
                  onChange={(e) => setAInitialRs(e.target.value)}
                  placeholder="Initial Deposit (INR)"
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                className="rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                Open & Fund via Treasury Ledger
              </button>
            </form>
          )}

          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Account Number</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Balance (INR)</th>
                  <th className="py-2 pr-3">Daily Limit</th>
                  {canWriteAcct && <th className="py-2">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
                {(accountsQ.data?.items || []).map((a) => (
                  <tr key={a.id}>
                    <td className="py-2 pr-3 font-mono">{a.account_number}</td>
                    <td className="py-2 pr-3">{a.account_type}</td>
                    <td className="py-2 pr-3">{a.status}</td>
                    <td className="py-2 pr-3 font-mono font-semibold">
                      {formatInrFromPaise(a.balance_paise)}
                    </td>
                    <td className="py-2 pr-3 font-mono">{formatInrFromPaise(a.daily_limit_paise)}</td>
                    {canWriteAcct && (
                      <td className="py-2">
                        {a.account_type !== "INTERNAL_SYSTEM" && (
                          <button
                            onClick={() =>
                              statusMut.mutate({
                                id: a.id,
                                status: a.status === "ACTIVE" ? "SUSPENDED" : "ACTIVE",
                              })
                            }
                            className="rounded border border-slate-300 dark:border-soc-border px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-soc-panel"
                          >
                            {a.status === "ACTIVE" ? "Suspend" : "Activate"}
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "beneficiaries" && (
        <div className="space-y-4">
          {canWriteBen && (
            <form
              onSubmit={onCreateBeneficiary}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 space-y-3"
            >
              <div className="text-xs font-semibold">Register Synthetic Beneficiary</div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                <select
                  value={bCustomerId || customersQ.data?.items[0]?.id || ""}
                  onChange={(e) => setBCustomerId(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                >
                  {(customersQ.data?.items || []).map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.customer_code}
                    </option>
                  ))}
                </select>
                <input
                  required
                  placeholder="Beneficiary Name"
                  value={bName}
                  onChange={(e) => setBName(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
                <input
                  required
                  placeholder="SIM... Account Number"
                  value={bAcctNum}
                  onChange={(e) => setBAcctNum(e.target.value)}
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
                <input
                  type="number"
                  min={0}
                  value={bCooling}
                  onChange={(e) => setBCooling(e.target.value)}
                  placeholder="Cooling mins"
                  className="rounded border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                className="rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
              >
                Register Beneficiary
              </button>
            </form>
          )}

          <div className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 dark:border-soc-border text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Account</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Cooling Until (IST)</th>
                  {canApproveBen && <th className="py-2">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-soc-border">
                {(beneficiariesQ.data?.items || []).map((b) => (
                  <tr key={b.id}>
                    <td className="py-2 pr-3">{b.beneficiary_name}</td>
                    <td className="py-2 pr-3 font-mono">{b.account_number}</td>
                    <td className="py-2 pr-3">{b.status}</td>
                    <td className="py-2 pr-3">{formatTimestamp(b.cooling_until)}</td>
                    {canApproveBen && (
                      <td className="py-2">
                        {b.status !== "ACTIVE" && (
                          <button
                            onClick={() => approveBenMut.mutate(b.id)}
                            className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-1 text-[11px] text-white"
                          >
                            <CheckCircle2 className="w-3 h-3" /> Approve Now
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
