import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Landmark, PlusCircle, Users } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  FilterBar,
  PageHeader,
  SearchBar,
  SimulationIndicator,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { api } from "../../services/api";
import type { BankAccountOut, BeneficiaryOut, CustomerOut, UserSummary } from "../../types/api";
import { formatInrFromPaise } from "../../utils/currency";
import { formatTimestamp } from "../../utils/time";

interface Props {
  currentUser: UserSummary;
  initialTab?: "customers" | "accounts" | "beneficiaries";
}

export function CustomersAccountsView({ currentUser, initialTab = "customers" }: Props) {
  const qc = useQueryClient();
  const { timezone } = useSocWorkspace();
  const [tab, setTab] = useState<"customers" | "accounts" | "beneficiaries">(initialTab);
  const [search, setSearch] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const [cName, setCName] = useState("");
  const [cEmail, setCEmail] = useState("");
  const [cSegment, setCSegment] = useState("RETAIL");
  const [cCity, setCCity] = useState("Mumbai");

  const [aCustomerId, setACustomerId] = useState("");
  const [aType, setAType] = useState("SAVINGS");
  const [aInitialRs, setAInitialRs] = useState("50000");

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

  const custCols: DataColumn<CustomerOut>[] = [
    { key: "code", header: "Customer ID", mono: true, render: (c) => c.customer_code },
    { key: "name", header: "Full Name", render: (c) => c.full_name },
    { key: "email", header: "Email", mono: true, render: (c) => c.email },
    { key: "seg", header: "Segment", mono: true, render: (c) => c.segment },
    { key: "kyc", header: "KYC", render: (c) => <StatusBadge status={c.kyc_status} /> },
    { key: "tier", header: "KYC Risk", render: (c) => <StatusBadge status={c.kyc_risk_tier} /> },
  ];

  const acctCols: DataColumn<BankAccountOut>[] = [
    { key: "num", header: "Account Number", mono: true, render: (a) => a.account_number },
    { key: "type", header: "Type", mono: true, render: (a) => a.account_type },
    { key: "stat", header: "Status", render: (a) => <StatusBadge status={a.status} /> },
    {
      key: "bal",
      header: "Balance (INR)",
      align: "right",
      mono: true,
      sortValue: (a) => a.balance_paise,
      render: (a) => <strong>{formatInrFromPaise(a.balance_paise)}</strong>,
    },
    {
      key: "lim",
      header: "Daily Limit",
      align: "right",
      mono: true,
      render: (a) => formatInrFromPaise(a.daily_limit_paise),
    },
    ...(canWriteAcct
      ? [
          {
            key: "act",
            header: "Actions",
            align: "right" as const,
            render: (a: BankAccountOut) =>
              a.account_type !== "INTERNAL_SYSTEM" ? (
                <button
                  type="button"
                  onClick={() =>
                    statusMut.mutate({
                      id: a.id,
                      status: a.status === "ACTIVE" ? "SUSPENDED" : "ACTIVE",
                    })
                  }
                  className="rounded border border-bs-border bg-bs-elevated px-2 py-0.5 text-[11px] hover:bg-bs-hover"
                >
                  {a.status === "ACTIVE" ? "Suspend" : "Activate"}
                </button>
              ) : null,
          },
        ]
      : []),
  ];

  const benCols: DataColumn<BeneficiaryOut>[] = [
    { key: "name", header: "Beneficiary Name", render: (b) => b.beneficiary_name },
    { key: "acct", header: "Account Number", mono: true, render: (b) => b.account_number },
    { key: "stat", header: "Status", render: (b) => <StatusBadge status={b.status} /> },
    {
      key: "cool",
      header: "Cooling Until",
      mono: true,
      render: (b) => formatTimestamp(b.cooling_until, timezone),
    },
    ...(canApproveBen
      ? [
          {
            key: "act",
            header: "Action",
            align: "right" as const,
            render: (b: BeneficiaryOut) =>
              b.status !== "ACTIVE" ? (
                <button
                  type="button"
                  onClick={() => approveBenMut.mutate(b.id)}
                  className="inline-flex items-center gap-1 rounded bg-bs-success px-2 py-0.5 text-[11px] font-semibold text-white"
                >
                  <CheckCircle2 className="w-3 h-3" /> Approve Now
                </button>
              ) : null,
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Customers, Accounts & Beneficiaries"
        subtitle="Non-routable synthetic Indian banking identities (SIM...) backed by immutable double-entry accounts."
        badge={<SimulationIndicator />}
        actions={
          <div className="flex gap-1.5">
            {(["customers", "accounts", "beneficiaries"] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTab(t)}
                className={`rounded px-3 py-1.5 text-xs font-medium capitalize border ${
                  tab === t
                    ? "bg-bs-navSelected border-bs-accent text-bs-primary"
                    : "border-bs-border bg-bs-elevated text-bs-secondary hover:bg-bs-hover"
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        }
      />

      {errMsg && <ErrorState error={errMsg} />}

      <FilterBar densityToggle>
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder="Search customer code, name, email, or account number..."
          className="w-72"
        />
      </FilterBar>

      {tab === "customers" && (
        <div className="space-y-4">
          {canWriteCust && (
            <DashboardPanel
              title="Register Synthetic Customer"
              headerActions={<Users className="w-4 h-4 text-bs-accent" />}
            >
              <form onSubmit={onCreateCustomer} className="space-y-2.5 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                  <input
                    required
                    placeholder="Full Name"
                    value={cName}
                    onChange={(e) => setCName(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                  />
                  <input
                    required
                    type="email"
                    placeholder="synthetic@bankshield.local"
                    value={cEmail}
                    onChange={(e) => setCEmail(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                  />
                  <select
                    value={cSegment}
                    onChange={(e) => setCSegment(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                  >
                    <option value="RETAIL">RETAIL</option>
                    <option value="CORPORATE">CORPORATE</option>
                  </select>
                  <input
                    required
                    placeholder="City"
                    value={cCity}
                    onChange={(e) => setCCity(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                  />
                </div>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1 rounded bg-bs-accent hover:opacity-90 px-3 py-1.5 font-semibold text-white"
                >
                  <PlusCircle className="w-3.5 h-3.5" /> Create Customer
                </button>
              </form>
            </DashboardPanel>
          )}
          <DataTable
            rows={customersQ.data?.items || []}
            columns={custCols}
            rowKey={(c) => c.id}
            columnSelector
          />
        </div>
      )}

      {tab === "accounts" && (
        <div className="space-y-4">
          {canWriteAcct && (
            <DashboardPanel
              title="Open Synthetic Bank Account"
              headerActions={<Landmark className="w-4 h-4 text-bs-accent" />}
            >
              <form onSubmit={onCreateAccount} className="space-y-2.5 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <select
                    value={aCustomerId || customersQ.data?.items[0]?.id || ""}
                    onChange={(e) => setACustomerId(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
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
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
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
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded bg-bs-accent hover:opacity-90 px-3 py-1.5 font-semibold text-white"
                >
                  Open & Fund via Treasury Ledger
                </button>
              </form>
            </DashboardPanel>
          )}
          <DataTable
            rows={accountsQ.data?.items || []}
            columns={acctCols}
            rowKey={(a) => a.id}
            columnSelector
          />
        </div>
      )}

      {tab === "beneficiaries" && (
        <div className="space-y-4">
          {canWriteBen && (
            <DashboardPanel title="Register Synthetic Beneficiary">
              <form onSubmit={onCreateBeneficiary} className="space-y-2.5 text-xs">
                <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                  <select
                    value={bCustomerId || customersQ.data?.items[0]?.id || ""}
                    onChange={(e) => setBCustomerId(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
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
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-bs-primary"
                  />
                  <input
                    required
                    placeholder="SIM... Account Number"
                    value={bAcctNum}
                    onChange={(e) => setBAcctNum(e.target.value)}
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                  />
                  <input
                    type="number"
                    min={0}
                    value={bCooling}
                    onChange={(e) => setBCooling(e.target.value)}
                    placeholder="Cooling mins"
                    className="rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 font-mono text-bs-primary"
                  />
                </div>
                <button
                  type="submit"
                  className="rounded bg-bs-accent hover:opacity-90 px-3 py-1.5 font-semibold text-white"
                >
                  Register Beneficiary
                </button>
              </form>
            </DashboardPanel>
          )}
          <DataTable rows={beneficiariesQ.data?.items || []} columns={benCols} rowKey={(b) => b.id} />
        </div>
      )}
    </div>
  );
}
