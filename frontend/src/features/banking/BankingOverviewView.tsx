import { useQuery } from "@tanstack/react-query";
import { Activity, Banknote, Landmark, RefreshCw, ShieldAlert, Users } from "lucide-react";
import { api } from "../../services/api";
import { formatInrFromPaise } from "../../utils/currency";

export function BankingOverviewView() {
  const overviewQuery = useQuery({
    queryKey: ["banking-overview"],
    queryFn: api.getBankingOverview,
    refetchInterval: 15000,
  });

  if (overviewQuery.isLoading) {
    return <div className="p-6 text-xs text-slate-400">Loading observed banking metrics...</div>;
  }
  if (overviewQuery.isError || !overviewQuery.data) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
        Failed to load banking overview:{" "}
        {overviewQuery.error instanceof Error ? overviewQuery.error.message : "Error"}
      </div>
    );
  }

  const d = overviewQuery.data;
  const stats = [
    { label: "Synthetic Customers", value: d.customers_total.toLocaleString(), icon: Users },
    { label: "Bank Accounts", value: d.accounts_total.toLocaleString(), icon: Landmark },
    { label: "Total Transactions", value: d.transactions_total.toLocaleString(), icon: Banknote },
    {
      label: "Executed Volume (Synthetic INR)",
      value: formatInrFromPaise(d.executed_volume_paise),
      icon: Activity,
    },
    {
      label: "Pending Maker-Checker / Risk Review",
      value: d.transactions_pending_workflow.toLocaleString(),
      icon: ShieldAlert,
    },
    {
      label: "High / Critical Security Events",
      value: `${d.high_critical_events} / ${d.security_events_total}`,
      icon: ShieldAlert,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-semibold">Virtual Banking Overview (Synthetic)</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live database metrics from the double-entry ledger, maker-checker workflow, and event store.
          </p>
        </div>
        <button
          onClick={() => overviewQuery.refetch()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-soc-border px-3 py-1.5 text-xs hover:bg-slate-100 dark:hover:bg-soc-panel"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {stats.map((s) => {
          const Icon = s.icon;
          return (
            <div
              key={s.label}
              className="rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-4"
            >
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>{s.label}</span>
                <Icon className="w-4 h-4 text-sky-400" />
              </div>
              <div className="mt-2 text-2xl font-bold tabular-nums">{s.value}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
