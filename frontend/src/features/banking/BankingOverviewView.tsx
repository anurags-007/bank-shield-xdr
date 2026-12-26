import { useQuery } from "@tanstack/react-query";
import { Activity, Banknote, Landmark, RefreshCw, ShieldAlert, Users } from "lucide-react";
import {
  ErrorState,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  SimulationIndicator,
} from "../../components/soc";
import { api } from "../../services/api";
import { formatInrFromPaise } from "../../utils/currency";

export function BankingOverviewView() {
  const overviewQuery = useQuery({
    queryKey: ["banking-overview"],
    queryFn: api.getBankingOverview,
    refetchInterval: 15000,
  });

  if (overviewQuery.isLoading) return <LoadingSkeleton rows={4} />;
  if (overviewQuery.isError || !overviewQuery.data) {
    return (
      <ErrorState
        title="Failed to Load Banking Overview"
        error={overviewQuery.error}
        onRetry={() => overviewQuery.refetch()}
      />
    );
  }

  const d = overviewQuery.data;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Virtual Banking Overview (Synthetic)"
        subtitle="Live database metrics from the integer-paise double-entry ledger, maker-checker engine, and security telemetry store."
        badge={<SimulationIndicator label="SYNTHETIC BANKING CBS · NON-ROUTABLE" />}
        actions={
          <button
            type="button"
            onClick={() => overviewQuery.refetch()}
            className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-xs font-medium text-bs-primary hover:bg-bs-hover"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        <MetricCard
          label="Synthetic Customers"
          value={d.customers_total.toLocaleString()}
          icon={<Users className="w-4 h-4" />}
          tone="accent"
        />
        <MetricCard
          label="Bank Accounts"
          value={d.accounts_total.toLocaleString()}
          subvalue="Savings, Current & Corporate"
          icon={<Landmark className="w-4 h-4" />}
        />
        <MetricCard
          label="Total Transactions"
          value={d.transactions_total.toLocaleString()}
          icon={<Banknote className="w-4 h-4" />}
        />
        <MetricCard
          label="Executed Volume (Synthetic INR)"
          value={formatInrFromPaise(d.executed_volume_paise)}
          tone="success"
          icon={<Activity className="w-4 h-4" />}
        />
        <MetricCard
          label="Pending Maker-Checker / Risk Review"
          value={d.transactions_pending_workflow.toLocaleString()}
          tone={d.transactions_pending_workflow > 0 ? "medium" : "default"}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
        <MetricCard
          label="High / Critical Security Events"
          value={`${d.high_critical_events} / ${d.security_events_total}`}
          tone={d.high_critical_events > 0 ? "high" : "default"}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
      </div>
    </div>
  );
}
