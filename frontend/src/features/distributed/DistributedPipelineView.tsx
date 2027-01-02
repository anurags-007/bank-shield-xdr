import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Cpu, Database, HardDrive, RefreshCw, Radio, Server } from "lucide-react";
import {
  DashboardPanel,
  DataTable,
  ErrorState,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  StatusBadge,
  type DataColumn,
} from "../../components/soc";
import { api } from "../../services/api";
import { formatTimestamp } from "../../utils/time";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";

export function DistributedPipelineView() {
  const { timezone } = useSocWorkspace();
  const queryClient = useQueryClient();

  const healthQuery = useQuery({
    queryKey: ["distributed-pipeline-health"],
    queryFn: api.getDistributedPipelineHealth,
    refetchInterval: 10000,
  });

  const replayMut = useMutation({
    mutationFn: () => api.replayBrokerDlq(50),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["distributed-pipeline-health"] }),
  });

  const flushMut = useMutation({
    mutationFn: () => api.flushOpenSearchOutbox(),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["distributed-pipeline-health"] }),
  });

  if (healthQuery.isLoading) {
    return <LoadingSkeleton rows={6} />;
  }
  if (healthQuery.isError || !healthQuery.data) {
    return (
      <ErrorState
        title="Failed to Load Distributed Pipeline Telemetry"
        error={healthQuery.error}
        onRetry={() => healthQuery.refetch()}
      />
    );
  }

  const d = healthQuery.data;
  const workerCols: DataColumn<(typeof d.registered_workers)[number]>[] = [
    { key: "worker_id", header: "Worker ID", mono: true, render: (w) => w.worker_id },
    { key: "worker_type", header: "Role", render: (w) => w.worker_type },
    { key: "status", header: "State", render: (w) => <StatusBadge status={w.status} /> },
    {
      key: "rule_cache_version",
      header: "Rule Cache",
      mono: true,
      render: (w) => `v${w.rule_cache_version}`,
    },
    {
      key: "events_processed",
      header: "Processed",
      align: "right",
      mono: true,
      render: (w) => w.events_processed.toLocaleString(),
    },
    {
      key: "alerts_emitted",
      header: "Alerts",
      align: "right",
      mono: true,
      render: (w) => w.alerts_emitted.toLocaleString(),
    },
    {
      key: "watermark_epoch_s",
      header: "Watermark",
      align: "right",
      mono: true,
      render: (w) => String(w.watermark_epoch_s),
    },
    {
      key: "last_heartbeat_at",
      header: "Last Heartbeat",
      render: (w) => formatTimestamp(w.last_heartbeat_at, timezone),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Distributed Pipeline & Broker Health"
        subtitle={`Operating Mode: ${d.operating_mode} · Organization: ${d.org_id} · Profile: ${d.deployment_profile}`}
        actions={
          <div className="flex items-center gap-2">
            <StatusBadge status={d.operating_mode} />
            <button
              onClick={() => healthQuery.refetch()}
              className="soc-btn-secondary inline-flex items-center gap-1.5 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Go Ingestion Gateway"
          value={d.gateway.state}
          subvalue={d.gateway.detail}
          icon={<Server className="h-4 w-4" />}
        />
        <MetricCard
          label="NATS JetStream Broker"
          value={d.broker.state}
          subvalue={`Stream Msgs: ${d.broker.stream_msgs} · DLQ: ${d.broker.dlq_msgs}`}
          icon={<Radio className="h-4 w-4" />}
        />
        <MetricCard
          label="Rust Engine & Workers"
          value={d.rust_in_process.active ? `${d.rust_in_process.engine_version}` : "FALLBACK"}
          subvalue={`Daemon: ${d.rust_worker_daemon.state} · ABI v${d.rust_in_process.abi_version ?? "-"}`}
          icon={<Cpu className="h-4 w-4" />}
        />
        <MetricCard
          label="Search & Indexing"
          value={d.opensearch.state}
          subvalue={`${d.opensearch.backend} · Outbox: ${d.opensearch.pending_outbox}`}
          icon={<HardDrive className="h-4 w-4" />}
        />
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <DashboardPanel
          title="Subsystem Operational Provenance"
          subtitle="Truthful runtime state (NOT_CONFIGURED / OFFLINE / DEGRADED / LIVE)"
        >
          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between border-b border-bs-border/60 pb-2">
              <span className="text-bs-secondary">Authoritative Database Dialect</span>
              <span className="font-mono text-bs-primary uppercase">{d.database_dialect}</span>
            </div>
            <div className="flex items-center justify-between border-b border-bs-border/60 pb-2">
              <span className="text-bs-secondary">DB Pool Checked-Out / Size</span>
              <span className="font-mono text-bs-primary">
                {d.observability.db_pool.checked_out} / {d.observability.db_pool.pool_size}
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-bs-border/60 pb-2">
              <span className="text-bs-secondary">Detection Latency (p50 / p95 / p99)</span>
              <span className="font-mono text-bs-primary">
                {d.observability.detection_latency.p50_ms} /{" "}
                {d.observability.detection_latency.p95_ms} /{" "}
                {d.observability.detection_latency.p99_ms} ms
              </span>
            </div>
            <div className="flex items-center justify-between border-b border-bs-border/60 pb-2">
              <span className="text-bs-secondary">Indexing Latency (p50 / p95 / p99)</span>
              <span className="font-mono text-bs-primary">
                {d.observability.indexing_latency.p50_ms} /{" "}
                {d.observability.indexing_latency.p95_ms} /{" "}
                {d.observability.indexing_latency.p99_ms} ms
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-bs-secondary">Endpoint Agents (Online / Total)</span>
              <span className="font-mono text-bs-primary">
                {d.agents_summary.online} / {d.agents_summary.total}
              </span>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            <button
              onClick={() => replayMut.mutate()}
              disabled={replayMut.isPending}
              className="soc-btn-secondary inline-flex items-center gap-1.5 text-xs"
            >
              <Activity className="h-3.5 w-3.5" />
              Replay Dead-Letter Events
            </button>
            <button
              onClick={() => flushMut.mutate()}
              disabled={flushMut.isPending}
              className="soc-btn-secondary inline-flex items-center gap-1.5 text-xs"
            >
              <Database className="h-3.5 w-3.5" />
              Flush Search Outbox
            </button>
          </div>
        </DashboardPanel>

        <DashboardPanel
          title="Distributed Worker Pool Registry"
          subtitle="Rust worker heartbeats, watermarks, and rule cache versions"
        >
          {d.registered_workers.length === 0 ? (
            <div className="rounded border border-bs-border/70 bg-bs-elevated/40 p-4 text-xs text-bs-secondary">
              No standalone remote `bsx-worker` daemons reporting. Profile A executes native Rust `bsx-py` in-process worker evaluation.
            </div>
          ) : (
            <DataTable
              rows={d.registered_workers}
              columns={workerCols}
              rowKey={(w) => w.worker_id}
            />
          )}
        </DashboardPanel>
      </div>
    </div>
  );
}
