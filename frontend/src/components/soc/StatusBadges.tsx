import { useContext } from "react";
import { QueryClientContext, useQuery } from "@tanstack/react-query";
import { Radio, ShieldAlert } from "lucide-react";
import { api, getStoredTokens } from "../../services/api";

const SEV_STYLE: Record<string, string> = {
  CRITICAL: "border-bs-critical/50 bg-bs-critical/15 text-bs-critical",
  HIGH: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  MEDIUM: "border-bs-medium/50 bg-bs-medium/15 text-bs-medium",
  LOW: "border-bs-low/50 bg-bs-low/15 text-bs-low",
  INFO: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  INFORMATIONAL: "border-bs-info/50 bg-bs-info/15 text-bs-info",
};

export function SeverityBadge({ severity }: { severity?: string | null }) {
  const norm = (severity || "INFO").toUpperCase();
  const cls = SEV_STYLE[norm] || SEV_STYLE.INFO;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide border ${cls}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {norm}
    </span>
  );
}

const STATUS_STYLE: Record<string, string> = {
  LIVE_LAB_VERIFIED: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  EXECUTED: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  APPROVED: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  VERIFIED: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  ACTIVE: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  RESOLVED: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  COMPLETED: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  CLOSED: "border-bs-border bg-bs-elevated text-bs-secondary",
  FIXTURE_VERIFIED: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  IMPLEMENTED: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  ASSIGNED: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  IN_PROGRESS: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  SIMULATED: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  PENDING: "border-bs-medium/50 bg-bs-medium/15 text-bs-medium",
  PENDING_APPROVAL: "border-bs-medium/50 bg-bs-medium/15 text-bs-medium",
  RISK_REVIEW: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  ON_HOLD: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  DEGRADED: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  OPEN: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  NEW: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  BLOCKED: "border-bs-critical/50 bg-bs-critical/15 text-bs-critical",
  FAILED: "border-bs-critical/50 bg-bs-critical/15 text-bs-critical",
  REJECTED: "border-bs-critical/50 bg-bs-critical/15 text-bs-critical",
  REVERSED: "border-bs-high/50 bg-bs-high/15 text-bs-high",
  NOT_CONFIGURED: "border-bs-border bg-bs-elevated text-bs-muted",
  OFFLINE: "border-bs-critical/50 bg-bs-critical/15 text-bs-critical",
  LIVE: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  REPLAY: "border-bs-info/50 bg-bs-info/15 text-bs-info",
  OPENSEARCH: "border-bs-success/50 bg-bs-success/15 text-bs-success",
  LOCAL_SQL_FALLBACK: "border-bs-border bg-bs-elevated text-bs-secondary",
  NOT_CERTIFIED_LAB_ONLY: "border-bs-medium/50 bg-bs-medium/10 text-bs-medium",
};

export function StatusBadge({ status }: { status?: string | null }) {
  const norm = (status || "UNKNOWN").toUpperCase().replace(/\s+/g, "_");
  const cls = STATUS_STYLE[norm] || "border-bs-border bg-bs-elevated text-bs-secondary";
  return (
    <span
      className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase border ${cls}`}
    >
      {norm}
    </span>
  );
}

export function RiskIndicator({
  score,
  label,
}: {
  score: number;
  label?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(score) ? score : 0));
  const color =
    clamped >= 80
      ? "bg-bs-critical text-bs-critical"
      : clamped >= 60
        ? "bg-bs-high text-bs-high"
        : clamped >= 35
          ? "bg-bs-medium text-bs-medium"
          : "bg-bs-low text-bs-low";
  const barColor = color.split(" ")[0];
  const txtColor = color.split(" ")[1];

  return (
    <div className="inline-flex items-center gap-2 min-w-[96px]">
      <div className="h-1.5 flex-1 rounded-sm bg-bs-elevated border border-bs-border overflow-hidden">
        <div className={`h-full ${barColor}`} style={{ width: `${clamped}%` }} />
      </div>
      <span className={`font-mono text-[11px] font-semibold tabular-nums ${txtColor}`}>
        {clamped.toFixed(0)}
        {label ? ` ${label}` : ""}
      </span>
    </div>
  );
}

function formatRuntimeBadge(data: {
  operating_mode: string;
  agents_summary?: { total: number; online: number };
}) {
  const mode = (data.operating_mode || "SIMULATION").toUpperCase();
  if (mode === "LIVE") {
    const online = data.agents_summary?.online ?? 0;
    const total = data.agents_summary?.total ?? 0;
    if (total === 0 || online === 0) {
      return {
        text: total === 0 ? "LIVE MODE · NO AGENTS CONNECTED" : "LIVE MODE · AWAITING TELEMETRY",
        cls: "border-bs-medium/40 bg-bs-medium/10 text-bs-medium",
        live: true,
      };
    }
    return {
      text: `LIVE TELEMETRY · ${online} AGENT${online === 1 ? "" : "S"} ONLINE`,
      cls: "border-bs-low/40 bg-bs-low/10 text-bs-low",
      live: true,
    };
  }
  if (mode === "REPLAY") {
    return {
      text: "REPLAY MODE · ARCHIVED DATASET",
      cls: "border-bs-info/40 bg-bs-info/10 text-bs-info",
      live: false,
    };
  }
  if (mode === "TEST") {
    return {
      text: "ISOLATED TEST ENVIRONMENT",
      cls: "border-bs-info/40 bg-bs-info/10 text-bs-info",
      live: false,
    };
  }
  return {
    text: "SIMULATION LAB · SYNTHETIC DATA",
    cls: "border-bs-medium/40 bg-bs-medium/10 text-bs-medium",
    live: false,
  };
}

function ConnectedRuntimeModeBadge({ fallbackLabel }: { fallbackLabel: string }) {
  const hasToken = Boolean(getStoredTokens().access);
  const opsQ = useQuery({
    queryKey: ["system-operations-status"],
    queryFn: api.getOperationsStatus,
    enabled: hasToken,
    staleTime: 30_000,
    retry: false,
  });

  if (opsQ.isError) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-bs-critical/40 bg-bs-critical/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-bs-critical">
        <ShieldAlert className="w-3 h-3 shrink-0" />
        BACKEND OFFLINE · NOT CONNECTED
      </span>
    );
  }
  const style = opsQ.data
    ? formatRuntimeBadge(opsQ.data)
    : {
        text: fallbackLabel,
        cls: "border-bs-medium/40 bg-bs-medium/10 text-bs-medium",
        live: false,
      };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${style.cls}`}
    >
      {style.live ? <Radio className="w-3 h-3 shrink-0" /> : <ShieldAlert className="w-3 h-3 shrink-0" />}
      {style.text}
    </span>
  );
}

export function RuntimeModeBadge({
  label,
}: {
  label?: string;
}) {
  const qc = useContext(QueryClientContext);
  if (label) {
    const isLiveLabel = label.toUpperCase().startsWith("LIVE");
    const cls = isLiveLabel
      ? "border-bs-low/40 bg-bs-low/10 text-bs-low"
      : "border-bs-medium/40 bg-bs-medium/10 text-bs-medium";
    return (
      <span
        className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${cls}`}
      >
        {isLiveLabel ? (
          <Radio className="w-3 h-3 shrink-0" />
        ) : (
          <ShieldAlert className="w-3 h-3 shrink-0" />
        )}
        {label}
      </span>
    );
  }
  const fallback = "SIMULATION LAB · SYNTHETIC DATA";
  if (!qc) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-bs-medium/40 bg-bs-medium/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-bs-medium">
        <ShieldAlert className="w-3 h-3 shrink-0" />
        {fallback}
      </span>
    );
  }
  return <ConnectedRuntimeModeBadge fallbackLabel={fallback} />;
}

export function SimulationIndicator({
  label,
}: {
  label?: string;
}) {
  return <RuntimeModeBadge label={label} />;
}

export function IntegrationStatus({
  name,
  status,
  mode,
}: {
  name: string;
  status: string;
  mode?: string;
}) {
  const norm = status.toUpperCase();
  const dotCls =
    norm === "LIVE_LAB_VERIFIED"
      ? "bg-bs-success"
      : norm === "FIXTURE_VERIFIED" || norm === "IMPLEMENTED"
        ? "bg-bs-info"
        : norm === "DEGRADED"
          ? "bg-bs-high"
          : norm === "BLOCKED" || norm === "FAILED"
            ? "bg-bs-critical"
            : "bg-bs-muted";
  return (
    <div className="flex items-center justify-between gap-2 rounded border border-bs-border bg-bs-elevated px-2.5 py-1.5 text-xs">
      <div className="flex items-center gap-2 min-w-0">
        <span className={`h-2 w-2 rounded-full shrink-0 ${dotCls}`} />
        <span className="font-medium text-bs-primary truncate">{name}</span>
        {mode && <span className="font-mono text-[10px] text-bs-muted">{mode}</span>}
      </div>
      <StatusBadge status={status} />
    </div>
  );
}
