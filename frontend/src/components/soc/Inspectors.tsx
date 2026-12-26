import { useEffect, useState, type ReactNode } from "react";
import { Check, Copy, X } from "lucide-react";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { formatTimestamp } from "../../utils/time";
import { RiskIndicator, SeverityBadge, StatusBadge } from "./StatusBadges";

export function JsonViewer({
  data,
  title = "Raw Telemetry JSON",
  maxHeightClass = "max-h-72",
}: {
  data: unknown;
  title?: string;
  maxHeightClass?: string;
}) {
  const [copied, setCopied] = useState(false);
  const formatted = JSON.stringify(data ?? {}, null, 2);

  function copyJson() {
    navigator.clipboard?.writeText(formatted).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  }

  return (
    <div className="rounded border border-bs-border bg-bs-app overflow-hidden">
      <div className="flex items-center justify-between px-2.5 py-1.5 border-b border-bs-border bg-bs-elevated text-[11px]">
        <span className="font-mono font-semibold text-bs-secondary">{title}</span>
        <button
          type="button"
          onClick={copyJson}
          className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-panel px-2 py-0.5 text-[10px] text-bs-primary hover:bg-bs-hover"
        >
          {copied ? <Check className="w-3 h-3 text-bs-success" /> : <Copy className="w-3 h-3" />}
          {copied ? "Copied" : "Copy JSON"}
        </button>
      </div>
      <pre
        className={`p-3 overflow-auto font-mono text-[11px] leading-relaxed text-bs-primary ${maxHeightClass}`}
      >
        {formatted}
      </pre>
    </div>
  );
}

export function EventInspector({
  fields,
  rawJson,
}: {
  fields: Array<{ label: string; value: string | number | null | undefined; mono?: boolean; copyable?: boolean }>;
  rawJson: unknown;
}) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
        {fields.map((f) => {
          const valStr = f.value !== null && f.value !== undefined && f.value !== "" ? String(f.value) : "—";
          return (
            <div
              key={f.label}
              className="rounded border border-bs-border bg-bs-panel px-2.5 py-1.5 text-xs flex items-center justify-between gap-2"
            >
              <div className="min-w-0">
                <div className="text-[10px] uppercase tracking-wide text-bs-muted">{f.label}</div>
                <div className={`truncate text-bs-primary ${f.mono ? "font-mono text-[11px]" : ""}`}>
                  {valStr}
                </div>
              </div>
              {f.copyable && valStr !== "—" && (
                <button
                  type="button"
                  aria-label={`Copy ${f.label}`}
                  onClick={() => {
                    navigator.clipboard?.writeText(valStr);
                    setCopiedKey(f.label);
                    window.setTimeout(() => setCopiedKey(null), 1200);
                  }}
                  className="rounded p-1 text-bs-muted hover:bg-bs-hover hover:text-bs-primary shrink-0"
                >
                  {copiedKey === f.label ? (
                    <Check className="w-3 h-3 text-bs-success" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                </button>
              )}
            </div>
          );
        })}
      </div>
      <JsonViewer data={rawJson} />
    </div>
  );
}

export function InvestigationDrawer({
  open,
  title,
  subtitle,
  badges,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  badges?: ReactNode;
  onClose: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50" role="dialog" aria-modal="true">
      <div className="w-full max-w-2xl h-full bg-bs-panel border-l border-bs-border flex flex-col shadow-2xl">
        <header className="px-4 py-3 border-b border-bs-border bg-bs-header flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-bs-primary truncate">{title}</h2>
              {badges}
            </div>
            {subtitle && <p className="mt-0.5 font-mono text-[11px] text-bs-muted truncate">{subtitle}</p>}
          </div>
          <button
            type="button"
            aria-label="Close investigation drawer"
            onClick={onClose}
            className="rounded border border-bs-border bg-bs-elevated p-1 text-bs-secondary hover:text-bs-primary"
          >
            <X className="w-4 h-4" />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">{children}</div>
      </div>
    </div>
  );
}

export function EntityDetails({
  entityType,
  entityId,
  status,
  riskScore,
  metadata,
}: {
  entityType: string;
  entityId: string;
  status?: string;
  riskScore?: number;
  metadata?: Array<{ label: string; value: string | number | null | undefined }>;
}) {
  return (
    <div className="soc-panel-elevated p-3 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <span className="text-[10px] uppercase tracking-wide text-bs-muted">{entityType}</span>
          <div className="font-mono text-xs font-semibold text-bs-primary">{entityId}</div>
        </div>
        <div className="flex items-center gap-2">
          {status && <StatusBadge status={status} />}
          {riskScore !== undefined && <RiskIndicator score={riskScore} />}
        </div>
      </div>
      {metadata && metadata.length > 0 && (
        <div className="grid grid-cols-2 gap-2 pt-2 border-t border-bs-border/60">
          {metadata.map((m) => (
            <div key={m.label} className="min-w-0">
              <div className="text-[10px] text-bs-muted">{m.label}</div>
              <div className="font-mono text-[11px] text-bs-primary truncate">
                {m.value ?? "—"}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export interface TimelineItem {
  id: string;
  timestamp: string;
  title: string;
  detail?: string;
  source?: string;
  severity?: string;
  mitre?: string | null;
}

export function Timeline({ items }: { items: TimelineItem[] }) {
  const { timezone } = useSocWorkspace();
  if (items.length === 0) {
    return <div className="text-xs text-bs-muted py-2">No timeline entries recorded.</div>;
  }
  return (
    <ol className="relative border-l border-bs-border ml-2 space-y-3 pl-4 py-1">
      {items.map((item) => (
        <li key={item.id} className="relative text-xs">
          <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full border border-bs-accent bg-bs-panel" />
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] text-bs-muted">
              {formatTimestamp(item.timestamp, timezone)}
            </span>
            {item.severity && <SeverityBadge severity={item.severity} />}
            {item.source && (
              <span className="rounded bg-bs-elevated border border-bs-border px-1.5 py-0.5 font-mono text-[10px] text-bs-secondary">
                {item.source}
              </span>
            )}
            {item.mitre && (
              <span className="rounded bg-bs-accent/15 border border-bs-accent/40 px-1.5 py-0.5 font-mono text-[10px] text-bs-accent">
                {item.mitre}
              </span>
            )}
          </div>
          <div className="mt-1 font-medium text-bs-primary">{item.title}</div>
          {item.detail && <p className="mt-0.5 text-[11px] text-bs-secondary">{item.detail}</p>}
        </li>
      ))}
    </ol>
  );
}
