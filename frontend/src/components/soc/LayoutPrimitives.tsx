import type { ReactNode } from "react";
import { ChevronLeft, ChevronRight, Clock, Search, SlidersHorizontal, X } from "lucide-react";
import {
  TIME_RANGE_PRESETS,
  useSocWorkspace,
  type TimeRangePreset,
} from "../../contexts/SocWorkspaceContext";

export function PageHeader({
  title,
  subtitle,
  badge,
  actions,
}: {
  title: string;
  subtitle?: string;
  badge?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-bs-border">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-[20px] font-semibold tracking-tight text-bs-primary">{title}</h1>
          {badge}
        </div>
        {subtitle && <p className="mt-0.5 text-xs text-bs-secondary">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function DashboardPanel({
  title,
  subtitle,
  headerActions,
  children,
  className = "",
  noPadding = false,
}: {
  title?: string;
  subtitle?: string;
  headerActions?: ReactNode;
  children: ReactNode;
  className?: string;
  noPadding?: boolean;
}) {
  return (
    <section className={`soc-panel flex flex-col min-w-0 ${className}`}>
      {(title || headerActions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 border-b border-bs-border bg-bs-elevated/40">
          <div className="min-w-0">
            {title && (
              <h2 className="text-[13px] font-semibold text-bs-primary truncate">{title}</h2>
            )}
            {subtitle && <p className="text-[11px] text-bs-muted truncate">{subtitle}</p>}
          </div>
          {headerActions && <div className="flex items-center gap-2 shrink-0">{headerActions}</div>}
        </header>
      )}
      <div className={noPadding ? "" : "p-3.5"}>{children}</div>
    </section>
  );
}

export function MetricCard({
  label,
  value,
  subvalue,
  icon,
  tone = "default",
  onClick,
  formulaHint,
}: {
  label: string;
  value: string | number;
  subvalue?: string;
  icon?: ReactNode;
  tone?: "default" | "accent" | "critical" | "high" | "medium" | "success";
  onClick?: () => void;
  formulaHint?: string;
}) {
  const toneBorder: Record<string, string> = {
    default: "border-bs-border",
    accent: "border-l-2 border-l-bs-accent border-bs-border",
    critical: "border-l-2 border-l-bs-critical border-bs-border",
    high: "border-l-2 border-l-bs-high border-bs-border",
    medium: "border-l-2 border-l-bs-medium border-bs-border",
    success: "border-l-2 border-l-bs-success border-bs-border",
  };
  const valueTone: Record<string, string> = {
    default: "text-bs-primary",
    accent: "text-bs-accent",
    critical: "text-bs-critical",
    high: "text-bs-high",
    medium: "text-bs-medium",
    success: "text-bs-success",
  };

  const Comp = onClick ? "button" : "div";
  return (
    <Comp
      type={onClick ? "button" : undefined}
      onClick={onClick}
      title={formulaHint}
      className={`soc-panel text-left px-3.5 py-2.5 transition ${toneBorder[tone]} ${
        onClick ? "hover:bg-bs-hover cursor-pointer w-full" : ""
      }`}
    >
      <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-bs-secondary uppercase tracking-wide">
        <span className="truncate">{label}</span>
        {icon && <span className="text-bs-accent shrink-0">{icon}</span>}
      </div>
      <div className={`mt-1 text-[24px] leading-tight font-bold tabular-nums ${valueTone[tone]}`}>
        {value}
      </div>
      {subvalue && (
        <div className="mt-0.5 text-[11px] text-bs-muted truncate font-mono">{subvalue}</div>
      )}
    </Comp>
  );
}

export function SearchBar({
  value,
  onChange,
  onSubmit,
  placeholder = "Search events, alerts, accounts, transactions, hashes...",
  className = "",
  ariaLabel = "Search workspace",
}: {
  value: string;
  onChange: (val: string) => void;
  onSubmit?: () => void;
  placeholder?: string;
  className?: string;
  ariaLabel?: string;
}) {
  return (
    <div className={`relative flex items-center ${className}`}>
      <Search className="w-3.5 h-3.5 text-bs-muted absolute left-2.5 pointer-events-none" />
      <input
        type="search"
        aria-label={ariaLabel}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && onSubmit) {
            e.preventDefault();
            onSubmit();
          }
        }}
        placeholder={placeholder}
        className="w-full rounded border border-bs-border bg-bs-elevated pl-8 pr-7 py-1.5 font-mono text-xs text-bs-primary placeholder:text-bs-muted focus:border-bs-accent focus:outline-none"
      />
      {value && (
        <button
          type="button"
          aria-label="Clear search"
          onClick={() => onChange("")}
          className="absolute right-2 text-bs-muted hover:text-bs-primary"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}

export function FilterBar({
  children,
  densityToggle = false,
}: {
  children: ReactNode;
  densityToggle?: boolean;
}) {
  const { density, setDensity } = useSocWorkspace();
  return (
    <div className="soc-panel px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
      <div className="flex flex-wrap items-center gap-2 flex-1 min-w-0">
        <SlidersHorizontal className="w-3.5 h-3.5 text-bs-muted shrink-0" />
        {children}
      </div>
      {densityToggle && (
        <div className="flex items-center gap-1 border-l border-bs-border pl-2 shrink-0">
          <span className="text-[11px] text-bs-muted mr-1">Density:</span>
          {(["compact", "comfortable"] as const).map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => setDensity(d)}
              className={`rounded px-2 py-0.5 text-[11px] capitalize border ${
                density === d
                  ? "bg-bs-navSelected border-bs-accent/60 text-bs-primary font-medium"
                  : "border-bs-border text-bs-secondary hover:bg-bs-hover"
              }`}
            >
              {d}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function TimeRangePicker({ compact = false }: { compact?: boolean }) {
  const { timeRange, setTimeRange, customFrom, setCustomFrom, customTo, setCustomTo } =
    useSocWorkspace();
  return (
    <div className="inline-flex flex-wrap items-center gap-1.5">
      <div className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-xs">
        <Clock className="w-3.5 h-3.5 text-bs-accent shrink-0" />
        <select
          aria-label="Global time range"
          value={timeRange}
          onChange={(e) => setTimeRange(e.target.value as TimeRangePreset)}
          className="bg-transparent text-xs text-bs-primary focus:outline-none cursor-pointer"
        >
          {TIME_RANGE_PRESETS.map((p) => (
            <option key={p.id} value={p.id}>
              {p.label}
            </option>
          ))}
        </select>
      </div>
      {timeRange === "custom" && !compact && (
        <div className="inline-flex items-center gap-1 text-[11px]">
          <input
            type="datetime-local"
            aria-label="Custom start time"
            value={customFrom}
            onChange={(e) => setCustomFrom(e.target.value)}
            className="rounded border border-bs-border bg-bs-elevated px-1.5 py-0.5 font-mono text-bs-primary"
          />
          <span className="text-bs-muted">to</span>
          <input
            type="datetime-local"
            aria-label="Custom end time"
            value={customTo}
            onChange={(e) => setCustomTo(e.target.value)}
            className="rounded border border-bs-border bg-bs-elevated px-1.5 py-0.5 font-mono text-bs-primary"
          />
        </div>
      )}
    </div>
  );
}

export function Pagination({
  page,
  totalItems,
  pageSize,
  onPageChange,
}: {
  page: number;
  totalItems: number;
  pageSize: number;
  onPageChange: (next: number) => void;
}) {
  const totalPages = Math.max(1, Math.ceil(totalItems / Math.max(1, pageSize)));
  const start = totalItems === 0 ? 0 : (page - 1) * pageSize + 1;
  const end = Math.min(totalItems, page * pageSize);

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-t border-bs-border bg-bs-elevated/30 text-[11px] text-bs-secondary">
      <div className="font-mono tabular-nums">
        Showing {start}–{end} of {totalItems.toLocaleString()} records (Page {page}/{totalPages})
      </div>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          aria-label="Previous page"
          className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-panel px-2 py-1 text-bs-primary hover:bg-bs-hover disabled:opacity-40"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
          Prev
        </button>
        <button
          type="button"
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
          aria-label="Next page"
          className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-panel px-2 py-1 text-bs-primary hover:bg-bs-hover disabled:opacity-40"
        >
          Next
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
