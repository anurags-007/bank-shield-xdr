import type { ReactNode } from "react";
import { DashboardPanel } from "./LayoutPrimitives";
import { EmptyState, LoadingSkeleton } from "./States";

export function ChartPanel({
  title,
  subtitle,
  loading = false,
  empty = false,
  headerActions,
  children,
}: {
  title: string;
  subtitle?: string;
  loading?: boolean;
  empty?: boolean;
  headerActions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <DashboardPanel title={title} subtitle={subtitle} headerActions={headerActions}>
      {loading ? (
        <LoadingSkeleton rows={4} />
      ) : empty ? (
        <EmptyState title="No Data in Selected Window" description="Widen the time range or run telemetry ingestion." />
      ) : (
        children
      )}
    </DashboardPanel>
  );
}

export interface SeriesPoint {
  label: string;
  value: number;
  secondaryValue?: number;
}

export function TimeSeriesChart({
  points,
  unit = "",
  area = true,
  height = 170,
  onPointClick,
}: {
  points: SeriesPoint[];
  unit?: string;
  area?: boolean;
  height?: number;
  onPointClick?: (point: SeriesPoint) => void;
}) {
  if (points.length === 0) return null;
  const maxVal = Math.max(1, ...points.map((p) => p.value));
  const w = 520;
  const h = height;
  const padL = 34;
  const padR = 12;
  const padT = 14;
  const padB = 24;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const coords = points.map((p, idx) => {
    const x = padL + (points.length === 1 ? plotW / 2 : (idx / (points.length - 1)) * plotW);
    const y = padT + plotH - (p.value / maxVal) * plotH;
    return { ...p, x, y };
  });

  const linePath = coords.map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

  return (
    <div className="w-full overflow-hidden">
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto" role="img" aria-label="Time series chart">
        {[0, 0.5, 1].map((frac) => {
          const y = padT + plotH - frac * plotH;
          const v = Math.round(frac * maxVal);
          return (
            <g key={frac}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="var(--bs-border)" strokeDasharray="3 3" strokeWidth="1" />
              <text x={padL - 5} y={y + 3} textAnchor="end" fontSize="9" fill="var(--bs-text-muted)" className="font-mono">
                {v}
                {unit}
              </text>
            </g>
          );
        })}
        {area && <path d={areaPath} fill="var(--bs-accent)" fillOpacity="0.14" />}
        <path d={linePath} fill="none" stroke="var(--bs-accent)" strokeWidth="2" />
        {coords.map((c, idx) => (
          <g
            key={c.label + idx}
            className={onPointClick ? "cursor-pointer" : undefined}
            onClick={onPointClick ? () => onPointClick(c) : undefined}
          >
            <title>{`${c.label}: ${c.value}${unit}`}</title>
            <circle cx={c.x} cy={c.y} r={points.length > 18 ? 2.5 : 3.5} fill="var(--bs-accent)" />
            {(idx === 0 || idx === coords.length - 1 || idx === Math.floor(coords.length / 2)) && (
              <text x={c.x} y={h - 6} textAnchor="middle" fontSize="9" fill="var(--bs-text-muted)" className="font-mono">
                {c.label}
              </text>
            )}
          </g>
        ))}
      </svg>
    </div>
  );
}

export function HorizontalBarChart({
  items,
  onBarClick,
}: {
  items: Array<{ label: string; value: number; colorVar?: string }>;
  onBarClick?: (label: string) => void;
}) {
  const maxVal = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="space-y-2 text-xs">
      {items.map((it) => {
        const pct = Math.min(100, (it.value / maxVal) * 100);
        return (
          <button
            key={it.label}
            type="button"
            onClick={onBarClick ? () => onBarClick(it.label) : undefined}
            className={`w-full text-left block ${onBarClick ? "hover:bg-bs-hover rounded px-1 py-0.5 cursor-pointer" : ""}`}
          >
            <div className="flex items-center justify-between gap-2 text-[11px] mb-1">
              <span className="truncate font-mono text-bs-primary">{it.label}</span>
              <span className="font-mono tabular-nums text-bs-secondary shrink-0">
                {it.value.toLocaleString()}
              </span>
            </div>
            <div className="h-2 rounded-sm bg-bs-elevated border border-bs-border/60 overflow-hidden">
              <div
                className="h-full transition-all"
                style={{
                  width: `${pct}%`,
                  backgroundColor: it.colorVar ? `var(${it.colorVar})` : "var(--bs-accent)",
                }}
              />
            </div>
          </button>
        );
      })}
    </div>
  );
}

export function DonutChart({
  slices,
  centerLabel,
  onSliceClick,
}: {
  slices: Array<{ label: string; value: number; colorVar: string }>;
  centerLabel?: string;
  onSliceClick?: (label: string) => void;
}) {
  const total = slices.reduce((acc, s) => acc + Math.max(0, s.value), 0);
  const r = 42;
  const c = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="flex flex-wrap items-center gap-5">
      <svg width="116" height="116" viewBox="0 0 116 116" className="shrink-0" role="img" aria-label="Distribution donut chart">
        <circle cx="58" cy="58" r={r} fill="none" stroke="var(--bs-bg-elevated)" strokeWidth="14" />
        {total > 0 &&
          slices.map((s) => {
            const frac = Math.max(0, s.value) / total;
            const dash = frac * c;
            const curOffset = offset;
            offset += dash;
            return (
              <circle
                key={s.label}
                cx="58"
                cy="58"
                r={r}
                fill="none"
                stroke={`var(${s.colorVar})`}
                strokeWidth="14"
                strokeDasharray={`${dash} ${c - dash}`}
                strokeDashoffset={-curOffset}
                transform="rotate(-90 58 58)"
                className={onSliceClick ? "cursor-pointer" : undefined}
                onClick={onSliceClick ? () => onSliceClick(s.label) : undefined}
              >
                <title>{`${s.label}: ${s.value}`}</title>
              </circle>
            );
          })}
        <text x="58" y="55" textAnchor="middle" fontSize="15" fontWeight="700" fill="var(--bs-text-primary)" className="font-mono tabular-nums">
          {total.toLocaleString()}
        </text>
        <text x="58" y="70" textAnchor="middle" fontSize="9" fill="var(--bs-text-muted)">
          {centerLabel || "TOTAL"}
        </text>
      </svg>
      <div className="flex-1 min-w-[140px] space-y-1.5 text-xs">
        {slices.map((s) => (
          <button
            key={s.label}
            type="button"
            onClick={onSliceClick ? () => onSliceClick(s.label) : undefined}
            className={`w-full flex items-center justify-between gap-2 text-left rounded px-1.5 py-0.5 ${
              onSliceClick ? "hover:bg-bs-hover cursor-pointer" : ""
            }`}
          >
            <span className="inline-flex items-center gap-2 text-bs-secondary">
              <span className="h-2.5 w-2.5 rounded-sm shrink-0" style={{ backgroundColor: `var(${s.colorVar})` }} />
              {s.label}
            </span>
            <span className="font-mono tabular-nums text-bs-primary font-semibold">
              {s.value.toLocaleString()}
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}

export function HistogramChart({
  buckets,
  height = 90,
}: {
  buckets: Array<{ label: string; count: number }>;
  height?: number;
}) {
  const maxVal = Math.max(1, ...buckets.map((b) => b.count));
  return (
    <div className="space-y-1">
      <div className="flex items-end gap-1 border-b border-bs-border pb-1" style={{ height }}>
        {buckets.map((b) => {
          const pct = Math.max(4, Math.round((b.count / maxVal) * 100));
          return (
            <div key={b.label} className="flex-1 flex flex-col items-center justify-end h-full group" title={`${b.label}: ${b.count}`}>
              <div
                className="w-full rounded-t-sm bg-bs-accent/80 group-hover:bg-bs-accent transition-colors"
                style={{ height: `${b.count === 0 ? 2 : pct}%` }}
              />
            </div>
          );
        })}
      </div>
      <div className="flex justify-between font-mono text-[10px] text-bs-muted">
        <span>{buckets[0]?.label || ""}</span>
        <span>{buckets[buckets.length - 1]?.label || ""}</span>
      </div>
    </div>
  );
}

export function StackedBarChart({
  rows,
}: {
  rows: Array<{ label: string; segments: Array<{ key: string; value: number; colorVar: string }> }>;
}) {
  return (
    <div className="space-y-2 text-xs">
      {rows.map((row) => {
        const total = Math.max(1, row.segments.reduce((a, b) => a + b.value, 0));
        return (
          <div key={row.label}>
            <div className="flex justify-between text-[11px] mb-1">
              <span className="text-bs-secondary">{row.label}</span>
              <span className="font-mono text-bs-primary tabular-nums">{total.toLocaleString()}</span>
            </div>
            <div className="h-2.5 flex rounded-sm overflow-hidden border border-bs-border/60 bg-bs-elevated">
              {row.segments.map((seg) => (
                <div
                  key={seg.key}
                  title={`${seg.key}: ${seg.value}`}
                  style={{
                    width: `${(seg.value / total) * 100}%`,
                    backgroundColor: `var(${seg.colorVar})`,
                  }}
                />
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function GraphLegend({
  items,
}: {
  items: Array<{ label: string; color: string; shape?: "circle" | "square" | "diamond" }>;
}) {
  return (
    <div className="flex flex-wrap items-center gap-3 text-[11px] text-bs-secondary">
      {items.map((it) => (
        <div key={it.label} className="inline-flex items-center gap-1.5">
          <span
            className={`h-2.5 w-2.5 inline-block shrink-0 ${
              it.shape === "diamond" ? "rotate-45" : it.shape === "square" ? "rounded-sm" : "rounded-full"
            }`}
            style={{ backgroundColor: it.color }}
          />
          <span>{it.label}</span>
        </div>
      ))}
    </div>
  );
}
