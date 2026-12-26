import { Fragment, useMemo, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Columns3 } from "lucide-react";
import { Pagination } from "./LayoutPrimitives";
import { EmptyState } from "./States";

export interface DataColumn<T> {
  key: string;
  header: string;
  sortValue?: (row: T) => string | number;
  render: (row: T) => ReactNode;
  align?: "left" | "right";
  mono?: boolean;
  defaultHidden?: boolean;
  widthClass?: string;
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  onRowClick,
  renderExpandedRow,
  emptyTitle = "No Matching Records",
  emptyDescription = "Adjust active search filters or global time range.",
  pagination,
  columnSelector = false,
  selectedRowId,
}: {
  rows: T[];
  columns: DataColumn<T>[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  renderExpandedRow?: (row: T) => ReactNode;
  emptyTitle?: string;
  emptyDescription?: string;
  pagination?: {
    page: number;
    total: number;
    pageSize: number;
    onPageChange: (next: number) => void;
  };
  columnSelector?: boolean;
  selectedRowId?: string | null;
}) {
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [expandedKeys, setExpandedKeys] = useState<Record<string, boolean>>({});
  const [colMenuOpen, setColMenuOpen] = useState(false);
  const [hiddenCols, setHiddenCols] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    for (const c of columns) {
      if (c.defaultHidden) init[c.key] = true;
    }
    return init;
  });

  const visibleColumns = useMemo(
    () => columns.filter((c) => !hiddenCols[c.key]),
    [columns, hiddenCols],
  );

  const sortedRows = useMemo(() => {
    if (!sortKey) return rows;
    const col = columns.find((c) => c.key === sortKey);
    if (!col?.sortValue) return rows;
    const getter = col.sortValue;
    return [...rows].sort((a, b) => {
      const av = getter(a);
      const bv = getter(b);
      if (av === bv) return 0;
      const cmp = av < bv ? -1 : 1;
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [rows, columns, sortKey, sortDir]);

  function toggleSort(key: string) {
    if (sortKey === key) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir("desc");
    }
  }

  function toggleExpand(k: string) {
    setExpandedKeys((prev) => ({ ...prev, [k]: !prev[k] }));
  }

  if (rows.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  }

  return (
    <div className="soc-panel overflow-hidden">
      {columnSelector && (
        <div className="flex justify-end px-3 py-1.5 border-b border-bs-border bg-bs-elevated/40 relative">
          <button
            type="button"
            onClick={() => setColMenuOpen((o) => !o)}
            className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-panel px-2 py-0.5 text-[11px] text-bs-secondary hover:text-bs-primary"
          >
            <Columns3 className="w-3 h-3" />
            Columns ({visibleColumns.length}/{columns.length})
          </button>
          {colMenuOpen && (
            <div className="absolute right-3 top-8 z-20 w-52 rounded border border-bs-border bg-bs-panel p-2 shadow-lg space-y-1 text-xs">
              {columns.map((c) => (
                <label key={c.key} className="flex items-center gap-2 cursor-pointer px-1 py-0.5 hover:bg-bs-hover rounded">
                  <input
                    type="checkbox"
                    checked={!hiddenCols[c.key]}
                    onChange={() =>
                      setHiddenCols((prev) => ({ ...prev, [c.key]: !prev[c.key] }))
                    }
                  />
                  <span className="truncate text-bs-primary">{c.header}</span>
                </label>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-xs">
          <thead>
            <tr className="border-b border-bs-border">
              {renderExpandedRow && <th className="w-8 px-2 py-2" aria-label="Expand row" />}
              {visibleColumns.map((c) => (
                <th
                  key={c.key}
                  className={`px-3 py-2 font-semibold whitespace-nowrap ${
                    c.align === "right" ? "text-right" : "text-left"
                  } ${c.widthClass || ""}`}
                >
                  {c.sortValue ? (
                    <button
                      type="button"
                      onClick={() => toggleSort(c.key)}
                      className="inline-flex items-center gap-1 hover:text-bs-primary"
                    >
                      <span>{c.header}</span>
                      {sortKey === c.key &&
                        (sortDir === "asc" ? (
                          <ArrowUp className="w-3 h-3 text-bs-accent" />
                        ) : (
                          <ArrowDown className="w-3 h-3 text-bs-accent" />
                        ))}
                    </button>
                  ) : (
                    c.header
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-bs-border/60">
            {sortedRows.map((row) => {
              const key = rowKey(row);
              const isExpanded = Boolean(expandedKeys[key]);
              const isSelected = selectedRowId === key;
              return (
                <Fragment key={key}>
                  <tr
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    className={`transition-colors ${
                      onRowClick ? "cursor-pointer hover:bg-bs-hover" : "hover:bg-bs-elevated/50"
                    } ${isSelected ? "bg-bs-navSelected" : ""}`}
                  >
                    {renderExpandedRow && (
                      <td className="px-2 py-2 text-center">
                        <button
                          type="button"
                          aria-label={isExpanded ? "Collapse row details" : "Expand row details"}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleExpand(key);
                          }}
                          className="rounded p-0.5 text-bs-secondary hover:bg-bs-hover hover:text-bs-primary"
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </td>
                    )}
                    {visibleColumns.map((c) => (
                      <td
                        key={c.key}
                        className={`px-3 py-2 text-bs-primary align-top ${
                          c.align === "right" ? "text-right tabular-nums" : "text-left"
                        } ${c.mono ? "font-mono text-[11px]" : ""}`}
                      >
                        {c.render(row)}
                      </td>
                    ))}
                  </tr>
                  {renderExpandedRow && isExpanded && (
                    <tr className="bg-bs-elevated/60">
                      <td colSpan={visibleColumns.length + 1} className="px-4 py-3 border-t border-bs-border/60">
                        {renderExpandedRow(row)}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>

      {pagination && (
        <Pagination
          page={pagination.page}
          totalItems={pagination.total}
          pageSize={pagination.pageSize}
          onPageChange={pagination.onPageChange}
        />
      )}
    </div>
  );
}
