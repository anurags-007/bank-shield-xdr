import type { ReactNode } from "react";
import { AlertTriangle, Inbox, Lock } from "lucide-react";
import type { UserSummary } from "../../types/api";

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-md border border-dashed border-bs-border bg-bs-panel p-8 text-center">
      <Inbox className="w-7 h-7 text-bs-muted mb-2" />
      <div className="text-sm font-semibold text-bs-primary">{title}</div>
      {description && <p className="mt-1 max-w-md text-xs text-bs-secondary">{description}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function ErrorState({
  title = "Backend Request Failed",
  error,
  onRetry,
}: {
  title?: string;
  error: unknown;
  onRetry?: () => void;
}) {
  const msg = error instanceof Error ? error.message : String(error || "Unknown backend error");
  return (
    <div className="rounded-md border border-bs-critical/50 bg-bs-critical/10 p-4 text-xs">
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="w-4 h-4 text-bs-critical shrink-0 mt-0.5" />
        <div className="flex-1">
          <div className="font-semibold text-bs-critical">{title}</div>
          <div className="mt-0.5 text-bs-primary font-mono break-all">{msg}</div>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="mt-2 rounded border border-bs-border bg-bs-panel px-2.5 py-1 text-[11px] font-medium text-bs-primary hover:bg-bs-hover"
            >
              Retry Query
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

export function LoadingSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2.5 rounded-md border border-bs-border bg-bs-panel p-4" aria-busy="true">
      <div className="h-4 w-48 rounded bg-bs-elevated animate-pulse" />
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-7 w-full rounded bg-bs-elevated/80 animate-pulse" />
      ))}
    </div>
  );
}

export function PermissionGuard({
  user,
  required,
  children,
}: {
  user: UserSummary;
  required: string | string[];
  children: ReactNode;
}) {
  const reqList = Array.isArray(required) ? required : [required];
  const allowed = reqList.some((p) => user.permissions.includes(p));
  if (!allowed) {
    return (
      <div className="rounded-md border border-bs-medium/40 bg-bs-medium/10 p-5 text-xs">
        <div className="flex items-center gap-2 font-semibold text-bs-medium">
          <Lock className="w-4 h-4" />
          Authorization Required
        </div>
        <p className="mt-1 text-bs-secondary">
          Current role lacks required permission(s):{" "}
          <code className="font-mono text-bs-primary">{reqList.join(" or ")}</code>. Backend RBAC
          remains enforced on all endpoints.
        </p>
      </div>
    );
  }
  return <>{children}</>;
}

export function ConfirmationDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm Action",
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
  children,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children?: ReactNode;
}) {
  if (!open) return null;
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
    >
      <div className="w-full max-w-md rounded-md border border-bs-border bg-bs-panel p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-bs-primary">{title}</h3>
          <p className="mt-1 text-xs text-bs-secondary">{description}</p>
        </div>
        {children}
        <div className="flex justify-end gap-2 pt-2 border-t border-bs-border">
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="rounded border border-bs-border bg-bs-elevated px-3 py-1.5 text-xs font-medium text-bs-primary hover:bg-bs-hover"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={busy}
            className={`rounded px-3 py-1.5 text-xs font-semibold text-white ${
              danger
                ? "bg-bs-critical hover:opacity-90"
                : "bg-bs-accent hover:opacity-90"
            }`}
          >
            {busy ? "Processing..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
