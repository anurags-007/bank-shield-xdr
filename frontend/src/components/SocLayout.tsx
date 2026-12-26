import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  Banknote,
  BarChart3,
  CheckSquare,
  Cpu,
  FileSearch,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  Scale,
  Server,
  Shield,
  ShieldAlert,
  Sun,
  Terminal,
  UserCheck,
  Users,
  Workflow,
  X,
} from "lucide-react";
import type { UserSummary } from "../types/api";

export interface NavModule {
  id: string;
  label: string;
  phase: number;
  icon: typeof LayoutDashboard;
}

export const SOC_NAV_MODULES: NavModule[] = [
  { id: "command-center", label: "Command Center", phase: 1, icon: LayoutDashboard },
  { id: "soc-overview", label: "SOC Overview", phase: 3, icon: ShieldAlert },
  { id: "siem-events", label: "SIEM Events", phase: 3, icon: Terminal },
  { id: "security-alerts", label: "Security Alerts", phase: 3, icon: AlertTriangle },
  { id: "detection-rules", label: "Detection Rules", phase: 3, icon: Workflow },
  { id: "mitre-coverage", label: "MITRE ATT&CK", phase: 3, icon: Shield },
  { id: "siem-integrations", label: "Sources & Integrations", phase: 3, icon: Server },
  { id: "banking-overview", label: "Banking Overview", phase: 2, icon: Banknote },
  { id: "customers-accounts", label: "Customers & Accounts", phase: 2, icon: Users },
  { id: "live-transactions", label: "Live Transactions", phase: 2, icon: Banknote },
  { id: "maker-checker", label: "Maker-Checker Queue", phase: 2, icon: CheckSquare },
  { id: "ledger-explorer", label: "Ledger & Reconcile", phase: 2, icon: Scale },
  { id: "synthetic-generator", label: "Synthetic Generator", phase: 2, icon: Cpu },
  { id: "fraud-intelligence", label: "Fraud Intelligence", phase: 4, icon: Cpu },
  { id: "fraud-investigation", label: "XAI & Fraud Reviews", phase: 4, icon: FileSearch },
  { id: "fraud-models", label: "ML Models & Drift", phase: 4, icon: BarChart3 },
  { id: "mule-graph", label: "Mule Account Graph", phase: 5, icon: Network },
  { id: "aml-cases", label: "AML Cases & Reports", phase: 5, icon: Scale },
  { id: "graph-analytics", label: "Graph Analytics & Neo4j", phase: 5, icon: Server },
  { id: "account-takeover", label: "Account Takeover", phase: 6, icon: UserCheck },
  { id: "insider-threats", label: "Insider Threats", phase: 6, icon: Users },
  { id: "api-security", label: "API Security", phase: 6, icon: Globe },
  { id: "network-security", label: "Network Security", phase: 6, icon: Activity },
  { id: "endpoint-security", label: "Endpoint Security", phase: 6, icon: Server },
  { id: "unified-correlation", label: "Cyber-Fraud Correlation", phase: 7, icon: Network },
  { id: "investigations-hub", label: "Unified Investigations", phase: 7, icon: FileSearch },
  { id: "threat-hunting", label: "Threat Hunting & Policy", phase: 7, icon: Shield },
  { id: "incidents", label: "Incident Management", phase: 8, icon: AlertTriangle },
  { id: "soar-playbooks", label: "SOAR Playbooks", phase: 8, icon: Workflow },
  { id: "response-approvals", label: "Response Approvals", phase: 8, icon: CheckSquare },
  { id: "digital-forensics", label: "Digital Forensics", phase: 8, icon: FileSearch },
  { id: "ciso-overview", label: "CISO & Enterprise GRC", phase: 9, icon: Shield },
  { id: "compliance", label: "Compliance & Controls", phase: 9, icon: Scale },
  { id: "zero-trust-crypto", label: "Zero Trust, Vault & DPDP", phase: 9, icon: KeyRound },
  { id: "observability-dr", label: "Observability, DR & SBOM", phase: 9, icon: Server },
  { id: "reports", label: "Reports", phase: 8, icon: FileSearch },
  { id: "system-health", label: "System Health", phase: 1, icon: Activity },
  { id: "administration", label: "Administration", phase: 1, icon: Users },
  { id: "operator-security", label: "MFA & Sessions", phase: 1, icon: KeyRound },
];

interface SocLayoutProps {
  user: UserSummary;
  activeModule: string;
  onSelectModule: (id: string) => void;
  onLogout: () => void;
  children: React.ReactNode;
}

export function SocLayout({
  user,
  activeModule,
  onSelectModule,
  onLogout,
  children,
}: SocLayoutProps) {
  const [dark, setDark] = useState(true);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
  }

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-slate-100 dark:bg-soc-bg text-slate-900 dark:text-slate-100">
      <div className="md:hidden flex items-center justify-between px-4 py-2.5 border-b border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface">
        <div className="flex items-center gap-2">
          <Shield className="w-5 h-5 text-sky-400" />
          <span className="text-sm font-bold tracking-tight">BANK-SHIELD XDR</span>
        </div>
        <button
          type="button"
          aria-label="Toggle navigation"
          onClick={() => setMobileNavOpen((prev) => !prev)}
          className="rounded-lg border border-slate-300 dark:border-soc-border p-1.5"
        >
          {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
        </button>
      </div>

      <aside
        className={`${
          mobileNavOpen ? "flex fixed inset-y-0 left-0 z-40" : "hidden"
        } md:flex md:static w-64 shrink-0 border-r border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface flex-col`}
      >
        <div className="p-4 border-b border-slate-200 dark:border-soc-border flex items-center gap-2.5">
          <Shield className="w-6 h-6 text-sky-400" />
          <div>
            <div className="text-sm font-bold tracking-tight">BANK-SHIELD XDR</div>
            <div className="text-[10px] uppercase tracking-wider text-amber-400">
              Simulation Mode · v1.0 Lab
            </div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto p-2.5 space-y-0.5" aria-label="SOC Navigation">
          {SOC_NAV_MODULES.map((mod) => {
            const Icon = mod.icon;
            const active = activeModule === mod.id;
            const ready = mod.phase <= 9;
            return (
              <button
                key={mod.id}
                onClick={() => {
                  onSelectModule(mod.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center justify-between rounded-lg px-2.5 py-2 text-xs font-medium transition ${
                  active
                    ? "bg-sky-500/15 text-sky-500 dark:text-sky-300 border border-sky-500/30"
                    : "hover:bg-slate-100 dark:hover:bg-soc-panel text-slate-600 dark:text-slate-300"
                }`}
              >
                <span className="flex items-center gap-2 truncate">
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span className="truncate">{mod.label}</span>
                </span>
                {!ready && (
                  <span className="rounded bg-slate-200 dark:bg-soc-bg px-1.5 py-0.5 text-[9px] text-slate-500">
                    P{mod.phase}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-200 dark:border-soc-border space-y-2 text-xs">
          <div className="truncate font-semibold">{user.full_name}</div>
          <div className="truncate font-mono text-[11px] text-slate-400">{user.roles.join(", ")}</div>
          <div className="flex gap-2 pt-1">
            <button
              onClick={toggleTheme}
              aria-label="Toggle theme"
              className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-slate-300 dark:border-soc-border py-1.5 hover:bg-slate-100 dark:hover:bg-soc-panel"
            >
              {dark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              Theme
            </button>
            <button
              onClick={onLogout}
              className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-rose-500/40 text-rose-400 py-1.5 hover:bg-rose-500/10"
            >
              <LogOut className="w-3.5 h-3.5" />
              Logout
            </button>
          </div>
        </div>
      </aside>

      <main className="flex-1 overflow-y-auto p-6">{children}</main>
    </div>
  );
}
