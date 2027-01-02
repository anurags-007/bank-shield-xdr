import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Banknote,
  BarChart3,
  Bell,
  BookOpen,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileSearch,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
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
import { useSocWorkspace } from "../contexts/SocWorkspaceContext";
import { api, getStoredTokens } from "../services/api";
import type { UserSummary } from "../types/api";
import { formatTimestamp } from "../utils/time";
import { BrandLogo } from "./soc/BrandLogo";
import { SearchBar, TimeRangePicker } from "./soc/LayoutPrimitives";
import { OnboardingGuide } from "./soc/OnboardingGuide";

export type NavGroupId =
  | "SECURITY OPERATIONS"
  | "FINANCIAL CRIME & GRAPH"
  | "BANKING OPERATIONS"
  | "INCIDENT RESPONSE"
  | "GOVERNANCE"
  | "PLATFORM & SYSTEM";

export interface NavModule {
  id: string;
  label: string;
  group: NavGroupId;
  phase: number;
  icon: typeof LayoutDashboard;
  requiredAnyPermissions?: string[];
}

export const NAV_GROUP_ORDER: NavGroupId[] = [
  "SECURITY OPERATIONS",
  "FINANCIAL CRIME & GRAPH",
  "BANKING OPERATIONS",
  "INCIDENT RESPONSE",
  "GOVERNANCE",
  "PLATFORM & SYSTEM",
];

export const SOC_NAV_MODULES: NavModule[] = [
  { id: "command-center", label: "Command Center", group: "SECURITY OPERATIONS", phase: 1, icon: LayoutDashboard },
  {
    id: "soc-overview",
    label: "SOC Overview",
    group: "SECURITY OPERATIONS",
    phase: 3,
    icon: ShieldAlert,
    requiredAnyPermissions: ["siem:read", "alerts:read"],
  },
  {
    id: "threat-hunting",
    label: "Threat Hunting & Policy",
    group: "SECURITY OPERATIONS",
    phase: 7,
    icon: Shield,
    requiredAnyPermissions: ["threat_hunting:read", "unified_risk:policy_read", "unified_risk:policy_write"],
  },
  {
    id: "siem-events",
    label: "SIEM Events",
    group: "SECURITY OPERATIONS",
    phase: 3,
    icon: Terminal,
    requiredAnyPermissions: ["siem:read"],
  },
  {
    id: "log-explorer",
    label: "OCSF Log Explorer",
    group: "SECURITY OPERATIONS",
    phase: 6,
    icon: FileSearch,
    requiredAnyPermissions: ["siem:read"],
  },
  {
    id: "distributed-pipeline",
    label: "Distributed Pipeline",
    group: "SECURITY OPERATIONS",
    phase: 9,
    icon: Activity,
    requiredAnyPermissions: ["system:read"],
  },
  {
    id: "organizations",
    label: "Organizations & Tenants",
    group: "GOVERNANCE",
    phase: 7,
    icon: Users,
    requiredAnyPermissions: ["system:read"],
  },
  {
    id: "security-alerts",
    label: "Security Alerts",
    group: "SECURITY OPERATIONS",
    phase: 3,
    icon: AlertTriangle,
    requiredAnyPermissions: ["alerts:read", "alerts:triage"],
  },
  {
    id: "detection-rules",
    label: "Detection Rules",
    group: "SECURITY OPERATIONS",
    phase: 3,
    icon: Workflow,
    requiredAnyPermissions: ["siem:read", "alerts:read"],
  },
  {
    id: "mitre-coverage",
    label: "MITRE ATT&CK",
    group: "SECURITY OPERATIONS",
    phase: 3,
    icon: Shield,
    requiredAnyPermissions: ["siem:read", "alerts:read"],
  },
  {
    id: "endpoint-security",
    label: "Endpoint Security",
    group: "SECURITY OPERATIONS",
    phase: 6,
    icon: Server,
    requiredAnyPermissions: ["endpoint:read", "siem:read"],
  },
  {
    id: "network-security",
    label: "Network Security",
    group: "SECURITY OPERATIONS",
    phase: 6,
    icon: Activity,
    requiredAnyPermissions: ["network:read", "siem:read"],
  },
  {
    id: "api-security",
    label: "API Security",
    group: "SECURITY OPERATIONS",
    phase: 6,
    icon: Globe,
    requiredAnyPermissions: ["api_sec:read", "siem:read"],
  },
  {
    id: "siem-integrations",
    label: "Sources & Integrations",
    group: "SECURITY OPERATIONS",
    phase: 3,
    icon: Server,
    requiredAnyPermissions: ["siem:read", "observability:read"],
  },

  {
    id: "fraud-intelligence",
    label: "Fraud Intelligence",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 4,
    icon: Cpu,
    requiredAnyPermissions: ["fraud:read", "fraud:review"],
  },
  {
    id: "fraud-investigation",
    label: "XAI & Fraud Reviews",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 4,
    icon: FileSearch,
    requiredAnyPermissions: ["fraud:read", "fraud:review"],
  },
  {
    id: "mule-graph",
    label: "Mule Account Graph",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 5,
    icon: Network,
    requiredAnyPermissions: ["graph:read"],
  },
  {
    id: "aml-cases",
    label: "AML Cases & Reports",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 5,
    icon: Scale,
    requiredAnyPermissions: ["aml:read", "graph:read"],
  },
  {
    id: "graph-analytics",
    label: "Graph Analytics & Neo4j",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 5,
    icon: Server,
    requiredAnyPermissions: ["graph:read", "graph:write"],
  },
  {
    id: "account-takeover",
    label: "Account Takeover",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 6,
    icon: UserCheck,
    requiredAnyPermissions: ["ato:read", "ueba:read"],
  },
  {
    id: "insider-threats",
    label: "Insider Threats",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 6,
    icon: Users,
    requiredAnyPermissions: ["insider:read"],
  },
  {
    id: "unified-correlation",
    label: "Cyber-Fraud Correlation",
    group: "FINANCIAL CRIME & GRAPH",
    phase: 7,
    icon: Network,
    requiredAnyPermissions: ["correlation:read", "investigation:read"],
  },

  {
    id: "banking-overview",
    label: "Banking Overview",
    group: "BANKING OPERATIONS",
    phase: 2,
    icon: Banknote,
    requiredAnyPermissions: ["banking:read", "accounts:read", "transactions:read"],
  },
  {
    id: "customers-accounts",
    label: "Customers & Accounts",
    group: "BANKING OPERATIONS",
    phase: 2,
    icon: Users,
    requiredAnyPermissions: ["accounts:read", "customers:read", "banking:read"],
  },
  {
    id: "live-transactions",
    label: "Live Transactions",
    group: "BANKING OPERATIONS",
    phase: 2,
    icon: Banknote,
    requiredAnyPermissions: ["transactions:read"],
  },
  {
    id: "maker-checker",
    label: "Maker-Checker Queue",
    group: "BANKING OPERATIONS",
    phase: 2,
    icon: CheckSquare,
    requiredAnyPermissions: ["transactions:read", "transactions:approve"],
  },
  {
    id: "ledger-explorer",
    label: "Ledger & Reconcile",
    group: "BANKING OPERATIONS",
    phase: 2,
    icon: Scale,
    requiredAnyPermissions: ["ledger:read", "transactions:read"],
  },

  {
    id: "investigations-hub",
    label: "Unified Investigations",
    group: "INCIDENT RESPONSE",
    phase: 7,
    icon: FileSearch,
    requiredAnyPermissions: ["investigation:read"],
  },
  {
    id: "incidents",
    label: "Incident Management",
    group: "INCIDENT RESPONSE",
    phase: 8,
    icon: AlertTriangle,
    requiredAnyPermissions: ["incidents:read"],
  },
  {
    id: "soar-playbooks",
    label: "SOAR Playbooks",
    group: "INCIDENT RESPONSE",
    phase: 8,
    icon: Workflow,
    requiredAnyPermissions: ["soar:read"],
  },
  {
    id: "response-approvals",
    label: "Response Approvals",
    group: "INCIDENT RESPONSE",
    phase: 8,
    icon: CheckSquare,
    requiredAnyPermissions: ["response:approve", "soar:read"],
  },
  {
    id: "digital-forensics",
    label: "Digital Forensics",
    group: "INCIDENT RESPONSE",
    phase: 8,
    icon: FileSearch,
    requiredAnyPermissions: ["forensics:read"],
  },
  {
    id: "reports",
    label: "Reports",
    group: "INCIDENT RESPONSE",
    phase: 8,
    icon: FileSearch,
    requiredAnyPermissions: ["forensics:read", "governance:report", "incidents:read"],
  },

  {
    id: "ciso-overview",
    label: "CISO & Enterprise GRC",
    group: "GOVERNANCE",
    phase: 9,
    icon: Shield,
    requiredAnyPermissions: ["governance:report", "compliance:assess", "compliance:read"],
  },
  {
    id: "compliance",
    label: "Compliance & Controls",
    group: "GOVERNANCE",
    phase: 9,
    icon: Scale,
    requiredAnyPermissions: ["compliance:assess", "compliance:read", "governance:report"],
  },
  {
    id: "zero-trust-crypto",
    label: "Zero Trust, Vault & DPDP",
    group: "GOVERNANCE",
    phase: 9,
    icon: KeyRound,
    requiredAnyPermissions: ["zero_trust:read", "compliance:assess", "governance:report", "observability:read"],
  },
  {
    id: "observability-dr",
    label: "Observability, DR & SBOM",
    group: "GOVERNANCE",
    phase: 9,
    icon: Server,
    requiredAnyPermissions: ["observability:read", "compliance:assess"],
  },

  {
    id: "fraud-models",
    label: "ML Models & Drift",
    group: "PLATFORM & SYSTEM",
    phase: 4,
    icon: BarChart3,
    requiredAnyPermissions: ["models:read", "fraud:read"],
  },
  { id: "system-health", label: "System Health", group: "PLATFORM & SYSTEM", phase: 1, icon: Activity },
  {
    id: "administration",
    label: "Administration",
    group: "PLATFORM & SYSTEM",
    phase: 1,
    icon: Users,
    requiredAnyPermissions: ["users:read", "roles:read"],
  },
  { id: "operator-security", label: "MFA & Sessions", group: "PLATFORM & SYSTEM", phase: 1, icon: KeyRound },
  {
    id: "synthetic-generator",
    label: "Synthetic Generator",
    group: "PLATFORM & SYSTEM",
    phase: 2,
    icon: Cpu,
    requiredAnyPermissions: ["simulation:run", "users:read", "siem:ingest"],
  },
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
  const {
    theme,
    toggleTheme,
    timezone,
    setTimezone,
    autoRefreshSeconds,
    setAutoRefreshSeconds,
    lastRefreshedAt,
    triggerRefresh,
    globalSearch,
    setGlobalSearch,
  } = useSocWorkspace();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>({});
  const [guideOpen, setGuideOpen] = useState(false);

  const isSuper = user.roles.includes("super_admin");
  const visibleModules = useMemo(() => {
    return SOC_NAV_MODULES.filter((mod) => {
      if (isSuper || !mod.requiredAnyPermissions || mod.requiredAnyPermissions.length === 0) {
        return true;
      }
      return mod.requiredAnyPermissions.some((p) => user.permissions.includes(p));
    });
  }, [isSuper, user.permissions]);

  const activeMeta = SOC_NAV_MODULES.find((m) => m.id === activeModule);
  const opsQ = useQuery({
    queryKey: ["system-operations-status"],
    queryFn: api.getOperationsStatus,
    enabled: Boolean(getStoredTokens().access),
    staleTime: 30_000,
    retry: false,
  });
  const modeUpper = (opsQ.data?.operating_mode || "SIMULATION").toUpperCase();
  const headerModeText = opsQ.isError
    ? "Backend Offline · v2.1 Lab"
    : modeUpper === "LIVE"
      ? `LIVE MODE · v2.1 (${opsQ.data?.agents_summary?.online ?? 0} ONLINE)`
      : modeUpper === "REPLAY"
        ? "REPLAY MODE · v2.1 Lab"
        : modeUpper === "TEST"
          ? "Test Mode · v2.1 Lab"
          : "Simulation Mode · v2.1 Lab";
  const headerModeClass =
    modeUpper === "LIVE" && !opsQ.isError ? "text-bs-low" : opsQ.isError ? "text-bs-critical" : "text-bs-medium";

  function toggleGroup(groupId: string) {
    setCollapsedGroups((prev) => ({ ...prev, [groupId]: !prev[groupId] }));
  }

  function handleGlobalSearchSubmit() {
    if (!globalSearch.trim()) return;
    onSelectModule("threat-hunting");
  }

  return (
    <div className="min-h-screen flex flex-col bg-bs-app text-bs-primary">
      {/* Persistent Top Navigation Utility Bar (Wazuh / Splunk Enterprise Security Pattern) */}
      <header className="sticky top-0 z-30 h-12 border-b border-bs-border bg-bs-header px-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <button
            type="button"
            aria-label="Toggle navigation"
            onClick={() => setMobileNavOpen((prev) => !prev)}
            className="md:hidden rounded border border-bs-border bg-bs-elevated p-1.5 text-bs-primary"
          >
            {mobileNavOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
          <button
            type="button"
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setSidebarCollapsed((c) => !c)}
            className="hidden md:inline-flex rounded border border-bs-border bg-bs-elevated p-1 text-bs-secondary hover:text-bs-primary hover:bg-bs-hover"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="w-4 h-4" />
            ) : (
              <PanelLeftClose className="w-4 h-4" />
            )}
          </button>

          <button
            type="button"
            onClick={() => onSelectModule("command-center")}
            className="flex items-center gap-2 text-left shrink-0"
          >
            <span className="inline-flex h-7 w-7 items-center justify-center rounded border border-bs-accent/40 bg-bs-accent/10">
              <BrandLogo size={20} />
            </span>
            <span className="hidden sm:inline leading-none">
              <span className="block text-[13px] font-bold tracking-tight text-bs-primary">
                BANK-SHIELD XDR
              </span>
              <span className={`block font-mono text-[9px] uppercase tracking-wider ${headerModeClass}`}>
                {headerModeText}
              </span>
            </span>
          </button>

          {activeMeta && (
            <div className="hidden xl:flex items-center gap-1.5 ml-2 pl-2 border-l border-bs-border text-[11px]">
              <span className="text-bs-muted uppercase tracking-wide">{activeMeta.group}</span>
              <span className="text-bs-muted">/</span>
              <span className="font-mono text-bs-accent truncate max-w-[180px]">
                #{activeMeta.id}
              </span>
            </div>
          )}
        </div>

        {/* Center Global Search + Time Range */}
        <div className="hidden lg:flex items-center gap-2 flex-1 max-w-2xl justify-center">
          <SearchBar
            value={globalSearch}
            onChange={setGlobalSearch}
            onSubmit={handleGlobalSearchSubmit}
            placeholder="Global search (Enter -> Threat Hunt: entity, rule, txn, IP)..."
            ariaLabel="Global SOC search"
            className="w-64 xl:w-80"
          />
          <TimeRangePicker compact />
        </div>

        {/* Right Utility Controls */}
        <div className="flex items-center gap-1.5 shrink-0 text-xs">
          <div className="hidden xl:flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px]">
            <span className="text-bs-muted font-mono" title={`Last updated ${lastRefreshedAt}`}>
              {formatTimestamp(lastRefreshedAt, timezone).slice(-8)}
            </span>
            <select
              aria-label="Auto refresh interval"
              value={autoRefreshSeconds}
              onChange={(e) => setAutoRefreshSeconds(Number(e.target.value))}
              className="bg-transparent font-mono text-[11px] text-bs-primary focus:outline-none cursor-pointer"
            >
              <option value={0}>Pause</option>
              <option value={15}>15s</option>
              <option value={30}>30s</option>
              <option value={60}>60s</option>
            </select>
            <button
              type="button"
              aria-label="Manual refresh"
              onClick={triggerRefresh}
              className="text-bs-secondary hover:text-bs-accent"
            >
              <RefreshCw className="w-3 h-3" />
            </button>
          </div>

          <button
            type="button"
            aria-label="Toggle timezone"
            onClick={() => setTimezone(timezone === "Asia/Kolkata" ? "UTC" : "Asia/Kolkata")}
            className="hidden sm:inline-flex rounded border border-bs-border bg-bs-elevated px-2 py-1 font-mono text-[11px] text-bs-secondary hover:text-bs-primary hover:bg-bs-hover"
          >
            {timezone === "Asia/Kolkata" ? "IST" : "UTC"}
          </button>

          <button
            type="button"
            aria-label="Open onboarding guide"
            onClick={() => setGuideOpen(true)}
            title="Operator Onboarding & Lab Guide"
            className="hidden sm:inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] text-bs-secondary hover:text-bs-primary hover:bg-bs-hover"
          >
            <BookOpen className="w-3.5 h-3.5 text-bs-accent" />
            <span className="hidden lg:inline">Guide</span>
          </button>

          <button
            type="button"
            aria-label="Integration health"
            onClick={() => onSelectModule("siem-integrations")}
            title="Integration & Infrastructure Health"
            className="hidden sm:inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] text-bs-secondary hover:text-bs-primary hover:bg-bs-hover"
          >
            <span className="h-2 w-2 rounded-full bg-bs-success" />
            <span className="hidden md:inline">Lab Health</span>
          </button>

          <button
            type="button"
            aria-label="Security alerts notifications"
            onClick={() => onSelectModule("security-alerts")}
            title="Security Alerts Queue"
            className="rounded border border-bs-border bg-bs-elevated p-1.5 text-bs-secondary hover:text-bs-primary hover:bg-bs-hover"
          >
            <Bell className="w-3.5 h-3.5" />
          </button>

          <button
            type="button"
            onClick={toggleTheme}
            aria-label="Toggle theme"
            title={theme === "dark" ? "Switch to Enterprise Light Theme" : "Switch to Enterprise Dark Theme"}
            className="inline-flex items-center gap-1 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] text-bs-primary hover:bg-bs-hover"
          >
            {theme === "dark" ? <Sun className="w-3.5 h-3.5 text-bs-medium" /> : <Moon className="w-3.5 h-3.5 text-bs-accent" />}
            <span className="hidden sm:inline">Theme</span>
          </button>

          <button
            type="button"
            onClick={() => onSelectModule("operator-security")}
            title={`${user.full_name} (${user.roles.join(", ")})`}
            className="hidden md:flex items-center gap-1.5 rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] hover:bg-bs-hover max-w-[170px]"
          >
            <span className={`h-2 w-2 rounded-full shrink-0 ${user.mfa_enabled ? "bg-bs-success" : "bg-bs-medium"}`} />
            <span className="truncate font-medium text-bs-primary">{user.full_name.split(" ")[0]}</span>
            <span className="font-mono text-[10px] text-bs-muted truncate">
              {user.roles[0]}
            </span>
          </button>

          <button
            type="button"
            onClick={onLogout}
            aria-label="Logout"
            className="inline-flex items-center gap-1 rounded border border-bs-critical/40 bg-bs-critical/10 px-2 py-1 text-[11px] font-medium text-bs-critical hover:bg-bs-critical/20"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Logout</span>
          </button>
        </div>
      </header>

      <div className="flex flex-1 min-h-0">
        {/* Left Grouped Collapsible Navigation Sidebar */}
        <aside
          className={`${
            mobileNavOpen ? "flex fixed inset-y-12 left-0 z-40" : "hidden"
          } md:flex md:static ${
            sidebarCollapsed ? "md:w-14" : "w-60"
          } shrink-0 border-r border-bs-border bg-bs-sidebar flex-col transition-all duration-150`}
        >
          <nav className="flex-1 overflow-y-auto py-2 px-1.5 space-y-2" aria-label="SOC Navigation">
            {NAV_GROUP_ORDER.map((groupId) => {
              const groupItems = visibleModules.filter((m) => m.group === groupId);
              if (groupItems.length === 0) return null;
              const isCollapsed = Boolean(collapsedGroups[groupId]);
              return (
                <div key={groupId} className="space-y-0.5">
                  {!sidebarCollapsed && (
                    <button
                      type="button"
                      onClick={() => toggleGroup(groupId)}
                      className="w-full flex items-center justify-between px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-bs-muted hover:text-bs-secondary"
                    >
                      <span className="truncate">{groupId}</span>
                      {isCollapsed ? (
                        <ChevronRight className="w-3 h-3 shrink-0" />
                      ) : (
                        <ChevronDown className="w-3 h-3 shrink-0" />
                      )}
                    </button>
                  )}
                  {!isCollapsed &&
                    groupItems.map((mod) => {
                      const Icon = mod.icon;
                      const active = activeModule === mod.id;
                      return (
                        <button
                          key={mod.id}
                          type="button"
                          title={sidebarCollapsed ? mod.label : undefined}
                          onClick={() => {
                            onSelectModule(mod.id);
                            setMobileNavOpen(false);
                          }}
                          className={`w-full flex items-center justify-between rounded px-2 py-1.5 text-[12px] transition-colors border-l-2 ${
                            active
                              ? "bg-bs-navSelected border-l-bs-accent text-bs-primary font-semibold"
                              : "border-l-transparent text-bs-secondary hover:bg-bs-hover hover:text-bs-primary"
                          }`}
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            <Icon className={`w-3.5 h-3.5 shrink-0 ${active ? "text-bs-accent" : ""}`} />
                            {!sidebarCollapsed && <span className="truncate">{mod.label}</span>}
                          </span>
                        </button>
                      );
                    })}
                </div>
              );
            })}
          </nav>

          {!sidebarCollapsed && (
            <div className="p-2.5 border-t border-bs-border bg-bs-header/40 text-[11px] space-y-1">
              <div className="truncate font-semibold text-bs-primary">{user.full_name}</div>
              <div className="truncate font-mono text-[10px] text-bs-muted">
                {user.roles.join(", ")} · {user.mfa_enabled ? "MFA Verified" : "MFA Off"}
              </div>
            </div>
          )}
        </aside>

        {/* Main Workspace Canvas */}
        <main className="flex-1 min-w-0 overflow-y-auto p-4 lg:p-5 space-y-4">
          <div className="lg:hidden">
            <TimeRangePicker />
          </div>
          <OnboardingGuide
            onNavigate={onSelectModule}
            externalOpen={guideOpen}
            onCloseExternal={() => setGuideOpen(false)}
          />
          {children}
        </main>
      </div>
    </div>
  );
}
