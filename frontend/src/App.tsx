import { Suspense, lazy, useState } from "react";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { SOC_NAV_MODULES, SocLayout } from "./components/SocLayout";
import { LoadingSkeleton } from "./components/soc";
import { SocWorkspaceProvider, useSocWorkspace } from "./contexts/SocWorkspaceContext";
import { LoginView } from "./features/auth/LoginView";
import { CommandCenterView } from "./features/system/CommandCenterView";
import { api, clearStoredTokens, getStoredTokens } from "./services/api";

const AdminUsersView = lazy(() =>
  import("./features/admin/AdminUsersView").then((m) => ({ default: m.AdminUsersView })),
);
const MfaSettingsView = lazy(() =>
  import("./features/auth/MfaSettingsView").then((m) => ({ default: m.MfaSettingsView })),
);
const BankingOverviewView = lazy(() =>
  import("./features/banking/BankingOverviewView").then((m) => ({ default: m.BankingOverviewView })),
);
const CustomersAccountsView = lazy(() =>
  import("./features/banking/CustomersAccountsView").then((m) => ({
    default: m.CustomersAccountsView,
  })),
);
const LedgerExplorerView = lazy(() =>
  import("./features/banking/LedgerExplorerView").then((m) => ({ default: m.LedgerExplorerView })),
);
const MakerCheckerQueueView = lazy(() =>
  import("./features/banking/MakerCheckerQueueView").then((m) => ({
    default: m.MakerCheckerQueueView,
  })),
);
const TransactionsView = lazy(() =>
  import("./features/banking/TransactionsView").then((m) => ({ default: m.TransactionsView })),
);
const FraudInvestigationView = lazy(() =>
  import("./features/fraud/FraudInvestigationView").then((m) => ({
    default: m.FraudInvestigationView,
  })),
);
const FraudOverviewView = lazy(() =>
  import("./features/fraud/FraudOverviewView").then((m) => ({ default: m.FraudOverviewView })),
);
const ModelLifecycleView = lazy(() =>
  import("./features/fraud/ModelLifecycleView").then((m) => ({ default: m.ModelLifecycleView })),
);
const AmlCasesView = lazy(() =>
  import("./features/graph/AmlCasesView").then((m) => ({ default: m.AmlCasesView })),
);
const GraphAnalyticsAdminView = lazy(() =>
  import("./features/graph/GraphAnalyticsAdminView").then((m) => ({
    default: m.GraphAnalyticsAdminView,
  })),
);
const MuleGraphExplorerView = lazy(() =>
  import("./features/graph/MuleGraphExplorerView").then((m) => ({
    default: m.MuleGraphExplorerView,
  })),
);
const AlertsWorkspaceView = lazy(() =>
  import("./features/siem/AlertsWorkspaceView").then((m) => ({ default: m.AlertsWorkspaceView })),
);
const DetectionRulesView = lazy(() =>
  import("./features/siem/DetectionRulesView").then((m) => ({ default: m.DetectionRulesView })),
);
const MitreCoverageView = lazy(() =>
  import("./features/siem/MitreCoverageView").then((m) => ({ default: m.MitreCoverageView })),
);
const SiemOperationsView = lazy(() =>
  import("./features/siem/SiemOperationsView").then((m) => ({ default: m.SiemOperationsView })),
);
const SocOverviewView = lazy(() =>
  import("./features/siem/SocOverviewView").then((m) => ({ default: m.SocOverviewView })),
);
const SyntheticGeneratorView = lazy(() =>
  import("./features/simulation/SyntheticGeneratorView").then((m) => ({
    default: m.SyntheticGeneratorView,
  })),
);
const SecurityEventsView = lazy(() =>
  import("./features/telemetry/SecurityEventsView").then((m) => ({ default: m.SecurityEventsView })),
);
const AtoUebaRiskView = lazy(() =>
  import("./features/analytics/AtoUebaRiskView").then((m) => ({ default: m.AtoUebaRiskView })),
);
const InsiderThreatView = lazy(() =>
  import("./features/analytics/InsiderThreatView").then((m) => ({ default: m.InsiderThreatView })),
);
const ApiSecurityView = lazy(() =>
  import("./features/analytics/ApiSecurityView").then((m) => ({ default: m.ApiSecurityView })),
);
const NetworkThreatIntelView = lazy(() =>
  import("./features/analytics/NetworkThreatIntelView").then((m) => ({
    default: m.NetworkThreatIntelView,
  })),
);
const EndpointVulnView = lazy(() =>
  import("./features/analytics/EndpointVulnView").then((m) => ({ default: m.EndpointVulnView })),
);
const UnifiedCorrelationView = lazy(() =>
  import("./features/correlation/UnifiedCorrelationView").then((m) => ({
    default: m.UnifiedCorrelationView,
  })),
);
const InvestigationsHubView = lazy(() =>
  import("./features/correlation/InvestigationsHubView").then((m) => ({
    default: m.InvestigationsHubView,
  })),
);
const ThreatHuntingPolicyView = lazy(() =>
  import("./features/correlation/ThreatHuntingPolicyView").then((m) => ({
    default: m.ThreatHuntingPolicyView,
  })),
);
const IncidentsWorkspaceView = lazy(() =>
  import("./features/soar/IncidentsWorkspaceView").then((m) => ({
    default: m.IncidentsWorkspaceView,
  })),
);
const SoarPlaybooksView = lazy(() =>
  import("./features/soar/SoarPlaybooksView").then((m) => ({
    default: m.SoarPlaybooksView,
  })),
);
const ResponseApprovalsView = lazy(() =>
  import("./features/soar/ResponseApprovalsView").then((m) => ({
    default: m.ResponseApprovalsView,
  })),
);
const ForensicsReportsView = lazy(() =>
  import("./features/soar/ForensicsReportsView").then((m) => ({
    default: m.ForensicsReportsView,
  })),
);
const EnterpriseOverviewGrcView = lazy(() =>
  import("./features/enterprise/EnterpriseOverviewGrcView").then((m) => ({
    default: m.EnterpriseOverviewGrcView,
  })),
);
const ZeroTrustCryptoPrivacyView = lazy(() =>
  import("./features/enterprise/ZeroTrustCryptoPrivacyView").then((m) => ({
    default: m.ZeroTrustCryptoPrivacyView,
  })),
);
const ObservabilityDrView = lazy(() =>
  import("./features/enterprise/ObservabilityDrView").then((m) => ({
    default: m.ObservabilityDrView,
  })),
);
const DistributedPipelineView = lazy(() =>
  import("./features/distributed/DistributedPipelineView").then((m) => ({
    default: m.DistributedPipelineView,
  })),
);
const LogExplorerView = lazy(() =>
  import("./features/distributed/LogExplorerView").then((m) => ({
    default: m.LogExplorerView,
  })),
);
const OrganizationsView = lazy(() =>
  import("./features/distributed/OrganizationsView").then((m) => ({
    default: m.OrganizationsView,
  })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      gcTime: 120_000,
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

function AppShell() {
  const { resetTransientState } = useSocWorkspace();
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getStoredTokens().access));
  const [mfaGateRequired, setMfaGateRequired] = useState(false);
  const [activeModule, setActiveModule] = useState("command-center");
  const [selectedFraudTxnId, setSelectedFraudTxnId] = useState("");

  const meQuery = useQuery({
    queryKey: ["auth-me"],
    queryFn: api.getMe,
    enabled: hasToken,
    retry: false,
  });

  async function handleLogout() {
    try {
      await api.logout();
    } catch {
      // Ignore error on logout cleanup
    }
    clearStoredTokens();
    queryClient.clear();
    resetTransientState();
    setMfaGateRequired(false);
    setActiveModule("command-center");
    setHasToken(false);
  }

  if (!hasToken || meQuery.isError) {
    return (
      <LoginView
        onSuccess={(flags) => {
          setMfaGateRequired(Boolean(flags?.mfaEnrollmentRequired));
          setHasToken(true);
          queryClient.invalidateQueries({ queryKey: ["auth-me"] });
        }}
      />
    );
  }

  if (meQuery.isLoading || !meQuery.data) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-bs-app p-6">
        <div className="w-full max-w-md">
          <LoadingSkeleton rows={4} />
        </div>
      </div>
    );
  }

  const user = meQuery.data;
  const securityLockActive = Boolean(
    user.must_rotate_password || (mfaGateRequired && !user.mfa_enabled),
  );
  const currentMeta = SOC_NAV_MODULES.find((m) => m.id === activeModule);

  function renderActiveView() {
    if (securityLockActive) {
      return (
        <div className="space-y-4">
          <div className="rounded border border-bs-high/50 bg-bs-high/10 p-3 text-xs text-bs-high">
            {user.must_rotate_password
              ? "Mandatory credential rotation is required on your account before accessing SOC operations."
              : "Privileged LIVE operator accounts require active TOTP MFA enrollment. Complete MFA setup below and re-authenticate."}
          </div>
          <MfaSettingsView
            currentUser={user}
            onUserUpdated={() => {
              setMfaGateRequired(false);
              queryClient.invalidateQueries({ queryKey: ["auth-me"] });
            }}
          />
        </div>
      );
    }
    switch (activeModule) {
      case "command-center":
      case "system-health":
        return <CommandCenterView onNavigate={setActiveModule} />;
      case "soc-overview":
        return <SocOverviewView currentUser={user} onNavigate={setActiveModule} />;
      case "security-alerts":
        return <AlertsWorkspaceView currentUser={user} />;
      case "detection-rules":
        return <DetectionRulesView currentUser={user} />;
      case "mitre-coverage":
        return <MitreCoverageView />;
      case "siem-integrations":
        return <SiemOperationsView currentUser={user} />;
      case "banking-overview":
        return <BankingOverviewView />;
      case "customers-accounts":
        return <CustomersAccountsView currentUser={user} />;
      case "live-transactions":
        return <TransactionsView currentUser={user} />;
      case "maker-checker":
        return <MakerCheckerQueueView currentUser={user} />;
      case "ledger-explorer":
        return <LedgerExplorerView currentUser={user} />;
      case "synthetic-generator":
        return <SyntheticGeneratorView currentUser={user} />;
      case "fraud-intelligence":
        return (
          <FraudOverviewView
            currentUser={user}
            onInspectTransaction={(txnId) => {
              setSelectedFraudTxnId(txnId);
              setActiveModule("fraud-investigation");
            }}
          />
        );
      case "fraud-investigation":
        return <FraudInvestigationView currentUser={user} initialTxnId={selectedFraudTxnId} />;
      case "fraud-models":
        return <ModelLifecycleView currentUser={user} />;
      case "mule-graph":
        return <MuleGraphExplorerView currentUser={user} />;
      case "aml-cases":
        return <AmlCasesView currentUser={user} />;
      case "graph-analytics":
        return <GraphAnalyticsAdminView currentUser={user} />;
      case "account-takeover":
        return <AtoUebaRiskView currentUser={user} />;
      case "insider-threats":
        return <InsiderThreatView currentUser={user} />;
      case "api-security":
        return <ApiSecurityView />;
      case "network-security":
        return <NetworkThreatIntelView currentUser={user} />;
      case "endpoint-security":
        return <EndpointVulnView />;
      case "unified-correlation":
        return <UnifiedCorrelationView currentUser={user} />;
      case "investigations-hub":
        return <InvestigationsHubView currentUser={user} />;
      case "threat-hunting":
        return <ThreatHuntingPolicyView currentUser={user} />;
      case "incidents":
        return <IncidentsWorkspaceView currentUser={user} />;
      case "soar-playbooks":
        return <SoarPlaybooksView currentUser={user} />;
      case "response-approvals":
        return <ResponseApprovalsView currentUser={user} />;
      case "siem-events":
        return <SecurityEventsView />;
      case "log-explorer":
        return <LogExplorerView />;
      case "distributed-pipeline":
        return <DistributedPipelineView />;
      case "organizations":
        return <OrganizationsView currentUser={user} />;
      case "administration":
        return <AdminUsersView currentUser={user} />;
      case "digital-forensics":
      case "reports":
        return <ForensicsReportsView currentUser={user} />;
      case "ciso-overview":
        return <EnterpriseOverviewGrcView key="ciso" currentUser={user} initialTab="ciso" />;
      case "compliance":
        return <EnterpriseOverviewGrcView key="controls" currentUser={user} initialTab="controls" />;
      case "zero-trust-crypto":
        return <ZeroTrustCryptoPrivacyView currentUser={user} />;
      case "observability-dr":
        return <ObservabilityDrView currentUser={user} />;
      case "operator-security":
        return (
          <MfaSettingsView
            currentUser={user}
            onUserUpdated={() => queryClient.invalidateQueries({ queryKey: ["auth-me"] })}
          />
        );
      default:
        return (
          <div className="soc-panel p-6 space-y-2">
            <h2 className="text-base font-semibold text-bs-primary">{currentMeta?.label}</h2>
            <p className="text-xs text-bs-secondary">Workspace module not registered.</p>
          </div>
        );
    }
  }

  return (
    <SocLayout
      user={user}
      activeModule={activeModule}
      onSelectModule={setActiveModule}
      onLogout={handleLogout}
    >
      <Suspense fallback={<LoadingSkeleton rows={6} />}>{renderActiveView()}</Suspense>
    </SocLayout>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <SocWorkspaceProvider>
        <AppShell />
      </SocWorkspaceProvider>
    </QueryClientProvider>
  );
}

export default App;
