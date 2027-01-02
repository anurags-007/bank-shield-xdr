import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../src/App";
import { SocLayout } from "../src/components/SocLayout";
import { DataTable, RiskIndicator, RuntimeModeBadge, SeverityBadge } from "../src/components/soc";
import { SocWorkspaceProvider } from "../src/contexts/SocWorkspaceContext";
import { EndpointVulnView } from "../src/features/analytics/EndpointVulnView";
import { DistributedPipelineView } from "../src/features/distributed/DistributedPipelineView";
import { LogExplorerView } from "../src/features/distributed/LogExplorerView";
import { OrganizationsView } from "../src/features/distributed/OrganizationsView";
import { formatInrFromPaise } from "../src/utils/currency";

describe("BANK-SHIELD XDR Phase 1-3 UI", () => {
  it("renders LIVE-first login screen without shared demo hints when unauthenticated", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocWorkspaceProvider>
          <App />
        </SocWorkspaceProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByText("BANK-SHIELD XDR")).toBeInTheDocument();
    expect(screen.getByText(/LIVE Operating Mode/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Sign In/i })).toBeInTheDocument();
  });

  it("formats integer paise accurately into INR without floating-point drift", () => {
    expect(formatInrFromPaise(100_000)).toContain("1,000.00");
    expect(formatInrFromPaise(20_000_000)).toContain("2,00,000.00");
  });

  it("renders Phase 2 & Phase 3 SOC navigation modules inside SocLayout", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u1",
            email: "soc.l3@bankshield.local",
            full_name: "Vikram Rao (Synthetic L3 Analyst)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["soc_analyst_l3"],
            permissions: ["siem:read", "alerts:read", "alerts:triage", "transactions:read"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="soc-overview"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>SIEM Overview Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("SOC Overview")).toBeInTheDocument();
    expect(screen.getByText("SIEM Events")).toBeInTheDocument();
    expect(screen.getByText("Security Alerts")).toBeInTheDocument();
    expect(screen.getByText("Detection Rules")).toBeInTheDocument();
    expect(screen.getByText("MITRE ATT&CK")).toBeInTheDocument();
    expect(screen.getByText("Sources & Integrations")).toBeInTheDocument();
  });

  it("renders Phase 4 Fraud Intelligence, XAI & ML Lifecycle modules inside SocLayout", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u2",
            email: "fraud.analyst@bankshield.local",
            full_name: "Meera Nair (Synthetic Fraud Analyst)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["fraud_analyst"],
            permissions: ["fraud:read", "fraud:review", "models:read"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="fraud-intelligence"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>Fraud Intelligence Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("Fraud Intelligence")).toBeInTheDocument();
    expect(screen.getByText("XAI & Fraud Reviews")).toBeInTheDocument();
    expect(screen.getByText("ML Models & Drift")).toBeInTheDocument();
  });

  it("renders Phase 5 Mule Graph, AML Cases & Graph Analytics modules inside SocLayout", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u3",
            email: "fraud.analyst@bankshield.local",
            full_name: "Meera Nair (Synthetic Fraud Analyst)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["fraud_analyst"],
            permissions: ["graph:read", "graph:write", "aml:read", "aml:write"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="mule-graph"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>Mule Graph Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("Mule Account Graph")).toBeInTheDocument();
    expect(screen.getByText("AML Cases & Reports")).toBeInTheDocument();
    expect(screen.getByText("Graph Analytics & Neo4j")).toBeInTheDocument();
  });

  it("renders Phase 6 ATO, Insider Threat, API, Network & Endpoint Security modules inside SocLayout", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u4",
            email: "soc.l3@bankshield.local",
            full_name: "Vikram Rao (Synthetic L3 Analyst)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["soc_analyst_l3"],
            permissions: ["ato:read", "ueba:read", "insider:read", "api_sec:read", "network:read", "endpoint:read"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="account-takeover"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>ATO & UEBA Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("Account Takeover")).toBeInTheDocument();
    expect(screen.getByText("Insider Threats")).toBeInTheDocument();
    expect(screen.getByText("API Security")).toBeInTheDocument();
    expect(screen.getByText("Network Security")).toBeInTheDocument();
    expect(screen.getByText("Endpoint Security")).toBeInTheDocument();
  });

  it("renders Phase 7 Cyber-Fraud Correlation, Investigations & Threat Hunting modules", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u5",
            email: "soc.manager@bankshield.local",
            full_name: "Priya Nair (Synthetic SOC Manager)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["soc_manager"],
            permissions: ["correlation:read", "investigation:read", "threat_hunting:read"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="unified-correlation"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>Unified Correlation Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("Cyber-Fraud Correlation")).toBeInTheDocument();
    expect(screen.getByText("Unified Investigations")).toBeInTheDocument();
    expect(screen.getByText("Threat Hunting & Policy")).toBeInTheDocument();
  });

  it("renders Phase 8 Incident Management, SOAR Playbooks, Response Approvals & Forensics", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u6",
            email: "soc.manager@bankshield.local",
            full_name: "Priya Nair (Synthetic SOC Manager)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["soc_manager"],
            permissions: ["incidents:read", "soar:read", "response:approve", "forensics:read"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="incidents"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>Incidents & SOAR Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("Incident Management")).toBeInTheDocument();
    expect(screen.getByText("SOAR Playbooks")).toBeInTheDocument();
    expect(screen.getByText("Response Approvals")).toBeInTheDocument();
    expect(screen.getByText("Digital Forensics")).toBeInTheDocument();
  });

  it("renders Phase 9 CISO GRC, Compliance, Zero Trust & Observability/DR modules", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SocLayout
          user={{
            id: "u7",
            email: "soc.admin@bankshield.local",
            full_name: "Aarav Sharma (Synthetic Admin)",
            is_active: true,
            is_locked: false,
            mfa_enabled: false,
            is_synthetic: true,
            roles: ["super_admin"],
            permissions: ["compliance:assess", "governance:report", "observability:read"],
            created_at: "2026-12-25T12:00:00Z",
          }}
          activeModule="ciso-overview"
          onSelectModule={vi.fn()}
          onLogout={vi.fn()}
        >
          <div>Phase 9 GRC & Resilience Content</div>
        </SocLayout>
      </QueryClientProvider>,
    );
    expect(screen.getByText("CISO & Enterprise GRC")).toBeInTheDocument();
    expect(screen.getByText("Compliance & Controls")).toBeInTheDocument();
    expect(screen.getByText("Zero Trust, Vault & DPDP")).toBeInTheDocument();
    expect(screen.getByText("Observability, DR & SBOM")).toBeInTheDocument();
    expect(screen.getByText(/Simulation Mode · v2\.1 Lab/i)).toBeInTheDocument();
  });

  it("renders dynamic RuntimeModeBadge and Phase 2-5 Endpoint, FIM & Vuln tabs", () => {
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <div>
          <RuntimeModeBadge />
          <RuntimeModeBadge label="LIVE TELEMETRY · 1 AGENT ONLINE" />
          <EndpointVulnView />
        </div>
      </QueryClientProvider>,
    );
    expect(screen.getAllByText(/SIMULATION LAB · SYNTHETIC DATA/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/LIVE TELEMETRY · 1 AGENT ONLINE/i)).toBeInTheDocument();
    expect(screen.getByText(/Endpoint Telemetry, FIM & Vulnerability Intelligence/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Live Go Agents/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /File Integrity Monitoring/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Assets, CVEs & SBOMs/i })).toBeInTheDocument();
  });

  it("supports dark/light theme persistence and enterprise DataTable expandable inspection", () => {
    const qc = new QueryClient();
    localStorage.clear();
    render(
      <QueryClientProvider client={qc}>
        <SocWorkspaceProvider>
          <SocLayout
            user={{
              id: "u8",
              email: "soc.admin@bankshield.local",
              full_name: "Aarav Sharma (Synthetic Admin)",
              is_active: true,
              is_locked: false,
              mfa_enabled: true,
              is_synthetic: true,
              roles: ["super_admin"],
              permissions: [],
              created_at: "2026-12-25T12:00:00Z",
            }}
            activeModule="command-center"
            onSelectModule={vi.fn()}
            onLogout={vi.fn()}
          >
            <div>
              <SeverityBadge severity="CRITICAL" />
              <RiskIndicator score={88} />
              <DataTable
                rows={[{ id: "ev1", code: "EVT-101", msg: "Synthetic login anomaly" }]}
                columns={[
                  { key: "code", header: "Code", mono: true, render: (r) => r.code },
                  { key: "msg", header: "Summary", render: (r) => r.msg },
                ]}
                rowKey={(r) => r.id}
                renderExpandedRow={(r) => <div>Expanded Raw: {r.code}</div>}
              />
            </div>
          </SocLayout>
        </SocWorkspaceProvider>
      </QueryClientProvider>,
    );

    expect(document.documentElement.classList.contains("dark")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: /Toggle theme/i }));
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(localStorage.getItem("bankshield_theme")).toBe("light");

    fireEvent.click(screen.getByRole("button", { name: /Expand row details/i }));
    expect(screen.getByText("Expanded Raw: EVT-101")).toBeInTheDocument();

    expect(screen.getByText(/First-Time Operator Guide:/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Open onboarding guide/i }));
    expect(screen.getByRole("dialog", { name: /BANK-SHIELD XDR Onboarding Guide/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Close onboarding modal/i }));
    fireEvent.click(screen.getByRole("button", { name: /Dismiss onboarding guide/i }));
    expect(localStorage.getItem("bankshield_onboarding_dismissed_v13")).toBe("true");
  });

  it("renders v2.2 Distributed Pipeline, Log Explorer, and Multi-Tenant Organizations views", () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    qc.setQueryData(["distributed-pipeline-health"], {
      operating_mode: "LIVE",
      deployment_profile: "profile-a",
      org_id: "default-org",
      database_dialect: "sqlite",
      gateway: { component: "go_ingestion_gateway", state: "NOT_CONFIGURED", detail: "Not configured" },
      broker: { backend: "DIRECT_PROFILE_A", state: "NOT_CONFIGURED", delivery_semantics: "direct_local_wal_spool", dlq_msgs: 0 },
      opensearch: { backend: "LOCAL_SQL_FALLBACK", state: "NOT_CONFIGURED", detail: "SQL fallback" },
      rust_in_process: { active: true, engine_version: "2.2.0-rust", abi_version: 3 },
      rust_worker_daemon: { component: "rust_worker_daemon", state: "NOT_CONFIGURED", detail: "Not configured" },
      registered_workers: [],
      agents_summary: { total: 0, online: 0 },
      observability: {
        db_pool: { checked_out: 1, pool_size: 5 },
        detection_latency: { p50_ms: 0.8, p95_ms: 2.1, p99_ms: 4.5 },
        indexing_latency: { p50_ms: 1.1, p95_ms: 3.0, p99_ms: 5.2 },
      },
      otel_configured: false,
      checked_at_utc: "2027-01-02T00:00:00Z",
    });
    qc.setQueryData(["distributed-log-explorer", "", ""], {
      search_backend: "SQL_FALLBACK",
      org_id: "default-org",
      total: 0,
      took_ms: 1.2,
      items: [],
    });
    qc.setQueryData(["distributed-saved-searches"], []);
    qc.setQueryData(["distributed-organizations"], [
      {
        id: "default-org",
        slug: "default-org",
        name: "Default Banking Organization",
        status: "ACTIVE",
        plan_tier: "ENTERPRISE",
        retention_days: 90,
        created_at: "2027-01-02T00:00:00Z",
      },
    ]);
    const adminUser = {
      id: "u8",
      org_id: "default-org",
      email: "soc.admin@bankshield.local",
      full_name: "Admin",
      is_active: true,
      is_locked: false,
      mfa_enabled: true,
      is_synthetic: false,
      roles: ["super_admin"],
      permissions: ["system:read", "siem:read", "users:write"],
      created_at: "2027-01-02T00:00:00Z",
    };
    render(
      <QueryClientProvider client={qc}>
        <SocWorkspaceProvider>
          <DistributedPipelineView />
          <LogExplorerView />
          <OrganizationsView currentUser={adminUser} />
        </SocWorkspaceProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByText(/Distributed Pipeline & Broker Health/i)).toBeInTheDocument();
    expect(screen.getByText(/OCSF Live Log Explorer & Saved Hunts/i)).toBeInTheDocument();
    expect(screen.getByText(/Multi-Tenant Organizations & Retention Policies/i)).toBeInTheDocument();
    expect(screen.getByText("Default Banking Organization")).toBeInTheDocument();
  });
});
