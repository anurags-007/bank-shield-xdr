import { useState } from "react";
import { BookOpen, CheckCircle2, Compass, PlayCircle, ShieldAlert, X } from "lucide-react";

const STORAGE_KEY = "bankshield_onboarding_dismissed_v13";

interface OnboardingProps {
  onNavigate: (moduleId: string) => void;
  externalOpen?: boolean;
  onCloseExternal?: () => void;
}

const STEPS = [
  {
    id: "overview",
    title: "1. Platform & Simulation Scope",
    module: "command-center",
    cta: "Open Command Center",
    summary:
      "BANK-SHIELD XDR correlates SIEM/XDR telemetry, AI fraud risk, mule account graphs, UEBA/ATO, human-approved SOAR, and digital forensics inside an isolated synthetic Indian banking laboratory (UPI/IMPS/NEFT/RTGS). No live banking network or PII is used.",
  },
  {
    id: "data",
    title: "2. Synthetic Banking & Telemetry Generation",
    module: "synthetic-generator",
    cta: "Open Synthetic Generator",
    summary:
      "Generate reproducible synthetic customers, double-entry accounts, transactions, devices, and security events with seeded normal and malicious behavior via Synthetic Generator, or run scenarios via scripts/run_demo.py.",
  },
  {
    id: "siem",
    title: "3. SIEM Alert Triage & Restricted Threat Hunting",
    module: "soc-overview",
    cta: "Open SOC Overview",
    summary:
      "Monitor the 84 YAML/Sigma-subset SIEM rules, explore ECS/OCSF normalized logs, inspect deduplicated alerts mapped to MITRE ATT&CK, or execute allowlisted hunt queries (severity=CRITICAL AND source_module=FRAUD) in Threat Hunting & Policy.",
  },
  {
    id: "fraud-graph",
    title: "4. Fraud ML Explainability & Mule Account Graph",
    module: "fraud-intelligence",
    cta: "Open Fraud Intelligence",
    summary:
      "Review hybrid composite risk scores (XGBoost/Random Forest + Isolation Forest + rules), inspect per-transaction SHAP feature attributions, and investigate Cytoscape multi-hop fund flows and AML cases in Mule Account Graph.",
  },
  {
    id: "soar",
    title: "5. Unified Correlation, SOAR & Digital Forensics",
    module: "incidents",
    cta: "Open Incident Management",
    summary:
      "Escalate correlated cyber-fraud investigations into governed 17-state NIST CSF 2.0 incidents, trigger dry-run or human-approved dual-control TOTP SOAR playbooks, and export SHA-256 / AES-256-GCM preserved forensic packages.",
  },
  {
    id: "integrations",
    title: "6. Live vs Fixture Integration Verification",
    module: "siem-integrations",
    cta: "Inspect Integration Health",
    summary:
      "Profile A native modules (FastAPI, SQLite WAL, NetworkX, ML, Vault, Metrics) run live locally (`LIVE_LAB_VERIFIED`). Optional Profile B containers (PostgreSQL, Wazuh, OpenSearch, Neo4j, Keycloak) report honestly as FIXTURE_VERIFIED or BLOCKED until deployed via Docker Compose.",
  },
];

export function OnboardingGuide({ onNavigate, externalOpen = false, onCloseExternal }: OnboardingProps) {
  const [dismissed, setDismissed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(STORAGE_KEY) === "true";
    } catch {
      return false;
    }
  });
  const [modalOpen, setModalOpen] = useState(false);

  const isModalVisible = modalOpen || externalOpen;

  function dismissBanner() {
    setDismissed(true);
    try {
      localStorage.setItem(STORAGE_KEY, "true");
    } catch {
      // Ignore storage failures in restricted browser profiles
    }
  }

  function closeModal() {
    setModalOpen(false);
    onCloseExternal?.();
  }

  return (
    <>
      {!dismissed && (
        <div className="rounded border border-bs-accent/40 bg-bs-panel px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2.5 min-w-0">
            <Compass className="w-4 h-4 text-bs-accent shrink-0" />
            <div className="min-w-0">
              <span className="font-semibold text-bs-primary">First-Time Operator Guide:</span>{" "}
              <span className="text-bs-secondary">
                Explore synthetic data generation, 84 SIEM rules, SHAP fraud scoring, mule graphs, and dual-control SOAR playbooks.
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="inline-flex items-center gap-1 rounded bg-bs-accent px-2.5 py-1 text-[11px] font-semibold text-white hover:opacity-90"
            >
              <BookOpen className="w-3 h-3" />
              Open Walkthrough
            </button>
            <button
              type="button"
              aria-label="Dismiss onboarding guide"
              onClick={dismissBanner}
              className="rounded border border-bs-border bg-bs-elevated px-2 py-1 text-[11px] text-bs-secondary hover:text-bs-primary hover:bg-bs-hover"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {isModalVisible && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="BANK-SHIELD XDR Onboarding Guide"
        >
          <div className="w-full max-w-3xl max-h-[88vh] flex flex-col rounded border border-bs-border bg-bs-panel text-bs-primary">
            <div className="flex items-center justify-between px-4 py-3 border-b border-bs-border bg-bs-header">
              <div>
                <h2 className="text-sm font-bold text-bs-primary flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-bs-accent" />
                  BANK-SHIELD XDR — Laboratory Operator Onboarding Guide
                </h2>
                <p className="text-[11px] font-mono text-bs-secondary">
                  Detect. Correlate. Investigate. Protect. · Synthetic Simulation Lab (Profile A)
                </p>
              </div>
              <button
                type="button"
                aria-label="Close onboarding modal"
                onClick={closeModal}
                className="rounded border border-bs-border bg-bs-elevated p-1 text-bs-secondary hover:text-bs-primary"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              {STEPS.map((st) => (
                <div key={st.id} className="soc-panel-elevated p-3 flex flex-col justify-between gap-2.5">
                  <div>
                    <div className="font-semibold text-bs-primary flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5 text-bs-success shrink-0" />
                      {st.title}
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-bs-secondary">{st.summary}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      onNavigate(st.module);
                      closeModal();
                    }}
                    className="self-start inline-flex items-center gap-1 rounded border border-bs-accent/40 bg-bs-accent/10 px-2.5 py-1 text-[11px] font-semibold text-bs-accent hover:bg-bs-accent/20"
                  >
                    <PlayCircle className="w-3 h-3" />
                    {st.cta}
                  </button>
                </div>
              ))}
            </div>

            <div className="px-4 py-2.5 border-t border-bs-border bg-bs-header/60 flex items-center justify-between text-[11px] text-bs-muted">
              <span>Authentication &amp; RBAC controls remain strictly enforced in all workspaces.</span>
              <button
                type="button"
                onClick={() => {
                  dismissBanner();
                  closeModal();
                }}
                className="rounded bg-bs-accent px-3 py-1 font-semibold text-white hover:opacity-90"
              >
                Got It
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
