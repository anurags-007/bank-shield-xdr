import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, KeyRound, Lock, Moon, ShieldCheck, Sun } from "lucide-react";
import { BrandLogo } from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { ApiError, api, setStoredTokens } from "../../services/api";
import type { BootstrapCompleteResponse, BootstrapStartResponse } from "../../types/api";

interface LoginViewProps {
  onSuccess: (flags?: { mfaEnrollmentRequired?: boolean; mustRotatePassword?: boolean }) => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const { theme, toggleTheme } = useSocWorkspace();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [mfaPrompt, setMfaPrompt] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // First-run Administrator Bootstrap Wizard states
  const [setupToken, setSetupToken] = useState("");
  const [bootstrapChallenge, setBootstrapChallenge] = useState<BootstrapStartResponse | null>(null);
  const [adminEmail, setAdminEmail] = useState("");
  const [adminFullName, setAdminFullName] = useState("");
  const [adminPassword, setAdminPassword] = useState("");
  const [adminTotp, setAdminTotp] = useState("");
  const [bootstrapDone, setBootstrapDone] = useState<BootstrapCompleteResponse | null>(null);

  const bsStatusQ = useQuery({
    queryKey: ["auth-bootstrap-status"],
    queryFn: api.getBootstrapStatus,
    retry: false,
    staleTime: 15_000,
  });

  const bs = bsStatusQ.data;
  const requiresSetup = Boolean(bs?.requires_setup && !bootstrapDone);
  const isLiveMode = (bs?.operating_mode || "LIVE").toUpperCase() === "LIVE";

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const tokens = await api.login(
        email,
        password,
        mfaPrompt && !useRecovery ? totpCode : undefined,
        mfaPrompt && useRecovery ? recoveryCode : undefined,
      );
      setStoredTokens(tokens.access_token, tokens.refresh_token);
      onSuccess({
        mfaEnrollmentRequired: Boolean(tokens.mfa_enrollment_required),
        mustRotatePassword: Boolean(tokens.must_rotate_password),
      });
    } catch (err) {
      if (err instanceof ApiError && err.message === "MFA_REQUIRED") {
        setMfaPrompt(true);
        setError(
          "Multi-factor authentication is enabled on this account. Enter your 6-digit TOTP code or a single-use recovery code.",
        );
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError("Authentication failed.");
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleBootstrapStart(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.bootstrapStart(setupToken);
      setBootstrapChallenge(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bootstrap setup token validation failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleBootstrapComplete(e: FormEvent) {
    e.preventDefault();
    if (!bootstrapChallenge) return;
    setError(null);
    setLoading(true);
    try {
      const res = await api.bootstrapComplete({
        setup_token: setupToken,
        bootstrap_challenge: bootstrapChallenge.bootstrap_challenge,
        email: adminEmail,
        full_name: adminFullName,
        password: adminPassword,
        totp_code: adminTotp,
      });
      setBootstrapDone(res);
      setBootstrapChallenge(null);
      bsStatusQ.refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Administrator initialization failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex flex-col justify-between bg-bs-app text-bs-primary px-4 py-6">
      <div className="flex justify-end max-w-5xl w-full mx-auto">
        <button
          type="button"
          onClick={toggleTheme}
          aria-label="Toggle theme"
          className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-panel px-2.5 py-1 text-xs text-bs-primary hover:bg-bs-hover"
        >
          {theme === "dark" ? (
            <Sun className="w-3.5 h-3.5 text-bs-medium" />
          ) : (
            <Moon className="w-3.5 h-3.5 text-bs-accent" />
          )}
          {theme === "dark" ? "Light Theme" : "Dark Theme"}
        </button>
      </div>

      <div className="w-full max-w-md mx-auto soc-panel p-7">
        <div className="flex items-center gap-3 pb-5 border-b border-bs-border">
          <div className="p-1.5 rounded border border-bs-accent/40 bg-bs-accent/10">
            <BrandLogo size={28} />
          </div>
          <div>
            <h1 className="text-[19px] font-bold tracking-tight text-bs-primary">BANK-SHIELD XDR</h1>
            <p className="text-[11px] font-mono text-bs-secondary">
              Polyglot Cyber Defense &amp; Fraud Intelligence Platform
            </p>
            <p className="text-[10px] font-mono text-bs-accent tracking-wider uppercase mt-0.5">
              Detect. Correlate. Investigate. Protect.
            </p>
          </div>
        </div>

        {bootstrapDone ? (
          <div className="mt-4 space-y-3 text-xs">
            <div className="rounded border border-bs-low/50 bg-bs-low/10 p-3 flex gap-2 text-bs-low">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                <strong>Administrator Initialized:</strong> Bootstrap setup is now permanently
                disabled. Save these 8 single-use MFA recovery codes offline — they will never be
                shown again.
              </span>
            </div>
            <div className="rounded border border-bs-border bg-bs-elevated p-3 grid grid-cols-2 gap-1.5 font-mono text-[11px]">
              {bootstrapDone.recovery_codes.map((rc) => (
                <div key={rc} className="px-1.5 py-0.5 bg-bs-panel rounded border border-bs-border">
                  {rc}
                </div>
              ))}
            </div>
            <button
              type="button"
              onClick={() => {
                setEmail(bootstrapDone.email);
                setBootstrapDone(null);
              }}
              className="w-full rounded bg-bs-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90"
            >
              I Have Saved My Recovery Codes — Continue to Sign In
            </button>
          </div>
        ) : requiresSetup ? (
          <div className="mt-4 space-y-3 text-xs">
            <div className="rounded border border-bs-accent/40 bg-bs-accent/10 p-2.5 flex gap-2 text-bs-primary">
              <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-bs-accent" />
              <span>
                <strong>First-Time LIVE Setup Wizard:</strong> No users exist in this isolated{" "}
                <code className="font-mono">{bs?.operating_mode}</code> namespace. Enter the
                single-use setup token from{" "}
                <code className="font-mono">{bs?.setup_token_path_hint}</code>.
              </span>
            </div>

            {!bootstrapChallenge ? (
              <form onSubmit={handleBootstrapStart} className="space-y-3">
                <div>
                  <label
                    htmlFor="setupToken"
                    className="block text-[11px] font-semibold uppercase tracking-wider text-bs-secondary mb-1"
                  >
                    Single-Use Setup Token (Localhost Only)
                  </label>
                  <input
                    id="setupToken"
                    type="password"
                    required
                    value={setupToken}
                    onChange={(e) => setSetupToken(e.target.value)}
                    placeholder="Read local .bootstrap_setup_token"
                    className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs text-bs-primary focus:border-bs-accent focus:outline-none"
                  />
                </div>
                {error && (
                  <div className="rounded border border-bs-critical/50 bg-bs-critical/10 px-3 py-2 text-xs text-bs-critical">
                    {error}
                  </div>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full rounded bg-bs-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90"
                >
                  {loading ? "Validating Setup Token..." : "Step 1: Verify Token & Generate MFA Secret"}
                </button>
              </form>
            ) : (
              <form onSubmit={handleBootstrapComplete} className="space-y-3">
                <div className="rounded border border-bs-border bg-bs-elevated p-2.5 space-y-1">
                  <div className="text-[11px] font-semibold text-bs-secondary">
                    Mandatory Authenticator Secret (Enroll Before Account Activation)
                  </div>
                  <code className="block font-mono text-xs font-bold text-bs-accent break-all">
                    {bootstrapChallenge.totp_secret}
                  </code>
                </div>
                <input
                  type="email"
                  required
                  value={adminEmail}
                  onChange={(e) => setAdminEmail(e.target.value)}
                  placeholder="admin@organization.local"
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs text-bs-primary"
                />
                <input
                  type="text"
                  required
                  value={adminFullName}
                  onChange={(e) => setAdminFullName(e.target.value)}
                  placeholder="Administrator Full Name"
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 text-xs text-bs-primary"
                />
                <input
                  type="password"
                  required
                  minLength={12}
                  value={adminPassword}
                  onChange={(e) => setAdminPassword(e.target.value)}
                  placeholder="Strong passphrase (>=12 chars, upper/lower/digit/symbol)"
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs text-bs-primary"
                />
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  required
                  value={adminTotp}
                  onChange={(e) => setAdminTotp(e.target.value)}
                  placeholder="6-digit TOTP verification code"
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs tracking-widest text-bs-primary"
                />
                {error && (
                  <div className="rounded border border-bs-critical/50 bg-bs-critical/10 px-3 py-2 text-xs text-bs-critical">
                    {error}
                  </div>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full rounded bg-bs-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90"
                >
                  {loading ? "Initializing..." : "Step 2: Create MFA-Protected Super Admin"}
                </button>
              </form>
            )}
          </div>
        ) : (
          <>
            <div
              className={`my-4 rounded border p-2.5 text-xs flex gap-2 ${
                isLiveMode
                  ? "border-bs-low/40 bg-bs-low/10 text-bs-low"
                  : "border-bs-medium/40 bg-bs-medium/10 text-bs-medium"
              }`}
            >
              {isLiveMode ? (
                <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>
                {isLiveMode ? (
                  <>
                    <strong>LIVE Operating Mode:</strong> Connected telemetry, double-entry ledger,
                    and individual RBAC + TOTP MFA active. Synthetic demos isolated.
                  </>
                ) : (
                  <>
                    <strong>Synthetic Lab Environment ({bs?.operating_mode || "SIMULATION"}):</strong>{" "}
                    All banking identities and simulation telemetry are isolated from LIVE storage.
                  </>
                )}
              </span>
            </div>

            {bs?.legacy_seeded_users_detected && (
              <div className="mb-3 rounded border border-bs-high/50 bg-bs-high/10 px-3 py-2 text-[11px] text-bs-high">
                Legacy seeded accounts detected in LIVE mode. Sign in as administrator to enforce
                credential rotation.
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-3.5">
              <div>
                <label
                  htmlFor="email"
                  className="block text-[11px] font-semibold uppercase tracking-wider text-bs-secondary mb-1"
                >
                  Analyst / Operator Email
                </label>
                <input
                  id="email"
                  type="email"
                  required
                  autoComplete="username"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder={isLiveMode ? "operator@organization.local" : "soc.admin@bankshield.local"}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs text-bs-primary placeholder:text-bs-muted focus:border-bs-accent focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="password"
                  className="block text-[11px] font-semibold uppercase tracking-wider text-bs-secondary mb-1"
                >
                  Password
                </label>
                <input
                  id="password"
                  type="password"
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs text-bs-primary focus:border-bs-accent focus:outline-none"
                />
              </div>

              {mfaPrompt && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <label
                      htmlFor="totp"
                      className="block text-[11px] font-semibold uppercase tracking-wider text-bs-secondary"
                    >
                      {useRecovery ? "Single-Use Recovery Code" : "TOTP MFA Code (6 digits)"}
                    </label>
                    <button
                      type="button"
                      onClick={() => setUseRecovery((v) => !v)}
                      className="inline-flex items-center gap-1 text-[11px] text-bs-accent hover:underline"
                    >
                      <KeyRound className="w-3 h-3" />
                      {useRecovery ? "Use TOTP App" : "Use Recovery Code"}
                    </button>
                  </div>
                  {!useRecovery ? (
                    <input
                      id="totp"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      required
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="123456"
                      className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-sm tracking-widest text-bs-primary focus:border-bs-accent focus:outline-none"
                    />
                  ) : (
                    <input
                      id="totp"
                      type="text"
                      required
                      value={recoveryCode}
                      onChange={(e) => setRecoveryCode(e.target.value)}
                      placeholder="XXXX-XXXX-XXXX-XXXX"
                      className="w-full rounded border border-bs-border bg-bs-elevated px-3 py-2 font-mono text-xs tracking-wider text-bs-primary focus:border-bs-accent focus:outline-none"
                    />
                  )}
                </div>
              )}

              {error && (
                <div className="rounded border border-bs-critical/50 bg-bs-critical/10 px-3 py-2 text-xs text-bs-critical">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 rounded bg-bs-accent hover:opacity-90 disabled:opacity-60 px-4 py-2 text-xs font-semibold text-white transition"
              >
                <Lock className="w-3.5 h-3.5" />
                {loading ? "Authenticating..." : "Sign In to SOC Console"}
              </button>
            </form>
          </>
        )}
      </div>

      <div className="text-center text-[11px] font-mono text-bs-muted">
        BANK-SHIELD XDR v2.1 · Detect. Correlate. Investigate. Protect. · RBAC + TOTP MFA + Zero Trust Active
      </div>
    </div>
  );
}
