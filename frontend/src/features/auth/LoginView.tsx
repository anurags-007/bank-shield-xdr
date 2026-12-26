import { useState, type FormEvent } from "react";
import { AlertTriangle, Lock, Moon, Sun } from "lucide-react";
import { BrandLogo } from "../../components/soc";
import { useSocWorkspace } from "../../contexts/SocWorkspaceContext";
import { ApiError, api, setStoredTokens } from "../../services/api";

interface LoginViewProps {
  onSuccess: () => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const { theme, toggleTheme } = useSocWorkspace();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaPrompt, setMfaPrompt] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const tokens = await api.login(email, password, mfaPrompt ? totpCode : undefined);
      setStoredTokens(tokens.access_token, tokens.refresh_token);
      onSuccess();
    } catch (err) {
      if (err instanceof ApiError && err.message === "MFA_REQUIRED") {
        setMfaPrompt(true);
        setError(
          "Multi-factor authentication is enabled on this account. Enter your 6-digit TOTP code.",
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

  return (
    <div className="min-h-screen flex flex-col justify-between bg-bs-app text-bs-primary px-4 py-6">
      <div className="flex justify-end max-w-5xl w-full mx-auto">
        <button
          type="button"
          onClick={toggleTheme}
          aria-label="Toggle theme"
          className="inline-flex items-center gap-1.5 rounded border border-bs-border bg-bs-panel px-2.5 py-1 text-xs text-bs-primary hover:bg-bs-hover"
        >
          {theme === "dark" ? <Sun className="w-3.5 h-3.5 text-bs-medium" /> : <Moon className="w-3.5 h-3.5 text-bs-accent" />}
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
              AI-Powered Banking Cyber Defense &amp; Fraud Intelligence Platform
            </p>
            <p className="text-[10px] font-mono text-bs-accent tracking-wider uppercase mt-0.5">
              Detect. Correlate. Investigate. Protect.
            </p>
          </div>
        </div>

        <div className="my-4 rounded border border-bs-medium/40 bg-bs-medium/10 p-2.5 text-xs text-bs-medium flex gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            <strong>Synthetic Lab Environment:</strong> All banking identities, accounts, and
            security telemetry are simulated. Not connected to live banking infrastructure.
          </span>
        </div>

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
              placeholder="soc.admin@bankshield.local"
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
            <div>
              <label
                htmlFor="totp"
                className="block text-[11px] font-semibold uppercase tracking-wider text-bs-secondary mb-1"
              >
                TOTP MFA Code (6 digits)
              </label>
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
      </div>

      <div className="text-center text-[11px] font-mono text-bs-muted">
        BANK-SHIELD XDR v1.3 · Detect. Correlate. Investigate. Protect. · RBAC + TOTP MFA + Zero Trust Active
      </div>
    </div>
  );
}
