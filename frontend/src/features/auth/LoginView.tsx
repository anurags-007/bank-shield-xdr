import { useState, type FormEvent } from "react";
import { AlertTriangle, Lock, ShieldCheck } from "lucide-react";
import { ApiError, api, setStoredTokens } from "../../services/api";

interface LoginViewProps {
  onSuccess: () => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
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
        setError("Multi-factor authentication is enabled on this account. Enter your 6-digit TOTP code.");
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
    <div className="min-h-screen flex items-center justify-center bg-slate-100 dark:bg-soc-bg px-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-soc-border bg-white dark:bg-soc-surface p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="p-2.5 rounded-lg bg-sky-500/15 text-sky-400 border border-sky-500/30">
            <ShieldCheck className="w-7 h-7" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight">BANK-SHIELD XDR</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Detect. Correlate. Investigate. Protect.
            </p>
          </div>
        </div>

        <div className="mb-5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300 flex gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            <strong>Synthetic Lab Environment:</strong> All banking identities and telemetry are
            simulated. Not connected to live banking infrastructure.
          </span>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="email" className="block text-xs font-medium uppercase tracking-wider mb-1.5">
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
              className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          <div>
            <label htmlFor="password" className="block text-xs font-medium uppercase tracking-wider mb-1.5">
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-300 dark:border-soc-border bg-slate-50 dark:bg-soc-panel px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          {mfaPrompt && (
            <div>
              <label htmlFor="totp" className="block text-xs font-medium uppercase tracking-wider mb-1.5">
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
                className="w-full rounded-lg border border-sky-500/50 bg-slate-50 dark:bg-soc-panel px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 px-4 py-2.5 text-sm font-semibold text-white transition"
          >
            <Lock className="w-4 h-4" />
            {loading ? "Authenticating..." : mfaPrompt ? "Verify MFA & Sign In" : "Sign In"}
          </button>
        </form>
      </div>
    </div>
  );
}
