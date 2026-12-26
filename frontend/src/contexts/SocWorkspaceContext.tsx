import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export type SocTheme = "dark" | "light";
export type TimeRangePreset = "15m" | "30m" | "1h" | "4h" | "12h" | "24h" | "7d" | "30d" | "custom";
export type TableDensity = "comfortable" | "compact";
export type DisplayTimezone = "Asia/Kolkata" | "UTC";

export const TIME_RANGE_PRESETS: Array<{ id: TimeRangePreset; label: string; minutes: number }> = [
  { id: "15m", label: "Last 15 minutes", minutes: 15 },
  { id: "30m", label: "Last 30 minutes", minutes: 30 },
  { id: "1h", label: "Last 1 hour", minutes: 60 },
  { id: "4h", label: "Last 4 hours", minutes: 240 },
  { id: "12h", label: "Last 12 hours", minutes: 720 },
  { id: "24h", label: "Last 24 hours", minutes: 1440 },
  { id: "7d", label: "Last 7 days", minutes: 10080 },
  { id: "30d", label: "Last 30 days", minutes: 43200 },
  { id: "custom", label: "Custom range", minutes: 0 },
];

interface SocWorkspaceContextValue {
  theme: SocTheme;
  setTheme: (theme: SocTheme) => void;
  toggleTheme: () => void;
  timeRange: TimeRangePreset;
  setTimeRange: (range: TimeRangePreset) => void;
  customFrom: string;
  setCustomFrom: (val: string) => void;
  customTo: string;
  setCustomTo: (val: string) => void;
  getTimeWindow: () => { fromIso: string; toIso: string; label: string };
  timezone: DisplayTimezone;
  setTimezone: (tz: DisplayTimezone) => void;
  density: TableDensity;
  setDensity: (d: TableDensity) => void;
  autoRefreshSeconds: number;
  setAutoRefreshSeconds: (sec: number) => void;
  lastRefreshedAt: string;
  refreshTick: number;
  triggerRefresh: () => void;
  globalSearch: string;
  setGlobalSearch: (q: string) => void;
  resetTransientState: () => void;
}

const SocWorkspaceContext = createContext<SocWorkspaceContextValue | null>(null);

const THEME_STORAGE_KEY = "bankshield_theme";
const TZ_STORAGE_KEY = "bankshield_timezone";
const DENSITY_STORAGE_KEY = "bankshield_density";

function readStorage<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const val = localStorage.getItem(key) as T | null;
    if (val && allowed.includes(val)) return val;
  } catch {
    // Ignore storage read errors in restricted contexts
  }
  return fallback;
}

export function SocWorkspaceProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<SocTheme>(() =>
    readStorage(THEME_STORAGE_KEY, ["dark", "light"] as const, "dark"),
  );
  const [timeRange, setTimeRange] = useState<TimeRangePreset>("24h");
  const [customFrom, setCustomFrom] = useState<string>(() =>
    new Date(Date.now() - 24 * 3600 * 1000).toISOString().slice(0, 16),
  );
  const [customTo, setCustomTo] = useState<string>(() => new Date().toISOString().slice(0, 16));
  const [timezone, setTimezoneState] = useState<DisplayTimezone>(() =>
    readStorage(TZ_STORAGE_KEY, ["Asia/Kolkata", "UTC"] as const, "Asia/Kolkata"),
  );
  const [density, setDensityState] = useState<TableDensity>(() =>
    readStorage(DENSITY_STORAGE_KEY, ["comfortable", "compact"] as const, "compact"),
  );
  const [autoRefreshSeconds, setAutoRefreshSeconds] = useState<number>(30);
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string>(() => new Date().toISOString());
  const [refreshTick, setRefreshTick] = useState<number>(0);
  const [globalSearch, setGlobalSearch] = useState<string>("");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    document.documentElement.dataset.density = density;
    try {
      localStorage.setItem(DENSITY_STORAGE_KEY, density);
    } catch {
      // ignore
    }
  }, [density]);

  useEffect(() => {
    try {
      localStorage.setItem(TZ_STORAGE_KEY, timezone);
    } catch {
      // ignore
    }
  }, [timezone]);

  const setTheme = useCallback((next: SocTheme) => setThemeState(next), []);
  const toggleTheme = useCallback(
    () => setThemeState((prev) => (prev === "dark" ? "light" : "dark")),
    [],
  );
  const setTimezone = useCallback((tz: DisplayTimezone) => setTimezoneState(tz), []);
  const setDensity = useCallback((d: TableDensity) => setDensityState(d), []);

  const triggerRefresh = useCallback(() => {
    setLastRefreshedAt(new Date().toISOString());
    setRefreshTick((t) => t + 1);
  }, []);

  useEffect(() => {
    if (autoRefreshSeconds <= 0) return;
    const id = window.setInterval(triggerRefresh, autoRefreshSeconds * 1000);
    return () => window.clearInterval(id);
  }, [autoRefreshSeconds, triggerRefresh]);

  const getTimeWindow = useCallback(() => {
    if (timeRange === "custom") {
      const f = customFrom ? new Date(customFrom).toISOString() : new Date(Date.now() - 86400_000).toISOString();
      const t = customTo ? new Date(customTo).toISOString() : new Date().toISOString();
      return { fromIso: f, toIso: t, label: "Custom range" };
    }
    const preset = TIME_RANGE_PRESETS.find((p) => p.id === timeRange) ?? TIME_RANGE_PRESETS[5];
    const now = Date.now();
    return {
      fromIso: new Date(now - preset.minutes * 60_000).toISOString(),
      toIso: new Date(now).toISOString(),
      label: preset.label,
    };
  }, [timeRange, customFrom, customTo]);

  const resetTransientState = useCallback(() => {
    setGlobalSearch("");
    setTimeRange("24h");
  }, []);

  const value = useMemo<SocWorkspaceContextValue>(
    () => ({
      theme,
      setTheme,
      toggleTheme,
      timeRange,
      setTimeRange,
      customFrom,
      setCustomFrom,
      customTo,
      setCustomTo,
      getTimeWindow,
      timezone,
      setTimezone,
      density,
      setDensity,
      autoRefreshSeconds,
      setAutoRefreshSeconds,
      lastRefreshedAt,
      refreshTick,
      triggerRefresh,
      globalSearch,
      setGlobalSearch,
      resetTransientState,
    }),
    [
      theme,
      setTheme,
      toggleTheme,
      timeRange,
      customFrom,
      customTo,
      getTimeWindow,
      timezone,
      setTimezone,
      density,
      setDensity,
      autoRefreshSeconds,
      lastRefreshedAt,
      refreshTick,
      triggerRefresh,
      globalSearch,
      resetTransientState,
    ],
  );

  return <SocWorkspaceContext.Provider value={value}>{children}</SocWorkspaceContext.Provider>;
}

const DEFAULT_CONTEXT: SocWorkspaceContextValue = {
  theme: "dark",
  setTheme: () => undefined,
  toggleTheme: () => undefined,
  timeRange: "24h",
  setTimeRange: () => undefined,
  customFrom: "",
  setCustomFrom: () => undefined,
  customTo: "",
  setCustomTo: () => undefined,
  getTimeWindow: () => ({
    fromIso: new Date(Date.now() - 86400_000).toISOString(),
    toIso: new Date().toISOString(),
    label: "Last 24 hours",
  }),
  timezone: "Asia/Kolkata",
  setTimezone: () => undefined,
  density: "compact",
  setDensity: () => undefined,
  autoRefreshSeconds: 30,
  setAutoRefreshSeconds: () => undefined,
  lastRefreshedAt: new Date().toISOString(),
  refreshTick: 0,
  triggerRefresh: () => undefined,
  globalSearch: "",
  setGlobalSearch: () => undefined,
  resetTransientState: () => undefined,
};

export function useSocWorkspace(): SocWorkspaceContextValue {
  const ctx = useContext(SocWorkspaceContext);
  return ctx ?? DEFAULT_CONTEXT;
}
