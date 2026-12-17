import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Activity, AlertOctagon, Gauge, KeyRound, Laptop, Network, Radar, RefreshCw, ShieldAlert, Terminal, WifiOff } from "lucide-react";
import { api } from "./api";
import { DevicesView } from "./components/DevicesView";
import { IncidentsView } from "./components/IncidentsView";
import { LogsMcpView } from "./components/LogsMcpView";
import { OptimizeView } from "./components/OptimizeView";
import { OverviewView } from "./components/OverviewView";
import { SecurityView } from "./components/SecurityView";
import { TopologyView } from "./components/TopologyView";
import type {
  DeviceRecord,
  Incident,
  McpInfo,
  NavPage,
  OptimizationReport,
  OverviewResponse,
  RouterMetricsResponse,
  SecurityAuditReport,
  SecurityOverviewResponse,
  SyslogEntry,
  TimeseriesResponse,
} from "./types";

const VALID_PAGES: readonly NavPage[] = ["overview", "topology", "optimize", "security", "incidents", "devices", "logs"];

function pageFromHash(): NavPage {
  const raw = window.location.hash.replace(/^#/, "").trim().toLowerCase();
  return (VALID_PAGES as readonly string[]).includes(raw) ? (raw as NavPage) : "overview";
}

export function App() {
  const [page, setPageState] = useState<NavPage>(() => pageFromHash());
  const setPage = useCallback((next: NavPage) => {
    setPageState(next);
    if (window.location.hash !== `#${next}`) {
      window.history.pushState(null, "", `#${next}`);
    }
  }, []);

  useEffect(() => {
    const onHash = () => setPageState(pageFromHash());
    window.addEventListener("hashchange", onHash);
    window.addEventListener("popstate", onHash);
    return () => {
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener("popstate", onHash);
    };
  }, []);
  const [hours, setHours] = useState(24);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [timeseries, setTimeseries] = useState<TimeseriesResponse | null>(null);
  const [routerMetrics, setRouterMetrics] = useState<RouterMetricsResponse | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [logs, setLogs] = useState<SyslogEntry[]>([]);
  const [logSearch, setLogSearch] = useState("");
  const [mcpInfo, setMcpInfo] = useState<McpInfo | null>(null);
  const [security, setSecurity] = useState<SecurityOverviewResponse | null>(null);
  const [audit, setAudit] = useState<SecurityAuditReport | null>(null);
  const [optLatest, setOptLatest] = useState<OptimizationReport | null>(null);
  const [optHistory, setOptHistory] = useState<OptimizationReport[]>([]);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);
  const [authState, setAuthState] = useState<"checking" | "authenticated" | "login">("checking");
  const [loginToken, setLoginToken] = useState("");
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState(false);

  useEffect(() => {
    api
      .authSession()
      .then((s) => setAuthState(s.authenticated ? "authenticated" : "login"))
      .catch(() => setAuthState("authenticated"));
  }, []);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoggingIn(true);
    setLoginError(null);
    try {
      await api.authLogin(loginToken.trim());
      setLoginToken("");
      setAuthState("authenticated");
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoggingIn(false);
    }
  };

  const loadAll = useCallback(async () => {
    try {
      const [ov, ts, rm, inc, dev, mi, sec, aud, oLat, oHist] = await Promise.all([
        api.overview(),
        api.timeseries(hours),
        api.routerMetrics(hours),
        api.incidents(50),
        api.devices(),
        api.mcpInfo(),
        api.securityOverview(),
        api.securityAudit(),
        api.optimizeLatest(),
        api.optimizeHistory(15),
      ]);
      setOverview(ov);
      setTimeseries(ts);
      setRouterMetrics(rm);
      setIncidents(inc);
      setDevices(dev);
      setMcpInfo(mi);
      setSecurity(sec);
      setAudit(aud);
      setOptLatest(oLat);
      setOptHistory(oHist);
      setSyncError(null);
    } catch (err) {
      // Keep last known telemetry visible while surfacing stale/offline state
      setSyncError(err instanceof Error ? err.message : "Unable to reach NetLens API");
    }
  }, [hours]);

  useEffect(() => {
    if (authState !== "authenticated") return;
    let cancelled = false;
    const timer = setTimeout(() => {
      api
        .syslog({ q: logSearch.trim() || undefined, limit: 150 })
        .then((lg) => {
          if (!cancelled) setLogs(lg);
        })
        .catch(() => {});
    }, logSearch ? 250 : 0);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [authState, logSearch, overview?.syslog_count_24h]);

  const handleRetry = async () => {
    setRetrying(true);
    await loadAll();
    setRetrying(false);
  };

  useEffect(() => {
    if (authState !== "authenticated") return;
    loadAll();
    const timer = setInterval(loadAll, 5000);
    return () => clearInterval(timer);
  }, [authState, loadAll]);

  useEffect(() => {
    if (authState !== "authenticated") return;
    const es = new EventSource("/api/stream");
    es.onmessage = (ev) => {
      try {
        setOverview(JSON.parse(ev.data) as OverviewResponse);
      } catch {
        // Ignore malformed frame
      }
    };
    return () => es.close();
  }, [authState]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable)) {
        return;
      }
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < VALID_PAGES.length) {
        setPage(VALID_PAGES[idx]);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [setPage]);

  if (authState === "login") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090B] px-4 text-zinc-100">
        <form
          onSubmit={handleLogin}
          className="w-full max-w-sm space-y-4 rounded-xl border border-zinc-800 bg-[#111113] p-6"
        >
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <KeyRound className="h-4 w-4" />
            </div>
            <div>
              <h1 className="text-sm font-semibold text-zinc-100">NetLens Sign In</h1>
              <p className="text-xs text-zinc-400">Enter API token (or access via Tailscale Serve)</p>
            </div>
          </div>
          <input
            type="password"
            value={loginToken}
            onChange={(e) => setLoginToken(e.target.value)}
            aria-label="NetLens API token"
            placeholder="NETLENS_API_TOKEN"
            autoFocus
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono-num text-xs text-zinc-100 placeholder-zinc-600 focus:border-emerald-500/50 focus:outline-none"
          />
          {loginError && <p className="text-xs text-rose-400">{loginError}</p>}
          <button
            type="submit"
            disabled={loggingIn || !loginToken.trim()}
            className="w-full rounded-lg border border-emerald-500/30 bg-emerald-500/15 py-2 text-xs font-medium text-emerald-300 transition-colors hover:bg-emerald-500/25 disabled:opacity-50"
          >
            {loggingIn ? "Signing in…" : "Sign In"}
          </button>
        </form>
      </div>
    );
  }

  const pulseStatus = overview?.pulse?.status;
  const badge = syncError && !overview
    ? { text: "Offline", cls: "border-rose-500/40 bg-rose-500/15 text-rose-300", dot: "bg-rose-500" }
    : syncError
      ? { text: "Reconnecting", cls: "border-amber-500/40 bg-amber-500/15 text-amber-300", dot: "bg-amber-400" }
      : overview?.overall_status === "outage"
        ? { text: "Outage Detected", cls: "border-rose-500/40 bg-rose-500/15 text-rose-300", dot: "bg-rose-500" }
        : pulseStatus === "at_risk"
          ? { text: "At Risk", cls: "border-rose-500/40 bg-rose-500/15 text-rose-300", dot: "bg-rose-500" }
          : overview?.overall_status === "degraded" || pulseStatus === "degraded"
            ? { text: "Degraded", cls: "border-amber-500/40 bg-amber-500/15 text-amber-300", dot: "bg-amber-400" }
            : { text: "Operational", cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300", dot: "bg-emerald-400" };

  const navItems: Array<{ id: NavPage; label: string; shortLabel: string; icon: ReactNode; badge?: number }> = [
    { id: "overview", label: "Overview", shortLabel: "Overview", icon: <Activity className="h-4 w-4 md:h-3.5 md:w-3.5" /> },
    { id: "topology", label: "Topology", shortLabel: "Topology", icon: <Network className="h-4 w-4 md:h-3.5 md:w-3.5" /> },
    { id: "optimize", label: "Optimize", shortLabel: "Optimize", icon: <Gauge className="h-4 w-4 md:h-3.5 md:w-3.5" /> },
    {
      id: "security",
      label: "Security",
      shortLabel: "Security",
      icon: <ShieldAlert className="h-4 w-4 md:h-3.5 md:w-3.5" />,
      badge: security?.open_high_crit || undefined,
    },
    { id: "incidents", label: "Incidents", shortLabel: "Incidents", icon: <AlertOctagon className="h-4 w-4 md:h-3.5 md:w-3.5" /> },
    { id: "devices", label: "Devices", shortLabel: "Devices", icon: <Laptop className="h-4 w-4 md:h-3.5 md:w-3.5" /> },
    { id: "logs", label: "Logs & MCP", shortLabel: "Logs", icon: <Terminal className="h-4 w-4 md:h-3.5 md:w-3.5" /> },
  ];

  return (
    <div className="min-h-screen bg-[#09090B] text-[#FAFAFA]">
      <header className="sticky top-0 z-20 border-b border-zinc-800/80 bg-[#09090B]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 sm:px-5 sm:py-3">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900">
              <Radar className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2.5">
                <h1 className="text-sm font-semibold tracking-tight text-zinc-100">NetLens</h1>
                <span
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium ${badge.cls}`}
                  title={
                    syncError
                      ? "Telemetry sync interrupted — attempting to reconnect to NetLens backend"
                      : "Background guard active: 1s path probes, 15m port-drift & security audit, live DNS/syslog correlation"
                  }
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${badge.dot} ${!syncError && overview?.overall_status === "healthy" ? "animate-pulse" : ""}`} />
                  {badge.text}
                </span>
              </div>
              <p className="truncate text-[11px] text-zinc-500">
                {syncError
                  ? "Visibility, Performance & Security · Telemetry Sync Interrupted"
                  : "Visibility, Performance & Security · Background Guard Active"}
              </p>
            </div>
          </div>

          <nav aria-label="Primary" className="hidden items-center gap-1 rounded-lg border border-zinc-800 bg-[#111113] p-1 md:flex">
            {navItems.map((item) => {
              const active = page === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? "page" : undefined}
                  onClick={() => setPage(item.id)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    active ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {item.icon}
                  {item.label}
                  {item.badge ? (
                    <span className="ml-0.5 rounded-full bg-rose-500/20 px-1.5 py-0.5 font-mono-num text-[10px] leading-none text-rose-300">
                      {item.badge}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-3.5 py-4 pb-24 sm:px-5 sm:py-6 md:pb-6">
        {syncError && (
          <div
            role="status"
            aria-live="polite"
            className="mb-4 flex flex-col gap-2.5 rounded-xl border border-amber-500/35 bg-amber-950/20 px-4 py-3 text-xs text-amber-200 sm:flex-row sm:items-center sm:justify-between"
          >
            <div className="flex items-start gap-2.5 sm:items-center">
              <WifiOff className="mt-0.5 h-4 w-4 shrink-0 text-amber-400 sm:mt-0" />
              <div>
                <span className="font-medium">Telemetry sync interrupted.</span>{" "}
                <span className="text-amber-200/80">
                  {overview ? "Showing last cached readings while retrying." : "Check NetLens backend or Tailscale connection."}
                </span>
              </div>
            </div>
            <button
              type="button"
              disabled={retrying}
              onClick={handleRetry}
              className="touch-target inline-flex w-full shrink-0 items-center justify-center gap-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 transition-colors hover:bg-amber-500/20 disabled:opacity-50 sm:w-auto"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${retrying ? "animate-spin" : ""}`} />
              {retrying ? "Retrying…" : "Retry now"}
            </button>
          </div>
        )}
        {page === "overview" && (
          <OverviewView
            overview={overview}
            timeseries={timeseries}
            routerMetrics={routerMetrics}
            security={security}
            audit={audit}
            optLatest={optLatest}
            hours={hours}
            onHoursChange={setHours}
            onNavigate={setPage}
          />
        )}
        {page === "topology" && (
          <TopologyView overview={overview} devices={devices} onNavigate={setPage} />
        )}
        {page === "optimize" && (
          <OptimizeView latest={optLatest} history={optHistory} onRefresh={loadAll} />
        )}
        {page === "security" && <SecurityView security={security} audit={audit} devices={devices} onRefresh={loadAll} />}
        {page === "incidents" && (
          <IncidentsView incidents={incidents} uptimePct24h={overview?.uptime_pct_24h} onNavigate={setPage} />
        )}
        {page === "devices" && <DevicesView devices={devices} onRefresh={loadAll} />}
        {page === "logs" && (
          <LogsMcpView logs={logs} mcpInfo={mcpInfo} search={logSearch} onSearchChange={setLogSearch} />
        )}
      </main>

      {/* Mobile Bottom Tab Bar (thumb-zone triage navigation) */}
      <nav
        aria-label="Primary mobile"
        className="pb-safe fixed inset-x-0 bottom-0 z-30 border-t border-zinc-800/90 bg-[#09090B]/95 px-1 pt-1.5 backdrop-blur md:hidden"
      >
        <div className="mx-auto grid max-w-lg grid-cols-7 gap-0.5">
          {navItems.map((item) => {
            const active = page === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => setPage(item.id)}
                className={`relative flex min-h-[48px] min-w-0 flex-col items-center justify-center gap-1 rounded-lg px-1 py-1.5 text-[10px] font-medium transition-colors ${
                  active ? "bg-zinc-800/90 text-zinc-100" : "text-zinc-400 active:bg-zinc-900"
                }`}
              >
                <span className="relative">
                  {item.icon}
                  {item.badge ? (
                    <span className="absolute -right-2.5 -top-1.5 rounded-full bg-rose-500 px-1 font-mono-num text-[9px] font-semibold leading-tight text-white">
                      {item.badge}
                    </span>
                  ) : null}
                </span>
                <span className="max-w-full truncate">{item.shortLabel}</span>
              </button>
            );
          })}
        </div>
      </nav>
    </div>
  );
}
