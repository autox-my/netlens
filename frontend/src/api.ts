import type {
  DeviceRecord,
  DiagnosticExplanation,
  Incident,
  McpInfo,
  OptimizationReport,
  OverviewResponse,
  PveInventorySnapshot,
  RouterMetricsResponse,
  SecurityAlert,
  SecurityAuditReport,
  SecurityOverviewResponse,
  SyslogEntry,
  TaskDispatchRequest,
  TaskDispatchResult,
  TaskStatusResponse,
  TimeseriesResponse,
} from "./types";

async function getJson<T>(url: string): Promise<T> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} on ${url}`);
  }
  return (await res.json()) as T;
}

interface AuthSession {
  auth_required: boolean;
  authenticated: boolean;
  method: string;
  user: string;
  tailscale_auth: boolean;
}

export const api = {
  authSession: () => getJson<AuthSession>("/api/auth/session"),
  authLogin: async (token: string) => {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (!res.ok) throw new Error("Invalid API token");
    return (await res.json()) as { authenticated: boolean; method: string };
  },
  overview: () => getJson<OverviewResponse>("/api/overview"),
  diagnosticsExplain: (hours = 24, mask = true) =>
    getJson<DiagnosticExplanation>(`/api/diagnostics/explain?hours=${hours}&mask=${mask ? "true" : "false"}`),
  timeseries: (hours = 24) => getJson<TimeseriesResponse>(`/api/timeseries?hours=${hours}`),
  routerMetrics: (hours = 24) => getJson<RouterMetricsResponse>(`/api/router/metrics?hours=${hours}`),
  incidents: (limit = 50) => getJson<Incident[]>(`/api/incidents?limit=${limit}`),
  incidentSyslog: (incidentId: number, windowSec = 60) =>
    getJson<SyslogEntry[]>(`/api/incidents/${incidentId}/syslog?window_sec=${windowSec}`),
  dossier: async (mask = false) => {
    const res = await fetch(`/api/dossier?mask=${mask ? "true" : "false"}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  },
  devices: () => getJson<DeviceRecord[]>("/api/devices"),
  devicesMarkdown: async (mask = false) => {
    const res = await fetch(`/api/devices/markdown?mask=${mask ? "true" : "false"}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  },
  proxmoxInventory: () => getJson<PveInventorySnapshot>("/api/proxmox/inventory"),
  patchDevice: async (mac: string, body: { custom_name?: string; trusted?: boolean }) => {
    const res = await fetch(`/api/devices/${encodeURIComponent(mac)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as DeviceRecord;
  },
  syslog: (params: { severity?: string; q?: string; limit?: number } = {}) => {
    const sp = new URLSearchParams();
    if (params.severity) sp.set("severity", params.severity);
    if (params.q) sp.set("q", params.q);
    if (params.limit) sp.set("limit", String(params.limit));
    return getJson<SyslogEntry[]>(`/api/syslog?${sp.toString()}`);
  },
  mcpInfo: () => getJson<McpInfo>("/api/mcp/info"),
  securityOverview: () => getJson<SecurityOverviewResponse>("/api/security/overview"),
  ackAlert: async (alertId: number) => {
    const res = await fetch(`/api/security/alerts/${alertId}/ack`, { method: "POST" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as SecurityAlert;
  },
  approveDevicePorts: async (mac: string) => {
    const res = await fetch(`/api/devices/${encodeURIComponent(mac)}/approve-ports`, { method: "POST" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as DeviceRecord;
  },
  securityAudit: () => getJson<SecurityAuditReport>("/api/security/audit"),
  securityAuditMarkdown: async (mask = false) => {
    const res = await fetch(`/api/security/audit/markdown?mask=${mask ? "true" : "false"}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  },
  optimizeLatest: () => getJson<OptimizationReport | null>("/api/optimize/latest"),
  optimizeHistory: (limit = 15) => getJson<OptimizationReport[]>(`/api/optimize/history?limit=${limit}`),
  optimizeRun: async () => {
    const res = await fetch("/api/optimize/run", { method: "POST" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as OptimizationReport;
  },
  taskStatus: () => getJson<TaskStatusResponse>("/api/tasks/status"),
  dispatchTask: async (body: TaskDispatchRequest) => {
    const res = await fetch("/api/tasks/dispatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as TaskDispatchResult;
  },
};
