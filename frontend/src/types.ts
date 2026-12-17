export type NavPage = "overview" | "topology" | "optimize" | "security" | "incidents" | "devices" | "logs";

export interface HopSnapshot {
  hop_id: number;
  role: "router" | "isp" | "wan" | "dns";
  label: string;
  host: string;
  order_idx: number;
  last_rtt_ms: number | null;
  median_rtt_ms: number | null;
  p95_rtt_ms: number | null;
  jitter_ms: number | null;
  loss_pct: number;
  delta_ms: number | null;
  status: "healthy" | "degraded" | "down" | "unknown";
  sample_count: number;
}

export interface Incident {
  id: number | null;
  started_at: string;
  ended_at: string | null;
  status: "open" | "resolved";
  root_cause: "router" | "isp" | "wan" | "dns" | "degraded";
  summary: string;
  affected_hops: string[];
  flap_count: number;
  peak_loss_pct: number;
  duration_sec: number;
}

interface AdGuardSnapshot {
  available: boolean;
  dns_reachable: boolean;
  dns_probe_ms: number | null;
  queries_24h: number;
  blocked_24h: number;
  blocked_pct: number;
  avg_processing_ms: number;
  upstream_mode?: string;
  updated_at: string | null;
}

export interface NetworkHealthPulse {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F" | string;
  status: "nominal" | "degraded" | "at_risk" | string;
  path_score: number;
  performance_score: number;
  security_score: number;
  bufferbloat_grade: string | null;
  security_grade: string | null;
  summary: string;
  next_action_label: string;
  next_action_target: NavPage;
  clean_since: string | null;
  all_clear: boolean;
}

export interface DiagnosticExplanation {
  headline: string;
  findings: string[];
  recommended_action: string;
  recommended_target: NavPage;
  mcp_prompt: string;
  masked: boolean;
  generated_at: string;
}

export interface IngestionStats {
  queue_depth: number;
  queue_capacity: number;
  enqueued_total: number;
  flushed_total: number;
  batches_flushed: number;
  dropped_total: number;
  flush_errors: number;
  last_drop_at: string | null;
}

export interface OverviewResponse {
  overall_status: "healthy" | "degraded" | "outage";
  uptime_pct_24h: number;
  active_incident: Incident | null;
  hops: HopSnapshot[];
  online_devices: number;
  total_devices: number;
  unknown_devices: number;
  syslog_count_24h: number;
  adguard: AdGuardSnapshot;
  pulse?: NetworkHealthPulse | null;
  ingestion?: IngestionStats | null;
  updated_at: string;
}

interface TimeseriesPoint {
  bucket: string;
  hop_id: number;
  avg_rtt_ms: number | null;
  max_rtt_ms: number | null;
  loss_pct: number;
  samples: number;
}

export interface TimeseriesResponse {
  hours: number;
  hops: Array<{ id: number; role: string; label: string; host: string; order_idx: number }>;
  points: TimeseriesPoint[];
}

export interface RouterMetricSample {
  ts: string;
  cpu_pct: number | null;
  mem_pct: number | null;
  uptime_sec: number | null;
  rx_power_dbm: number | null;
  tx_power_dbm: number | null;
  temp_c: number | null;
  model: string;
  firmware: string;
}

export interface RouterMetricsResponse {
  available: boolean;
  hours: number;
  latest: RouterMetricSample | null;
  points: RouterMetricSample[];
}

export interface DeviceRecord {
  mac: string;
  ip: string;
  hostname: string | null;
  custom_name: string | null;
  vendor: string;
  device_type: string;
  open_ports: number[];
  approved_ports: number[];
  recent_domains: string[];
  detected_services?: string[];
  trusted: boolean;
  is_online: boolean;
  randomized_mac?: boolean;
  first_seen: string;
  last_seen: string;
}

export interface SecurityAlert {
  id: number | null;
  ts: string;
  severity: "info" | "medium" | "high" | "critical";
  category: "rogue_device" | "port_drift" | "dns_threat" | "router_syslog";
  dedupe_key: string;
  entity: string;
  title: string;
  detail: string;
  status: "open" | "acked" | "resolved";
  acked_at: string | null;
  insight?: string;
  suggested_action?: string;
}

export interface SecurityOverviewResponse {
  open_high_crit: number;
  open_total: number;
  port_drift_hosts: number;
  dns_blocks_24h: number;
  untrusted_devices: number;
  webhook_configured: boolean;
  alerts: SecurityAlert[];
  top_blocked_clients: Array<{ client_ip: string; device_name: string; blocks: number }>;
  top_blocked_domains: Array<{ domain: string; blocks: number }>;
  updated_at: string;
}

export interface AuditCheck {
  id: string;
  category: string;
  title: string;
  status: "pass" | "warn" | "fail";
  penalty: number;
  detail: string;
  remediation: string;
}

export interface SecurityAuditReport {
  grade: "A" | "B" | "C" | "D" | "F";
  score: number;
  passed: number;
  warnings: number;
  failed: number;
  checks: AuditCheck[];
  generated_at: string;
}

interface DnsBenchmarkResult {
  label: string;
  host: string;
  median_ms: number | null;
  success_pct: number;
}

interface BufferbloatResult {
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  idle_rtt_ms: number | null;
  loaded_rtt_ms: number | null;
  delta_ms: number;
  download_mbps: number | null;
  upload_mbps: number | null;
}

interface MtuResult {
  target: string;
  optimal_mtu: number | null;
  pppoe_detected: boolean;
  detail: string;
}

export interface OptimizationRecommendation {
  id: string;
  priority: "high" | "medium" | "info";
  category: string;
  title: string;
  detail: string;
  action: string;
}

interface WifiChannelUsage {
  channel: number;
  band: "2.4GHz" | "5GHz";
  ap_count: number;
  strongest_dbm: number | null;
}

interface WifiAnalysisResult {
  source: "rf_scan" | "syslog_fallback";
  interface: string | null;
  scanned_aps: number;
  channels_24g: WifiChannelUsage[];
  channels_5g: WifiChannelUsage[];
  recommended_24g_channel: number;
  recommended_24g_width_mhz: number;
  recommended_5g_channel: number;
  recommended_5g_width_mhz: number;
  observed_channels: string[];
  steer_events_24h: number;
  auth_retry_events_24h: number;
  detail: string;
}

export interface OptimizationReport {
  id: number | null;
  ts: string;
  bufferbloat: BufferbloatResult;
  dns_benchmarks: DnsBenchmarkResult[];
  mtu: MtuResult;
  wifi?: WifiAnalysisResult | null;
  recommendations: OptimizationRecommendation[];
}

export interface SyslogEntry {
  id: number | null;
  ts: string;
  source_ip: string;
  severity: string;
  module: string;
  message: string;
}

export interface McpInfo {
  enabled: boolean;
  endpoint: string;
  protocol_version: string;
  read_only: boolean;
  syslog_port: number;
  syslog_allowlist: string[];
  syslog_ingestion?: IngestionStats;
}

export interface TaskDispatchRequest {
  finding_id: string;
  source: string;
  category: string;
  severity: string;
  title: string;
  detail: string;
  action?: string;
  mask_pii?: boolean;
}

export interface TaskDispatchResult {
  dispatched: boolean;
  sink_type: string;
  external_id: string;
  message: string;
  duplicate: boolean;
}

interface DispatchedTaskItem {
  ts: string;
  dedupe_key: string;
  sink_type: string;
  external_id: string;
  title: string;
  status?: string;
  remote_state?: string;
  remote_verdict?: string;
}

export interface TaskStatusResponse {
  configured: boolean;
  sink_type: string;
  repo: string;
  auto_dispatch?: string;
  dispatched: DispatchedTaskItem[];
}

export interface PveGuest {
  vmid: number;
  name: string;
  kind: string;
  status: string;
  node: string;
  cpus: number;
  maxmem_mb: number;
}

export interface PveInventorySnapshot {
  available: boolean;
  node: string;
  guests: PveGuest[];
  detail: string;
}
