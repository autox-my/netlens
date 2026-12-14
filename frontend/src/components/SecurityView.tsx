import { useEffect, useState } from "react";
import { AlertTriangle, Check, CheckCircle2, Copy, GlobeLock, Send, ShieldAlert, ShieldCheck, ShieldOff, XCircle } from "lucide-react";
import { api } from "../api";
import { PORT_HINTS } from "../constants";
import type { AuditCheck, DeviceRecord, SecurityAlert, SecurityAuditReport, SecurityOverviewResponse, TaskStatusResponse } from "../types";
import { KpiCard, ViewLoadingSkeleton } from "./KpiCard";

const SEV_STYLE: Record<SecurityAlert["severity"], string> = {
  critical: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  high: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  medium: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  info: "border-zinc-700 bg-zinc-800 text-zinc-300",
};

const GRADE_STYLE: Record<SecurityAuditReport["grade"], string> = {
  A: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  B: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  C: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  D: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  F: "border-rose-500/50 bg-rose-500/15 text-rose-300",
};

interface Props {
  security: SecurityOverviewResponse | null;
  audit: SecurityAuditReport | null;
  devices: DeviceRecord[];
  onRefresh: () => void;
}

export function SecurityView({ security, audit, devices, onRefresh }: Props) {
  const [filter, setFilter] = useState<"open" | "all">("open");
  const [copiedAudit, setCopiedAudit] = useState(false);
  const [maskPii, setMaskPii] = useState(true);
  const [showPassingChecks, setShowPassingChecks] = useState(false);
  const [taskStatus, setTaskStatus] = useState<TaskStatusResponse | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    void api.taskStatus().then(setTaskStatus).catch(() => {});
  }, []);

  if (!security) {
    return <ViewLoadingSkeleton label="Loading security posture…" />;
  }

  const handleCopyAudit = async () => {
    setBusyKey("copy-audit");
    setActionError(null);
    try {
      const md = await api.securityAuditMarkdown(maskPii);
      await navigator.clipboard.writeText(md);
      setCopiedAudit(true);
      setTimeout(() => setCopiedAudit(false), 2000);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to copy audit report");
    } finally {
      setBusyKey(null);
    }
  };

  const driftedDevices = devices
    .filter((d) => d.is_online && d.trusted)
    .map((d) => ({
      device: d,
      extra: (d.open_ports ?? []).filter((p) => !(d.approved_ports ?? []).includes(p)),
    }))
    .filter((x) => x.extra.length > 0);
  const driftedMacs = new Set(driftedDevices.map((x) => x.device.mac.toLowerCase()));
  const visibleAlerts = security.alerts.filter((a) => {
    if (filter === "open" && a.status !== "open") return false;
    if (a.status === "open" && a.category === "port_drift" && driftedMacs.has(a.entity.toLowerCase())) {
      return false;
    }
    return true;
  });

  const handleAck = async (id: number | null) => {
    if (id === null) return;
    setBusyKey(`ack-${id}`);
    setActionError(null);
    try {
      await api.ackAlert(id);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to acknowledge alert");
    } finally {
      setBusyKey(null);
    }
  };

  const handleApprovePorts = async (mac: string) => {
    setBusyKey(`approve-${mac}`);
    setActionError(null);
    try {
      await api.approveDevicePorts(mac);
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to approve ports");
    } finally {
      setBusyKey(null);
    }
  };

  const handleTrust = async (mac: string) => {
    setBusyKey(`trust-${mac}`);
    setActionError(null);
    try {
      await api.patchDevice(mac, { trusted: true });
      onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to trust device");
    } finally {
      setBusyKey(null);
    }
  };

  const handleDispatchAudit = async (c: AuditCheck) => {
    setBusyKey(`dispatch-${c.id}`);
    setActionError(null);
    try {
      await api.dispatchTask({
        finding_id: c.id,
        source: "security_audit",
        category: c.category,
        severity: c.status,
        title: c.title,
        detail: c.detail,
        action: c.remediation,
        mask_pii: maskPii,
      });
      setTaskStatus(await api.taskStatus());
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to dispatch task");
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-6">
      {actionError && (
        <div role="alert" className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-950/25 px-4 py-2.5 text-xs text-rose-200">
          <span>{actionError}</span>
          <button type="button" onClick={() => setActionError(null)} className="text-rose-300 hover:text-rose-100">
            Dismiss
          </button>
        </div>
      )}

      {/* KPI Posture Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <KpiCard
          icon={<ShieldAlert className={`h-4 w-4 ${security.open_high_crit > 0 ? "text-rose-400" : "text-emerald-400"}`} />}
          label="Open High / Crit Alerts"
          value={String(security.open_high_crit)}
          sub={`${security.open_total} total open · webhook ${security.webhook_configured ? "active" : "optional"}`}
        />
        <KpiCard
          icon={<ShieldOff className={`h-4 w-4 ${security.port_drift_hosts > 0 ? "text-amber-400" : "text-emerald-400"}`} />}
          label="Port Drift Hosts"
          value={String(security.port_drift_hosts)}
          sub="30-port curated baseline (15m)"
        />
        <KpiCard
          icon={<GlobeLock className="h-4 w-4 text-violet-400" />}
          label="DNS Threat Blocks (24h)"
          value={security.dns_blocks_24h.toLocaleString()}
          sub="Correlated via AdGuard DNS"
        />
        <KpiCard
          icon={
            security.untrusted_devices > 0 ? (
              <ShieldAlert className="h-4 w-4 text-amber-400" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            )
          }
          label="Untrusted Devices"
          value={String(security.untrusted_devices)}
          sub="Trust known MACs in Devices"
        />
      </div>

      {/* Network Security Audit Scorecard */}
      {audit && (
        <section className="rounded-xl border border-zinc-800/80 bg-[#111113] p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3.5">
              <div
                className={`flex h-12 w-12 items-center justify-center rounded-xl border font-mono-num text-2xl font-bold ${GRADE_STYLE[audit.grade]}`}
              >
                {audit.grade}
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-medium text-zinc-100">Network Security Audit</h2>
                  <span className="font-mono-num text-xs text-zinc-400">{audit.score} / 100</span>
                </div>
                <p className="text-xs text-zinc-400">
                  {audit.passed} passed · {audit.warnings} warning(s) · {audit.failed} failed
                </p>
              </div>
            </div>
            <div className="flex w-full flex-wrap items-center gap-3 sm:w-auto">
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-zinc-400 select-none">
                <input
                  type="checkbox"
                  checked={maskPii}
                  onChange={(e) => setMaskPii(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-950 text-emerald-500 focus:ring-emerald-500/40"
                />
                <span>Mask PII</span>
              </label>
              <button
                type="button"
                disabled={busyKey === "copy-audit"}
                onClick={handleCopyAudit}
                className="touch-target inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-100 transition-colors hover:bg-zinc-800 disabled:opacity-50 sm:w-auto sm:py-1.5"
              >
                {copiedAudit ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5 text-zinc-400" />}
                {copiedAudit ? "Copied Audit Report" : "Copy Audit Report"}
              </button>
            </div>
          </div>

          {(() => {
            const actionableChecks = audit.checks.filter((c) => c.status !== "pass");
            const passingChecks = audit.checks.filter((c) => c.status === "pass");
            const displayedChecks =
              showPassingChecks || actionableChecks.length === 0 ? audit.checks : actionableChecks;
            return (
              <>
                <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
                  {displayedChecks.map((c) => {
              const dispatchedItem = taskStatus?.dispatched.find(
                (t) => t.dedupe_key === `security_audit:${c.id}` && t.status !== "resolved",
              );
              return (
                <div key={c.id} className="flex flex-col justify-between rounded-lg border border-zinc-800/90 bg-zinc-950/70 p-3">
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {c.status === "pass" && <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />}
                        {c.status === "warn" && <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />}
                        {c.status === "fail" && <XCircle className="h-4 w-4 shrink-0 text-rose-400" />}
                        <span className="text-xs font-medium text-zinc-100">{c.title}</span>
                      </div>
                      <span className="font-mono-num text-[10px] uppercase text-zinc-500">{c.category}</span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-zinc-400">{c.detail}</p>
                    {c.remediation && (
                      <p className="mt-1 text-[11px] text-zinc-300">Fix: {c.remediation}</p>
                    )}
                  </div>
                  {c.status !== "pass" && taskStatus?.configured && (
                    <div className="mt-2.5 flex justify-end border-t border-zinc-800/60 pt-2">
                      {dispatchedItem ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono-num text-[10px] text-emerald-300">
                          <Check className="h-3 w-3" />
                          {dispatchedItem.external_id}
                          {dispatchedItem.remote_state ? ` · ${dispatchedItem.remote_state}` : ""}
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={busyKey === `dispatch-${c.id}`}
                          onClick={() => handleDispatchAudit(c)}
                          className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 text-[11px] font-medium text-zinc-200 transition-colors hover:bg-zinc-800 disabled:opacity-50"
                        >
                          <Send className="h-3 w-3 text-emerald-400" />
                          {taskStatus.sink_type === "mill" ? "Send to Mill" : "Dispatch Task"}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
                  })}
                </div>
                {actionableChecks.length > 0 && passingChecks.length > 0 && (
                  <div className="mt-3 flex justify-end">
                    <button
                      type="button"
                      aria-expanded={showPassingChecks}
                      onClick={() => setShowPassingChecks((v) => !v)}
                      className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200"
                    >
                      {showPassingChecks
                        ? `Hide ${passingChecks.length} passing check(s)`
                        : `Show ${passingChecks.length} passing check(s)`}
                    </button>
                  </div>
                )}
              </>
            );
          })()}
        </section>
      )}

      {/* Main Grid: Alerts Feed + AdGuard DNS Breakdown */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <section className="space-y-3 lg:col-span-2">
          <div className="flex items-center justify-between rounded-xl border border-zinc-800/80 bg-[#111113] px-4 py-3">
            <div>
              <h2 className="text-sm font-medium text-zinc-100">Security &amp; Threat Feed</h2>
              <p className="text-xs text-zinc-400">Rogue devices, unexpected port drift, and DNS threat bursts</p>
            </div>
            <div className="flex rounded-lg border border-zinc-800 bg-zinc-950 p-0.5 text-xs">
              {(["open", "all"] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setFilter(m)}
                  className={`rounded-md px-3 py-1 capitalize transition-colors ${
                    filter === m ? "bg-zinc-800 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          {driftedDevices.length > 0 && (
            <div className="space-y-2">
              {driftedDevices.map(({ device, extra }) => (
                <article
                  key={device.mac}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-950/15 p-4"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono-num text-[10px] font-medium uppercase text-amber-300">
                        PORT DRIFT
                      </span>
                      <span className="text-sm font-medium text-zinc-100">
                        {device.custom_name || device.hostname || device.ip}
                      </span>
                      <span className="font-mono-num text-xs text-zinc-400">
                        {device.ip} · {device.mac}
                      </span>
                    </div>
                    <p className="text-xs text-zinc-300">
                      New open port(s):{" "}
                      <span className="font-mono-num text-amber-300">
                        {extra.map((p) => (PORT_HINTS[p] ? `${p} (${PORT_HINTS[p]})` : String(p))).join(", ")}
                      </span>
                      {" "}· current baseline:{" "}
                      <span className="font-mono-num text-zinc-400">
                        {device.approved_ports?.length ? device.approved_ports.join(", ") : "none"}
                      </span>
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={busyKey === `approve-${device.mac}`}
                    onClick={() => handleApprovePorts(device.mac)}
                    className="touch-target w-full rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 sm:w-auto sm:py-1.5"
                  >
                    {busyKey === `approve-${device.mac}` ? "Approving…" : "Approve Ports"}
                  </button>
                </article>
              ))}
            </div>
          )}

          {visibleAlerts.length === 0 && driftedDevices.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 bg-[#111113] py-14 text-center">
              <CheckCircle2 className="mb-2 h-6 w-6 text-emerald-500/70" />
              <p className="text-sm text-zinc-200">Network baselines clean · Background guard active</p>
              <p className="mt-1 text-xs text-zinc-500">Continuously watching for rogue MACs, 15m port drift, and DNS threats.</p>
            </div>
          ) : (
            <div className="space-y-2.5">
              {visibleAlerts.map((a) => (
                <article
                  key={a.id ?? a.dedupe_key}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-[#111113] p-4"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded border px-1.5 py-0.5 font-mono-num text-[10px] font-medium uppercase ${SEV_STYLE[a.severity]}`}>
                        {a.severity}
                      </span>
                      <span className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono-num text-[10px] text-zinc-400">
                        {({
                          rogue_device: "Rogue Device",
                          port_drift: "Port Drift",
                          dns_threat: "DNS Threat",
                          router_syslog: "Router Syslog",
                        } as Record<string, string>)[a.category] ?? a.category}
                      </span>
                      <span className="text-sm font-medium text-zinc-100">{a.title}</span>
                    </div>
                    <p className="text-xs text-zinc-400">{a.detail}</p>
                    {(a.insight || a.suggested_action) && (
                      <div className="mt-1.5 space-y-1 rounded-lg border border-zinc-800/80 bg-[#09090B]/70 px-3 py-2 text-xs">
                        {a.insight && (
                          <p className="text-zinc-200">
                            <span className="mr-1.5 font-mono-num text-[10px] uppercase tracking-wider text-zinc-500">
                              WHAT IT IS
                            </span>
                            {a.insight}
                          </p>
                        )}
                        {a.suggested_action && (
                          <p className="text-emerald-300/90">
                            <span className="mr-1.5 font-mono-num text-[10px] uppercase tracking-wider text-emerald-500/80">
                              SUGGESTED
                            </span>
                            {a.suggested_action}
                          </p>
                        )}
                      </div>
                    )}
                    <div className="font-mono-num text-[11px] text-zinc-500">
                      {new Date(a.ts).toLocaleString()} · {a.status}
                    </div>
                  </div>
                  {a.status === "open" && (
                    <div className="flex w-full items-center gap-2 sm:w-auto">
                      {a.category === "port_drift" && (
                        <button
                          type="button"
                          disabled={busyKey !== null}
                          onClick={() => handleApprovePorts(a.entity)}
                          className="touch-target flex-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 sm:flex-none sm:px-2.5 sm:py-1"
                        >
                          {busyKey === `approve-${a.entity}` ? "Approving…" : "Approve Ports"}
                        </button>
                      )}
                      {a.category === "rogue_device" && (
                        <button
                          type="button"
                          disabled={busyKey !== null}
                          onClick={() => handleTrust(a.entity)}
                          className="touch-target flex-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 sm:flex-none sm:px-2.5 sm:py-1"
                        >
                          {busyKey === `trust-${a.entity}` ? "Trusting…" : "Trust Device"}
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyKey !== null}
                        onClick={() => handleAck(a.id)}
                        className="touch-target flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:bg-zinc-800 disabled:opacity-50 sm:flex-none sm:px-2.5 sm:py-1"
                      >
                        {busyKey === `ack-${a.id}` ? "Acking…" : "Ack"}
                      </button>
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </section>

        <aside className="space-y-4">
          <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
            <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">Top Blocked LAN Clients (24h)</h3>
            <div className="mt-3 space-y-2">
              {security.top_blocked_clients.length === 0 ? (
                <p className="text-xs text-zinc-500">Collecting AdGuard querylog blocks…</p>
              ) : (
                security.top_blocked_clients.map((c) => (
                  <div key={c.client_ip} className="flex items-center justify-between text-xs">
                    <div className="truncate pr-2">
                      <div className="truncate font-medium text-zinc-200">{c.device_name}</div>
                      <div className="font-mono-num text-[10px] text-zinc-500">{c.client_ip}</div>
                    </div>
                    <span className="font-mono-num text-amber-300">{c.blocks.toLocaleString()}</span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="rounded-xl border border-zinc-800/80 bg-[#111113] p-4">
            <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">Top Blocked Domains (24h)</h3>
            <div className="mt-3 space-y-2">
              {security.top_blocked_domains.length === 0 ? (
                <p className="text-xs text-zinc-500">No blocked domains logged yet.</p>
              ) : (
                security.top_blocked_domains.map((d) => (
                  <div key={d.domain} className="flex items-center justify-between gap-2 text-xs">
                    <span className="truncate font-mono-num text-zinc-300">{d.domain}</span>
                    <span className="shrink-0 font-mono-num text-zinc-400">{d.blocks.toLocaleString()}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
