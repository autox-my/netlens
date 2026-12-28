"""Async SQLite (WAL mode) repository for NetLens."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, UTC
from pathlib import Path

import aiosqlite

from netlens.domain.models import (
    AlertCategory,
    AlertSeverity,
    AlertStatus,
    DeviceRecord,
    DnsThreatEvent,
    HopRole,
    HopTarget,
    Incident,
    IncidentStatus,
    ProbeSample,
    RootCause,
    RouterMetricSample,
    SecurityAlert,
    SyslogEntry,
)

logger = logging.getLogger(__name__)

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA temp_store=MEMORY;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS hops (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    label TEXT NOT NULL,
    host TEXT NOT NULL UNIQUE,
    order_idx INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS probe_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    hop_id INTEGER NOT NULL REFERENCES hops(id) ON DELETE CASCADE,
    rtt_ms REAL,
    success INTEGER NOT NULL,
    probe_type TEXT NOT NULL DEFAULT 'icmp'
);
CREATE INDEX IF NOT EXISTS idx_probe_samples_hop_ts ON probe_samples(hop_id, ts);
CREATE INDEX IF NOT EXISTS idx_probe_samples_ts ON probe_samples(ts);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    status TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    summary TEXT NOT NULL,
    affected_hops_json TEXT NOT NULL DEFAULT '[]',
    flap_count INTEGER NOT NULL DEFAULT 1,
    peak_loss_pct REAL NOT NULL DEFAULT 100.0,
    duration_sec REAL NOT NULL DEFAULT 0.0
);
CREATE INDEX IF NOT EXISTS idx_incidents_started ON incidents(started_at DESC);

CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    hostname TEXT,
    custom_name TEXT,
    vendor TEXT NOT NULL DEFAULT 'Unknown',
    trusted INTEGER NOT NULL DEFAULT 0,
    is_online INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS syslog_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    severity TEXT NOT NULL,
    module TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_syslog_ts ON syslog_entries(ts DESC);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    entity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    acked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sec_alerts_status_ts ON security_alerts(status, ts DESC);

CREATE TABLE IF NOT EXISTS dns_threat_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    reason TEXT NOT NULL,
    rule TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_dns_threats_ts ON dns_threat_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_dns_threats_client ON dns_threat_events(client_ip, ts DESC);

CREATE TABLE IF NOT EXISTS optimization_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_opt_runs_ts ON optimization_runs(ts DESC);

CREATE TABLE IF NOT EXISTS dispatched_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    sink_type TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS router_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    cpu_pct REAL,
    mem_pct REAL,
    uptime_sec INTEGER,
    rx_power_dbm REAL,
    tx_power_dbm REAL,
    temp_c REAL,
    model TEXT NOT NULL DEFAULT '',
    firmware TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_router_metrics_ts ON router_metrics(ts DESC);
"""


class NetLensRepository:
    """Async SQLite repository with WAL mode, write serialization, and dedicated read connection."""

    _CHECKPOINT_MODES = frozenset({"PASSIVE", "TRUNCATE"})

    def __init__(
        self,
        db_path: str,
        busy_timeout_ms: int = 5000,
        wal_autocheckpoint: int = 1000,
    ) -> None:
        self.db_path = db_path
        self.busy_timeout_ms = max(500, busy_timeout_ms)
        self.wal_autocheckpoint = max(100, wal_autocheckpoint)
        self._conn: aiosqlite.Connection | None = None
        self._read_conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    async def connect(self) -> None:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        timeout_sec = self.busy_timeout_ms / 1000.0
        self._conn = await aiosqlite.connect(self.db_path, timeout=timeout_sec)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(SCHEMA_SQL)
        await self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        await self._conn.execute(f"PRAGMA wal_autocheckpoint={self.wal_autocheckpoint}")
        await self._ensure_device_columns()
        await self._conn.commit()

        if self.db_path != ":memory:":
            self._read_conn = await aiosqlite.connect(
                self.db_path,
                timeout=timeout_sec,
                isolation_level=None,
            )
            self._read_conn.row_factory = aiosqlite.Row
            await self._read_conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            await self._read_conn.execute("PRAGMA query_only=ON")
            await self._read_conn.execute("PRAGMA temp_store=MEMORY")

        logger.info(
            "Connected to SQLite database at %s (busy_timeout=%dms, wal_autocheckpoint=%d)",
            self.db_path,
            self.busy_timeout_ms,
            self.wal_autocheckpoint,
        )

    async def _ensure_device_columns(self) -> None:
        cursor = await self.conn.execute("PRAGMA table_info(devices)")
        cols = {row["name"] for row in await cursor.fetchall()}
        if "device_type" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN device_type TEXT NOT NULL DEFAULT 'Unknown'")
        if "open_ports_json" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN open_ports_json TEXT NOT NULL DEFAULT '[]'")
        if "approved_ports_json" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN approved_ports_json TEXT NOT NULL DEFAULT '[]'")
        if "recent_domains_json" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN recent_domains_json TEXT NOT NULL DEFAULT '[]'")
        if "detected_services_json" not in cols:
            await self.conn.execute("ALTER TABLE devices ADD COLUMN detected_services_json TEXT NOT NULL DEFAULT '[]'")
        t_cur = await self.conn.execute("PRAGMA table_info(dispatched_tasks)")
        t_cols = {row["name"] for row in await t_cur.fetchall()}
        if "status" not in t_cols:
            await self.conn.execute("ALTER TABLE dispatched_tasks ADD COLUMN status TEXT NOT NULL DEFAULT 'open'")

    async def close(self) -> None:
        if self._conn is not None and self.db_path != ":memory:":
            try:
                await self.wal_checkpoint("PASSIVE")
            except Exception:
                logger.debug("Skipping shutdown WAL checkpoint", exc_info=True)
        if self._read_conn is not None:
            await self._read_conn.close()
            self._read_conn = None
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Repository is not connected")
        return self._conn

    @property
    def read_conn(self) -> aiosqlite.Connection:
        if self._read_conn is not None:
            return self._read_conn
        return self.conn

    async def wal_checkpoint(self, mode: str = "PASSIVE") -> tuple[int, int, int]:
        """Run a bounded WAL checkpoint (PASSIVE or TRUNCATE) to keep -wal size bounded."""
        mode_upper = mode.upper().strip()
        if mode_upper not in self._CHECKPOINT_MODES:
            raise ValueError(f"Unsupported WAL checkpoint mode: {mode}")
        if self.db_path == ":memory:":
            return (0, 0, 0)
        async with self._write_lock:
            cursor = await self.conn.execute(f"PRAGMA wal_checkpoint({mode_upper})")
            row = await cursor.fetchone()
            if row is None:
                return (0, 0, 0)
            return (int(row[0]), int(row[1]), int(row[2]))

    async def seed_hops(self, hops: list[tuple[str, str, str, int]]) -> list[HopTarget]:
        """Ensure default hops exist without duplicating existing hosts."""
        async with self._write_lock:
            for role, label, host, order_idx in hops:
                await self.conn.execute(
                    """
                    INSERT OR IGNORE INTO hops (role, label, host, order_idx, enabled)
                    VALUES (?, ?, ?, ?, 1)
                    """,
                    (role, label, host, order_idx),
                )
            await self.conn.commit()
        return await self.list_hops()

    async def list_hops(self) -> list[HopTarget]:
        cursor = await self.read_conn.execute(
            "SELECT id, role, label, host, order_idx, enabled FROM hops WHERE enabled = 1 ORDER BY order_idx ASC"
        )
        rows = await cursor.fetchall()
        return [
            HopTarget(
                id=row["id"],
                role=HopRole(row["role"]),
                label=row["label"],
                host=row["host"],
                order_idx=row["order_idx"],
                enabled=bool(row["enabled"]),
            )
            for row in rows
        ]

    async def insert_samples(self, samples: list[ProbeSample]) -> None:
        if not samples:
            return
        async with self._write_lock:
            await self.conn.executemany(
                """
                INSERT INTO probe_samples (ts, hop_id, rtt_ms, success, probe_type)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (s.ts.isoformat(), s.hop_id, s.rtt_ms, 1 if s.success else 0, s.probe_type)
                    for s in samples
                ],
            )
            await self.conn.commit()

    async def get_recent_samples(self, hop_id: int, minutes: int = 5) -> list[ProbeSample]:
        cutoff = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        cursor = await self.read_conn.execute(
            """
            SELECT ts, hop_id, rtt_ms, success, probe_type
            FROM probe_samples
            WHERE hop_id = ? AND ts >= ?
            ORDER BY ts ASC
            """,
            (hop_id, cutoff),
        )
        rows = await cursor.fetchall()
        return [
            ProbeSample(
                ts=datetime.fromisoformat(row["ts"]),
                hop_id=row["hop_id"],
                rtt_ms=row["rtt_ms"],
                success=bool(row["success"]),
                probe_type=row["probe_type"],
            )
            for row in rows
        ]

    async def get_timeseries(self, hours: int = 24) -> list[dict]:
        """Return bucketed per-hop median/avg latency and loss for charts."""
        cutoff = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        cursor = await self.read_conn.execute(
            """
            SELECT
                strftime('%Y-%m-%dT%H:%M:00+00:00', ts) AS bucket,
                hop_id,
                ROUND(AVG(CASE WHEN success = 1 THEN rtt_ms END), 2) AS avg_rtt_ms,
                ROUND(MAX(CASE WHEN success = 1 THEN rtt_ms END), 2) AS max_rtt_ms,
                ROUND((1.0 - AVG(success)) * 100.0, 2) AS loss_pct,
                COUNT(*) AS samples
            FROM probe_samples
            WHERE ts >= ?
            GROUP BY bucket, hop_id
            ORDER BY bucket ASC
            """,
            (cutoff,),
        )
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def compute_uptime_24h(self) -> float:
        cutoff = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        cursor = await self.read_conn.execute(
            "SELECT AVG(success) * 100.0 AS pct FROM probe_samples WHERE ts >= ?",
            (cutoff,),
        )
        row = await cursor.fetchone()
        if row is None or row["pct"] is None:
            return 0.0
        return round(float(row["pct"]), 3)

    async def save_incident(self, inc: Incident) -> Incident:
        affected_json = json.dumps(inc.affected_hops)
        async with self._write_lock:
            if inc.id is None:
                cursor = await self.conn.execute(
                    """
                    INSERT INTO incidents (
                        started_at, ended_at, status, root_cause, summary,
                        affected_hops_json, flap_count, peak_loss_pct, duration_sec
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc.started_at.isoformat(),
                        inc.ended_at.isoformat() if inc.ended_at else None,
                        inc.status.value,
                        inc.root_cause.value,
                        inc.summary,
                        affected_json,
                        inc.flap_count,
                        inc.peak_loss_pct,
                        inc.duration_sec,
                    ),
                )
                inc.id = cursor.lastrowid
            else:
                await self.conn.execute(
                    """
                    UPDATE incidents
                    SET ended_at = ?, status = ?, root_cause = ?, summary = ?,
                        affected_hops_json = ?, flap_count = ?, peak_loss_pct = ?, duration_sec = ?
                    WHERE id = ?
                    """,
                    (
                        inc.ended_at.isoformat() if inc.ended_at else None,
                        inc.status.value,
                        inc.root_cause.value,
                        inc.summary,
                        affected_json,
                        inc.flap_count,
                        inc.peak_loss_pct,
                        inc.duration_sec,
                        inc.id,
                    ),
                )
            await self.conn.commit()
        return inc

    async def list_incidents(self, limit: int = 50) -> list[Incident]:
        cursor = await self.read_conn.execute(
            "SELECT * FROM incidents ORDER BY started_at DESC LIMIT ?",
            (limit,),
        )
        rows = await cursor.fetchall()
        return [self._row_to_incident(row) for row in rows]

    async def get_incident_by_id(self, incident_id: int) -> Incident | None:
        cursor = await self.read_conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        row = await cursor.fetchone()
        return self._row_to_incident(row) if row else None

    async def get_open_incident(self) -> Incident | None:
        cursor = await self.read_conn.execute(
            "SELECT * FROM incidents WHERE status = 'open' ORDER BY started_at DESC LIMIT 1"
        )
        row = await cursor.fetchone()
        return self._row_to_incident(row) if row else None

    async def upsert_device(
        self,
        mac: str,
        ip: str,
        hostname: str | None,
        vendor: str,
        seen_at: datetime,
        device_type: str = "Unknown",
        open_ports: list[int] | None = None,
    ) -> DeviceRecord:
        norm_mac = mac.lower().strip()
        ts_str = seen_at.isoformat()
        ports_json = json.dumps(sorted(open_ports or []))

        async with self._write_lock:
            cursor = await self.conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,))
            existing = await cursor.fetchone()

            if existing is None:
                await self.conn.execute(
                    """
                    INSERT INTO devices (
                        mac, ip, hostname, custom_name, vendor, device_type, open_ports_json,
                        trusted, is_online, first_seen, last_seen
                    )
                    VALUES (?, ?, ?, NULL, ?, ?, ?, 0, 1, ?, ?)
                    """,
                    (norm_mac, ip, hostname, vendor, device_type, ports_json, ts_str, ts_str),
                )
            else:
                final_vendor = vendor if vendor != "Unknown" else existing["vendor"]
                final_host = hostname or existing["hostname"]
                final_type = (
                    device_type
                    if device_type not in {"Unknown", "LAN Client"} or existing["device_type"] in {"Unknown", "LAN Client"}
                    else existing["device_type"]
                )
                final_ports = ports_json if open_ports else existing["open_ports_json"]
                await self.conn.execute(
                    """
                    UPDATE devices
                    SET ip = ?, hostname = ?, vendor = ?, device_type = ?, open_ports_json = ?,
                        is_online = 1, last_seen = ?
                    WHERE mac = ?
                    """,
                    (ip, final_host, final_vendor, final_type, final_ports, ts_str, norm_mac),
                )
            await self.conn.commit()
            cursor = await self.conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,))
            row = await cursor.fetchone()
        assert row is not None
        return self._row_to_device(row)

    async def mark_offline_devices(self, active_macs: set[str]) -> None:
        async with self._write_lock:
            if not active_macs:
                await self.conn.execute("UPDATE devices SET is_online = 0")
                await self.conn.commit()
                return
            placeholders = ",".join("?" for _ in active_macs)
            await self.conn.execute(
                f"UPDATE devices SET is_online = 0 WHERE mac NOT IN ({placeholders})",
                tuple(m.lower() for m in active_macs),
            )
            await self.conn.commit()

    async def update_device_meta(
        self,
        mac: str,
        custom_name: str | None = None,
        trusted: bool | None = None,
    ) -> DeviceRecord | None:
        norm_mac = mac.lower().strip()
        async with self._write_lock:
            cursor = await self.conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,))
            existing = await cursor.fetchone()
            if existing is None:
                return None
            new_name = existing["custom_name"] if custom_name is None else custom_name.strip() or None
            new_trusted = existing["trusted"] if trusted is None else (1 if trusted else 0)
            await self.conn.execute(
                "UPDATE devices SET custom_name = ?, trusted = ? WHERE mac = ?",
                (new_name, new_trusted, norm_mac),
            )
            if trusted is True:
                await self.conn.execute(
                    "UPDATE security_alerts SET status = 'resolved' WHERE entity = ? AND category = 'rogue_device' AND status = 'open'",
                    (norm_mac,),
                )
            await self.conn.commit()
            cursor = await self.conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,))
            row = await cursor.fetchone()
        return self._row_to_device(row) if row else None

    async def list_devices(self) -> list[DeviceRecord]:
        cursor = await self.read_conn.execute(
            "SELECT * FROM devices ORDER BY is_online DESC, trusted ASC, last_seen DESC"
        )
        rows = await cursor.fetchall()
        return [self._row_to_device(row) for row in rows]

    async def insert_syslog(self, entry: SyslogEntry) -> SyslogEntry:
        async with self._write_lock:
            cursor = await self.conn.execute(
                """
                INSERT INTO syslog_entries (ts, source_ip, severity, module, message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (entry.ts.isoformat(), entry.source_ip, entry.severity, entry.module, entry.message),
            )
            await self.conn.commit()
            entry.id = cursor.lastrowid
        return entry

    async def insert_syslog_batch(self, entries: list[SyslogEntry]) -> int:
        if not entries:
            return 0
        async with self._write_lock:
            await self.conn.executemany(
                """
                INSERT INTO syslog_entries (ts, source_ip, severity, module, message)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (e.ts.isoformat(), e.source_ip, e.severity, e.module, e.message)
                    for e in entries
                ],
            )
            await self.conn.commit()
        return len(entries)

    async def list_syslog(
        self,
        limit: int = 100,
        severity: str | None = None,
        query: str | None = None,
    ) -> list[SyslogEntry]:
        clauses: list[str] = []
        params: list[object] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if query:
            clauses.append("(message LIKE ? OR module LIKE ?)")
            pattern = f"%{query}%"
            params.extend([pattern, pattern])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        cursor = await self.read_conn.execute(
            f"SELECT * FROM syslog_entries {where} ORDER BY ts DESC LIMIT ?",
            tuple(params),
        )
        rows = await cursor.fetchall()
        return [
            SyslogEntry(
                id=row["id"],
                ts=datetime.fromisoformat(row["ts"]),
                source_ip=row["source_ip"],
                severity=row["severity"],
                module=row["module"],
                message=row["message"],
            )
            for row in rows
        ]

    async def list_syslog_window(
        self,
        start_iso: str,
        end_iso: str,
        limit: int = 30,
    ) -> list[SyslogEntry]:
        cursor = await self.read_conn.execute(
            "SELECT * FROM syslog_entries WHERE ts >= ? AND ts <= ? ORDER BY ts ASC LIMIT ?",
            (start_iso, end_iso, limit),
        )
        rows = await cursor.fetchall()
        return [
            SyslogEntry(
                id=row["id"],
                ts=datetime.fromisoformat(row["ts"]),
                source_ip=row["source_ip"],
                severity=row["severity"],
                module=row["module"],
                message=row["message"],
            )
            for row in rows
        ]

    async def count_syslog_24h(self) -> int:
        cutoff = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        cursor = await self.read_conn.execute(
            "SELECT COUNT(*) AS cnt FROM syslog_entries WHERE ts >= ?",
            (cutoff,),
        )
        row = await cursor.fetchone()
        return int(row["cnt"]) if row else 0

    async def count_wifi_steering_24h(self) -> int:
        return await self.count_wifi_steering_recent(minutes=1440)

    async def count_wifi_steering_recent(self, minutes: int = 60) -> int:
        cutoff = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        cursor = await self.read_conn.execute(
            "SELECT COUNT(*) AS cnt FROM syslog_entries WHERE ts >= ? AND (message LIKE '%steer%' OR message LIKE '%mapd%')",
            (cutoff,),
        )
        row = await cursor.fetchone()
        return int(row["cnt"]) if row else 0

    async def get_recent_wifi_syslogs_24h(self, limit: int = 500) -> list[str]:
        cutoff = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        cursor = await self.read_conn.execute(
            """
            SELECT message FROM syslog_entries
            WHERE ts >= ?
              AND (
                message LIKE '%CH%'
                OR message LIKE '%NSS_HE%'
                OR message LIKE '%AUTH%'
                OR message LIKE '%ap_peer_auth_req%'
              )
            ORDER BY id DESC LIMIT ?
            """,
            (cutoff, limit),
        )
        rows = await cursor.fetchall()
        return [str(r["message"]) for r in rows]

    async def save_optimization_run(self, ts_iso: str, report_json: str) -> int:
        async with self._write_lock:
            cursor = await self.conn.execute(
                "INSERT INTO optimization_runs (ts, report_json) VALUES (?, ?)",
                (ts_iso, report_json),
            )
            await self.conn.commit()
            assert cursor.lastrowid is not None
            return int(cursor.lastrowid)

    async def list_optimization_runs(self, limit: int = 20) -> list[tuple[int, str]]:
        cursor = await self.read_conn.execute(
            "SELECT id, report_json FROM optimization_runs ORDER BY ts DESC LIMIT ?",
            (limit,),
        )
        rows = await cursor.fetchall()
        return [(int(r["id"]), str(r["report_json"])) for r in rows]

    async def get_router_firmware_syslogs(self, limit: int = 120) -> list[str]:
        cutoff = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        cursor = await self.read_conn.execute(
            """
            SELECT message FROM syslog_entries
            WHERE ts >= ?
              AND (
                message LIKE '%BusyBox%'
                OR message LIKE '%TR069%'
                OR message LIKE '%TR69%'
                OR message LIKE '%cwmpInit%'
              )
            ORDER BY id DESC LIMIT ?
            """,
            (cutoff, limit),
        )
        rows = await cursor.fetchall()
        return [str(r["message"]) for r in rows]

    async def insert_router_metric(self, sample: RouterMetricSample) -> None:
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO router_metrics (
                    ts, cpu_pct, mem_pct, uptime_sec, rx_power_dbm, tx_power_dbm, temp_c, model, firmware
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sample.ts.isoformat(),
                    sample.cpu_pct,
                    sample.mem_pct,
                    sample.uptime_sec,
                    sample.rx_power_dbm,
                    sample.tx_power_dbm,
                    sample.temp_c,
                    sample.model,
                    sample.firmware,
                ),
            )
            await self.conn.commit()

    async def list_router_metrics(self, hours: int = 24, limit: int = 1440) -> list[RouterMetricSample]:
        cutoff = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        cursor = await self.read_conn.execute(
            """
            SELECT ts, cpu_pct, mem_pct, uptime_sec, rx_power_dbm, tx_power_dbm, temp_c, model, firmware
            FROM router_metrics
            WHERE ts >= ?
            ORDER BY ts ASC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        rows = await cursor.fetchall()
        return [
            RouterMetricSample(
                ts=datetime.fromisoformat(r["ts"]),
                cpu_pct=r["cpu_pct"],
                mem_pct=r["mem_pct"],
                uptime_sec=r["uptime_sec"],
                rx_power_dbm=r["rx_power_dbm"],
                tx_power_dbm=r["tx_power_dbm"],
                temp_c=r["temp_c"],
                model=r["model"] or "",
                firmware=r["firmware"] or "",
            )
            for r in rows
        ]

    async def get_dispatched_task(self, dedupe_key: str) -> dict | None:
        cursor = await self.read_conn.execute(
            "SELECT ts, dedupe_key, sink_type, external_id, title, status FROM dispatched_tasks WHERE dedupe_key = ? AND status = 'open'",
            (dedupe_key,),
        )
        row = await cursor.fetchone()
        return dict(row) if row else None

    async def save_dispatched_task(
        self,
        ts_iso: str,
        dedupe_key: str,
        sink_type: str,
        external_id: str,
        title: str,
    ) -> None:
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO dispatched_tasks (ts, dedupe_key, sink_type, external_id, title, status)
                VALUES (?, ?, ?, ?, ?, 'open')
                ON CONFLICT(dedupe_key) DO UPDATE SET
                    ts = excluded.ts,
                    external_id = excluded.external_id,
                    title = excluded.title,
                    status = 'open'
                """,
                (ts_iso, dedupe_key, sink_type, external_id, title),
            )
            await self.conn.commit()

    async def resolve_dispatched_task(self, dedupe_key: str) -> None:
        async with self._write_lock:
            await self.conn.execute(
                "UPDATE dispatched_tasks SET status = 'resolved' WHERE dedupe_key = ?",
                (dedupe_key,),
            )
            await self.conn.commit()

    async def list_dispatched_tasks(self, limit: int = 50) -> list[dict]:
        cursor = await self.read_conn.execute(
            "SELECT ts, dedupe_key, sink_type, external_id, title, status FROM dispatched_tasks ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]

    async def prune_old_records(self, sample_days: int = 7, syslog_days: int = 14) -> None:
        sample_cut = (datetime.now(UTC) - timedelta(days=sample_days)).isoformat()
        syslog_cut = (datetime.now(UTC) - timedelta(days=syslog_days)).isoformat()
        async with self._write_lock:
            await self.conn.execute("DELETE FROM probe_samples WHERE ts < ?", (sample_cut,))
            await self.conn.execute("DELETE FROM router_metrics WHERE ts < ?", (sample_cut,))
            await self.conn.execute("DELETE FROM syslog_entries WHERE ts < ?", (syslog_cut,))
            await self.conn.execute("DELETE FROM dns_threat_events WHERE ts < ?", (syslog_cut,))
            await self.conn.commit()
        await self.wal_checkpoint("PASSIVE")

    async def update_device_ports(self, mac: str, ports: list[int]) -> None:
        async with self._write_lock:
            await self.conn.execute(
                "UPDATE devices SET open_ports_json = ? WHERE mac = ?",
                (json.dumps(sorted(ports)), mac.lower().strip()),
            )
            await self.conn.commit()

    async def update_device_services(self, mac: str, services: list[str]) -> None:
        async with self._write_lock:
            await self.conn.execute(
                "UPDATE devices SET detected_services_json = ? WHERE mac = ?",
                (json.dumps(sorted(set(services))), mac.lower().strip()),
            )
            await self.conn.commit()

    async def update_device_domains_by_ip(
        self,
        ip: str,
        domains: list[str],
        inferred_type: str | None = None,
    ) -> None:
        if not domains:
            return
        domains_json = json.dumps(domains[:5])
        async with self._write_lock:
            if inferred_type:
                await self.conn.execute(
                    """
                    UPDATE devices
                    SET recent_domains_json = ?,
                        device_type = CASE WHEN device_type IN ('Unknown', 'LAN Client') THEN ? ELSE device_type END
                    WHERE ip = ?
                    """,
                    (domains_json, inferred_type, ip),
                )
            else:
                await self.conn.execute(
                    "UPDATE devices SET recent_domains_json = ? WHERE ip = ?",
                    (domains_json, ip),
                )
            await self.conn.commit()

    async def approve_device_ports(self, mac: str, ports: list[int] | None = None) -> DeviceRecord | None:
        norm_mac = mac.lower().strip()
        async with self._write_lock:
            cursor = await self.conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,))
            existing = await cursor.fetchone()
            if existing is None:
                return None
            target_ports = sorted(ports) if ports is not None else json.loads(existing["open_ports_json"] or "[]")
            await self.conn.execute(
                "UPDATE devices SET approved_ports_json = ? WHERE mac = ?",
                (json.dumps(target_ports), norm_mac),
            )
            await self.conn.execute(
                "UPDATE security_alerts SET status = 'resolved' WHERE entity = ? AND category = 'port_drift' AND status = 'open'",
                (norm_mac,),
            )
            await self.conn.commit()
            cursor = await self.conn.execute("SELECT * FROM devices WHERE mac = ?", (norm_mac,))
            row = await cursor.fetchone()
        return self._row_to_device(row) if row else None

    async def upsert_open_alert(self, alert: SecurityAlert) -> tuple[SecurityAlert, bool]:
        async with self._write_lock:
            cursor = await self.conn.execute(
                "SELECT * FROM security_alerts WHERE dedupe_key = ? AND status = 'open' LIMIT 1",
                (alert.dedupe_key,),
            )
            existing = await cursor.fetchone()
            if existing is not None:
                return self._row_to_alert(existing), False
            cursor = await self.conn.execute(
                """
                INSERT INTO security_alerts (ts, severity, category, dedupe_key, entity, title, detail, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'open')
                """,
                (
                    alert.ts.isoformat(),
                    alert.severity.value,
                    alert.category.value,
                    alert.dedupe_key,
                    alert.entity,
                    alert.title,
                    alert.detail,
                ),
            )
            await self.conn.commit()
            alert.id = cursor.lastrowid
        return alert, True

    async def list_security_alerts(
        self,
        limit: int = 100,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[SecurityAlert]:
        clauses: list[str] = []
        params: list[object] = []
        if status:
            clauses.append("status = ?")
            params.append(status.lower())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        cursor = await self.read_conn.execute(
            f"SELECT * FROM security_alerts {where} ORDER BY ts DESC LIMIT ?",
            tuple(params),
        )
        rows = await cursor.fetchall()
        return [self._row_to_alert(r) for r in rows]

    async def ack_security_alert(self, alert_id: int) -> SecurityAlert | None:
        now = datetime.now(UTC).isoformat()
        async with self._write_lock:
            await self.conn.execute(
                "UPDATE security_alerts SET status = 'acked', acked_at = ? WHERE id = ?",
                (now, alert_id),
            )
            await self.conn.commit()
            cursor = await self.conn.execute("SELECT * FROM security_alerts WHERE id = ?", (alert_id,))
            row = await cursor.fetchone()
        return self._row_to_alert(row) if row else None

    async def insert_dns_threats(self, events: list[DnsThreatEvent]) -> None:
        if not events:
            return
        async with self._write_lock:
            await self.conn.executemany(
                "INSERT INTO dns_threat_events (ts, client_ip, domain, reason, rule) VALUES (?, ?, ?, ?, ?)",
                [(e.ts.isoformat(), e.client_ip, e.domain, e.reason, e.rule) for e in events],
            )
            await self.conn.commit()

    async def list_dns_threats(self, limit: int = 100, client_ip: str | None = None) -> list[DnsThreatEvent]:
        if client_ip:
            cursor = await self.read_conn.execute(
                "SELECT * FROM dns_threat_events WHERE client_ip = ? ORDER BY ts DESC LIMIT ?",
                (client_ip, limit),
            )
        else:
            cursor = await self.read_conn.execute(
                "SELECT * FROM dns_threat_events ORDER BY ts DESC LIMIT ?",
                (limit,),
            )
        rows = await cursor.fetchall()
        return [
            DnsThreatEvent(
                id=r["id"],
                ts=datetime.fromisoformat(r["ts"]),
                client_ip=r["client_ip"],
                domain=r["domain"],
                reason=r["reason"],
                rule=r["rule"],
            )
            for r in rows
        ]

    async def count_dns_threats_recent(self, client_ip: str, minutes: int = 15) -> int:
        cutoff = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        cursor = await self.read_conn.execute(
            "SELECT COUNT(*) AS cnt FROM dns_threat_events WHERE client_ip = ? AND ts >= ?",
            (client_ip, cutoff),
        )
        row = await cursor.fetchone()
        return int(row["cnt"]) if row else 0

    async def get_dns_threat_stats_24h(self) -> tuple[int, list[dict], list[dict]]:
        cutoff = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        c_tot = await self.read_conn.execute("SELECT COUNT(*) AS cnt FROM dns_threat_events WHERE ts >= ?", (cutoff,))
        total = int((await c_tot.fetchone())["cnt"])
        c_cli = await self.read_conn.execute(
            """
            SELECT client_ip, COUNT(*) AS blocks
            FROM dns_threat_events WHERE ts >= ?
            GROUP BY client_ip ORDER BY blocks DESC LIMIT 8
            """,
            (cutoff,),
        )
        clients = [dict(r) for r in await c_cli.fetchall()]
        c_dom = await self.read_conn.execute(
            """
            SELECT domain, COUNT(*) AS blocks
            FROM dns_threat_events WHERE ts >= ?
            GROUP BY domain ORDER BY blocks DESC LIMIT 8
            """,
            (cutoff,),
        )
        domains = [dict(r) for r in await c_dom.fetchall()]
        return total, clients, domains

    @staticmethod
    def _row_to_alert(row: aiosqlite.Row) -> SecurityAlert:
        return SecurityAlert(
            id=row["id"],
            ts=datetime.fromisoformat(row["ts"]),
            severity=AlertSeverity(row["severity"]),
            category=AlertCategory(row["category"]),
            dedupe_key=row["dedupe_key"],
            entity=row["entity"],
            title=row["title"],
            detail=row["detail"],
            status=AlertStatus(row["status"]),
            acked_at=datetime.fromisoformat(row["acked_at"]) if row["acked_at"] else None,
        )

    @staticmethod
    def _row_to_incident(row: aiosqlite.Row) -> Incident:
        return Incident(
            id=row["id"],
            started_at=datetime.fromisoformat(row["started_at"]),
            ended_at=datetime.fromisoformat(row["ended_at"]) if row["ended_at"] else None,
            status=IncidentStatus(row["status"]),
            root_cause=RootCause(row["root_cause"]),
            summary=row["summary"],
            affected_hops=json.loads(row["affected_hops_json"] or "[]"),
            flap_count=row["flap_count"],
            peak_loss_pct=row["peak_loss_pct"],
            duration_sec=row["duration_sec"],
        )

    @staticmethod
    def _row_to_device(row: aiosqlite.Row) -> DeviceRecord:
        keys = row.keys()
        return DeviceRecord(
            mac=row["mac"],
            ip=row["ip"],
            hostname=row["hostname"],
            custom_name=row["custom_name"],
            vendor=row["vendor"],
            device_type=row["device_type"] if "device_type" in keys else "Unknown",
            open_ports=json.loads(row["open_ports_json"]) if "open_ports_json" in keys and row["open_ports_json"] else [],
            approved_ports=json.loads(row["approved_ports_json"]) if "approved_ports_json" in keys and row["approved_ports_json"] else [],
            recent_domains=json.loads(row["recent_domains_json"]) if "recent_domains_json" in keys and row["recent_domains_json"] else [],
            detected_services=json.loads(row["detected_services_json"]) if "detected_services_json" in keys and row["detected_services_json"] else [],
            trusted=bool(row["trusted"]),
            is_online=bool(row["is_online"]),
            first_seen=datetime.fromisoformat(row["first_seen"]),
            last_seen=datetime.fromisoformat(row["last_seen"]),
        )
