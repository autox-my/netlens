"""Allowlisted async UDP syslog receiver for router crash & OMCI/TR069 logs."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, UTC

from netlens.domain.models import AlertCategory, SecurityAlert, SyslogEntry
from netlens.domain.security import evaluate_syslog_security
from netlens.storage.repository import NetLensRepository
from netlens.storage.write_queue import SyslogWriteQueue

logger = logging.getLogger(__name__)

PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
MODULE_RE = re.compile(r"\b(OMCI|TR069|CFG_NG|kernel|pppd|dhcpd|dnsmasq|hostapd|wifi|systemd)\b", re.IGNORECASE)

SEVERITIES = [
    "emerg",
    "alert",
    "crit",
    "err",
    "warning",
    "notice",
    "info",
    "debug",
]


def parse_syslog_packet(
    data: bytes,
    source_ip: str,
    allowlist: set[str],
    max_bytes: int = 2048,
    ts: datetime | None = None,
) -> SyslogEntry | None:
    """Validate and parse a raw UDP syslog datagram."""
    if not data or len(data) > max_bytes:
        return None
    if not allowlist or source_ip not in allowlist:
        return None

    text = data.decode("utf-8", errors="replace").replace("\x00", "").strip()
    if not text:
        return None

    severity = "info"
    body = text
    pri_match = PRI_RE.match(text)
    if pri_match:
        pri = int(pri_match.group(1))
        if pri < 0 or pri > 191:
            return None
        severity = SEVERITIES[pri % 8]
        body = pri_match.group(2).strip()
    if not body:
        return None

    mod_match = MODULE_RE.search(body)
    module = mod_match.group(1).upper() if mod_match else "SYSTEM"

    return SyslogEntry(
        ts=ts or datetime.now(UTC),
        source_ip=source_ip,
        severity=severity,
        module=module,
        message=body[:1024],
    )


class SyslogDatagramProtocol(asyncio.DatagramProtocol):
    """Async UDP protocol that routes allowlisted syslog datagrams into a bounded write queue."""

    def __init__(
        self,
        repo: NetLensRepository,
        allowlist: set[str],
        max_bytes: int = 2048,
        write_queue: SyslogWriteQueue | None = None,
    ) -> None:
        self.repo = repo
        self.allowlist = allowlist
        self.max_bytes = max_bytes
        self.write_queue = write_queue

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        source_ip = addr[0]
        entry = parse_syslog_packet(data, source_ip, self.allowlist, self.max_bytes)
        if entry is None:
            return
        if self.write_queue is not None:
            self.write_queue.enqueue(entry)
            return
        asyncio.create_task(self._store(entry))

    async def _store(self, entry: SyslogEntry) -> None:
        try:
            await self.repo.insert_syslog(entry)
            sec_match = evaluate_syslog_security(entry)
            if sec_match is not None:
                sev, title = sec_match
                alert = SecurityAlert(
                    ts=entry.ts,
                    severity=sev,
                    category=AlertCategory.ROUTER_SYSLOG,
                    dedupe_key=f"syslog:{entry.source_ip}:{entry.module}:{title}",
                    entity=entry.source_ip,
                    title=title,
                    detail=entry.message,
                )
                await self.repo.upsert_open_alert(alert)
        except Exception:
            logger.exception("Failed to persist syslog entry from %s", entry.source_ip)


async def start_syslog_server(
    repo: NetLensRepository,
    host: str,
    port: int,
    allowlist: set[str],
    max_bytes: int = 2048,
    write_queue: SyslogWriteQueue | None = None,
) -> asyncio.DatagramTransport | None:
    """Start UDP syslog server, failing gracefully if port cannot be bound."""
    loop = asyncio.get_running_loop()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: SyslogDatagramProtocol(repo, allowlist, max_bytes, write_queue=write_queue),
            local_addr=(host, port),
        )
        logger.info("Syslog UDP listener bound on %s:%d (allowlist=%s)", host, port, sorted(allowlist))
        return transport
    except OSError as exc:
        logger.warning("Could not bind syslog UDP %s:%d (%s); continuing without syslog listener", host, port, exc)
        return None
