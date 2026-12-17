"""Opt-in local router hardware telemetry poller (CPU %, Memory %, Uptime, Optical Rx/Tx, Temp).

Supports FiberHome HG6145F3 (RP3230) via its local /cgi-bin/ajax JSON API with:
- Pure-Python AES-128-CBC (zero extra runtime dependencies)
- Polite session etiquette: yields on login_result=1 (active human web session),
  always calls do_logout immediately after reading get_base_info (<150ms total),
  and backs off 15 minutes on auth failure/lockout codes (2, 3, 4).
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from netlens.domain.models import RouterMetricSample
from netlens.storage.repository import NetLensRepository

logger = logging.getLogger(__name__)

# Standard AES S-box & Rcon for pure-Python AES-128-CBC (FIPS-197)
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _expand_key_128(key: bytes) -> list[bytes]:
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= _RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(sum(words[r * 4 : r * 4 + 4], [])) for r in range(11)]


def _aes128_encrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 10:
            for c in range(0, 16, 4):
                t = s[c] ^ s[c + 1] ^ s[c + 2] ^ s[c + 3]
                u = s[c]
                s[c] ^= t ^ _xtime(s[c] ^ s[c + 1])
                s[c + 1] ^= t ^ _xtime(s[c + 1] ^ s[c + 2])
                s[c + 2] ^= t ^ _xtime(s[c + 2] ^ s[c + 3])
                s[c + 3] ^= t ^ _xtime(s[c + 3] ^ u)
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def fiberhome_encrypt(plaintext: str, acs_random: str) -> str:
    """Replicate FiberHome web UI `fhencrypt`: AES-128-CBC PKCS7 -> uppercase hex."""
    raw_key = acs_random[6:-7].encode("utf-8")
    if len(raw_key) < 16:
        raise ValueError(f"Invalid FiberHome acsRandom key length: {len(raw_key)}")
    key = raw_key[:16]
    iv = key
    data = plaintext.encode("utf-8")
    pad_len = 16 - (len(data) % 16)
    padded = data + bytes([pad_len] * pad_len)
    round_keys = _expand_key_128(key)

    out = bytearray()
    prev = iv
    for offset in range(0, len(padded), 16):
        blk = bytes(padded[offset + i] ^ prev[i] for i in range(16))
        enc = _aes128_encrypt_block(blk, round_keys)
        out.extend(enc)
        prev = enc
    return out.hex().upper()


def _safe_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _safe_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def parse_fiberhome_base_info(payload: dict[str, Any], ts: datetime | None = None) -> RouterMetricSample | None:
    """Parse FiberHome `get_base_info` JSON into a normalized RouterMetricSample."""
    cpu = _safe_float(payload.get("cpu_usage"))
    mem_total = _safe_float(payload.get("mem_total"))
    mem_free = _safe_float(payload.get("mem_free"))
    mem_pct: float | None = None
    if mem_total and mem_total > 0 and mem_free is not None:
        mem_pct = round(max(0.0, min(100.0, ((mem_total - mem_free) / mem_total) * 100.0)), 2)
    else:
        mem_pct = _safe_float(payload.get("mem_usage"))

    if cpu is None and mem_pct is None:
        return None

    return RouterMetricSample(
        ts=ts or datetime.now(UTC),
        cpu_pct=round(cpu, 2) if cpu is not None else None,
        mem_pct=mem_pct,
        uptime_sec=_safe_int(payload.get("uptime")),
        rx_power_dbm=_safe_float(payload.get("rxpower")),
        tx_power_dbm=_safe_float(payload.get("txpower")),
        temp_c=_safe_float(payload.get("transceivertemperature")),
        model=str(payload.get("ModelName") or "").strip(),
        firmware=str(payload.get("SoftwareVersion") or "").strip(),
    )


class RouterTelemetryPoller:
    """Periodic async collector for opt-in router CPU, memory, uptime, and optical stats."""

    def __init__(
        self,
        repo: NetLensRepository,
        driver: str,
        router_ip: str,
        username: str,
        password: str,
        interval_sec: float = 60.0,
    ) -> None:
        self.repo = repo
        self.driver = driver.strip().lower()
        self.router_ip = router_ip.strip()
        self.username = username.strip()
        self.password = password
        self.interval_sec = interval_sec
        self._stop = asyncio.Event()
        self._backoff_until_mono = 0.0

    @property
    def enabled(self) -> bool:
        return self.driver == "fiberhome" and bool(self.router_ip and self.username and self.password)

    async def poll_once(self, client: httpx.AsyncClient | None = None) -> RouterMetricSample | None:
        if not self.enabled:
            return None
        if time.monotonic() < self._backoff_until_mono:
            return None

        owns_client = client is None
        http = client or httpx.AsyncClient(timeout=5.0, verify=False)
        base_url = f"http://{self.router_ip}/cgi-bin/ajax"
        logged_in = False
        sid = ""
        try:
            acs_resp = await http.get(base_url, params={"ajaxmethod": "get_acs_random"})
            acs_data = acs_resp.json()
            sid = str(acs_data.get("sessionid") or "")
            acs_random = str(acs_data.get("acsRandom") or "")
            if not sid or len(acs_random) < 29:
                return None

            enc_pw = fiberhome_encrypt(self.password, acs_random)
            login_resp = await http.post(
                base_url,
                data={
                    "ajaxmethod": "do_login",
                    "username": self.username,
                    "loginpd": enc_pw,
                    "port": "0",
                    "sessionid": sid,
                },
            )
            login_data = login_resp.json()
            result = login_data.get("login_result")
            if result == 1:
                logger.debug("Router web session busy (haveuserlogin); yielding this poll tick")
                return None
            if result != 0:
                self._backoff_until_mono = time.monotonic() + 900.0
                logger.warning("Router telemetry login failed (login_result=%s); backing off 15m", result)
                return None

            logged_in = True
            info_resp = await http.get(base_url, params={"ajaxmethod": "get_base_info"})
            sample = parse_fiberhome_base_info(info_resp.json())
            if sample is not None:
                await self.repo.insert_router_metric(sample)
            return sample
        except Exception:
            logger.debug("Router telemetry poll failed", exc_info=True)
            return None
        finally:
            if logged_in:
                try:
                    await http.post(base_url, data={"ajaxmethod": "do_logout", "sessionid": sid})
                except Exception:
                    logger.debug("Router telemetry logout failed", exc_info=True)
            if owns_client:
                await http.aclose()

    async def run_forever(self) -> None:
        if not self.enabled:
            return
        logger.info("RouterTelemetryPoller started (driver=%s, interval=%.0fs)", self.driver, self.interval_sec)
        while not self._stop.is_set():
            await self.poll_once()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval_sec)
            except TimeoutError:
                pass
