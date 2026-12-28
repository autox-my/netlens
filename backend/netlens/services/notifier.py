"""Async deduped webhook alert dispatcher (ntfy / Discord / generic JSON)."""

from __future__ import annotations

import logging
import time
from urllib.parse import urlparse

import httpx

from netlens.collectors.url_safety import is_safe_outbound_url
from netlens.domain.models import AlertSeverity, SecurityAlert

logger = logging.getLogger(__name__)


class WebhookNotifier:
    """Dispatches High/Critical alerts with per-key dedupe cooldown."""

    def __init__(self, webhook_url: str = "", cooldown_sec: int = 900) -> None:
        self.webhook_url = webhook_url.strip()
        self.cooldown_sec = cooldown_sec
        self._last_sent: dict[str, float] = {}

    @property
    def configured(self) -> bool:
        return bool(self.webhook_url)

    def should_send(self, alert: SecurityAlert, now_mono: float | None = None) -> bool:
        if alert.severity not in {AlertSeverity.HIGH, AlertSeverity.CRITICAL}:
            return False
        now = time.monotonic() if now_mono is None else now_mono
        last = self._last_sent.get(alert.dedupe_key)
        if last is not None and (now - last) < self.cooldown_sec:
            return False
        return True

    async def notify(self, alert: SecurityAlert, now_mono: float | None = None) -> bool:
        """Send webhook if configured and outside cooldown. Never raises."""
        if not self.configured:
            return False
        now = time.monotonic() if now_mono is None else now_mono
        if not self.should_send(alert, now_mono=now):
            return False

        if not is_safe_outbound_url(self.webhook_url):
            logger.warning("Blocked unsafe webhook URL: %s", self.webhook_url)
            return False

        self._last_sent[alert.dedupe_key] = now
        parsed = urlparse(self.webhook_url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                if (host == "discord.com" or host.endswith(".discord.com")) and path.startswith("/api/webhooks"):
                    payload = {
                        "content": f"**[NetLens {alert.severity.value.upper()}]** {alert.title}\n{alert.detail}"
                    }
                    resp = await client.post(self.webhook_url, json=payload)
                elif host == "ntfy.sh" or host.startswith("ntfy.") or host.endswith(".ntfy.sh"):
                    safe_title = f"NetLens {alert.severity.value.upper()}: {alert.title}".replace("\r", " ").replace("\n", " ")
                    headers = {
                        "Title": safe_title,
                        "Priority": "high" if alert.severity == AlertSeverity.CRITICAL else "default",
                    }
                    resp = await client.post(self.webhook_url, content=alert.detail.encode("utf-8"), headers=headers)
                else:
                    resp = await client.post(self.webhook_url, json=alert.model_dump(mode="json"))
                return 200 <= resp.status_code < 300
        except Exception as exc:
            logger.warning("Webhook notification failed (non-fatal): %s", exc)
            return False
