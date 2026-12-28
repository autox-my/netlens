"""Pluggable task router for forwarding actionable NetLens findings to Mill, issues, or webhooks."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, UTC
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from netlens.collectors.url_safety import is_safe_outbound_url
from netlens.domain.privacy import mask_sensitive_text
from netlens.storage.repository import NetLensRepository

logger = logging.getLogger(__name__)


class TaskDispatchRequest(BaseModel):
    finding_id: str
    source: str
    category: str
    severity: str
    title: str
    detail: str
    action: str = ""
    mask_pii: bool = True


class TaskDispatchResult(BaseModel):
    dispatched: bool
    sink_type: str
    external_id: str
    message: str
    duplicate: bool = False


class TaskStatusResponse(BaseModel):
    configured: bool
    sink_type: str
    repo: str
    auto_dispatch: str = "off"
    dispatched: list[dict]


class TaskRouterService:
    """Dispatches NetLens action items to Mill, Forgejo/GitHub issues, or webhooks."""

    def __init__(
        self,
        sink_type: str = "",
        sink_url: str = "",
        sink_token: str = "",
        sink_repo: str = "autox-my/netlens",
        auto_dispatch: str = "off",
    ) -> None:
        self.sink_type = sink_type.strip().lower()
        self.sink_url = sink_url.strip().rstrip("/")
        self.sink_token = sink_token.strip()
        self.sink_repo = sink_repo.strip() or "autox-my/netlens"
        self.auto_dispatch = auto_dispatch.strip().lower() or "off"
        self._status_cache: dict[str, tuple[datetime, dict]] = {}

    @property
    def configured(self) -> bool:
        return bool(self.sink_type and self.sink_url)

    def should_auto_dispatch(self, severity: str) -> bool:
        sev = severity.strip().lower()
        if self.auto_dispatch == "high":
            return sev in {"high", "critical", "fail"}
        if self.auto_dispatch == "medium":
            return sev in {"medium", "warn", "high", "critical", "fail"}
        return False

    def _headers(self, scheme: str = "Bearer") -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.sink_token:
            headers["Authorization"] = f"{scheme} {self.sink_token}"
        return headers

    async def _send_to_mill(self, dedupe_key: str, req: TaskDispatchRequest, title: str) -> tuple[str, bool, str]:
        digest = hashlib.sha256(dedupe_key.encode()).hexdigest()[:4].upper()
        slice_id = f"NL-ACT-{digest}"
        payload = {
            "id": slice_id,
            "repo": self.sink_repo,
            "title": f"[{req.category}] {title}"[:120],
            "branch": "main",
            "claims": [],
        }
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(f"{self.sink_url}/slices", headers=self._headers("Bearer"), json=payload)
        if resp.status_code in {200, 201}:
            return slice_id, False, f"Created Mill slice {slice_id}"
        if resp.status_code == 409:
            return slice_id, True, f"Mill slice {slice_id} already exists"
        raise RuntimeError(f"Mill returned HTTP {resp.status_code}: {resp.text[:160]}")

    async def _send_to_issue(
        self,
        req: TaskDispatchRequest,
        title: str,
        detail: str,
        action: str,
        forgejo: bool,
    ) -> tuple[str, bool, str]:
        verify_tool = "get_security_audit" if req.source == "security_audit" else "get_network_optimization"
        body = (
            f"**Category:** {req.category} · **Severity:** {req.severity}\n\n"
            f"### Evidence\n{detail}\n\n"
            f"### Recommended Action\n{action or 'Investigate finding.'}\n\n"
            f"### Verification\nRe-run `{verify_tool}` on NetLens MCP to confirm clearance."
        )
        if forgejo:
            url = f"{self.sink_url}/api/v1/repos/{self.sink_repo}/issues"
            headers = self._headers("token")
            prefix = "FG"
        else:
            parsed_host = (urlparse(self.sink_url).hostname or "").lower()
            api_base = "https://api.github.com" if parsed_host in {"github.com", "www.github.com"} else self.sink_url
            url = f"{api_base}/repos/{self.sink_repo}/issues"
            headers = self._headers("Bearer")
            prefix = "GH"
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            resp = await client.post(url, headers=headers, json={"title": f"[{req.category}] {title}"[:120], "body": body})
        if resp.status_code in {200, 201}:
            num = resp.json().get("number", "?")
            return f"{prefix}-#{num}", False, f"Opened issue #{num}"
        raise RuntimeError(f"Issue tracker returned HTTP {resp.status_code}: {resp.text[:160]}")

    async def _send_to_webhook(
        self,
        dedupe_key: str,
        req: TaskDispatchRequest,
        title: str,
        detail: str,
        action: str,
    ) -> tuple[str, bool, str]:
        ext_id = f"WH-{hashlib.sha256(dedupe_key.encode()).hexdigest()[:6].upper()}"
        payload = {
            "event": "netlens.action_required",
            "external_id": ext_id,
            "finding_id": req.finding_id,
            "source": req.source,
            "category": req.category,
            "severity": req.severity,
            "title": title,
            "detail": detail,
            "action": action,
            "verify_mcp_tool": "get_security_audit" if req.source == "security_audit" else "get_network_optimization",
        }
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(self.sink_url, headers=self._headers("Bearer"), json=payload)
        if 200 <= resp.status_code < 300:
            return ext_id, False, f"Dispatched webhook task {ext_id}"
        raise RuntimeError(f"Webhook returned HTTP {resp.status_code}")

    async def dispatch(self, req: TaskDispatchRequest, repo: NetLensRepository) -> TaskDispatchResult:
        if not self.configured:
            raise ValueError("Task sink is not configured (set NETLENS_TASK_SINK_TYPE and NETLENS_TASK_SINK_URL).")
        if not is_safe_outbound_url(self.sink_url):
            raise ValueError("Task sink URL is blocked by outbound SSRF safety policy.")
        dedupe_key = f"{req.source}:{req.finding_id}"
        existing = await repo.get_dispatched_task(dedupe_key)
        if existing is not None:
            return TaskDispatchResult(
                dispatched=True,
                sink_type=existing["sink_type"],
                external_id=existing["external_id"],
                message="Already dispatched",
                duplicate=True,
            )

        title = mask_sensitive_text(req.title) if req.mask_pii else req.title
        detail = mask_sensitive_text(req.detail) if req.mask_pii else req.detail
        action = mask_sensitive_text(req.action) if req.mask_pii else req.action

        if self.sink_type == "mill":
            ext_id, is_dup, msg = await self._send_to_mill(dedupe_key, req, title)
        elif self.sink_type == "forgejo_issue":
            ext_id, is_dup, msg = await self._send_to_issue(req, title, detail, action, forgejo=True)
        elif self.sink_type == "github_issue":
            ext_id, is_dup, msg = await self._send_to_issue(req, title, detail, action, forgejo=False)
        else:
            ext_id, is_dup, msg = await self._send_to_webhook(dedupe_key, req, title, detail, action)

        await repo.save_dispatched_task(
            datetime.now(UTC).isoformat(),
            dedupe_key,
            self.sink_type,
            ext_id,
            title,
        )
        return TaskDispatchResult(
            dispatched=True,
            sink_type=self.sink_type,
            external_id=ext_id,
            message=msg,
            duplicate=is_dup,
        )

    async def _fetch_mill_slice(self, client: httpx.AsyncClient, slice_id: str) -> dict:
        now = datetime.now(UTC)
        cached = self._status_cache.get(slice_id)
        if cached and now - cached[0] < timedelta(seconds=60):
            return cached[1]
        try:
            resp = await client.get(f"{self.sink_url}/slices/{slice_id}", headers=self._headers("Bearer"))
            if resp.status_code == 200:
                info = resp.json()
                self._status_cache[slice_id] = (now, info)
                return info
        except Exception as exc:
            logger.debug("Mill slice lookup failed for %s: %s", slice_id, exc)
        return {}

    async def sync_statuses(
        self,
        dispatched: list[dict],
        active_keys: set[str],
        repo: NetLensRepository,
    ) -> list[dict]:
        """Enrich dispatched tasks with live Mill state and auto-resolve closed findings."""
        if not self.configured or self.sink_type != "mill" or not dispatched:
            return dispatched
        async with httpx.AsyncClient(timeout=4.0) as client:
            for item in dispatched:
                if item.get("sink_type") != "mill":
                    continue
                info = await self._fetch_mill_slice(client, item["external_id"])
                if info:
                    item["remote_state"] = info.get("state")
                    item["remote_verdict"] = info.get("last_verdict")
                if (
                    item.get("status", "open") == "open"
                    and item.get("remote_state") == "merged"
                    and item["dedupe_key"] not in active_keys
                ):
                    await repo.resolve_dispatched_task(item["dedupe_key"])
                    item["status"] = "resolved"
        return dispatched
