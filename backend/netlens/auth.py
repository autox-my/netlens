"""Optional API token, session cookie, and Tailscale identity authentication (--tailscale-auth).

Auth precedence (matching the homelab `mill` convention):
1. Open mode when `NETLENS_API_TOKEN` is unset (backwards-compatible default).
2. `Authorization: Bearer <NETLENS_API_TOKEN>` (CLI / CI / automation).
3. `Tailscale-User-Login` header when `NETLENS_TAILSCALE_AUTH=1` and the request
   originates from loopback (`127.0.0.1` / `::1`, with no non-loopback `X-Forwarded-For`).
   When `NETLENS_TAILSCALE_USERS` is unset, any Tailnet user is allowed.
4. `netlens_session` HttpOnly HMAC-SHA256 cookie set by `POST /api/auth/login`.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from fastapi import APIRouter, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from netlens.config import Settings

SESSION_COOKIE_NAME = "netlens_session"
_EXEMPT_API_PATHS = frozenset({"/api/health", "/api/auth/session", "/api/auth/login", "/api/auth/logout"})


@dataclass(frozen=True)
class AuthContext:
    auth_required: bool
    authenticated: bool
    method: str = ""
    user: str = ""


class LoginRequest(BaseModel):
    token: str = ""


def is_loopback_host(raw: str) -> bool:
    """Return True iff *raw* parses to a loopback IPv4/IPv6 address (with optional port)."""
    host = raw.strip()
    if not host:
        return False
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return False
        host = host[1:end]
    elif host.count(":") == 1:
        host, _port = host.rsplit(":", 1)
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def derive_session_token(api_token: str) -> str:
    """Derive a deterministic HMAC-SHA256 session cookie value from *api_token*."""
    if not api_token:
        return ""
    return hmac.new(api_token.encode("utf-8"), b"netlens-web-session-v1", hashlib.sha256).hexdigest()


_FORWARDED_FOR_RE = re.compile(r'for=(?:"([^"]+)"|([^;,\s]+))', re.IGNORECASE)
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _token_digest_equal(provided: str, expected: str) -> bool:
    """Constant-time fixed-length SHA-256 token comparison rejecting whitespace padding."""
    if not provided or not expected or provided != provided.strip():
        return False
    a = hashlib.sha256(provided.encode("utf-8")).digest()
    b = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(a, b)


def _request_is_strictly_loopback(request: Request) -> bool:
    peer_host = request.client.host if request.client else ""
    if not is_loopback_host(peer_host):
        return False
    # Reject Cloudflare tunnel / reverse-proxy headers on loopback
    if request.headers.get("cf-ray") or request.headers.get("cf-connecting-ip"):
        return False
    x_real_ip = request.headers.get("x-real-ip", "").strip()
    if x_real_ip and not is_loopback_host(x_real_ip):
        return False
    forwarded = request.headers.get("forwarded", "").strip()
    if forwarded:
        matches = [m.group(1) or m.group(2) for m in _FORWARDED_FOR_RE.finditer(forwarded)]
        if not matches or not all(is_loopback_host(hop) for hop in matches):
            return False
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        hops = [part.strip() for part in xff.split(",") if part.strip()]
        if not hops or not all(is_loopback_host(hop) for hop in hops):
            return False
    return True


def _tailscale_user(request: Request, cfg: Settings) -> str:
    if not cfg.tailscale_auth or not _request_is_strictly_loopback(request):
        return ""
    login = request.headers.get("tailscale-user-login", "").strip()
    if not login:
        return ""
    allowlist = cfg.parsed_tailscale_users()
    if allowlist and login.lower() not in allowlist:
        return ""
    return login


def authenticate_request(request: Request, cfg: Settings) -> AuthContext:
    """Evaluate request authentication against Bearer token, Tailscale identity, or cookie."""
    api_token = cfg.api_token.strip()
    if not api_token:
        return AuthContext(auth_required=False, authenticated=True, method="open")

    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        candidate = auth_header[7:]
        if _token_digest_equal(candidate, api_token):
            return AuthContext(auth_required=True, authenticated=True, method="bearer")

    ts_login = _tailscale_user(request, cfg)
    if ts_login:
        return AuthContext(auth_required=True, authenticated=True, method="tailscale", user=ts_login)

    cookie_val = request.cookies.get(SESSION_COOKIE_NAME, "")
    expected_cookie = derive_session_token(api_token)
    if cookie_val and expected_cookie and hmac.compare_digest(cookie_val, expected_cookie):
        return AuthContext(auth_required=True, authenticated=True, method="cookie")

    return AuthContext(auth_required=True, authenticated=False)


def build_auth_router(cfg: Settings) -> APIRouter:
    """Build `/api/auth/*` endpoints for browser session inspection and token login."""
    router = APIRouter(prefix="/api/auth", tags=["auth"])

    @router.get("/session")
    async def auth_session(request: Request) -> dict:
        ctx = authenticate_request(request, cfg)
        return {
            "auth_required": ctx.auth_required,
            "authenticated": ctx.authenticated,
            "method": ctx.method,
            "user": ctx.user,
            "tailscale_auth": cfg.tailscale_auth,
        }

    @router.post("/login")
    async def auth_login(payload: LoginRequest, request: Request, response: Response) -> dict:
        api_token = cfg.api_token.strip()
        if not api_token:
            return {"authenticated": True, "method": "open"}
        if not payload.token or not hmac.compare_digest(payload.token.strip(), api_token):
            raise HTTPException(status_code=401, detail="Invalid API token")
        is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=derive_session_token(api_token),
            httponly=True,
            samesite="strict",
            secure=is_https,
            path="/",
            max_age=60 * 60 * 24 * 30,
        )
        return {"authenticated": True, "method": "cookie"}

    @router.post("/logout")
    async def auth_logout(response: Response) -> dict:
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"authenticated": False}

    return router


def install_auth_middleware(app: FastAPI, cfg: Settings) -> None:
    """Protect `/api/*` endpoints when `NETLENS_API_TOKEN` is configured."""

    @app.middleware("http")
    async def _auth_guard(request: Request, call_next):  # noqa: ANN001
        path = request.url.path
        if not path.startswith("/api/") or path in _EXEMPT_API_PATHS:
            return await call_next(request)
        ctx = authenticate_request(request, cfg)
        request.state.auth = ctx
        if not ctx.authenticated:
            return JSONResponse(
                status_code=401,
                content={"detail": "unauthorized"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        if ctx.method == "cookie" and request.method.upper() in _UNSAFE_METHODS:
            origin = request.headers.get("origin", "").strip()
            if origin:
                parsed = urlparse(origin)
                expected_host = (request.headers.get("host") or request.url.netloc).lower()
                if parsed.netloc.lower() != expected_host:
                    return JSONResponse(status_code=403, content={"detail": "cross-origin mutation forbidden"})
        return await call_next(request)
