"""CLI entrypoint supporting `--tailscale-auth` and `--tailscale-users` flags."""

from __future__ import annotations

import argparse
import os

import uvicorn

from netlens.config import Settings
from netlens.main import create_app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netlens", description="Run the NetLens server.")
    parser.add_argument("--host", default=None, help="Bind host (default: NETLENS_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: NETLENS_PORT or 8000)")
    parser.add_argument(
        "--tailscale-auth",
        action="store_true",
        default=None,
        help="Trust Tailscale-User-Login headers on loopback (behind tailscale serve)",
    )
    parser.add_argument(
        "--tailscale-users",
        default=None,
        help="Optional comma-separated allowlist of Tailscale logins (empty = any Tailnet user)",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.tailscale_auth:
        os.environ["NETLENS_TAILSCALE_AUTH"] = "1"
    if args.tailscale_users is not None:
        os.environ["NETLENS_TAILSCALE_USERS"] = args.tailscale_users
    cfg = Settings()
    host = args.host or cfg.host
    port = args.port or cfg.port
    uvicorn.run(create_app(cfg), host=host, port=port)


if __name__ == "__main__":
    main()
