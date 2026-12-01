"""Read-only Proxmox VE API collector for syncing LXC/VM inventory and live states."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class PveGuest(BaseModel):
    vmid: int
    name: str
    kind: str
    status: str
    node: str = ""
    cpus: int = 0
    maxmem_mb: int = 0


class PveInventorySnapshot(BaseModel):
    available: bool = False
    node: str = ""
    guests: list[PveGuest] = Field(default_factory=list)
    detail: str = ""


def parse_pve_resources(raw_items: list[dict[str, Any]]) -> list[PveGuest]:
    """Parse `/api2/json/cluster/resources?type=vm` items into sorted PveGuest entries."""
    guests: list[PveGuest] = []
    for item in raw_items:
        kind = str(item.get("type", "")).lower()
        if kind not in {"lxc", "qemu"}:
            continue
        try:
            vmid = int(item["vmid"])
        except (KeyError, TypeError, ValueError):
            continue
        maxmem_bytes = int(item.get("maxmem") or 0)
        guests.append(
            PveGuest(
                vmid=vmid,
                name=str(item.get("name") or f"ct-{vmid}"),
                kind=kind,
                status=str(item.get("status") or "unknown"),
                node=str(item.get("node") or ""),
                cpus=int(item.get("maxcpu") or 0),
                maxmem_mb=round(maxmem_bytes / (1024 * 1024)) if maxmem_bytes else 0,
            )
        )
    guests.sort(key=lambda g: g.vmid)
    return guests


async def fetch_pve_inventory(
    base_url: str,
    token_id: str,
    token_secret: str,
    verify_tls: bool = False,
) -> PveInventorySnapshot:
    """Fetch read-only Proxmox cluster resources using PVEAPIToken authentication."""
    if not base_url.strip() or not token_id.strip() or not token_secret.strip():
        return PveInventorySnapshot(available=False, detail="NETLENS_PVE_URL / token not configured.")
    url = f"{base_url.strip().rstrip('/')}/api2/json/cluster/resources?type=vm"
    headers = {"Authorization": f"PVEAPIToken={token_id.strip()}={token_secret.strip()}"}
    try:
        async with httpx.AsyncClient(verify=verify_tls, timeout=5.0) as client:
            resp = await client.get(url, headers=headers)
        if resp.status_code != 200:
            return PveInventorySnapshot(available=False, detail=f"Proxmox API returned HTTP {resp.status_code}.")
        raw_items = resp.json().get("data", [])
        guests = parse_pve_resources(raw_items)
        node = guests[0].node if guests else "pve"
        running = sum(1 for g in guests if g.status == "running")
        return PveInventorySnapshot(
            available=True,
            node=node,
            guests=guests,
            detail=f"{running}/{len(guests)} guests running on {node}.",
        )
    except Exception as exc:
        logger.debug("Proxmox VE fetch failed: %s", exc)
        return PveInventorySnapshot(available=False, detail="Proxmox VE API unreachable.")
