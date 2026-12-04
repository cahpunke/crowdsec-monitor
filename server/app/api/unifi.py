import json
import time
import logging
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..models import AuditLog, User
from ..services.auth import get_current_user_optional
from mcp_gateway.unifi_mcp_client import call_unifi_mcp, check_unifi_mcp_ready

logger = logging.getLogger("api.unifi")

router = APIRouter(prefix="/api/v1/unifi", tags=["unifi"])

_CACHE: Dict[str, Any] = {
    "devices": {"ts": 0.0, "data": None},
    "clients": {"ts": 0.0, "data": None},
    "health": {"ts": 0.0, "data": None},
}
_CACHE_TTL = 15.0

# Known unmanaged switch fallback for APs connected to SWITCHLT2 (78:8a:20:fa:6d:38)
_SWITCHLT2_APS = {
    "192.168.5.99": {"uplink_device": "SWITCHLT2 (192.168.5.39)", "uplink_port": 8},
    "192.168.5.97": {"uplink_device": "SWITCHLT2 (192.168.5.39)", "uplink_port": 13},
    "192.168.5.141": {"uplink_device": "SWITCHLT2 (192.168.5.39)", "uplink_port": 14},
}


class DeviceRestartRequest(BaseModel):
    mac: str
    name: str = ""


def _fetch_mcp_json(tool: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    raw = call_unifi_mcp("unifi_execute", {"tool": tool, "arguments": arguments or {}})
    try:
        return json.loads(raw)
    except Exception:
        return {"success": False, "error": raw}


def get_cached_unifi_devices(force: bool = False) -> List[Dict[str, Any]]:
    now = time.time()
    if not force and _CACHE["devices"]["data"] is not None and (now - _CACHE["devices"]["ts"] < _CACHE_TTL):
        return _CACHE["devices"]["data"]

    data = _fetch_mcp_json("unifi_list_devices", {"include_details": True})
    if data.get("success") and isinstance(data.get("devices"), list):
        devices = data["devices"]
        for d in devices:
            ip = d.get("ip", "")
            uplink = d.get("uplink") or {}
            if not uplink.get("uplink_device") and ip in _SWITCHLT2_APS:
                uplink["uplink_device"] = _SWITCHLT2_APS[ip]["uplink_device"]
                uplink["uplink_port"] = _SWITCHLT2_APS[ip]["uplink_port"]
                d["uplink"] = uplink
        _CACHE["devices"]["data"] = devices
        _CACHE["devices"]["ts"] = now
        return devices
    return _CACHE["devices"]["data"] or []


@router.get("/overview")
async def api_unifi_overview(force: bool = Query(False)):
    """Mengambil ringkasan status UniFi Controller, daftar seluruh AP & Switch beserta metrik live."""
    mcp_status = check_unifi_mcp_ready()
    devices = get_cached_unifi_devices(force=force)

    aps = [d for d in devices if d.get("type") == "uap"]
    switches = [d for d in devices if d.get("type") == "usw"]

    online_aps = sum(1 for a in aps if a.get("status") == "online")
    offline_aps = len(aps) - online_aps
    online_switches = sum(1 for s in switches if s.get("status") == "online")

    # Fetch client counts
    clients_data = _fetch_mcp_json("unifi_list_clients", {"limit": 500})
    clients = clients_data.get("clients", []) if clients_data.get("success") else []
    total_clients = clients_data.get("total_count", len(clients)) if clients_data.get("success") else sum(
        (d.get("clients") or d.get("num_clients") or 0) for d in aps
    )
    wireless_clients = sum(1 for c in clients if not c.get("is_wired"))
    wired_clients = sum(1 for c in clients if c.get("is_wired"))

    total_poe_watts = round(sum(float(s.get("poe_power") or 0) for s in switches), 1)

    return {
        "status": "ok",
        "controller": "https://172.1.5.44:8443",
        "site": "default",
        "mcp_online": mcp_status.get("online", False),
        "summary": {
            "total_aps": len(aps),
            "online_aps": online_aps,
            "offline_aps": offline_aps,
            "total_switches": len(switches),
            "online_switches": online_switches,
            "total_clients": total_clients,
            "wireless_clients": wireless_clients,
            "wired_clients": wired_clients,
            "total_poe_watts": total_poe_watts,
        },
        "aps": aps,
        "switches": switches,
    }


@router.get("/clients")
async def api_unifi_clients(limit: int = Query(200, ge=1, le=500)):
    """Mengambil daftar client aktif yang terhubung ke jaringan UniFi."""
    data = _fetch_mcp_json("unifi_list_clients", {"limit": limit})
    if not data.get("success"):
        return {"status": "error", "clients": [], "error": data.get("error", "Gagal mengambil data client")}
    return {
        "status": "ok",
        "total_count": data.get("total_count", len(data.get("clients", []))),
        "clients": data.get("clients", []),
    }


@router.get("/health")
async def api_unifi_health():
    """Mengambil status kesehatan subsistem WAN, WLAN, LAN dari UniFi Controller."""
    data = _fetch_mcp_json("unifi_get_health", {})
    return {"status": "ok", "health": data}


@router.post("/device/restart")
async def api_unifi_restart_device(
    req: DeviceRestartRequest,
    user: Optional[User] = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    """Me-restart perangkat UniFi (AP atau Switch) melalui UniFi MCP (khusus admin)."""
    if user and getattr(user, "role", "admin") == "viewer":
        raise HTTPException(status_code=403, detail="Akses ditolak: Role viewer tidak diizinkan me-restart perangkat.")

    res = _fetch_mcp_json("unifi_restart_device", {"device_mac": req.mac, "confirm": True})
    username = user.username if user else "admin"
    try:
        audit = AuditLog(
            username=username,
            action="UNIFI_RESTART_DEVICE",
            target_info=f"Device: {req.name or req.mac} ({req.mac}) | Result: {res.get('success', False)}",
        )
        db.add(audit)
        await db.commit()
    except Exception as e:
        logger.error(f"Gagal menyimpan audit log restart UniFi: {e}")

    if not res.get("success"):
        raise HTTPException(status_code=500, detail=res.get("error", "Gagal me-restart perangkat UniFi"))
    return {"status": "ok", "message": f"Perintah restart terkirim ke {req.name or req.mac}"}
