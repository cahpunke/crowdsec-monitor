from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from ..database import get_db
from ..models import Decision, AuditLog
from ..services.guardrail import assert_not_safe_subnet
from ..services.mikrotik_service import (
    get_mikrotik_devices,
    get_router_status,
    get_blocked_address_list,
    add_ip_to_firewall,
    remove_ip_from_firewall,
    ensure_drop_filter_rule,
    get_router_traffic,
    get_all_routers_traffic,
    get_router_defense_stats
)

router = APIRouter(prefix="/api/v1/mikrotik", tags=["mikrotik"])

class MikroTikBanRequest(BaseModel):
    ip: str
    timeout: str = "24h"
    comment: str = "Manual Edge Ban by NOC"
    device: str = "router-upgripnk"

class MikroTikUnbanRequest(BaseModel):
    ip: str
    device: str = "router-upgripnk"

@router.get("/status")
async def api_mikrotik_status():
    """Mengambil status telemetri router-router MikroTik institusi."""
    devices = get_mikrotik_devices()
    result = []
    for d in devices:
        title = d.get("title", "")
        status = get_router_status(title)
        result.append(status)
    return {"status": "ok", "devices": result}

@router.get("/traffic")
async def api_mikrotik_traffic(device: str = Query("router-upgripnk")):
    """Mengambil throughput live dan per-interface breakdown router tertentu."""
    traffic = get_router_traffic(device)
    return {"status": "ok", "traffic": traffic}

@router.get("/traffic-all")
async def api_mikrotik_traffic_all():
    """Mengambil throughput live semua router MikroTik secara paralel."""
    routers = get_all_routers_traffic()
    return {"status": "ok", "routers": routers}

@router.get("/defense-stats")
async def api_mikrotik_defense_stats(device: str = Query("router-upgripnk")):
    """Mengambil statistik pertahanan siber edge: counter drop packets/bytes & blocked address-list."""
    stats = get_router_defense_stats(device)
    return {"status": "ok", "defense": stats}

@router.get("/blocked")
async def api_mikrotik_blocked(device: str = Query("router-upgripnk")):
    """Mendapatkan daftar IP yang sedang di-DROP di firewall MikroTik."""
    items = get_blocked_address_list(device)
    return {"status": "ok", "device": device, "total": len(items), "items": items}

@router.post("/ban")
async def api_mikrotik_ban(req: MikroTikBanRequest, db: AsyncSession = Depends(get_db)):
    """Memblokir IP langsung di gerbang terluar router MikroTik."""
    assert_not_safe_subnet(req.ip)

    res = add_ip_to_firewall(req.ip, req.timeout, req.comment, req.device)
    if not res.get("success", False):
        raise HTTPException(status_code=500, detail=f"Gagal menambahkan IP ke MikroTik: {res.get('error')}")

    audit = AuditLog(
        action="mikrotik_ban_ip",
        target_info=f"IP: {req.ip} di {req.device} (timeout: {req.timeout})",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {"status": "ok", "message": f"IP {req.ip} berhasil diblokir di firewall {req.device} ({req.timeout})."}

@router.post("/unban")
async def api_mikrotik_unban(req: MikroTikUnbanRequest, db: AsyncSession = Depends(get_db)):
    """Membuka blokir IP di firewall MikroTik."""
    res = remove_ip_from_firewall(req.ip, req.device)
    if not res.get("success", False):
        raise HTTPException(status_code=500, detail=f"Gagal menghapus IP dari MikroTik: {res.get('error')}")

    audit = AuditLog(
        action="mikrotik_unban_ip",
        target_info=f"IP: {req.ip} di {req.device}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {"status": "ok", "message": f"IP {req.ip} berhasil dihapus dari firewall {req.device}."}

@router.post("/sync-crowdsec")
async def api_mikrotik_sync_crowdsec(device: str = Query("router-upgripnk"), db: AsyncSession = Depends(get_db)):
    """Sinkronisasi massal seluruh ban aktif CrowdSec ke firewall router MikroTik."""
    rule_res = ensure_drop_filter_rule(device)

    stmt = select(Decision.ip_or_range).where(Decision.is_active == True).distinct()
    res = await db.execute(stmt)
    ips = [row[0] for row in res.fetchall() if row[0]]

    synced_count = 0
    errors = []

    for ip in ips:
        r = add_ip_to_firewall(ip, timeout="24h", comment="Auto-sync from CrowdSec Central", device_title=device)
        if r.get("success", False):
            synced_count += 1
        else:
            errors.append(f"{ip}: {r.get('error')}")

    audit = AuditLog(
        action="mikrotik_sync_crowdsec",
        target_info=f"Synced {synced_count}/{len(ips)} bans to {device}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "device": device,
        "total_active_bans": len(ips),
        "synced_count": synced_count,
        "rule_status": rule_res.get("message", "Rule confirmed"),
        "errors": errors[:5]
    }

