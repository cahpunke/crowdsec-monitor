from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, and_

from ..database import get_db
from ..models import Host, Decision, WazuhAlert, AuditLog, TaskQueue
from ..services.guardrail import is_ip_in_safe_subnet, assert_not_safe_subnet
from ..services.mikrotik_service import (
    get_blocked_address_list,
    add_ip_to_firewall,
    remove_ip_from_firewall
)
from ..services.task_manager import queue_unban, queue_task

router = APIRouter(prefix="/api/v1/troubleshoot", tags=["troubleshoot"])

class IpLookupRequest(BaseModel):
    ip: str

class SafeUnbanRequest(BaseModel):
    ip: str
    whitelist_hours: Optional[int] = 24

class GlobalBanRequest(BaseModel):
    ip: str
    duration: Optional[str] = "24h"
    reason: Optional[str] = "Global perimeter ban by NOC Troubleshooter"
    force: Optional[bool] = False

@router.post("/lookup")
async def api_troubleshoot_lookup(req: IpLookupRequest, db: AsyncSession = Depends(get_db)):
    """Pemeriksaan komprehensif satu IP di seluruh 18 host CrowdSec, Wazuh SIEM, dan MikroTik."""
    clean_ip = req.ip.strip()
    if not clean_ip:
        raise HTTPException(status_code=400, detail="Alamat IP tidak boleh kosong.")

    # 1. Cek Safe Subnet Guardrail
    is_safe, matched_subnet = is_ip_in_safe_subnet(clean_ip)

    # 2. Cek CrowdSec Decisions across all hosts
    dec_stmt = (
        select(Decision, Host.hostname, Host.ip_address)
        .join(Host, Decision.host_id == Host.id)
        .where(and_(Decision.ip_or_range == clean_ip, Decision.is_active == True))
    )
    dec_res = await db.execute(dec_stmt)
    active_bans = []
    for d, h_name, h_ip in dec_res.all():
        active_bans.append({
            "decision_id": d.id,
            "host_id": d.host_id,
            "hostname": h_name,
            "host_ip": h_ip,
            "scenario": d.scenario,
            "action": d.action,
            "duration": d.duration,
            "created_at": d.created_at.strftime("%Y-%m-%d %H:%M:%S") if d.created_at else "-"
        })

    # 3. Cek Wazuh Alerts
    wazuh_stmt = (
        select(WazuhAlert, Host.hostname)
        .join(Host, WazuhAlert.host_id == Host.id)
        .where(WazuhAlert.attacker_ip == clean_ip)
        .order_by(WazuhAlert.id.desc())
        .limit(10)
    )
    w_res = await db.execute(wazuh_stmt)
    wazuh_matches = []
    for w, h_name in w_res.all():
        wazuh_matches.append({
            "id": w.id,
            "hostname": h_name,
            "level": w.level,
            "category": w.category,
            "description": w.description,
            "timestamp": w.timestamp.strftime("%Y-%m-%d %H:%M:%S") if w.timestamp else "-"
        })

    # 4. Cek MikroTik Edge Router
    mikrotik_blocked = False
    mikrotik_comment = ""
    try:
        mt_items = get_blocked_address_list("router-upgripnk")
        for item in mt_items:
            if item.get("address") == clean_ip:
                mikrotik_blocked = True
                mikrotik_comment = item.get("comment", "")
                break
    except Exception:
        mikrotik_blocked = False

    # Status rekomendasi
    if is_safe:
        rec = "IP AMAN KAMPUS (SAFE SUBNET). Jika terblokir, segera klik 'Unban di Semua Host' untuk memulihkan akses sivitas akademika."
    elif len(active_bans) > 0 or mikrotik_blocked:
        rec = f"IP TERBLOKIR AKTIF di {len(active_bans)} host CrowdSec & MikroTik: {mikrotik_blocked}."
    else:
        rec = "IP BERSIH. Tidak ditemukan pemblokiran aktif di CrowdSec host maupun MikroTik."

    return {
        "status": "ok",
        "ip": clean_ip,
        "is_safe_subnet": is_safe,
        "matched_safe_subnet": matched_subnet,
        "active_bans_count": len(active_bans),
        "active_bans": active_bans,
        "wazuh_alerts_count": len(wazuh_matches),
        "wazuh_alerts": wazuh_matches,
        "mikrotik_blocked": mikrotik_blocked,
        "mikrotik_comment": mikrotik_comment,
        "recommendation": rec
    }

@router.post("/safe-unban")
async def api_troubleshoot_safe_unban(req: SafeUnbanRequest, db: AsyncSession = Depends(get_db)):
    """Membatalkan pemblokiran IP di seluruh host dan router MikroTik secara serentak."""
    clean_ip = req.ip.strip()
    if not clean_ip:
        raise HTTPException(status_code=400, detail="Alamat IP tidak boleh kosong.")

    # 1. Cari semua host di mana IP terblokir
    dec_stmt = select(Decision).where(and_(Decision.ip_or_range == clean_ip, Decision.is_active == True))
    res = await db.execute(dec_stmt)
    decisions = res.scalars().all()

    unbanned_hosts = []
    for d in decisions:
        d.is_active = False
        await queue_unban(db, d.host_id, clean_ip)
        unbanned_hosts.append(d.host_id)

    # 2. Hapus dari MikroTik
    try:
        remove_ip_from_firewall(clean_ip, "router-upgripnk")
        remove_ip_from_firewall(clean_ip, "router-Private-server")
    except Exception:
        pass

    # 3. Catat audit log
    audit = AuditLog(
        action="troubleshooter_safe_unban",
        target_info=f"Safe Unban IP: {clean_ip} di {len(unbanned_hosts)} host & MikroTik",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "ip": clean_ip,
        "message": f"IP {clean_ip} berhasil di-unban di seluruh {len(unbanned_hosts)} host CrowdSec dan firewall MikroTik.",
        "unbanned_hosts_count": len(unbanned_hosts)
    }

@router.post("/global-ban")
async def api_troubleshoot_global_ban(req: GlobalBanRequest, db: AsyncSession = Depends(get_db)):
    """Memblokir IP di seluruh 18 host kampus dan firewall MikroTik sekaligus (Mesh Defense)."""
    clean_ip = req.ip.strip()
    # Guardrail check
    assert_not_safe_subnet(clean_ip, force=req.force)

    # 1. Ambil semua host aktif
    hosts_res = await db.execute(select(Host))
    hosts = hosts_res.scalars().all()

    banned_count = 0
    for h in hosts:
        payload = {"ip": clean_ip, "duration": req.duration, "reason": req.reason}
        await queue_task(db, h.id, "ban_ip", payload)
        banned_count += 1

    # 2. Push ke MikroTik Edge
    mt_success = False
    try:
        mt_res = add_ip_to_firewall(clean_ip, timeout=req.duration or "24h", comment=req.reason or "Global Mesh Ban", device_title="router-upgripnk")
        mt_success = mt_res.get("success", False)
    except Exception:
        mt_success = False

    audit = AuditLog(
        action="troubleshooter_global_ban",
        target_info=f"Global Ban IP: {clean_ip} across {banned_count} hosts + MikroTik ({req.duration})",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "ip": clean_ip,
        "message": f"Instruksi Global Ban IP {clean_ip} berhasil dikirim ke seluruh {banned_count} server dan firewall MikroTik.",
        "hosts_targeted": banned_count,
        "mikrotik_synced": mt_success
    }

