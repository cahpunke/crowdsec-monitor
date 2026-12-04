import datetime
import math
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc, and_
from ..database import get_db
from ..models import Host, Decision, Alert, Bouncer, TaskQueue, AuditLog, HostCollection, MalwareDetection
from ..schemas import UnbanRequest, ManualBanRequest, ServiceActionRequest, CollectionActionRequest
from ..services.task_manager import (
    queue_unban, queue_manual_ban, queue_task,
    queue_install_collection, queue_remove_collection, queue_upgrade_collection
)
from ..services.collections_catalog import get_all_catalog_collections, get_catalog_collection

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

from ..services.attack_taxonomy import classify_scenario, get_all_attack_categories
from ..services.geoip_service import get_global_attack_map_data
from ..services.operations_service import get_positive_access_telemetry

def parse_duration_bucket(dur_str: str) -> str:
    if not dur_str:
        return "< 1 Jam"
    dur_str = dur_str.strip().lower()
    if "d" in dur_str:
        return "> 24 Jam"
    if "h" in dur_str:
        try:
            hours = int(dur_str.split("h")[0])
            if hours < 1:
                return "< 1 Jam"
            elif hours <= 4:
                return "1 - 4 Jam"
            elif hours <= 12:
                return "4 - 12 Jam"
            elif hours <= 24:
                return "12 - 24 Jam"
            else:
                return "> 24 Jam"
        except Exception:
            return "1 - 4 Jam"
    if "m" in dur_str or "s" in dur_str:
        return "< 1 Jam"
    return "1 - 4 Jam"

@router.get("/attack-types")
async def list_attack_types(db: AsyncSession = Depends(get_db)):
    """Katalog lengkap jenis-jenis serangan CrowdSec beserta penjelasan dan mitigasi."""
    catalog = get_all_attack_categories()
    
    # Hitung jumlah kejadian riil untuk setiap jenis serangan di database (hanya serangan/ban, abaikan whitelist)
    dec_res = await db.execute(
        select(Decision.scenario).where(
            and_(
                Decision.is_active == True,
                Decision.action != "allow",
                ~Decision.scenario.ilike("whitelist%")
            )
        )
    )
    all_scenarios = dec_res.scalars().all()
    
    counts = {}
    for sc in all_scenarios:
        info = classify_scenario(sc)
        cat_id = info["category_id"]
        counts[cat_id] = counts.get(cat_id, 0) + 1

    result = []
    for cat_id, data in catalog.items():
        result.append({
            **data,
            "active_bans_count": counts.get(cat_id, 0)
        })
    return result

@router.get("/attack-map")
@router.get("/dashboard/attack-map")
async def api_global_attack_map(db: AsyncSession = Depends(get_db)):
    """Menyediakan data peta ancaman dunia berdasarkan negara asal penyerang dan koordinat geografis."""
    return await get_global_attack_map_data(db)

@router.get("/overview")
@router.get("/dashboard/overview")
async def get_overview(db: AsyncSession = Depends(get_db)):
    # 1. Hosts counts
    hosts_res = await db.execute(select(Host))
    hosts = hosts_res.scalars().all()
    total_hosts = len(hosts)
    online_hosts = sum(1 for h in hosts if h.status in ["online", "degraded"])
    offline_hosts = sum(1 for h in hosts if h.status == "offline")

    # 2. Total active decisions (hanya sanksi ban/blokir aktif, abaikan whitelist)
    dec_stmt = (
        select(func.count(Decision.id))
        .where(
            and_(
                Decision.is_active == True,
                Decision.action != "allow",
                ~Decision.scenario.ilike("whitelist%")
            )
        )
    )
    total_active_bans = (await db.execute(dec_stmt)).scalar() or 0

    # 3. Total healthy bouncers
    bnc_stmt = select(func.count(Bouncer.id)).where(Bouncer.status == "healthy")
    healthy_bouncers = (await db.execute(bnc_stmt)).scalar() or 0

    # 4. Top 5 attack scenarios dengan enrich kategori
    top_scenarios_stmt = (
        select(Decision.scenario, func.count(Decision.id).label("count"))
        .where(
            and_(
                Decision.is_active == True,
                Decision.action != "allow",
                ~Decision.scenario.ilike("whitelist%")
            )
        )
        .group_by(Decision.scenario)
        .order_by(desc("count"))
        .limit(6)
    )
    top_scenarios_res = (await db.execute(top_scenarios_stmt)).all()
    top_scenarios = []
    category_summary = {}

    for row in top_scenarios_res:
        sc_name = row[0]
        cnt = row[1]
        atk_info = classify_scenario(sc_name)
        top_scenarios.append({
            "scenario": sc_name,
            "count": cnt,
            "attack_info": atk_info
        })
        # Group into high-level categories
        cat_name = atk_info["name"]
        category_summary[cat_name] = category_summary.get(cat_name, 0) + cnt

    # 5. Recent 10 bans with host name and attack categorization (hanya serangan/ban)
    recent_bans_stmt = (
        select(Decision, Host.hostname)
        .join(Host, Decision.host_id == Host.id)
        .where(
            and_(
                Decision.is_active == True,
                Decision.action != "allow",
                ~Decision.scenario.ilike("whitelist%")
            )
        )
        .order_by(desc(Decision.updated_at))
        .limit(10)
    )
    recent_bans_res = (await db.execute(recent_bans_stmt)).all()
    recent_bans = []
    for d, h_name in recent_bans_res:
        atk_info = classify_scenario(d.scenario)
        recent_bans.append({
            "id": d.id,
            "host_id": d.host_id,
            "hostname": h_name,
            "ip": d.ip_or_range,
            "scenario": d.scenario,
            "action": d.action,
            "duration": d.duration,
            "attack_info": atk_info,
            "created_at": d.created_at.strftime("%Y-%m-%d %H:%M:%S") if d.created_at else "",
            "updated_at": d.updated_at.strftime("%Y-%m-%d %H:%M:%S") if d.updated_at else "",
        })

    # 6. Maldet Real-time & Quarantine Aggregations
    maldet_installed_count = sum(1 for h in hosts if getattr(h, "maldet_installed", False))
    maldet_inotify_active_count = sum(1 for h in hosts if getattr(h, "maldet_monitor_active", False))
    maldet_total_quarantine = sum(getattr(h, "maldet_quarantine_count", 0) or 0 for h in hosts)
    maldet_infected_hosts = [h.hostname for h in hosts if (getattr(h, "maldet_quarantine_count", 0) or 0) > 0]

    # Recent 6 malware detections from vault
    recent_malware_stmt = (
        select(MalwareDetection, Host.hostname)
        .join(Host, MalwareDetection.host_id == Host.id)
        .order_by(desc(MalwareDetection.detected_at))
        .limit(6)
    )
    recent_malware_res = (await db.execute(recent_malware_stmt)).all()
    recent_malware = []
    for m, h_name in recent_malware_res:
        recent_malware.append({
            "id": m.id,
            "host_id": m.host_id,
            "hostname": h_name,
            "file_path": m.file_path,
            "signature_name": m.signature_name,
            "scanner": m.scanner,
            "quarantined": m.quarantined,
            "quarantine_path": m.quarantine_path,
            "detected_at": m.detected_at.strftime("%Y-%m-%d %H:%M:%S") if m.detected_at else ""
        })

    return {
        "stats": {
            "total_hosts": total_hosts,
            "online_hosts": online_hosts,
            "offline_hosts": offline_hosts,
            "active_bans": total_active_bans,
            "healthy_bouncers": healthy_bouncers,
            "maldet_quarantine_total": maldet_total_quarantine,
            "maldet_inotify_active": maldet_inotify_active_count,
            "maldet_installed_hosts": maldet_installed_count
        },
        "maldet": {
            "total_quarantine": maldet_total_quarantine,
            "inotify_active": maldet_inotify_active_count,
            "installed_hosts": maldet_installed_count,
            "total_hosts": total_hosts,
            "infected_hosts_count": len(maldet_infected_hosts),
            "infected_hosts": maldet_infected_hosts,
            "recent_detections": recent_malware
        },
        "top_scenarios": top_scenarios,
        "category_summary": [{"name": k, "count": v} for k, v in category_summary.items()],
        "recent_bans": recent_bans,
        "hosts": [
            {
                "id": h.id,
                "hostname": h.hostname,
                "ip_address": h.ip_address,
                "status": h.status,
                "cpu_usage": round(h.cpu_usage or 0.0, 1),
                "memory_usage": round(h.memory_usage or 0.0, 1),
                "wazuh_status": h.wazuh_status,
                "maldet_installed": getattr(h, "maldet_installed", False) or False,
                "maldet_monitor_active": getattr(h, "maldet_monitor_active", False) or False,
                "maldet_quarantine_count": getattr(h, "maldet_quarantine_count", 0) or 0
            }
            for h in hosts
        ]
    }

@router.get("/hosts")
@router.get("/dashboard/hosts")
async def list_hosts(db: AsyncSession = Depends(get_db)):
    stmt = select(Host).order_by(Host.hostname.asc())
    res = await db.execute(stmt)
    hosts = res.scalars().all()

    result = []
    for h in hosts:
        # Count active bans
        b_count = (await db.execute(
            select(func.count(Decision.id)).where(Decision.host_id == h.id, Decision.is_active == True)
        )).scalar() or 0
        
        # Count bouncers
        bnc_count = (await db.execute(
            select(func.count(Bouncer.id)).where(Bouncer.host_id == h.id)
        )).scalar() or 0

        # Seconds since last heartbeat
        now = datetime.datetime.utcnow()
        diff_sec = int((now - h.last_heartbeat).total_seconds()) if h.last_heartbeat else 9999

        result.append({
            "id": h.id,
            "hostname": h.hostname,
            "ip_address": h.ip_address,
            "crowdsec_version": h.crowdsec_version,
            "status": h.status,
            "os_info": h.os_info,
            "last_heartbeat": h.last_heartbeat.strftime("%Y-%m-%d %H:%M:%S") if h.last_heartbeat else "",
            "seconds_ago": diff_sec,
            "active_bans_count": b_count,
            "bouncers_count": bnc_count,
            "cpu_usage": round(h.cpu_usage, 1),
            "memory_usage": round(h.memory_usage, 1),
            "wazuh_installed": h.wazuh_installed or False,
            "wazuh_status": h.wazuh_status or "not_installed",
            "wazuh_version": h.wazuh_version or "",
            "wazuh_agent_id": h.wazuh_agent_id or "",
            "maldet_installed": getattr(h, "maldet_installed", False) or False,
            "maldet_monitor_active": getattr(h, "maldet_monitor_active", False) or False
        })
    return result

@router.delete("/hosts/{host_id}")
async def delete_host(host_id: int, db: AsyncSession = Depends(get_db)):
    stmt = select(Host).where(Host.id == host_id)
    res = await db.execute(stmt)
    host = res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    await db.delete(host)
    await db.commit()
    return {"status": "ok", "message": f"Host {host.hostname} removed"}

@router.get("/decisions")
async def list_decisions(
    ip: Optional[str] = Query(None),
    host_id: Optional[int] = Query(None),
    scenario: Optional[str] = Query(None),
    active_only: bool = Query(True),
    page: Optional[int] = Query(None),
    per_page: Optional[int] = Query(None),
    limit: int = Query(50),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db)
):
    query = select(Decision, Host.hostname).join(Host, Decision.host_id == Host.id)
    count_query = select(func.count(Decision.id)).select_from(Decision).join(Host, Decision.host_id == Host.id)
    conditions = []
    if active_only:
        conditions.append(Decision.is_active == True)
    if ip:
        conditions.append(Decision.ip_or_range.ilike(f"%{ip}%"))
    if host_id:
        conditions.append(Decision.host_id == host_id)
    if scenario:
        conditions.append(Decision.scenario.ilike(f"%{scenario}%"))
    # Selalu filter keluar entri whitelist/allow dari tabel Attacker IP
    conditions.append(Decision.action != "allow")
    conditions.append(~Decision.scenario.ilike("whitelist%"))

    if conditions:
        query = query.where(and_(*conditions))
        count_query = count_query.where(and_(*conditions))

    # Dukungan Server-Side Pagination
    if page is not None:
        p_num = max(1, page)
        p_size = per_page or limit or 25
        
        total_res = await db.execute(count_query)
        total_records = total_res.scalar() or 0
        total_pages = max(1, math.ceil(total_records / p_size))

        offset_val = (p_num - 1) * p_size
        query = query.order_by(desc(Decision.updated_at)).offset(offset_val).limit(p_size)
    else:
        query = query.order_by(desc(Decision.updated_at)).offset(offset).limit(limit)

    res = await db.execute(query)

    from ..services.mmdb_reader import lookup_ip_full
    from ..services.geoip_service import country_code_to_flag

    items = []
    for d, h_name in res.all():
        atk_info = classify_scenario(d.scenario)
        clean_ip = d.ip_or_range.split("/")[0] if d.ip_or_range else ""
        geo = lookup_ip_full(clean_ip) if clean_ip else {}
        c_code = geo.get("country_code", "UN")
        items.append({
            "id": d.id,
            "host_id": d.host_id,
            "hostname": h_name,
            "ip": d.ip_or_range,
            "action": d.action,
            "origin": d.origin,
            "scenario": d.scenario,
            "duration": d.duration,
            "attack_info": atk_info,
            "is_active": d.is_active,
            "country": geo.get("country", "Unknown"),
            "country_code": c_code,
            "city": geo.get("city", ""),
            "as_number": geo.get("as_number", 0),
            "as_name": geo.get("as_name", ""),
            "flag": country_code_to_flag(c_code),
            "created_at": d.created_at.strftime("%Y-%m-%d %H:%M:%S") if d.created_at else "",
            "updated_at": d.updated_at.strftime("%Y-%m-%d %H:%M:%S") if d.updated_at else ""
        })

    if page is not None:
        return {
            "total": total_records,
            "page": p_num,
            "per_page": p_size,
            "total_pages": total_pages,
            "items": items
        }

    return items

@router.get("/geoip/{ip}")
async def get_ip_geoip_info(ip: str):
    """Mengembalikan informasi geolokasi dan ASN offline untuk IP tertentu."""
    from ..services.mmdb_reader import lookup_ip_full
    from ..services.geoip_service import country_code_to_flag
    clean_ip = ip.split("/")[0].strip()
    data = lookup_ip_full(clean_ip)
    data["flag"] = country_code_to_flag(data.get("country_code", ""))
    return data

@router.post("/hosts/sync-all")
async def sync_all_hosts_action(db: AsyncSession = Depends(get_db)):
    """Memicu sinkronisasi status keputusan dan integrasi keamanan ke seluruh host aktif."""
    stmt = select(Host).where(Host.status != "offline")
    res = await db.execute(stmt)
    hosts = res.scalars().all()

    # 1. Sinkronkan Wazuh Manager & Indexer jika tersedia
    try:
        from ..services.wazuh_service import sync_wazuh_agents_and_syscheck, sync_wazuh_alerts_from_indexer
        await sync_wazuh_agents_and_syscheck(db)
        await sync_wazuh_alerts_from_indexer(db, limit=500)
    except Exception:
        pass

    # 2. Antrikan task sinkronisasi ke seluruh host online
    queued_count = 0
    for h in hosts:
        await queue_task(db, host_id=h.id, task_type="wazuh_sync_crowdsec", payload={}, username="admin")
        queued_count += 1

    return {
        "status": "ok",
        "message": f"Berhasil memicu sinkronisasi untuk {len(hosts)} host aktif ({queued_count} tugas dikirim ke antrean).",
        "synced_hosts": len(hosts)
    }

@router.post("/decisions/unban")
async def unban_decision(req: UnbanRequest, db: AsyncSession = Depends(get_db)):
    from sqlalchemy import update
    await db.execute(
        update(Decision)
        .where(Decision.ip_or_range == req.ip)
        .values(is_active=False)
    )
    await db.commit()
    tasks = await queue_unban(db, ip=req.ip, host_id=req.host_id)
    return {
        "status": "queued",
        "message": f"Unban task queued for IP {req.ip} across {len(tasks)} host(s)",
        "task_count": len(tasks)
    }

@router.post("/decisions/ban")
async def manual_ban(req: ManualBanRequest, db: AsyncSession = Depends(get_db)):
    tasks = await queue_manual_ban(db, ip=req.ip, duration=req.duration, reason=req.reason, host_id=req.host_id)
    return {
        "status": "queued",
        "message": f"Ban task queued for IP {req.ip} across {len(tasks)} host(s)",
        "task_count": len(tasks)
    }

@router.get("/bouncers")
async def list_bouncers(db: AsyncSession = Depends(get_db)):
    stmt = (
        select(Bouncer, Host.hostname)
        .join(Host, Bouncer.host_id == Host.id)
        .order_by(Host.hostname.asc(), Bouncer.name.asc())
    )
    res = await db.execute(stmt)
    items = []
    for b, h_name in res.all():
        items.append({
            "id": b.id,
            "host_id": b.host_id,
            "hostname": h_name,
            "name": b.name,
            "bouncer_type": b.bouncer_type,
            "ip_address": b.ip_address or "-",
            "is_revoked": b.is_revoked,
            "status": b.status,
            "last_pull": b.last_pull.strftime("%Y-%m-%d %H:%M:%S") if b.last_pull else "Never"
        })
    return items

@router.get("/tasks")
async def list_tasks(limit: int = 50, db: AsyncSession = Depends(get_db)):
    stmt = (
        select(TaskQueue, Host.hostname)
        .join(Host, TaskQueue.host_id == Host.id)
        .order_by(desc(TaskQueue.id))
        .limit(limit)
    )
    res = await db.execute(stmt)
    items = []
    for t, h_name in res.all():
        items.append({
            "id": t.id,
            "host_id": t.host_id,
            "hostname": h_name,
            "task_type": t.task_type,
            "payload": t.payload,
            "status": t.status,
            "result": t.result or "",
            "created_at": t.created_at.strftime("%Y-%m-%d %H:%M:%S") if t.created_at else "",
            "updated_at": t.updated_at.strftime("%Y-%m-%d %H:%M:%S") if t.updated_at else ""
        })
    return items

@router.get("/operations/positive-access")
@router.get("/dashboard/positive-access")
async def api_positive_access_telemetry(
    host_id: Optional[int] = None,
    method: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 15,
    limit: Optional[int] = None,
    db: AsyncSession = Depends(get_db)
):
    """
    Menyediakan statistik dan log audit akses IP positif (HTTP 200/3xx) yang berhasil masuk ke armada host,
    menampilkan apa yang diakses dan tindakan operasional yang dilakukan dengan dukungan pagination GoAccess.
    """
    return await get_positive_access_telemetry(
        db, host_id=host_id, method_filter=method, search_query=search, page=page, page_size=page_size, limit=limit
    )

@router.post("/hosts/{host_id}/action")
async def host_action(host_id: int, req: ServiceActionRequest, db: AsyncSession = Depends(get_db)):
    stmt = select(Host).where(Host.id == host_id)
    res = await db.execute(stmt)
    host = res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    t = await queue_task(db, host_id=host_id, task_type=req.action, payload={})
    return {
        "status": "queued",
        "message": f"Action '{req.action}' queued for host {host.hostname}",
        "task_id": t.id
    }

def normalize_collection_name(name: str) -> str:
    if not name:
        return ""
    name = name.strip()
    if name.endswith(".yaml") or name.endswith(".yml"):
        name = name.rsplit(".", 1)[0]
    if "/" not in name:
        name = f"crowdsecurity/{name}"
    return name

@router.get("/collections")
async def list_collections(db: AsyncSession = Depends(get_db)):
    """Katalog lengkap koleksi CrowdSec Hub beserta status terpasang di host yang dimonitor."""
    catalog = get_all_catalog_collections()

    stmt = (
        select(HostCollection, Host.hostname)
        .join(Host, HostCollection.host_id == Host.id)
    )
    res = await db.execute(stmt)
    installed_records = res.all()

    installed_map = {}
    for hc, hostname in installed_records:
        norm_name = normalize_collection_name(hc.name)
        if norm_name not in installed_map:
            installed_map[norm_name] = []
        installed_map[norm_name].append({
            "host_id": hc.host_id,
            "hostname": hostname,
            "status": hc.status,
            "version": hc.version or "latest",
            "updated_at": hc.updated_at.strftime("%Y-%m-%d %H:%M:%S") if hc.updated_at else ""
        })

    hosts_stmt = select(Host.id, Host.hostname, Host.ip_address, Host.status).order_by(Host.hostname.asc())
    h_res = await db.execute(hosts_stmt)
    available_hosts = [
        {"id": h.id, "hostname": h.hostname, "ip_address": h.ip_address or "", "status": h.status}
        for h in h_res.all()
    ]

    result = []
    for col in catalog:
        col_name = col["name"]
        norm_col_name = normalize_collection_name(col_name)
        installed_on = installed_map.get(norm_col_name, [])

        # If not direct match, check if any contained item is installed
        if not installed_on and col.get("contained_items"):
            for item in col["contained_items"]:
                norm_item = normalize_collection_name(item)
                if norm_item in installed_map:
                    installed_on = installed_map[norm_item]
                    break

        result.append({
            **col,
            "installed_count": len(installed_on),
            "installed_hosts": installed_on,
            "available_hosts": available_hosts
        })
    return result

@router.get("/hosts/{host_id}/collections")
async def list_host_collections(host_id: int, db: AsyncSession = Depends(get_db)):
    """Daftar koleksi CrowdSec yang terpasang pada host tertentu."""
    stmt = select(HostCollection).where(HostCollection.host_id == host_id)
    res = await db.execute(stmt)
    cols = res.scalars().all()
    return [{
        "id": c.id,
        "name": c.name,
        "status": c.status,
        "version": c.version or "",
        "description": c.description or "",
        "installed_at": c.installed_at.strftime("%Y-%m-%d %H:%M:%S") if c.installed_at else ""
    } for c in cols]

@router.post("/collections/action")
async def collection_action(req: CollectionActionRequest, db: AsyncSession = Depends(get_db)):
    """Antrikan task install, remove, atau upgrade koleksi CrowdSec pada satu host, multi-host, atau semua host yang belum terpasang."""
    clean_col = normalize_collection_name(req.collection)
    if not clean_col:
        raise HTTPException(status_code=400, detail="Nama koleksi tidak valid.")

    if clean_col in ["crowdsecurity/php", "php"]:
        raise HTTPException(
            status_code=400,
            detail="Koleksi 'crowdsecurity/php' tidak tersedia di CrowdSec Hub resmi. Untuk perlindungan aplikasi PHP/Web, gunakan koleksi 'crowdsecurity/base-http-scenarios', 'crowdsecurity/http-dos', atau 'crowdsecurity/appsec-virtual-patching'."
        )

    # Determine target hosts
    target_hosts: List[Host] = []
    
    if req.target == "uninstalled" or (req.host_id is None and not req.host_ids and req.action == "install"):
        # Cari semua host yang BELUM menginstall koleksi ini
        all_hosts = (await db.execute(select(Host).order_by(Host.hostname.asc()))).scalars().all()
        installed_res = (await db.execute(select(HostCollection.host_id).where(HostCollection.name == clean_col))).scalars().all()
        installed_ids = set(installed_res)
        
        target_hosts = [h for h in all_hosts if h.id not in installed_ids]
        if not target_hosts:
            return {
                "status": "noop",
                "message": f"Koleksi '{clean_col}' sudah terpasang di seluruh ({len(all_hosts)}) host aktif.",
                "count": 0,
                "queued_hosts": []
            }
    elif req.target == "all":
        target_hosts = (await db.execute(select(Host).order_by(Host.hostname.asc()))).scalars().all()
    elif req.host_ids:
        target_hosts = (await db.execute(select(Host).where(Host.id.in_(req.host_ids)).order_by(Host.hostname.asc()))).scalars().all()
    elif req.host_id is not None:
        host = (await db.execute(select(Host).where(Host.id == req.host_id))).scalar_one_or_none()
        if not host:
            raise HTTPException(status_code=404, detail="Host target tidak ditemukan.")
        target_hosts = [host]
    else:
        raise HTTPException(status_code=400, detail="Target host tidak ditentukan.")

    action_label = {
        "install": "Instalasi",
        "remove": "Pencopotan",
        "upgrade": "Pembaruan (Upgrade)"
    }.get(req.action, req.action)

    queued_tasks = []
    queued_names = []
    for h in target_hosts:
        if req.action == "install":
            t = await queue_install_collection(db, h.id, clean_col)
        elif req.action == "remove":
            t = await queue_remove_collection(db, h.id, clean_col)
        elif req.action == "upgrade":
            t = await queue_upgrade_collection(db, h.id, clean_col)
        else:
            raise HTTPException(status_code=400, detail=f"Tindakan '{req.action}' tidak valid.")
        queued_tasks.append(t.id)
        queued_names.append(h.hostname)

    if len(target_hosts) == 1:
        msg = f"{action_label} koleksi '{clean_col}' berhasil diantrikan untuk host {target_hosts[0].hostname}."
    else:
        msg = f"{action_label} koleksi '{clean_col}' berhasil diantrikan ke {len(target_hosts)} host: {', '.join(queued_names[:4])}{' dan ' + str(len(queued_names)-4) + ' host lainnya' if len(queued_names) > 4 else ''}."

    return {
        "status": "queued",
        "message": msg,
        "count": len(target_hosts),
        "task_ids": queued_tasks,
        "queued_hosts": queued_names,
        "collection": clean_col,
        "action": req.action
    }

@router.get("/analytics")
async def get_analytics(host_id: Optional[int] = None, db: AsyncSession = Depends(get_db)):
    """Agregasi statistik, sebaran skenario, komparasi host, dan metrik visual analitik."""
    base_conditions = [
        Decision.is_active == True,
        Decision.action != "allow",
        ~Decision.scenario.ilike("whitelist%")
    ]
    if host_id:
        base_conditions.append(Decision.host_id == host_id)

    total_bans = (await db.execute(
        select(func.count(Decision.id)).where(and_(*base_conditions))
    )).scalar() or 0

    # 1. Bans by Host (comparison, hanya ban aktif)
    hosts_stmt = (
        select(Host.id, Host.hostname, Host.ip_address, func.count(Decision.id).label("bans_count"))
        .outerjoin(Decision, and_(
            Host.id == Decision.host_id,
            Decision.is_active == True,
            Decision.action != "allow",
            ~Decision.scenario.ilike("whitelist%")
        ))
        .group_by(Host.id, Host.hostname, Host.ip_address)
        .order_by(desc("bans_count"))
    )
    hosts_res = (await db.execute(hosts_stmt)).all()
    hosts_comparison = []
    for h_id, h_name, h_ip, count in hosts_res:
        pct = round((count / total_bans * 100), 1) if total_bans > 0 else 0
        hosts_comparison.append({
            "host_id": h_id,
            "hostname": h_name,
            "ip_address": h_ip,
            "count": count,
            "percentage": pct
        })

    # 2. Scenarios breakdown & taxonomy classification
    scenarios_stmt = (
        select(Decision.scenario, func.count(Decision.id).label("cnt"))
        .where(and_(*base_conditions))
        .group_by(Decision.scenario)
        .order_by(desc("cnt"))
    )
    scenarios_res = (await db.execute(scenarios_stmt)).all()

    category_counts = {}
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    top_scenarios = []

    for sc_name, cnt in scenarios_res:
        atk_info = classify_scenario(sc_name)
        pct = round((cnt / total_bans * 100), 1) if total_bans > 0 else 0
        top_scenarios.append({
            "scenario": sc_name,
            "name": atk_info["name"],
            "category_id": atk_info["category_id"],
            "severity": atk_info["severity"],
            "icon": atk_info["icon"],
            "color": atk_info["badge_color"],
            "count": cnt,
            "percentage": pct,
            "remediation": atk_info["remediation"]
        })

        cat_name = atk_info["name"]
        if cat_name not in category_counts:
            category_counts[cat_name] = {
                "name": cat_name,
                "category_id": atk_info["category_id"],
                "icon": atk_info["icon"],
                "color": atk_info["badge_color"],
                "count": 0
            }
        category_counts[cat_name]["count"] += cnt

        sev = (atk_info.get("severity") or "LOW").upper()
        if sev in severity_counts:
            severity_counts[sev] += cnt

    categories_list = []
    for c in category_counts.values():
        c["percentage"] = round((c["count"] / total_bans * 100), 1) if total_bans > 0 else 0
        categories_list.append(c)
    categories_list.sort(key=lambda x: x["count"], reverse=True)

    # 3. Bans by Duration
    duration_stmt = select(Decision.duration).where(and_(*base_conditions))
    dur_rows = (await db.execute(duration_stmt)).scalars().all()
    dur_buckets = {
        "< 1 Jam": 0,
        "1 - 4 Jam": 0,
        "4 - 12 Jam": 0,
        "12 - 24 Jam": 0,
        "> 24 Jam": 0
    }
    for d_val in dur_rows:
        b = parse_duration_bucket(d_val)
        dur_buckets[b] = dur_buckets.get(b, 0) + 1

    duration_breakdown = [
        {"duration": k, "count": v} for k, v in dur_buckets.items() if v > 0
    ]

    # 4. Timeline
    timeline_stmt = (
        select(func.strftime('%Y-%m-%d %H:00', Decision.created_at).label('hour_bin'), func.count(Decision.id))
        .where(and_(*base_conditions))
        .group_by('hour_bin')
        .order_by('hour_bin')
    )
    time_res = (await db.execute(timeline_stmt)).all()
    timeline_data = [{"time": r[0], "count": r[1]} for r in time_res]

    # 5. Maldet & Anti-Malware Analytics
    hosts_all_stmt = select(Host).order_by(Host.hostname.asc())
    hosts_all_res = await db.execute(hosts_all_stmt)
    all_hosts = hosts_all_res.scalars().all()

    maldet_total_quarantine = sum(getattr(h, "maldet_quarantine_count", 0) or 0 for h in all_hosts)
    maldet_active_inotify = sum(1 for h in all_hosts if getattr(h, "maldet_monitor_active", False))

    maldet_hosts_comparison = []
    for h in all_hosts:
        q_cnt = getattr(h, "maldet_quarantine_count", 0) or 0
        pct = round((q_cnt / maldet_total_quarantine * 100), 1) if maldet_total_quarantine > 0 else 0
        maldet_hosts_comparison.append({
            "host_id": h.id,
            "hostname": h.hostname,
            "ip_address": h.ip_address,
            "quarantine_count": q_cnt,
            "monitor_active": getattr(h, "maldet_monitor_active", False) or False,
            "installed": getattr(h, "maldet_installed", False) or False,
            "clamav": getattr(h, "clamav_installed", False) or False,
            "percentage": pct
        })
    maldet_hosts_comparison.sort(key=lambda x: x["quarantine_count"], reverse=True)

    # Top malware signatures
    sig_stmt = select(MalwareDetection.signature_name, func.count(MalwareDetection.id).label("cnt"))
    if host_id:
        sig_stmt = sig_stmt.where(MalwareDetection.host_id == host_id)
    sig_stmt = sig_stmt.group_by(MalwareDetection.signature_name).order_by(desc("cnt")).limit(8)
    sig_res = (await db.execute(sig_stmt)).all()
    total_sig_cnt = sum(r[1] for r in sig_res) if sig_res else 0
    top_signatures = []
    for sig_name, cnt in sig_res:
        pct = round((cnt / total_sig_cnt * 100), 1) if total_sig_cnt > 0 else 0
        top_signatures.append({
            "name": sig_name,
            "count": cnt,
            "percentage": pct
        })

    # Recent malware detections
    det_stmt = (
        select(MalwareDetection, Host.hostname)
        .join(Host, MalwareDetection.host_id == Host.id)
    )
    if host_id:
        det_stmt = det_stmt.where(MalwareDetection.host_id == host_id)
    det_stmt = det_stmt.order_by(desc(MalwareDetection.detected_at)).limit(15)
    det_res = (await db.execute(det_stmt)).all()
    recent_malware_detections = []
    for m, h_name in det_res:
        recent_malware_detections.append({
            "id": m.id,
            "host_id": m.host_id,
            "hostname": h_name,
            "file_path": m.file_path,
            "signature_name": m.signature_name,
            "scanner": m.scanner,
            "quarantined": m.quarantined,
            "quarantine_path": m.quarantine_path,
            "attacker_ip": m.attacker_ip,
            "crowdsec_banned": m.crowdsec_banned,
            "detected_at": m.detected_at.strftime("%Y-%m-%d %H:%M:%S") if m.detected_at else ""
        })

    # 6. Summary KPIs
    highest_targeted_host = hosts_comparison[0]["hostname"] if hosts_comparison else "-"
    critical_high_count = severity_counts.get("CRITICAL", 0) + severity_counts.get("HIGH", 0)
    high_threat_ratio = round((critical_high_count / total_bans * 100), 1) if total_bans > 0 else 0

    return {
        "kpi": {
            "total_bans": total_bans,
            "high_threat_ratio": high_threat_ratio,
            "highest_targeted_host": highest_targeted_host,
            "monitored_hosts_count": len(hosts_comparison),
            "critical_count": severity_counts.get("CRITICAL", 0),
            "high_count": severity_counts.get("HIGH", 0),
            "medium_count": severity_counts.get("MEDIUM", 0),
            "low_count": severity_counts.get("LOW", 0),
            "maldet_total_quarantine": maldet_total_quarantine,
            "maldet_inotify_active_hosts": maldet_active_inotify,
            "maldet_infected_hosts_count": sum(1 for h in all_hosts if (getattr(h, "maldet_quarantine_count", 0) or 0) > 0)
        },
        "hosts_comparison": hosts_comparison,
        "categories_distribution": categories_list,
        "severity_distribution": severity_counts,
        "top_scenarios": top_scenarios,
        "duration_breakdown": duration_breakdown,
        "timeline_data": timeline_data,
        "maldet": {
            "total_quarantine": maldet_total_quarantine,
            "active_inotify_hosts": maldet_active_inotify,
            "total_hosts": len(all_hosts),
            "hosts_comparison": maldet_hosts_comparison,
            "top_signatures": top_signatures,
            "recent_detections": recent_malware_detections
        }
    }
