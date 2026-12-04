import os
import re
import shlex
import base64
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func, and_, or_

from ..database import get_db
from ..models import Host, Decision, Bouncer, TaskQueue, AuditLog, HostCollection
from ..services.waf_service import (
    get_all_waf_profiles,
    generate_rule_exclusion_directive,
    correlate_modsec_events,
    generate_smart_bypass_directive
)
from ..services.task_manager import queue_task
from ..services.ai_investigator import execute_ssh_command

router = APIRouter(prefix="/api/v1/waf", tags=["waf"])

class WafWhitelistRequest(BaseModel):
    host_id: int
    rule_id: str
    path_pattern: Optional[str] = ""
    description: Optional[str] = "Rule exclusion via Central NOC"

class WafEngineRequest(BaseModel):
    host_id: int
    engine_mode: str  # On, DetectionOnly, Off

class WafProfileRequest(BaseModel):
    host_id: int
    profile_key: str  # moodle, ojs, wordpress, siakad

class GenerateBypassRequest(BaseModel):
    uri_path: str
    rule_id: str = "941160"
    target_param: Optional[str] = ""
    match_type: Optional[str] = "endsWith"
    bypass_mode: Optional[str] = "path_all_rules"
    custom_rule_id: Optional[int] = None

class SmartBypassApplyRequest(BaseModel):
    host_id: int
    uri_path: str
    rule_id: str = "941160"
    target_param: Optional[str] = ""
    match_type: Optional[str] = "endsWith"
    bypass_mode: Optional[str] = "path_all_rules"
    custom_directive: Optional[str] = ""
    target_file: Optional[str] = "/etc/modsecurity/exclusions.conf"
    description: Optional[str] = "Bypass false-positive path via Central NOC"

@router.get("/status")
async def api_waf_status(db: AsyncSession = Depends(get_db)):
    """Mengambil status ModSecurity WAF di seluruh server terpantau."""
    web_scenarios_filter = or_(
        Decision.scenario.ilike("%modsecurity%"),
        Decision.scenario.ilike("%http%"),
        Decision.scenario.ilike("%apache%"),
        Decision.scenario.ilike("%cve%"),
        Decision.scenario.ilike("%web%"),
        Decision.scenario.ilike("%phpmyadmin%"),
        Decision.scenario.ilike("%403%"),
        Decision.scenario.ilike("%traversal%"),
        Decision.scenario.ilike("%xss%"),
        Decision.scenario.ilike("%sqli%"),
        Decision.scenario.ilike("%uri%")
    )

    modsec_bans = (await db.execute(
        select(func.count(Decision.id)).where(
            and_(
                Decision.is_active == True,
                web_scenarios_filter
            )
        )
    )).scalar() or 0

    all_bouncers_res = await db.execute(select(Bouncer))
    all_bouncers = all_bouncers_res.scalars().all()

    modsec_colls_res = await db.execute(
        select(HostCollection.host_id).where(
            or_(
                HostCollection.name.ilike("%modsecurity%"),
                HostCollection.name.ilike("%apache%"),
                HostCollection.name.ilike("%http%")
            )
        )
    )
    modsec_coll_host_ids = set(modsec_colls_res.scalars().all())

    hosts_res = await db.execute(select(Host).order_by(Host.id))
    hosts = hosts_res.scalars().all()

    host_status_list = []
    for h in hosts:
        h_bans = (await db.execute(
            select(func.count(Decision.id)).where(
                and_(
                    Decision.host_id == h.id,
                    Decision.is_active == True,
                    web_scenarios_filter
                )
            )
        )).scalar() or 0

        h_bouncers = [b for b in all_bouncers if b.host_id == h.id]
        has_apache_bouncer = any(
            "apache" in (b.bouncer_type or "").lower()
            or "apache" in (b.name or "").lower()
            or "standalone" in (b.bouncer_type or "").lower()
            or "standalone" in (b.name or "").lower()
            for b in h_bouncers
        )
        has_modsec_collection = h.id in modsec_coll_host_ids
        is_database_server = "database" in h.hostname.lower() or h.ip_address == "172.1.5.253"

        if is_database_server:
            waf_mode_label = "NON-WEB (DATABASE)"
            modsec_detected = False
        elif has_apache_bouncer:
            waf_mode_label = "TERPASANG (CRS + BOUNCER)"
            modsec_detected = True
        elif has_modsec_collection:
            waf_mode_label = "TERPASANG (CRS SCENARIO)"
            modsec_detected = True
        else:
            waf_mode_label = "STANDALONE"
            modsec_detected = False

        host_status_list.append({
            "id": h.id,
            "hostname": h.hostname,
            "ip_address": h.ip_address,
            "status": h.status,
            "modsec_detected": modsec_detected,
            "waf_mode_label": waf_mode_label,
            "active_modsec_bans": h_bans,
            "last_heartbeat": h.last_heartbeat.strftime("%Y-%m-%d %H:%M:%S") if h.last_heartbeat else "-"
        })

    return {
        "status": "ok",
        "total_modsec_bans": modsec_bans,
        "apache_bouncers_count": sum(1 for h in host_status_list if h["modsec_detected"]),
        "hosts": host_status_list
    }

@router.get("/profiles")
async def api_waf_profiles():
    """Mendapatkan profil template CRS pengecualian aturan aplikasi kampus."""
    return {"status": "ok", "profiles": get_all_waf_profiles()}

@router.get("/recent-events")
async def api_waf_recent_events(limit: int = 40, db: AsyncSession = Depends(get_db)):
    """Mengambil serangan Web WAF / ModSecurity terbaru yang diblokir CrowdSec."""
    web_scenarios_filter = or_(
        Decision.scenario.ilike("%modsecurity%"),
        Decision.scenario.ilike("%http%"),
        Decision.scenario.ilike("%apache%"),
        Decision.scenario.ilike("%cve%"),
        Decision.scenario.ilike("%web%"),
        Decision.scenario.ilike("%phpmyadmin%"),
        Decision.scenario.ilike("%403%"),
        Decision.scenario.ilike("%traversal%"),
        Decision.scenario.ilike("%xss%"),
        Decision.scenario.ilike("%sqli%"),
        Decision.scenario.ilike("%uri%")
    )

    stmt = (
        select(Decision, Host.hostname)
        .join(Host, Decision.host_id == Host.id)
        .where(web_scenarios_filter)
        .order_by(desc(Decision.id))
        .limit(limit)
    )
    res = await db.execute(stmt)
    rows = res.all()

    from ..services.mmdb_reader import lookup_ip_full
    from ..services.geoip_service import country_code_to_flag

    events = []
    for dec, h_name in rows:
        clean_ip = dec.ip_or_range.split("/")[0] if dec.ip_or_range else ""
        geo = lookup_ip_full(clean_ip) if clean_ip else {}
        c_code = geo.get("country_code", "UN")
        events.append({
            "id": dec.id,
            "host_id": dec.host_id,
            "hostname": h_name,
            "ip": dec.ip_or_range,
            "scenario": dec.scenario,
            "duration": dec.duration,
            "is_active": dec.is_active,
            "created_at": dec.created_at.strftime("%Y-%m-%d %H:%M:%S") if dec.created_at else "-",
            "country": geo.get("country", "Unknown"),
            "country_code": c_code,
            "city": geo.get("city", ""),
            "flag": country_code_to_flag(c_code),
            "as_number": geo.get("as_number", 0),
            "as_name": geo.get("as_name", "Autonomous System")
        })

    return {"status": "ok", "events": events}

@router.get("/apache-logs")
async def api_waf_apache_logs(
    host_id: int = Query(..., description="ID Host server target (e.g. 15 untuk elearning)"),
    limit: int = Query(40, description="Jumlah baris log maksimal"),
    filter_type: str = Query("all", description="all | blocked | warning"),
    db: AsyncSession = Depends(get_db)
):
    """Membaca dan mem-parsing log Apache2 / ModSecurity live dari server target secara realtime."""
    h_stmt = select(Host).where(Host.id == host_id)
    h_res = await db.execute(h_stmt)
    host = h_res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan")

    # Command cepat mengambil baris ModSecurity dari berbagai log server web (Apache2, VirtualHosts, Nginx, Httpd)
    cmd = 'tail -n 1200 /var/log/apache2/error.log /var/log/apache2/*error*.log /var/log/httpd/*error*.log /var/log/nginx/*error*.log 2>/dev/null | grep -E "ModSecurity:" | tail -n 120'
    ok, out = await execute_ssh_command(db, host_id=host_id, cmd=cmd, run_as_root=True, timeout=14)

    raw_lines = [l for l in out.splitlines() if "ModSecurity:" in l]
    events = correlate_modsec_events(raw_lines)

    # Filter jenis log
    if filter_type == "blocked":
        events = [e for e in events if e.get("is_blocked")]
    elif filter_type == "warning":
        events = [e for e in events if not e.get("is_blocked")]

    # Batasi sesuai limit
    events = events[:limit]

    # Hitung ringkasan statistik
    total_blocked = sum(1 for e in events if e.get("is_blocked"))
    total_warning = sum(1 for e in events if not e.get("is_blocked"))
    
    # Top URIs
    uri_counts: Dict[str, int] = {}
    rule_counts: Dict[str, int] = {}
    for e in events:
        u = e.get("uri") or "-"
        r = e.get("root_cause_rule_id") or e.get("rule_id") or "-"
        if u != "-":
            uri_counts[u] = uri_counts.get(u, 0) + 1
        if r != "-":
            rule_counts[r] = rule_counts.get(r, 0) + 1

    top_uris = sorted([{"uri": k, "count": v} for k, v in uri_counts.items()], key=lambda x: x["count"], reverse=True)[:5]
    top_rules = sorted([{"rule_id": k, "count": v} for k, v in rule_counts.items()], key=lambda x: x["count"], reverse=True)[:5]

    return {
        "status": "ok",
        "host_id": host.id,
        "hostname": host.hostname,
        "ip_address": host.ip_address,
        "total_parsed": len(events),
        "total_blocked": total_blocked,
        "total_warning": total_warning,
        "top_uris": top_uris,
        "top_rules": top_rules,
        "events": events
    }

@router.post("/generate-bypass-directive")
async def api_generate_bypass(req: GenerateBypassRequest):
    """Menghasilkan preview sintaks SecRule ModSecurity sebelum diterapkan ke host."""
    directive, sec_id = generate_smart_bypass_directive(
        uri_path=req.uri_path,
        rule_id=req.rule_id,
        target_param=req.target_param or "",
        match_type=req.match_type or "endsWith",
        bypass_mode=req.bypass_mode or "path_all_rules",
        custom_rule_id=req.custom_rule_id
    )
    return {
        "status": "ok",
        "directive": directive,
        "rule_id_assigned": sec_id
    }

@router.post("/bypass-path")
async def api_waf_bypass_path(req: SmartBypassApplyRequest, db: AsyncSession = Depends(get_db)):
    """
    Menerapkan aturan bypass path langsung ke host tujuan, memvalidasi sintaks Apache2,
    dan me-reload layanan Apache tanpa downtime.
    """
    h_stmt = select(Host).where(Host.id == req.host_id)
    h_res = await db.execute(h_stmt)
    host = h_res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan")

    # 1. Tentukan konten direktif
    if req.custom_directive and req.custom_directive.strip():
        directive_text = req.custom_directive.strip() + "\n"
    else:
        directive_text, _ = generate_smart_bypass_directive(
            uri_path=req.uri_path,
            rule_id=req.rule_id,
            target_param=req.target_param or "",
            match_type=req.match_type or "endsWith",
            bypass_mode=req.bypass_mode or "path_all_rules"
        )

    # 2. Tentukan file target di host
    target_file = req.target_file.strip() if req.target_file else "/etc/modsecurity/exclusions.conf"
    if "elearning" in host.hostname.lower() and not req.target_file:
        target_file = "/etc/modsecurity/moodle-exclusions.conf"

    # 3. Buat script deployment aman dengan backup dan rollback otomatis
    b64_directive = base64.b64encode(directive_text.encode("utf-8")).decode("ascii")
    escaped_target = shlex.quote(target_file)

    remote_cmd = (
        f"mkdir -p /etc/modsecurity && "
        f"touch {escaped_target} && "
        f"cp {escaped_target} {escaped_target}.bak_waf_mgr && "
        f"printf '%s' '{b64_directive}' | base64 -d >> {escaped_target} && "
        f"if apache2ctl configtest 2>&1 | grep -q 'Syntax OK' || apachectl -t 2>&1 | grep -q 'Syntax OK'; then "
        f"    rm -f {escaped_target}.bak_waf_mgr && "
        f"    (systemctl reload apache2 2>/dev/null || systemctl reload httpd 2>/dev/null || true) && "
        f"    echo 'SUCCESS: Syntax OK & Apache reloaded'; "
        f"else "
        f"    cp {escaped_target}.bak_waf_mgr {escaped_target} && "
        f"    rm -f {escaped_target}.bak_waf_mgr && "
        f"    echo 'ERROR: Apache configtest failed. Rolled back.' && "
        f"    exit 1; "
        f"fi"
    )

    ok, out = await execute_ssh_command(db, host_id=req.host_id, cmd=remote_cmd, run_as_root=True, timeout=20)

    if not ok or "ERROR" in out:
        raise HTTPException(status_code=500, detail=f"Gagal menerapkan bypass di {host.hostname}: {out}")

    # Catat ke Audit Log
    audit = AuditLog(
        action="modsec_smart_bypass",
        target_info=f"Host: {host.hostname} (URI: {req.uri_path}, Rule: {req.rule_id}, File: {target_file})",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Aturan bypass untuk '{req.uri_path}' berhasil diterapkan ke {host.hostname} ({target_file}) dan Apache2 telah direload.",
        "directive_applied": directive_text,
        "target_file": target_file
    }

@router.post("/whitelist-rule")
async def api_waf_whitelist_rule(req: WafWhitelistRequest, db: AsyncSession = Depends(get_db)):
    """Menambahkan pengecualian aturan ModSecurity CRS ke host tujuan."""
    clean_id = req.rule_id.strip()
    directive = generate_rule_exclusion_directive(clean_id, req.path_pattern)

    payload = {
        "rule_id": clean_id,
        "path_pattern": req.path_pattern,
        "directive": directive,
        "description": req.description
    }

    task = await queue_task(db, req.host_id, "modsec_whitelist_rule", payload)

    audit = AuditLog(
        action="modsec_whitelist_rule",
        target_info=f"Rule ID: {clean_id} di Host ID: {req.host_id} (Path: {req.path_pattern or 'GLOBAL'})",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi whitelist Rule ID {clean_id} berhasil dikirim ke antrian task host (Task #{task.id}).",
        "task_id": task.id
    }

@router.post("/set-engine")
async def api_waf_set_engine(req: WafEngineRequest, db: AsyncSession = Depends(get_db)):
    """Mengubah mode kerja ModSecurity (On / DetectionOnly / Off) di host target."""
    if req.engine_mode not in ["On", "DetectionOnly", "Off"]:
        raise HTTPException(status_code=400, detail="Mode engine harus 'On', 'DetectionOnly', atau 'Off'")

    payload = {"engine_mode": req.engine_mode}
    task = await queue_task(db, req.host_id, "modsec_set_engine", payload)

    audit = AuditLog(
        action="modsec_set_engine",
        target_info=f"Mode: {req.engine_mode} di Host ID: {req.host_id}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi perubahan mode SecRuleEngine menjadi '{req.engine_mode}' dikirim ke antrian (Task #{task.id}).",
        "task_id": task.id
    }

@router.post("/apply-profile")
async def api_waf_apply_profile(req: WafProfileRequest, db: AsyncSession = Depends(get_db)):
    """Menerapkan profil template CRS pengecualian aturan aplikasi ke host target."""
    profiles = get_all_waf_profiles()
    if req.profile_key not in profiles:
        raise HTTPException(status_code=400, detail="Profil tidak dikenal.")

    p_data = profiles[req.profile_key]
    directives_text = "\n".join(p_data["directives"]) + "\n"

    h_stmt = select(Host).where(Host.id == req.host_id)
    h_res = await db.execute(h_stmt)
    host = h_res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan")

    target_file = f"/etc/modsecurity/{req.profile_key}-exclusions.conf"
    remote_script = f"""
set -e
mkdir -p /etc/modsecurity
cat << 'EOF_MODSEC' > {target_file}
{directives_text}
EOF_MODSEC

if apache2ctl configtest 2>&1 | grep -q "Syntax OK" || apachectl -t 2>&1 | grep -q "Syntax OK"; then
    systemctl reload apache2 || systemctl reload httpd || true
    echo "SUCCESS: Profile applied and Apache reloaded"
else
    echo "ERROR: Apache configtest failed"
    exit 1
fi
"""

    ok, out = await execute_ssh_command(db, host_id=req.host_id, cmd=remote_script, run_as_root=True, timeout=20)
    if not ok or "ERROR" in out:
        # Fallback kirim via task queue jika SSH gagal
        payload = {
            "profile_key": req.profile_key,
            "profile_name": p_data["name"],
            "directives": directives_text
        }
        task = await queue_task(db, req.host_id, "modsec_apply_profile", payload)
        return {
            "status": "ok",
            "message": f"Profil WAF '{p_data['name']}' dikirim ke antrian agent (Task #{task.id}).",
            "task_id": task.id
        }

    audit = AuditLog(
        action="modsec_apply_profile",
        target_info=f"Profil: {p_data['name']} di Host: {host.hostname}",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Profil WAF '{p_data['name']}' berhasil diterapkan secara instan ke {host.hostname} ({target_file}) dan Apache2 telah direload.",
        "target_file": target_file
    }
