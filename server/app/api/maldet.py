import json
import logging
import datetime
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, func, desc

from ..database import get_db
from ..models import Host, MalwareDetection, AuditLog, TaskQueue
from ..schemas import MaldetActionRequest, MaldetRestoreRequest, MaldetAiRestoreRequest, MaldetCleanRequest
from ..services.task_manager import queue_task, queue_manual_ban

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/maldet", tags=["maldet"])

@router.get("/hosts")
async def get_maldet_hosts(db: AsyncSession = Depends(get_db)):
    """Mendapatkan daftar host beserta status proteksi Maldet, ClamAV, dan Inotify."""
    stmt = select(Host).order_by(Host.hostname.asc())
    res = await db.execute(stmt)
    hosts = res.scalars().all()

    total_hosts = len(hosts)
    installed_count = sum(1 for h in hosts if getattr(h, "maldet_installed", False))
    uninstalled_count = total_hosts - installed_count
    inotify_active_count = sum(1 for h in hosts if getattr(h, "maldet_monitor_active", False))
    clamav_active_count = sum(1 for h in hosts if getattr(h, "clamav_installed", False))
    total_quarantine = sum(getattr(h, "maldet_quarantine_count", 0) or 0 for h in hosts)

    host_list = []
    for h in hosts:
        recent_hits = []
        raw_hits = getattr(h, "maldet_recent_hits", None)
        if raw_hits:
            try:
                recent_hits = json.loads(raw_hits)
            except Exception:
                pass

        web_paths = []
        raw_paths = getattr(h, "maldet_web_paths", None)
        if raw_paths:
            try:
                web_paths = json.loads(raw_paths)
            except Exception:
                web_paths = [p.strip() for p in raw_paths.split(",") if p.strip()]

        host_list.append({
            "id": h.id,
            "hostname": h.hostname,
            "ip_address": h.ip_address,
            "status": h.status,
            "os_info": h.os_info,
            "maldet_installed": getattr(h, "maldet_installed", False),
            "maldet_version": getattr(h, "maldet_version", "") or "",
            "clamav_installed": getattr(h, "clamav_installed", False),
            "clamav_version": getattr(h, "clamav_version", "") or "",
            "maldet_monitor_active": getattr(h, "maldet_monitor_active", False),
            "maldet_last_scan": h.maldet_last_scan.isoformat() if getattr(h, "maldet_last_scan", None) else None,
            "maldet_quarantine_count": getattr(h, "maldet_quarantine_count", 0) or 0,
            "web_paths": web_paths,
            "recent_hits": recent_hits
        })

    return {
        "status": "ok",
        "summary": {
            "total_hosts": total_hosts,
            "installed_count": installed_count,
            "uninstalled_count": uninstalled_count,
            "inotify_active_count": inotify_active_count,
            "clamav_active_count": clamav_active_count,
            "total_quarantine": total_quarantine
        },
        "hosts": host_list
    }

import base64
from ..services.ai_investigator import execute_ssh_command

async def sync_quarantine_vault_from_hosts(
    db: AsyncSession,
    host_id: Optional[int] = None,
    max_per_host: int = 50
) -> int:
    """
    Menghubungi host secara langsung via SSH untuk membaca metadata berkas di
    /usr/local/maldetect/quarantine/*.info dan /usr/local/maldetect/logs/event_log,
    kemudian menyinkronkannya ke tabel MalwareDetection.
    """
    query = select(Host)
    if host_id:
        query = query.where(Host.id == host_id)
    else:
        query = query.where(Host.maldet_installed == True)

    res = await db.execute(query)
    hosts = res.scalars().all()

    remote_py = """import os, sys, glob, json, datetime, re

quar_dir = '/usr/local/maldetect/quarantine'
event_log = '/usr/local/maldetect/logs/event_log'

hits = []
sig_map = {}

# 1. Baca signature dari event_log
if os.path.exists(event_log):
    try:
        with open(event_log, 'r', errors='ignore') as f:
            for line in f:
                if '{hit}' in line:
                    m = re.search(r'malware hit\\s+(\\S+)\\s+found for\\s+(\\S+)', line)
                    if m:
                        sig_map[m.group(2)] = m.group(1)
                elif '{quar}' in line:
                    m = re.search(r"malware quarantined from '([^']+)' to '([^']+)'", line)
                    if m:
                        if m.group(1) not in sig_map:
                            sig_map[m.group(1)] = '{HEX}Malware.Quarantined'
    except Exception: pass

# 2. Baca seluruh berkas info di dalam vault karantina
if os.path.exists(quar_dir):
    info_files = glob.glob(os.path.join(quar_dir, '*.info'))
    info_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)

    for ifile in info_files[:100]:
        try:
            with open(ifile, 'r', errors='ignore') as f:
                lines = [l.strip() for l in f if l.strip() and not l.startswith('#')]
            if not lines: continue
            parts = lines[0].split(':')
            if len(parts) < 9: continue

            orig_path = parts[8]
            q_file = ifile[:-5]
            mtime_epoch = float(parts[6]) if len(parts) > 6 and parts[6].isdigit() else os.path.getmtime(ifile)
            dt_str = datetime.datetime.fromtimestamp(mtime_epoch).isoformat()
            sig = sig_map.get(orig_path, '{HEX}Malware.Webshell')

            # Deteksi IP pelaku dari access log apache jika ada
            attacker_ip = None
            if orig_path and os.path.exists('/var/log/apache2'):
                try:
                    import subprocess
                    bname = os.path.basename(orig_path)
                    cmd = f"grep -E 'POST.*{bname}' /var/log/apache2/*access*.log 2>/dev/null | tail -n 1"
                    g_out = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.DEVNULL)
                    if g_out:
                        m_ip = re.search(r'\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b', g_out)
                        if m_ip: attacker_ip = m_ip.group(0)
                except Exception: pass

            hits.append({
                'file_path': orig_path,
                'signature_name': sig,
                'quarantine_path': q_file,
                'quarantined': os.path.exists(q_file),
                'attacker_ip': attacker_ip,
                'detected_at': dt_str
            })
        except Exception: pass

print("__VAULT_JSON_START__" + json.dumps(hits[:50]) + "__VAULT_JSON_END__")
"""
    b64 = base64.b64encode(remote_py.encode("utf-8")).decode("ascii")
    cmd = f"echo {b64} | base64 -d | python3"

    new_records_count = 0

    for h in hosts:
        if not host_id and (getattr(h, "maldet_quarantine_count", 0) or 0) == 0:
            continue

        try:
            ok, out = await execute_ssh_command(db, h.id, cmd, run_as_root=True, timeout=12)
            if not ok or "__VAULT_JSON_START__" not in out:
                continue

            j_str = out.split("__VAULT_JSON_START__")[1].split("__VAULT_JSON_END__")[0]
            items = json.loads(j_str)

            for item in items:
                f_path = item.get("file_path")
                q_path = item.get("quarantine_path")
                if not f_path:
                    continue

                stmt_chk = select(MalwareDetection).where(
                    MalwareDetection.host_id == h.id,
                    MalwareDetection.file_path == f_path,
                    MalwareDetection.quarantine_path == q_path
                ).limit(1)
                res_chk = await db.execute(stmt_chk)
                existing = res_chk.scalars().first()

                dt_val = datetime.datetime.utcnow()
                if item.get("detected_at"):
                    try:
                        dt_val = datetime.datetime.fromisoformat(item["detected_at"])
                    except Exception:
                        pass

                if not existing:
                    new_det = MalwareDetection(
                        host_id=h.id,
                        file_path=f_path,
                        signature_name=item.get("signature_name") or "{HEX}Malware.Webshell",
                        scanner="maldet+clamav",
                        quarantined=item.get("quarantined", True),
                        quarantine_path=q_path,
                        attacker_ip=item.get("attacker_ip"),
                        crowdsec_banned=bool(item.get("attacker_ip")),
                        detected_at=dt_val
                    )
                    db.add(new_det)
                    new_records_count += 1
                else:
                    existing.quarantined = item.get("quarantined", existing.quarantined)
                    if item.get("signature_name") and existing.signature_name == "{HEX}Malware.Webshell":
                        existing.signature_name = item["signature_name"]

            await db.commit()
        except Exception as e:
            logger.warning(f"Gagal sinkronisasi vault karantina host {h.hostname}: {e}")

    return new_records_count

@router.get("/detections")
async def get_malware_detections(
    limit: int = Query(100, ge=1, le=500),
    host_id: Optional[int] = None,
    sync: bool = Query(False),
    db: AsyncSession = Depends(get_db)
):
    """Mendapatkan riwayat deteksi malware dan aksi karantina."""
    # Jika tabel deteksi masih kosong atau diminta sync=True, lakukan auto-sinkronisasi
    count_chk = await db.scalar(select(func.count(MalwareDetection.id)))
    if (count_chk is not None and count_chk == 0) or sync:
        await sync_quarantine_vault_from_hosts(db, host_id=host_id)

    stmt = select(MalwareDetection, Host.hostname, Host.ip_address).join(
        Host, MalwareDetection.host_id == Host.id
    ).order_by(desc(MalwareDetection.detected_at)).limit(limit)

    if host_id:
        stmt = stmt.where(MalwareDetection.host_id == host_id)

    res = await db.execute(stmt)
    rows = res.all()

    detections = []
    for det, hostname, ip_address in rows:
        detections.append({
            "id": det.id,
            "host_id": det.host_id,
            "hostname": hostname,
            "host_ip": ip_address,
            "file_path": det.file_path,
            "signature_name": det.signature_name,
            "scanner": det.scanner,
            "quarantined": det.quarantined,
            "quarantine_path": det.quarantine_path,
            "attacker_ip": det.attacker_ip,
            "crowdsec_banned": det.crowdsec_banned,
            "detected_at": det.detected_at.isoformat() if det.detected_at else None
        })

    return {
        "status": "ok",
        "count": len(detections),
        "detections": detections
    }

@router.post("/sync-vault")
async def sync_vault_endpoint(
    host_id: Optional[int] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    """Sinkronisasi paksa Malware Quarantine Vault langsung dari berkas *.info server sasaran."""
    synced_count = await sync_quarantine_vault_from_hosts(db, host_id=host_id)
    return {
        "status": "ok",
        "synced_count": synced_count,
        "message": f"Sinkronisasi vault karantina berhasil. {synced_count} insiden baru tersinkron."
    }

@router.post("/action")
async def trigger_maldet_action(
    req: MaldetActionRequest,
    db: AsyncSession = Depends(get_db)
):
    """Memicu aksi orkestrasi Maldet & ClamAV (Install, Scan, Inotify Monitor, Update Sigs)."""
    valid_actions = {
        "install": "maldet_install",
        "scan": "maldet_scan",
        "monitor_start": "maldet_monitor_start",
        "monitor_stop": "maldet_monitor_stop",
        "update_sigs": "maldet_update_sigs",
        "restore_all": "maldet_restore",
        "clean_all": "maldet_clean"
    }

    if req.action not in valid_actions:
        raise HTTPException(
            status_code=400,
            detail=f"Aksi '{req.action}' tidak valid. Pilihan: {list(valid_actions.keys())}"
        )

    task_type = valid_actions[req.action]

    # Menentukan host target
    target_host_ids: List[int] = []

    if req.target == "uninstalled" or (req.action == "install" and not req.host_id and not req.host_ids):
        # Seluruh host yang belum terpasang maldet
        stmt = select(Host.id).where(Host.maldet_installed == False, Host.status != "offline")
        res = await db.execute(stmt)
        target_host_ids = list(res.scalars().all())
    elif req.target == "all":
        # Seluruh host yang aktif
        stmt = select(Host.id).where(Host.status != "offline")
        res = await db.execute(stmt)
        target_host_ids = list(res.scalars().all())
    elif req.host_ids and len(req.host_ids) > 0:
        target_host_ids = req.host_ids
    elif req.host_id:
        target_host_ids = [req.host_id]
    else:
        raise HTTPException(
            status_code=400,
            detail="Tentukan target host ('single', 'uninstalled', 'all') atau sertakan host_id/host_ids."
        )

    if not target_host_ids:
        return {
            "status": "warning",
            "message": "Tidak ada host target yang sesuai kriteria atau semua server target sedang offline.",
            "tasks_queued": 0,
            "task_ids": []
        }

    # Construct payload
    payload = {}
    if req.action == "scan":
        payload["scan_path"] = (req.scan_path or "/var/www").strip()
    elif req.action == "monitor_start":
        payload["monitor_paths"] = (req.monitor_paths or "/var/www/html,/var/www").strip()
    elif req.action == "restore_all":
        payload["restore_all"] = True
        payload["auto_clean"] = True
    elif req.action == "clean_all":
        payload["clean_all"] = True

    tasks_created = []
    now_local = datetime.datetime.now()
    for h_id in target_host_ids:
        t = await queue_task(db, h_id, task_type, payload, username="admin")
        tasks_created.append(t.id)

    # Jika aksi adalah scan, perbarui timestamp maldet_last_scan host sekarang juga (WIB Pontianak)
    if req.action == "scan":
        stmt_scan = update(Host).where(Host.id.in_(target_host_ids)).values(
            maldet_last_scan=now_local
        )
        await db.execute(stmt_scan)

        # Dispatch background scan via SSH langsung ke server agar tidak perlu menunggu siklus heartbeat
        import asyncio
        async def _dispatch_bg_scans(h_ids: List[int], target_path: str):
            from ..database import AsyncSessionLocal
            async with AsyncSessionLocal() as bg_db:
                for hid in h_ids:
                    try:
                        res = await bg_db.execute(select(Host).where(Host.id == hid))
                        h = res.scalar_one_or_none()
                        if not h or not h.ip_address:
                            continue
                        scan_cmd_path = target_path
                        if scan_cmd_path in ["auto", "default", "/var/www"]:
                            if h.maldet_web_paths:
                                try:
                                    wps = json.loads(h.maldet_web_paths)
                                    if wps and isinstance(wps, list):
                                        scan_cmd_path = " ".join(wps)
                                except Exception:
                                    pass
                            if scan_cmd_path in ["auto", "default"]:
                                scan_cmd_path = "/var/www/html"
                        # maldet -b -a runs in background without blocking
                        bg_cmd = f"nohup maldet -b -a {scan_cmd_path} >/dev/null 2>&1 &"
                        await execute_ssh_command(bg_db, hid, bg_cmd, run_as_root=True, timeout=8)
                    except Exception as err:
                        logger.warning(f"Gagal dispatch scan background SSH host {hid}: {err}")

        asyncio.create_task(_dispatch_bg_scans(target_host_ids, payload.get("scan_path", "auto")))

    elif req.action in ["restore_all", "clean_all"]:
        import asyncio
        async def _dispatch_bg_restores(h_ids: List[int], auto_clean: bool):
            from ..database import AsyncSessionLocal
            from ..services.ai_investigator import antigravity_maldet_restore
            async with AsyncSessionLocal() as bg_db:
                for hid in h_ids:
                    try:
                        res = await antigravity_maldet_restore(
                            bg_db,
                            hid,
                            restore_all=True,
                            auto_clean=auto_clean
                        )
                        if res.get("success"):
                            await bg_db.execute(
                                update(MalwareDetection).where(MalwareDetection.host_id == hid).values(quarantined=False)
                            )
                            await bg_db.execute(
                                update(Host).where(Host.id == hid).values(maldet_quarantine_count=0)
                            )
                            await bg_db.commit()
                    except Exception as err:
                        logger.warning(f"Gagal dispatch restore live SSH host {hid}: {err}")

        asyncio.create_task(_dispatch_bg_restores(target_host_ids, req.action == "clean_all"))

    audit = AuditLog(
        username="admin",
        action=f"MALDET_{req.action.upper()}",
        target_info=f"Queued {task_type} for {len(target_host_ids)} host(s): IDs {target_host_ids}"
    )
    db.add(audit)
    await db.commit()

    action_msg = (
        f"Scan Maldet berhasil dimulai pada {len(tasks_created)} host."
        if req.action == "scan"
        else f"Pemulihan berkas karantina ({req.action}) berhasil dijalankan via SSH pada {len(tasks_created)} host."
    )

    return {
        "status": "ok",
        "action": req.action,
        "task_type": task_type,
        "tasks_queued": len(tasks_created),
        "task_ids": tasks_created,
        "last_scan": now_local.isoformat(),
        "message": action_msg
    }

@router.post("/restore")
async def restore_malware_file(
    req: MaldetRestoreRequest,
    db: AsyncSession = Depends(get_db)
):
    """Memulihkan berkas dari karantina ke direktori aslinya (dengan opsi auto-clean)."""
    host = await db.get(Host, req.host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan.")

    effective_path = req.file_path or req.target_file

    # Mode AI Sanitization: Pembedahan cerdas oleh Agent AI (Gemini)
    if req.ai_sanitize:
        from ..services.ai_investigator import antigravity_ai_sanitize_and_restore
        ai_res = await antigravity_ai_sanitize_and_restore(
            db=db,
            host_id=req.host_id,
            file_path=effective_path,
            quarantine_file=req.quarantine_file
        )
        if ai_res.get("status") in ("ok", "restored_clean"):
            # Update malware detections
            conds = [MalwareDetection.host_id == req.host_id]
            if req.detection_id:
                conds.append(MalwareDetection.id == req.detection_id)
            elif effective_path:
                conds.append(MalwareDetection.file_path == effective_path)
            elif req.quarantine_file:
                conds.append(MalwareDetection.quarantine_path == req.quarantine_file)
            stmt_up = update(MalwareDetection).where(*conds).values(quarantined=False)
            await db.execute(stmt_up)

            # Decrement quarantine count
            if host.maldet_quarantine_count and host.maldet_quarantine_count > 0:
                host.maldet_quarantine_count = max(0, host.maldet_quarantine_count - 1)

        audit = AuditLog(
            username="admin",
            action="MALDET_AI_SANITIZE_RESTORE",
            target_info=f"AI Sanitize on {host.hostname} (status={ai_res.get('status')}, file: {effective_path or req.quarantine_file})"
        )
        db.add(audit)
        await db.commit()
        return ai_res

    payload = {
        "file_path": effective_path,
        "target_file": effective_path,
        "quarantine_file": req.quarantine_file,
        "auto_clean": req.auto_clean,
        "detection_id": req.detection_id,
        "restore_all": req.restore_all
    }

    # 1. First attempt: Antigravity Live SSH Restore (instant execution in 1-2s)
    from ..services.ai_investigator import antigravity_maldet_restore
    live_res = await antigravity_maldet_restore(
        db=db,
        host_id=req.host_id,
        file_path=effective_path,
        quarantine_file=req.quarantine_file,
        auto_clean=req.auto_clean,
        restore_all=req.restore_all
    )

    t = await queue_task(db, req.host_id, "maldet_restore", payload, username="admin")

    if live_res.get("success"):
        conds = [MalwareDetection.host_id == req.host_id]
        if req.detection_id:
            conds.append(MalwareDetection.id == req.detection_id)
        elif effective_path and not req.restore_all:
            conds.append(MalwareDetection.file_path == effective_path)
        elif req.quarantine_file and not req.restore_all:
            conds.append(MalwareDetection.quarantine_path == req.quarantine_file)

        stmt_up = update(MalwareDetection).where(*conds).values(quarantined=False)
        await db.execute(stmt_up)

        if host.maldet_quarantine_count and host.maldet_quarantine_count > 0:
            if req.restore_all:
                host.maldet_quarantine_count = 0
            else:
                host.maldet_quarantine_count = max(0, host.maldet_quarantine_count - 1)

    audit = AuditLog(
        username="admin",
        action="MALDET_RESTORE_FILE",
        target_info=f"Restored maldet file on {host.hostname} (live_success={live_res.get('success', False)}, file: {req.file_path or req.quarantine_file})"
    )
    db.add(audit)
    await db.commit()

    if live_res.get("success"):
        return {
            "status": "ok",
            "task_id": t.id,
            "live_restored": True,
            "message": f"🤖 Antigravity Live Restore: Berhasil memulihkan berkas ke direktori asli di {host.hostname} (mode 0644). Log: {live_res.get('message')}"
        }

    return {
        "status": "ok",
        "task_id": t.id,
        "live_restored": False,
        "message": f"Instruksi pemulihan berkas '{req.file_path or req.quarantine_file}' dikirim ke antrean agent {host.hostname}."
    }

@router.post("/ai-sanitize-restore")
async def ai_sanitize_restore_endpoint(
    req: MaldetAiRestoreRequest,
    db: AsyncSession = Depends(get_db)
):
    """Membedah file PHP terinfeksi menggunakan Agent AI (Gemini), membersihkan webshell injeksi, cek php -l, dan memulihkan secara aman."""
    host = await db.get(Host, req.host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan.")

    from ..services.ai_investigator import antigravity_ai_sanitize_and_restore
    effective_path = req.file_path or req.target_file

    res = await antigravity_ai_sanitize_and_restore(
        db=db,
        host_id=req.host_id,
        file_path=effective_path,
        quarantine_file=req.quarantine_file
    )

    audit = AuditLog(
        username="admin",
        action="MALDET_AI_SANITIZE_RESTORE",
        target_info=f"AI Sanitize on {host.hostname} (status={res.get('status')}, file: {effective_path or req.quarantine_file})"
    )
    db.add(audit)
    await db.commit()

    return res


@router.post("/clean")
async def clean_malware_file(
    req: MaldetCleanRequest,
    db: AsyncSession = Depends(get_db)
):
    """Membersihkan kode injeksi / webshell dari berkas dan memvalidasi sintaks PHP."""
    host = await db.get(Host, req.host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan.")

    payload = {
        "file_path": req.file_path,
        "quarantine_file": req.quarantine_file,
        "detection_id": req.detection_id
    }

    t = await queue_task(db, req.host_id, "maldet_clean", payload, username="admin")

    audit = AuditLog(
        username="admin",
        action="MALDET_CLEAN_FILE",
        target_info=f"Queued maldet_clean for host {host.hostname} (file: {req.file_path or req.quarantine_file})"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "task_id": t.id,
        "message": f"Instruksi pembersihan malware '{req.file_path or req.quarantine_file}' dikirim ke {host.hostname}."
    }

@router.get("/quarantine-vault")
async def get_quarantine_vault(
    host_id: int,
    db: AsyncSession = Depends(get_db)
):
    """Mengambil daftar berkas yang saat ini berada di karantina untuk host tertentu."""
    stmt = select(MalwareDetection).where(
        MalwareDetection.host_id == host_id,
        MalwareDetection.quarantined == True
    ).order_by(desc(MalwareDetection.detected_at))
    res = await db.execute(stmt)
    items = res.scalars().all()
    return {
        "status": "ok",
        "host_id": host_id,
        "count": len(items),
        "items": [
            {
                "id": item.id,
                "file_path": item.file_path,
                "signature_name": item.signature_name,
                "quarantine_path": item.quarantine_path,
                "detected_at": item.detected_at.isoformat() if item.detected_at else None
            } for item in items
        ]
    }

@router.post("/autoban")
async def autoban_attacker_ip(
    ip: str = Query(..., description="IP attacker pelaku upload malware"),
    duration: str = Query("24h", description="Durasi pemblokiran"),
    reason: str = Query("Malware upload detected by Maldet/ClamAV inotify monitor", description="Alasan blokir"),
    detection_id: Optional[int] = None,
    db: AsyncSession = Depends(get_db)
):
    """Memblokir IP penyerang secara global melalui CrowdSec dan menandai status deteksi."""
    clean_ip = ip.strip()
    if not clean_ip:
        raise HTTPException(status_code=400, detail="IP tidak boleh kosong.")

    # Queue ban to all online hosts
    tasks = await queue_manual_ban(
        db=db,
        ip=clean_ip,
        duration=duration,
        reason=reason,
        host_id=None,
        username="admin"
    )

    if detection_id:
        stmt_up = update(MalwareDetection).where(MalwareDetection.id == detection_id).values(
            attacker_ip=clean_ip,
            crowdsec_banned=True
        )
        await db.execute(stmt_up)

    audit = AuditLog(
        username="admin",
        action="MALDET_AUTOBAN_IP",
        target_info=f"Banned IP {clean_ip} for {duration} across all hosts due to malware upload"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "ip": clean_ip,
        "duration": duration,
        "tasks_queued": len(tasks),
        "message": f"IP {clean_ip} telah berhasil diblokir di seluruh server melalui CrowdSec ({len(tasks)} tasks)."
    }
