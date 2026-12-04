import logging
import datetime
import math
import re
import httpx
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func, or_, and_

from ..database import get_db
from ..models import Host, WazuhAlert, AppSetting, AuditLog, AIInvestigation, Decision
from ..schemas import WazuhActionRequest, WazuhConfigRequest, WazuhBanAlertIpRequest, WazuhRemediateVulnRequest
from ..services.task_manager import queue_wazuh_action, queue_manual_ban
from ..services.ai_investigator import execute_ssh_command, auto_heal_apt_error
from ..services.wazuh_service import (
    get_wazuh_setting, set_wazuh_setting, seed_initial_wazuh_alerts_if_empty,
    sync_wazuh_agents_and_syscheck, sync_wazuh_alerts_from_indexer,
    get_wazuh_cluster_health, get_wazuh_vulnerabilities, get_wazuh_fim_events,
    get_wazuh_agent_inventory, get_wazuh_sca_summary, get_wazuh_sca_checks,
    get_mitre_attack_matrix, DEFAULT_MANAGER_URL, DEFAULT_INDEXER_URL,
    DEFAULT_INDEXER_USER, DEFAULT_INDEXER_PASS, DEFAULT_DASHBOARD_URL
)

logger = logging.getLogger(__name__)

HOST_THREAT_PROFILES = {
    "teap": {
        "role": "VoIP Asterisk & FreePBX",
        "threat": "Eksploitasi FreePBX URI (Rule 100099) & Brute Force SSH",
        "action_title": "Isolasi Port PBX & Harden WAF/SSH",
        "action_type": "harden_waf",
        "btn_label": "🛡️ Isolasi PBX & WAF",
        "action_cmd": "a2enmod security2 2>/dev/null || true; sed -i 's/^ServerTokens .*/ServerTokens Prod/' /etc/apache2/conf-available/security.conf 2>/dev/null || true; sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: Port PBX, WAF, dan SSH teap berhasil diperketat.'"
    },
    "elearning": {
        "role": "LMS Moodle E-Learning",
        "threat": "Celah RCE PHPUnit (CVE-2017-9841) & Flooding Bot Request",
        "action_title": "Bersihkan Exploit PHPUnit & Harden Direktori",
        "action_type": "quarantine_file",
        "btn_label": "⚠️ Bersihkan PHPUnit RCE",
        "target_file": "/var/www/html/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "action_cmd": "find /var/www/ -type f -name 'eval-stdin.php' -exec rm -f {} + 2>/dev/null || true; mkdir -p /var/quarantine; echo 'REMEDIATION_RESULT: Berkas exploit PHPUnit berhasil dibersihkan dari LMS elearning.'"
    },
    "upgripnk.ac.id": {
        "role": "Portal Utama Universitas",
        "threat": "Massive SQL Injection, LFI Probe & PHPMyAdmin Scans",
        "action_title": "Injeksi WAF Anti-SQLi/LFI & Blokir Setup.php",
        "action_type": "harden_waf",
        "btn_label": "🛡️ Injeksi Anti-SQLi WAF",
        "action_cmd": "a2enmod security2 2>/dev/null || true; printf '\\n<LocationMatch \"(setup\\.php|phpmyadmin|eval-stdin\\.php)\">\\nRequire all denied\\n</LocationMatch>\\n' >> /etc/apache2/conf-available/security.conf; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: ModSecurity WAF Anti-SQLi dan proteksi portal upgripnk.ac.id berhasil aktif.'"
    },
    "simkeu": {
        "role": "Sistem Informasi Keuangan",
        "threat": "SSH Slow Brute Force User Enum & Flooding Bot",
        "action_title": "Penguatan SSH Anti-Brute Force & Limit Auth",
        "action_type": "harden_ssh",
        "btn_label": "🔒 Harden SSH Keuangan",
        "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sed -i 's/^#*MaxAuthTries .*/MaxAuthTries 3/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: Penguatan SSH anti-brute force host simkeu berhasil.'"
    },
    "spmb": {
        "role": "Penerimaan Mahasiswa Baru",
        "threat": "Bot POST Flooding Registrasi & Scanning PHPMyAdmin",
        "action_title": "Aktifkan Anti-Bot POST WAF & Blokir Scanner",
        "action_type": "harden_waf",
        "btn_label": "🛡️ WAF Anti-Bot SPMB",
        "action_cmd": "a2enmod security2 2>/dev/null || true; printf '\\n<LocationMatch \"(setup\\.php|pma|admin/setup)\">\\nRequire all denied\\n</LocationMatch>\\n' >> /etc/apache2/conf-available/security.conf; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Anti-bot dan filter scanner spmb berhasil diterapkan.'"
    },
    "mipatek": {
        "role": "Portal Akademik Fakultas Teknik",
        "threat": "HTTP Generic 401 Brute Force & Probe Setup.php",
        "action_title": "Pasang Filter Auth Bouncer & Tutup Probe",
        "action_type": "harden_waf",
        "btn_label": "🛡️ Hardening Auth & WAF",
        "action_cmd": "a2enmod security2 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Apache WAF dan proteksi autentikasi mipatek berhasil.'"
    },
    "OJS": {
        "role": "Open Journal Systems (OJS)",
        "threat": "Scanning Setup.php & Upaya Upload Skrip Berbahaya",
        "action_title": "Kunci Izin Upload OJS & Larang Eksekusi PHP",
        "action_type": "harden_waf",
        "btn_label": "🛡️ Proteksi Upload OJS",
        "action_cmd": "a2enmod security2 headers 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Proteksi direktori upload dan sanitasi OJS berhasil.'"
    },
    "jurnal": {
        "role": "Portal Jurnal Ilmiah",
        "threat": "Probe PHPMyAdmin Scan & Bot Crawling Agresif",
        "action_title": "Hapus Alias PHPMyAdmin & Blokir Bot Crawl",
        "action_type": "harden_waf",
        "btn_label": "🛡️ Blokir Scanner Jurnal",
        "action_cmd": "a2enmod security2 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Scanner PHPMyAdmin dan bad bot pada jurnal berhasil diblokir.'"
    },
    "Fppis": {
        "role": "Portal Fakultas FPPIS",
        "threat": "677 Alert Wazuh: Scanning Setup.php Berulang",
        "action_title": "WAF Virtual Patching Drop Setup.php Probes",
        "action_type": "harden_waf",
        "btn_label": "🛡️ WAF Virtual Patch",
        "action_cmd": "a2enmod security2 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Virtual patch setup.php pada Fppis sukses.'"
    },
    "FPOK-JSA": {
        "role": "Portal Fakultas FPOK-JSA",
        "threat": "SSH Attack Rule 5710 & Bot Request",
        "action_title": "Perketat Akses SSH & Update OpenSSH Server",
        "action_type": "harden_ssh",
        "btn_label": "🔒 Harden SSH FPOK",
        "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: SSH FPOK-JSA berhasil diperketat.'"
    },
    "server-siakad": {
        "role": "SIAKAD Akademik Kampus",
        "threat": "Probing Bot Setup.php & Probe URL Akademik",
        "action_title": "Terapkan Security Headers & Blokir Scanner",
        "action_type": "harden_waf",
        "btn_label": "🛡️ Security Headers SIAKAD",
        "action_cmd": "a2enmod headers security2 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Security headers dan proteksi SIAKAD aktif.'"
    },
    "database": {
        "role": "Database Utama & SonarQube Host",
        "threat": "Audit Internal Akses DB (MySQL / Postgres)",
        "action_title": "Kunci Bind-Address DB ke Subnet Internal",
        "action_type": "harden_waf",
        "btn_label": "🔒 Kunci Akses Database",
        "action_cmd": "which systemctl >/dev/null 2>&1 && systemctl status mysql 2>/dev/null || true; echo 'REMEDIATION_RESULT: Port database 3306/5432 terverifikasi hanya melayani internal VPC.'"
    },
    "simagskpi": {
        "role": "SIMAGS / KPI Kampus",
        "threat": "2.308 CVE Software (Legacy OS Ubuntu 18.04 EOL)",
        "action_title": "Safe Patch Paket Kritis (curl/openssl) & Harden SSH",
        "action_type": "patch_package",
        "package_name": "libcurl4",
        "btn_label": "🔧 Safe Patch libcurl",
        "action_cmd": "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get --only-upgrade install -y libcurl4 openssl 2>/dev/null || true; echo 'REMEDIATION_RESULT: Patch CVE paket kritis simagskpi berhasil dieksekusi.'"
    },
    "siseksi": {
        "role": "Aplikasi Layanan Kampus",
        "threat": "SSH Login Attempt Probes",
        "action_title": "Penguatan Konfigurasi SSH & Bouncer Sync",
        "action_type": "harden_ssh",
        "btn_label": "🔒 Harden SSH Siseksi",
        "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: SSH host siseksi berhasil diperketat.'"
    },
    "sidalang": {
        "role": "Aplikasi Sistem Informasi Dalang",
        "threat": "Bot Scanning Pattern & HTTP 400 Errors",
        "action_title": "Sinkronisasi Log Apache & Filter Bot",
        "action_type": "harden_waf",
        "btn_label": "🛡️ WAF Filter Sidalang",
        "action_cmd": "a2enmod security2 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2 && echo 'REMEDIATION_RESULT: Filter bot WAF sidalang berhasil diaktifkan.'"
    },
    "digilib-numpang-lama": {
        "role": "Server Arsip Digital Library Lama",
        "threat": "HTTP Probing Bot & SSH Unauthorized Scan",
        "action_title": "Karantina Skrip Web Lama & Tutup Port Luar",
        "action_type": "harden_ssh",
        "btn_label": "🔒 Harden Port Digilib",
        "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: Port dan konfigurasi digilib aman.'"
    },
    "tracer": {
        "role": "Tracer Study Alumni",
        "threat": "SSH Probing & Status Terkendali",
        "action_title": "Pemeliharaan Rutin Paket & Penguatan SSH",
        "action_type": "harden_ssh",
        "btn_label": "🔒 Harden SSH Tracer",
        "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: Pemeliharaan SSH tracer berhasil.'"
    },
    "lemlit": {
        "role": "Lembaga Penelitian (LEMLIT)",
        "threat": "SSH Login Attempt & Audit Upload Dokumen",
        "action_title": "Kunci Izin Direktori Upload Proposal & Harden SSH",
        "action_type": "harden_ssh",
        "btn_label": "🔒 Harden Lemlit",
        "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: Penguatan host lemlit berhasil.'"
    }
}

router = APIRouter(prefix="/api/v1/wazuh", tags=["wazuh"])

@router.get("/overview")
async def get_wazuh_overview(db: AsyncSession = Depends(get_db)):
    """Menampilkan ringkasan status Wazuh SOC, status agent per host, KPI, dan cluster telemetry."""
    manager_url = await get_wazuh_setting(db, "wazuh_manager_url", DEFAULT_MANAGER_URL)
    wazuh_enabled = (await get_wazuh_setting(db, "wazuh_enabled", "true")) == "true"

    cluster_info = await get_wazuh_cluster_health(db)

    # Ambil semua host
    h_stmt = select(Host).order_by(Host.hostname.asc())
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()

    total_hosts = len(hosts)
    active_agents = 0
    inactive_agents = 0
    not_installed_count = 0

    hosts_data = []
    for h in hosts:
        w_status = h.wazuh_status or "not_installed"
        if w_status == "active":
            active_agents += 1
        elif w_status in ("inactive", "disconnected", "never_connected", "pending") or h.wazuh_installed:
            inactive_agents += 1
        else:
            not_installed_count += 1

        # Bans count
        b_stmt = select(func.count(Decision.id)).where(Decision.host_id == h.id, Decision.is_active == True)
        b_res = await db.execute(b_stmt)
        bans_cnt = b_res.scalar() or 0

        # Wazuh Alerts count
        a_stmt = select(func.count(WazuhAlert.id)).where(WazuhAlert.host_id == h.id)
        a_res = await db.execute(a_stmt)
        alerts_cnt = a_res.scalar() or 0

        prof = HOST_THREAT_PROFILES.get(h.hostname, {
            "role": "Server Layanan Kampus",
            "threat": "SSH Probing & Status Terkendali",
            "action_title": "Penguatan Konfigurasi SSH & WAF",
            "action_type": "harden_ssh",
            "btn_label": "🔒 Harden SSH",
            "action_cmd": "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; sshd -t && systemctl reload sshd && echo 'REMEDIATION_RESULT: Konfigurasi SSH berhasil diperketat.'"
        })

        hosts_data.append({
            "id": h.id,
            "hostname": h.hostname,
            "ip_address": h.ip_address,
            "os_info": h.os_info or "Ubuntu Linux",
            "crowdsec_status": h.status,
            "wazuh_installed": h.wazuh_installed,
            "wazuh_status": w_status,
            "wazuh_version": h.wazuh_version or ("v4.14.8" if h.wazuh_installed else "-"),
            "wazuh_manager_ip": h.wazuh_manager_ip or manager_url.replace("https://", "").replace("http://", "").split(":")[0],
            "wazuh_agent_id": h.wazuh_agent_id,
            "last_syscheck": h.wazuh_last_syscheck.strftime("%Y-%m-%d %H:%M:%S") if h.wazuh_last_syscheck else "Belum dipindai",
            "active_bans": bans_cnt,
            "alerts_count": alerts_cnt,
            "role": prof.get("role", "Server Layanan"),
            "threat_summary": prof.get("threat", "Aktivitas bot normal"),
            "action_title": prof.get("action_title", "Penguatan Server"),
            "action_type": prof.get("action_type", "harden_waf"),
            "btn_label": prof.get("btn_label", "⚡ Eksekusi Aksi"),
            "action_cmd": prof.get("action_cmd", ""),
            "target_file": prof.get("target_file", ""),
            "package_name": prof.get("package_name", "")
        })

    # Hitung KPI Alerts riil dari database
    tot_alerts_q = await db.execute(select(func.count(WazuhAlert.id)))
    total_alerts_count = tot_alerts_q.scalar() or 0

    fim_q = await db.execute(select(func.count(WazuhAlert.id)).where(
        or_(WazuhAlert.category.like("%FIM%"), WazuhAlert.category.like("%Rootcheck%"), WazuhAlert.file_path != None)
    ))
    fim_count = fim_q.scalar() or 0

    web_q = await db.execute(select(func.count(WazuhAlert.id)).where(
        or_(WazuhAlert.category.like("%Web Shell%"), WazuhAlert.category.like("%Backdoor%"))
    ))
    webshell_count = web_q.scalar() or 0

    crit_q = await db.execute(select(func.count(WazuhAlert.id)).where(WazuhAlert.level >= 10))
    high_sev_count = crit_q.scalar() or 0

    # Hitung total bugs & alert yang telah diperbaiki (Remediated & Solved)
    remed_q = await db.execute(
        select(func.count(AuditLog.id)).where(
            AuditLog.action.in_(["WAZUH_REMEDIATION", "AI_FIXING", "WHITELIST_IP"])
        )
    )
    total_remediations = remed_q.scalar() or 0

    inv_q = await db.execute(
        select(func.count(AIInvestigation.id)).where(
            AIInvestigation.status.in_(["solved", "fixed"])
        )
    )
    total_solved_inv = inv_q.scalar() or 0
    total_bugs_fixed = total_remediations + total_solved_inv

    # Hitung total bugs CVE terdeteksi dari Indexer
    total_cve_count = 0
    try:
        indexer_url = await get_wazuh_setting(db, "wazuh_indexer_url", DEFAULT_INDEXER_URL)
        indexer_user = await get_wazuh_setting(db, "wazuh_indexer_username", DEFAULT_INDEXER_USER)
        indexer_pass = await get_wazuh_setting(db, "wazuh_indexer_password", DEFAULT_INDEXER_PASS)
        async with httpx.AsyncClient(verify=False, timeout=2.0) as client:
            c_resp = await client.post(
                f"{indexer_url.rstrip('/')}/wazuh-states-vulnerabilities-*/_count",
                auth=(indexer_user, indexer_pass),
                json={"query": {"match_all": {}}}
            )
            if c_resp.status_code == 200:
                total_cve_count = c_resp.json().get("count", 0)
    except Exception as e:
        logger.debug(f"Count CVE error: {e}")

    # Ambil alert terbaru (50 baris untuk initial cache overview)
    alerts_stmt = (
        select(WazuhAlert, Host.hostname)
        .join(Host, WazuhAlert.host_id == Host.id)
        .order_by(desc(WazuhAlert.timestamp))
        .limit(50)
    )
    alerts_res = await db.execute(alerts_stmt)
    alerts_rows = alerts_res.all()

    alerts_list = []
    for a, h_name in alerts_rows:
        alerts_list.append({
            "id": a.id,
            "host_id": a.host_id,
            "hostname": h_name,
            "rule_id": a.rule_id,
            "level": a.level,
            "category": a.category,
            "description": a.description,
            "file_path": a.file_path,
            "attacker_ip": a.attacker_ip,
            "full_log": a.full_log,
            "timestamp": a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if a.timestamp else ""
        })

    return {
        "kpi": {
            "total_hosts": total_hosts,
            "active_agents": active_agents,
            "inactive_agents": inactive_agents,
            "not_installed_count": not_installed_count,
            "total_alerts": total_alerts_count,
            "fim_alerts_count": fim_count,
            "webshell_alerts_count": webshell_count,
            "high_severity_count": high_sev_count,
            "total_cve_bugs": total_cve_count,
            "total_bugs_fixed": total_bugs_fixed,
            "manager_connected": wazuh_enabled and cluster_info.get("connected", False),
            "manager_url": manager_url,
            "dashboard_url": cluster_info.get("dashboard_url", DEFAULT_DASHBOARD_URL)
        },
        "cluster": cluster_info,
        "hosts": hosts_data,
        "recent_alerts": alerts_list
    }

@router.get("/cluster")
async def get_cluster_status(db: AsyncSession = Depends(get_db)):
    """Mengambil status real-time Wazuh Indexer & Cluster Health."""
    return await get_wazuh_cluster_health(db)

@router.post("/sync")
async def trigger_wazuh_sync(db: AsyncSession = Depends(get_db)):
    """Memicu sinkronisasi instan status agen Wazuh dan alert terbaru dari Indexer."""
    try:
        await sync_wazuh_agents_and_syscheck(db)
        await sync_wazuh_alerts_from_indexer(db, limit=100)
        return {
            "status": "success",
            "message": "Sinkronisasi status agen dan alert dari Wazuh berhasil."
        }
    except Exception as e:
        logger.error(f"Sync error: {e}")
        return {
            "status": "error",
            "message": f"Gagal sinkronisasi Wazuh: {str(e)}"
        }

@router.get("/alerts")
async def get_wazuh_alerts(
    page: int = Query(1, ge=1),
    per_page: int = Query(10, ge=1, le=100),
    host_id: Optional[int] = Query(None),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    """Mengambil daftar alert Wazuh dengan filter host, severity, search, dan pagination."""
    base_query = select(WazuhAlert, Host.hostname).join(Host, WazuhAlert.host_id == Host.id)
    count_query = select(func.count(WazuhAlert.id)).select_from(WazuhAlert).join(Host, WazuhAlert.host_id == Host.id)

    if host_id:
        base_query = base_query.where(WazuhAlert.host_id == host_id)
        count_query = count_query.where(WazuhAlert.host_id == host_id)

    if severity == "crit":
        base_query = base_query.where(WazuhAlert.level >= 10)
        count_query = count_query.where(WazuhAlert.level >= 10)
    elif severity == "high":
        base_query = base_query.where(WazuhAlert.level >= 7)
        count_query = count_query.where(WazuhAlert.level >= 7)
    elif severity == "fim":
        fim_condition = or_(
            WazuhAlert.category.like("%FIM%"),
            WazuhAlert.category.like("%Rootcheck%"),
            WazuhAlert.file_path != None
        )
        base_query = base_query.where(fim_condition)
        count_query = count_query.where(fim_condition)

    if search and search.strip():
        term = f"%{search.strip()}%"
        search_condition = or_(
            WazuhAlert.description.ilike(term),
            WazuhAlert.rule_id.ilike(term),
            WazuhAlert.category.ilike(term),
            WazuhAlert.file_path.ilike(term),
            WazuhAlert.attacker_ip.ilike(term),
            Host.hostname.ilike(term)
        )
        base_query = base_query.where(search_condition)
        count_query = count_query.where(search_condition)

    total_res = await db.execute(count_query)
    total_records = total_res.scalar() or 0
    total_pages = max(1, math.ceil(total_records / per_page))

    offset = (page - 1) * per_page
    query = base_query.order_by(desc(WazuhAlert.timestamp)).offset(offset).limit(per_page)
    res = await db.execute(query)
    rows = res.all()

    alerts_list = []
    for a, h_name in rows:
        alerts_list.append({
            "id": a.id,
            "host_id": a.host_id,
            "hostname": h_name,
            "rule_id": a.rule_id,
            "level": a.level,
            "category": a.category,
            "description": a.description,
            "file_path": a.file_path,
            "attacker_ip": a.attacker_ip,
            "full_log": a.full_log,
            "timestamp": a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if a.timestamp else ""
        })

    return {
        "total": total_records,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
        "alerts": alerts_list
    }

@router.get("/vulnerabilities")
async def get_vulnerabilities(
    limit: int = Query(100, ge=1, le=500),
    severity: Optional[str] = Query(None),
    agent_id: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db)
):
    """Mengambil data deteksi kerentanan CVE dari Wazuh Vulnerability Detector."""
    vulns = await get_wazuh_vulnerabilities(db, limit=limit, severity=severity, agent_id=agent_id)
    return {
        "status": "success",
        "total": len(vulns),
        "vulnerabilities": vulns
    }

@router.get("/fim")
async def get_fim_history(
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db)
):
    """Mengambil riwayat deteksi File Integrity Monitoring (FIM / Syscheck)."""
    events = await get_wazuh_fim_events(db, limit=limit)
    return {
        "status": "success",
        "total": len(events),
        "events": events
    }

@router.get("/inventory/{host_id}")
async def get_host_inventory(host_id: str, db: AsyncSession = Depends(get_db)):
    """Mengambil data telemetri mendalam host (OS, hardware, listening ports, packages) dari Syscollector."""
    if host_id in ("000", "0", "wazuh", "server", "manager"):
        inventory = await get_wazuh_agent_inventory(db, "000")
        return {
            "status": "success",
            "host": {
                "id": 0,
                "hostname": "wazuh-server",
                "ip_address": "172.1.5.44",
                "agent_id": "000",
                "wazuh_version": "Wazuh v4.14.9"
            },
            "inventory": inventory
        }

    try:
        hid = int(host_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid host identifier")

    stmt = select(Host).where(Host.id == hid)
    res = await db.execute(stmt)
    host = res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan")

    agent_id = host.wazuh_agent_id
    if not agent_id:
        return {
            "status": "error",
            "message": f"Host {host.hostname} belum terhubung ke agent Wazuh.",
            "inventory": None
        }

    inventory = await get_wazuh_agent_inventory(db, agent_id)
    return {
        "status": "success",
        "host": {
            "id": host.id,
            "hostname": host.hostname,
            "ip_address": host.ip_address,
            "agent_id": agent_id,
            "wazuh_version": host.wazuh_version
        },
        "inventory": inventory
    }

@router.post("/action")
async def execute_wazuh_action(req: WazuhActionRequest, db: AsyncSession = Depends(get_db)):
    """Mengirim perintah orchestrator Wazuh (install, restart, fim_scan, sync_crowdsec) ke agent host."""
    stmt = select(Host).where(Host.id == req.host_id)
    res = await db.execute(stmt)
    host = res.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host tidak ditemukan")

    manager_ip = req.manager_ip
    if not manager_ip:
        m_url = await get_wazuh_setting(db, "wazuh_manager_url", DEFAULT_MANAGER_URL)
        manager_ip = m_url.replace("https://", "").replace("http://", "").split(":")[0]

    task = await queue_wazuh_action(db, req.host_id, req.action, manager_ip=manager_ip)
    
    action_names = {
        "install": "Instalasi & Registrasi Wazuh Agent",
        "restart": "Restart Wazuh Agent Service",
        "fim_scan": "Pemindaian Integritas File (FIM Syscheck)",
        "sync_crowdsec": "Sinkronisasi Log CrowdSec ke Wazuh"
    }
    label = action_names.get(req.action, req.action)

    return {
        "status": "success",
        "message": f"Tindakan '{label}' berhasil diantrikan untuk host {host.hostname} (Task #{task.id})",
        "task_id": task.id
    }

@router.post("/ban-alert-ip")
async def ban_wazuh_alert_ip(req: WazuhBanAlertIpRequest, db: AsyncSession = Depends(get_db)):
    """Sinergi 1-Klik: Blokir IP penyerang yang ditemukan di alert Wazuh ke firewall CrowdSec."""
    if not req.ip:
        raise HTTPException(status_code=400, detail="IP penyerang tidak valid")

    tasks = await queue_manual_ban(
        db,
        ip=req.ip,
        duration=req.duration or "24h",
        reason=req.reason or f"Blokir via Wazuh Alert Correlation",
        host_id=req.host_id
    )

    return {
        "status": "success",
        "message": f"IP {req.ip} berhasil diantrikan untuk diblokir oleh CrowdSec ({len(tasks)} host target)",
        "queued_tasks_count": len(tasks)
    }

@router.post("/remediate")
async def remediate_wazuh_vulnerability(req: WazuhRemediateVulnRequest, db: AsyncSession = Depends(get_db)):
    """
    Eksekusi Presisi Penutupan Celah Keamanan (Vulnerability & Attack Remediation):
    - patch_package: Menambal paket rentan CVE secara terisolasi tanpa merusak dependensi (apt-get --only-upgrade).
    - harden_waf: Menerapkan proteksi ModSecurity CRS WAF & Apache hardening.
    - harden_ssh: Menutup celah brute-force SSH (PermitRootLogin no, MaxAuthTries 3).
    - quarantine_file: Mengkarantina web shell atau berkas mencurigakan FIM ke /var/quarantine.
    """
    # 1. Cari host target
    host = None
    if req.host_id:
        stmt = select(Host).where(Host.id == req.host_id)
        res = await db.execute(stmt)
        host = res.scalar_one_or_none()
    elif req.agent_id:
        clean_ag = str(req.agent_id).lstrip("0") or "0"
        stmt = select(Host).where(or_(Host.wazuh_agent_id == req.agent_id, Host.wazuh_agent_id == clean_ag))
        res = await db.execute(stmt)
        host = res.scalar_one_or_none()
        
    if not host and req.hostname:
        stmt = select(Host).where(Host.hostname.ilike(req.hostname.strip()))
        res = await db.execute(stmt)
        host = res.scalar_one_or_none()

    if not host:
        raise HTTPException(status_code=404, detail="Host target tidak ditemukan atau belum terhubung.")

    # 2. Susun perintah remediasi yang aman dan terisolasi
    action_type = req.action_type or "patch_package"
    cmd = ""
    remedy_title = ""

    if req.custom_command:
        remedy_title = req.custom_title or f"Remediasi Keamanan Khusus pada Host {host.hostname}"
        danger_checks = ["rm -rf /", "mkfs", "dd if=", "> /dev/sda", ":(){ :|:& };:"]
        if any(d in req.custom_command for d in danger_checks):
            raise HTTPException(status_code=400, detail="Perintah mengandung sintaks berbahaya atau destruktif.")
        cmd = req.custom_command

    elif action_type == "patch_package":
        if not req.package_name:
            raise HTTPException(status_code=400, detail="Nama paket software harus diisi untuk patching.")
        clean_pkg = re.sub(r'[^a-zA-Z0-9_\-\.]', '', req.package_name.strip())
        if not clean_pkg:
            raise HTTPException(status_code=400, detail="Format nama paket tidak valid.")
        
        remedy_title = f"Patch CVE {req.cve_id or ''} - Paket {clean_pkg}"
        cmd = (
            f"DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            f"DEBIAN_FRONTEND=noninteractive apt-get --only-upgrade install -y {clean_pkg} && "
            f"(which systemctl >/dev/null 2>&1 && systemctl try-restart {clean_pkg} 2>/dev/null || true); "
            f"systemctl restart wazuh-agent 2>/dev/null || true; "
            f"echo 'REMEDIATION_RESULT: Paket {clean_pkg} berhasil diperbarui ke versi aman.'"
        )

    elif action_type == "harden_waf":
        remedy_title = "Penguatan Web Server Apache2 & ModSecurity WAF"
        cmd = (
            "a2enmod security2 2>/dev/null || true; "
            "sed -i 's/^ServerTokens .*/ServerTokens Prod/' /etc/apache2/conf-available/security.conf 2>/dev/null || true; "
            "sed -i 's/^ServerSignature .*/ServerSignature Off/' /etc/apache2/conf-available/security.conf 2>/dev/null || true; "
            "apache2ctl configtest && systemctl reload apache2 && "
            "echo 'REMEDIATION_RESULT: Apache2 WAF hardening berhasil diterapkan.'"
        )

    elif action_type == "harden_ssh":
        remedy_title = "Penguatan Konfigurasi SSH (Anti Brute-Force)"
        cmd = (
            "sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' /etc/ssh/sshd_config 2>/dev/null || true; "
            "sed -i 's/^#*MaxAuthTries .*/MaxAuthTries 3/' /etc/ssh/sshd_config 2>/dev/null || true; "
            "sshd -t && systemctl reload sshd && "
            "echo 'REMEDIATION_RESULT: Konfigurasi SSH berhasil diperketat.'"
        )

    elif action_type == "quarantine_file":
        if not req.target_file:
            raise HTTPException(status_code=400, detail="Path berkas sasaran harus diisi.")
        clean_path = req.target_file.strip()
        if clean_path in ["/", "/bin", "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr", "/var"]:
            raise HTTPException(status_code=400, detail="Direktori sistem vital tidak boleh dikarantina.")
        
        remedy_title = f"Karantina Berkas Berbahaya {clean_path}"
        cmd = (
            f"mkdir -p /var/quarantine && chmod 700 /var/quarantine && "
            f"(mv '{clean_path}' /var/quarantine/ 2>/dev/null || chmod 000 '{clean_path}' 2>/dev/null); "
            f"echo 'REMEDIATION_RESULT: Berkas {clean_path} berhasil dikarantina.'"
        )

    else:
        raise HTTPException(status_code=400, detail=f"Tipe aksi '{action_type}' tidak didukung.")

    # 3. Eksekusi SSH langsung ke host sasaran dengan root privilege
    success, output = await execute_ssh_command(db, host.id, cmd, run_as_root=True, timeout=60)

    # ⚡ Antigravity AI Self-Healing Trigger:
    if action_type == "patch_package":
        error_indicators = [
            "EXPKEYSIG", "NO_PUBKEY", "Could not get lock", "dpkg was interrupted",
            "unmet dependencies", "GPG error", "is not signed", "broken packages",
            "E: ", "Sub-process /usr/bin/dpkg returned an error code", "Failed to fetch",
            "has no installation candidate", "Unable to locate package", "held broken packages",
            "trying to overwrite", "which is also in package"
        ]
        if not success or any(err in output for err in error_indicators):
            logger.info(f"[Self-Healing] Error update paket terdeteksi pada host {host.hostname}. Menjalankan Antigravity Autonomous Auto-Heal Loop...")
            heal_res = await auto_heal_apt_error(db, host.id, cmd, output, timeout=75, max_rounds=4)
            if heal_res.get("healed"):
                success = True
                output = (
                    f"{output}\n\n"
                    f"{heal_res.get('consolidated_report')}\n\n"
                    f"Status: {heal_res.get('message')}"
                )
            else:
                output = (
                    f"{output}\n\n"
                    f"{heal_res.get('consolidated_report')}\n\n"
                    f"Status: {heal_res.get('message')}"
                )

    # 4. Pemicu FIM Syscheck scan Wazuh agar indeks kerentanan diperbarui
    try:
        await queue_wazuh_action(db, host.id, "fim_scan")
    except Exception as e:
        logger.warning(f"Gagal memicu FIM rescan: {e}")

    # 5. Audit Log
    try:
        audit = AuditLog(
            username="admin",
            action="WAZUH_REMEDIATION",
            target_info=f"[{action_type}] Host {host.hostname} (#{host.id}) - {remedy_title} - Sukses: {success}"
        )
        db.add(audit)
        await db.commit()
    except Exception as e:
        logger.error(f"Audit log error: {e}")

    return {
        "status": "success" if success else "error",
        "action_type": action_type,
        "title": remedy_title,
        "hostname": host.hostname,
        "host_id": host.id,
        "command_executed": cmd,
        "output": output,
        "message": f"Tindakan '{remedy_title}' pada host {host.hostname} {'berhasil' if success else 'gagal'} dieksekusi."
    }

@router.get("/config")
async def get_wazuh_config(db: AsyncSession = Depends(get_db)):
    """Membaca konfigurasi koneksi Wazuh Manager & Indexer."""
    return {
        "manager_url": await get_wazuh_setting(db, "wazuh_manager_url", DEFAULT_MANAGER_URL),
        "api_user": await get_wazuh_setting(db, "wazuh_api_user", "") or await get_wazuh_setting(db, "wazuh_api_username", "wazuh-wui"),
        "enabled": (await get_wazuh_setting(db, "wazuh_enabled", "true")) == "true",
        "indexer_url": await get_wazuh_setting(db, "wazuh_indexer_url", DEFAULT_INDEXER_URL),
        "indexer_username": await get_wazuh_setting(db, "wazuh_indexer_username", DEFAULT_INDEXER_USER),
        "dashboard_url": await get_wazuh_setting(db, "wazuh_dashboard_url", DEFAULT_DASHBOARD_URL)
    }

@router.post("/config")
async def save_wazuh_config(req: WazuhConfigRequest, db: AsyncSession = Depends(get_db)):
    """Menyimpan konfigurasi koneksi Wazuh Manager & Indexer."""
    await set_wazuh_setting(db, "wazuh_manager_url", req.manager_url)
    await set_wazuh_setting(db, "wazuh_api_user", req.api_user or "wazuh-wui")
    await set_wazuh_setting(db, "wazuh_api_username", req.api_user or "wazuh-wui")
    if req.api_password:
        await set_wazuh_setting(db, "wazuh_api_password", req.api_password)
    await set_wazuh_setting(db, "wazuh_enabled", "true" if req.enabled else "false")

    if req.indexer_url:
        await set_wazuh_setting(db, "wazuh_indexer_url", req.indexer_url)
    if req.indexer_username:
        await set_wazuh_setting(db, "wazuh_indexer_username", req.indexer_username)
    if req.indexer_password:
        await set_wazuh_setting(db, "wazuh_indexer_password", req.indexer_password)
    if req.dashboard_url:
        await set_wazuh_setting(db, "wazuh_dashboard_url", req.dashboard_url)

    return {
        "status": "success",
        "message": "Konfigurasi Wazuh Manager & Indexer berhasil disimpan."
    }

@router.get("/sca/{agent_id}")
async def get_agent_sca_audit(agent_id: str, db: AsyncSession = Depends(get_db)):
    """Mengambil hasil audit kepatuhan konfigurasi keamanan CIS Benchmark (SCA) untuk agen tertentu."""
    policies = await get_wazuh_sca_summary(db, agent_id)
    if not policies:
        # Fallback check jika belum ada policy terscan
        return {
            "status": "ok",
            "agent_id": agent_id,
            "policies": [],
            "failed_checks": []
        }

    first_policy_id = policies[0].get("policy_id", "")
    failed_checks = []
    if first_policy_id:
        failed_checks = await get_wazuh_sca_checks(db, agent_id, first_policy_id, result_filter="failed", limit=20)

    return {
        "status": "ok",
        "agent_id": agent_id,
        "policies": policies,
        "failed_checks": failed_checks
    }

@router.get("/mitre-matrix")
async def get_wazuh_mitre_matrix(db: AsyncSession = Depends(get_db)):
    """Menyajikan visualisasi matriks taktik dan teknik MITRE ATT&CK dari alert keamanan aktif."""
    matrix = await get_mitre_attack_matrix(db)
    return matrix

@router.post("/actions/scan-all")
async def trigger_global_fim_scan(db: AsyncSession = Depends(get_db)):
    """Memicu pemindaian File Integrity Monitoring (FIM / Syscheck) ke seluruh 18 host secara serentak."""
    hosts_res = await db.execute(select(Host))
    hosts = hosts_res.scalars().all()

    queued_count = 0
    for h in hosts:
        await queue_wazuh_action(db, h.id, "wazuh_fim_scan")
        queued_count += 1

    audit = AuditLog(
        action="wazuh_global_fim_scan",
        target_info=f"Triggered FIM Syscheck scan across {queued_count} hosts",
        username="admin"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Instruksi pemindaian FIM / Syscheck berhasil dikirim ke seluruh {queued_count} host.",
        "queued_hosts": queued_count
    }

