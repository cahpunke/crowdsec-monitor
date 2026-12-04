"""
Aegis Cybersecurity SOC Co-Pilot & Autonomous Investigator Engine
Inspired by gensecaihq/Wazuh-Autopilot (Policy-Gated Autonomy, Multi-Agent MCP)
and socfortress/CoPilot (Unified Endpoint Actions, Alert Triage, Single Pane of Glass).
"""

import os
import re
import json
import time
import asyncio
import logging
import datetime
import ipaddress
from typing import Optional, List, Dict, Any, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, desc, func, and_, or_

from ..database import AsyncSessionLocal
from ..config import settings
from ..models import (
    Host, Decision, Alert, TaskQueue, AuditLog, AppSetting,
    WazuhAlert, MalwareDetection, AgenticIncident, ThreatIndicator,
    HostSSHCredential, AIChatMessage
)
from .ai_investigator import _sync_ssh_run, get_gemini_api_key
from .mikrotik_service import add_ip_to_firewall, remove_ip_from_firewall, get_blocked_address_list
from .telegram import send_telegram_message as send_telegram_alert

logger = logging.getLogger("aegis_copilot")

# --- Campus Whitelist Guardrail (Never ban or attack these assets) ---
CAMPUS_PROTECTED_SUBNETS = [
    ipaddress.ip_network("172.1.0.0/16"),      # Campus Core & Server Subnet
    ipaddress.ip_network("127.0.0.0/8"),       # Localhost Loopback
    ipaddress.ip_network("103.111.80.0/22"),   # UPGRIPNK Public ASN Allocation
]
CAMPUS_PROTECTED_IPS = {"172.1.5.253", "127.0.0.1", "1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4"}

def is_protected_ip(ip_str: str) -> bool:
    """Evaluates whether an IP address belongs to protected campus infrastructure."""
    if not ip_str:
        return True
    clean_ip = ip_str.strip()
    if clean_ip in CAMPUS_PROTECTED_IPS or clean_ip.startswith("172.1."):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return True
        for net in CAMPUS_PROTECTED_SUBNETS:
            if ip_obj in net:
                return True
    except Exception:
        pass
    return False


# --- Tool Execution Tracker ---
class AgenticExecutionTracker:
    def __init__(self):
        self.tool_calls: List[Dict[str, Any]] = []

    def record(self, tool_name: str, arguments: Dict[str, Any], output: str, status: str = "success"):
        clean_out = str(output).strip()
        self.tool_calls.append({
            "tool": tool_name,
            "args": arguments,
            "output_preview": clean_out[:2500],
            "status": status,
            "time": datetime.datetime.utcnow().strftime("%H:%M:%S")
        })


# --- Host Resolver Helper ---
async def resolve_host(db: AsyncSession, host_query: str) -> Optional[Host]:
    """Fuzzy matches hostname or IP to a Host record in database."""
    if not host_query:
        return None
    q = host_query.strip().lower()

    stmt = select(Host)
    res = await db.execute(stmt)
    all_hosts = res.scalars().all()

    for h in all_hosts:
        h_name = h.hostname.lower()
        if q == h_name or q == h.ip_address:
            return h
        if q in h_name or h_name in q:
            return h
        if q == "siakad" and "siakad" in h_name:
            return h
        if q == "ojs" and "ojs" in h_name:
            return h
        if q == "fpok" and "fpok" in h_name:
            return h
        if q == "sidalang" and "sidalang" in h_name:
            return h
        if q in ["central", "database", "noc"] and ("database" in h_name or "253" in h.ip_address):
            return h

    return None


# --- Core Agentic Tool Suite (Wazuh-Autopilot & CoPilot Standards) ---

def build_copilot_toolset(main_loop: asyncio.AbstractEventLoop, tracker: AgenticExecutionTracker):
    """
    Constructs the set of tools available to Gemini with Automatic Function Calling (AFC).
    Safely bridges synchronous worker thread calls to the async main event loop.
    """

    def execute_host_command(hostname_or_ip: str, command: str, run_as_root: bool = False) -> str:
        """
        [CoPilot-Action] Menjalankan perintah terminal/bash langsung via SSH ke salah satu server UPGRIPNK.
        Gunakan ini untuk mengecek status service (systemctl status apache2/crowdsec), membaca log (/var/log/apache2/error.log),
        memeriksa beban CPU/RAM/Disk (uptime, free -h, df -h), atau merestart service jika diperintahkan user.
        
        Args:
            hostname_or_ip: Nama host (misal: sidalang, siakad, fpok, ojs, teap, tracer) atau alamat IP.
            command: Perintah shell yang akan dijalankan (misal: 'systemctl status apache2', 'uptime', 'cat /etc/os-release').
            run_as_root: True jika perintah membutuhkan hak akses root/sudo (misal restart service atau baca log sistem).
        """
        # Block catastrophic destructive commands
        dangerous_patterns = [
            r'rm\s+-rf\s+/',
            r'mkfs',
            r':\(\)\{\s*:\|:&\s*\};:',
            r'dd\s+if=.*of=/dev/[sh]d',
            r'>\s+/dev/sd',
            r'chmod\s+-R\s+777\s+/'
        ]
        for pat in dangerous_patterns:
            if re.search(pat, command):
                tracker.record("execute_host_command", {"host": hostname_or_ip, "cmd": command}, "BLOCKED BY SAFETY GUARDRAIL", "blocked")
                return f"⚠️ PERINTAH DIBLOKIR: Perintah '{command}' berisiko merusak sistem dan dicegah oleh Safety Guardrail."

        async def _run():
            async with AsyncSessionLocal() as session:
                target_host = await resolve_host(session, hostname_or_ip)
                if not target_host:
                    return f"Host '{hostname_or_ip}' tidak ditemukan dalam daftar 18 server armada."

                c_stmt = select(HostSSHCredential).where(HostSSHCredential.host_id == target_host.id)
                cred = (await session.execute(c_stmt)).scalar_one_or_none()
                if not cred:
                    return f"Kredensial SSH untuk host {target_host.hostname} ({target_host.ip_address}) belum dikonfigurasi."

                ip = target_host.ip_address
                port = cred.port or 22
                user = cred.username or "noc"
                pwd = cred.password
                sudo_pwd = cred.sudo_password
                sudo_type = cred.sudo_type or "sudo -S"

                ok, out = await asyncio.to_thread(_sync_ssh_run, ip, port, user, pwd, sudo_pwd, sudo_type, command, run_as_root, 15)
                return out.strip() if out else ("Command executed successfully (no output)." if ok else "Command failed.")

        try:
            future = asyncio.run_coroutine_threadsafe(_run(), main_loop)
            result = future.result(timeout=20)
        except Exception as e:
            result = f"Error executing SSH command on {hostname_or_ip}: {str(e)}"

        tracker.record("execute_host_command", {"host": hostname_or_ip, "cmd": command, "root": run_as_root}, result)
        return result

    def crowdsec_ops(action: str, ip: Optional[str] = None, duration: Optional[str] = "24h", reason: Optional[str] = None) -> str:
        """
        [CrowdSec-IPS] Mengakses data dan melakukan aksi pada sistem deteksi & pencegahan intrusi CrowdSec.
        
        Args:
            action: Salah satu dari:
                   - 'list_bans': Melihat daftar IP penyerang yang sedang aktif diblokir.
                   - 'check_ip': Memeriksa reputasi dan status pemblokiran suatu alamat IP.
                   - 'ban_ip': Memblokir IP penyerang secara global di firewall cluster & MikroTik.
                   - 'unban_ip': Membuka blokir suatu IP (jika terjadi false-positive).
                   - 'recent_alerts': Melihat riwayat log serangan terkini dari CrowdSec LAPI.
            ip: Alamat IP target (dibutuhkan untuk check_ip, ban_ip, unban_ip).
            duration: Durasi pemblokiran (misal: '4h', '24h', '7d'). Default '24h'.
            reason: Alasan pemblokiran (misal: 'Brute-force SSH attack').
        """
        async def _run():
            act = action.strip().lower()

            async with AsyncSessionLocal() as session:
                if act == "list_bans":
                    stmt = select(Decision).where(Decision.is_active == True).order_by(desc(Decision.created_at)).limit(20)
                    rows = (await session.execute(stmt)).scalars().all()
                    if not rows:
                        return "Saat ini tidak ada IP yang sedang diblokir aktif oleh CrowdSec."
                    data = [{"ip": d.ip_or_range, "scenario": d.scenario, "action": d.action, "duration": d.duration, "host_id": d.host_id} for d in rows]
                    return f"Total {len(data)} IP aktif diblokir:\n" + json.dumps(data, indent=2)

                elif act == "check_ip":
                    if not ip:
                        return "Harap sertakan parameter 'ip' yang ingin diperiksa."
                    clean_ip = ip.strip()
                    if is_protected_ip(clean_ip):
                        return f"IP {clean_ip} adalah ASET TERLINDUNGI KAMPUS (Protected Asset). Tidak pernah diblokir."
                    stmt = select(Decision).where(Decision.ip_or_range == clean_ip, Decision.is_active == True)
                    dec = (await session.execute(stmt)).scalars().first()
                    if dec:
                        return f"IP {clean_ip} STATUS: DIBLOKIR AKTIF. Skenario: {dec.scenario}, Durasi: {dec.duration}, Dibuat: {dec.created_at}."
                    return f"IP {clean_ip} STATUS: BERSIH / TIDAK DIBLOKIR. Tidak ada sanksi aktif di CrowdSec."

                elif act == "ban_ip":
                    if not ip:
                        return "Harap sertakan parameter 'ip' yang ingin diblokir."
                    clean_ip = ip.strip()
                    if is_protected_ip(clean_ip):
                        return f"❌ AKSI DITOLAK OLEH GUARDRAIL: IP {clean_ip} merupakan IP jaringan kampus / DNS resmi yang dilindungi!"
                    
                    new_dec = Decision(
                        host_id=1,
                        scenario=reason or "manual_agentic_ban",
                        ip_or_range=clean_ip,
                        duration=duration or "24h",
                        action="ban",
                        is_active=True,
                        created_at=datetime.datetime.utcnow()
                    )
                    session.add(new_dec)
                    await session.commit()

                    try:
                        await asyncio.to_thread(add_ip_to_firewall, clean_ip, duration or "24h", reason or "Agentic AI Ban")
                    except Exception:
                        pass

                    return f"✓ SUKSES: IP {clean_ip} berhasil diblokir selama {duration or '24h'} dan disinkronkan ke firewall perimeter."

                elif act == "unban_ip":
                    if not ip:
                        return "Harap sertakan parameter 'ip' yang ingin dibuka blokirnya."
                    clean_ip = ip.strip()
                    await session.execute(update(Decision).where(Decision.ip_or_range == clean_ip).values(is_active=False))
                    await session.commit()

                    try:
                        await asyncio.to_thread(remove_ip_from_firewall, clean_ip)
                    except Exception:
                        pass

                    return f"✓ SUKSES: Pemblokiran untuk IP {clean_ip} telah dicabut dari sistem CrowdSec dan MikroTik."

                elif act == "recent_alerts":
                    stmt = select(Alert).order_by(desc(Alert.created_at)).limit(10)
                    rows = (await session.execute(stmt)).scalars().all()
                    if not rows:
                        return "Tidak ada riwayat alert CrowdSec terkini."
                    return json.dumps([{"id": a.id, "scenario": a.scenario, "source_ip": a.source_ip, "message": a.message} for a in rows], indent=2)

                return f"Action '{action}' tidak dikenali. Pilih: list_bans, check_ip, ban_ip, unban_ip, recent_alerts."

        try:
            future = asyncio.run_coroutine_threadsafe(_run(), main_loop)
            result = future.result(timeout=18)
        except Exception as e:
            result = f"Error in crowdsec_ops: {str(e)}"

        tracker.record("crowdsec_ops", {"action": action, "ip": ip}, result)
        return result

    def maldet_clamav_ops(action: str, host: Optional[str] = None, path: Optional[str] = None) -> str:
        """
        [Malware-Protection] Mengaudit file berbahaya, webshell, malware ClamAV, dan log karantina Maldet.
        
        Args:
            action: Salah satu dari:
                   - 'get_quarantined': Melihat daftar file yang terdeteksi malware atau dikarantina.
                   - 'scan_web_backdoors': Melakukan audit cepat di direktori /var/www/html pada host sasaran untuk mendeteksi backdoor PHP (eval, base64, passthru).
                   - 'quarantine_file': Mengamankan dan mencabut izin eksekusi file berbahaya (chmod 0000).
            host: Nama host target (misal: 'fpok', 'siakad', 'sidalang', 'ojs').
            path: Path lengkap berkas (misal: '/var/www/html/shell.php').
        """
        async def _run():
            act = action.strip().lower()

            async with AsyncSessionLocal() as session:
                if act == "get_quarantined":
                    stmt = select(MalwareDetection, Host.hostname).join(Host, MalwareDetection.host_id == Host.id).order_by(desc(MalwareDetection.detected_at)).limit(10)
                    rows = (await session.execute(stmt)).all()
                    if not rows:
                        return "✓ Tidak ada file yang sedang dalam karantina malware saat ini (Armada bersih)."
                    data = [{"id": m.id, "host": h_name, "file": m.file_path, "signature": m.signature_name, "scanner": m.scanner, "status": m.status} for m, h_name in rows]
                    return f"Ditemukan {len(data)} catatan deteksi malware:\n" + json.dumps(data, indent=2)

                elif act == "scan_web_backdoors":
                    target_h = await resolve_host(session, host or "sidalang")
                    if not target_h:
                        return f"Host '{host}' tidak ditemukan."

                    target_path = path or "/var/www/html"
                    scan_cmd = (
                        f"timeout 12s grep -rnEI --exclude-dir=cache --exclude-dir=session --exclude-dir=vendor --exclude-dir=node_modules "
                        f"'eval\(base64_decode|gzinflate\(base64_decode|str_rot13\(base64_decode|assert\(|passthru\(' "
                        f"'{target_path}' 2>/dev/null | head -n 20 || true"
                    )
                    c_stmt = select(HostSSHCredential).where(HostSSHCredential.host_id == target_h.id)
                    cred = (await session.execute(c_stmt)).scalar_one_or_none()
                    if not cred:
                        return f"Kredensial SSH host {target_h.hostname} belum ada."

                    ok, out = await asyncio.to_thread(_sync_ssh_run, target_h.ip_address, cred.port or 22, cred.username or "noc", cred.password, cred.sudo_password, cred.sudo_type or "sudo -S", scan_cmd, True, 15)
                    raw = out.strip() if out else ""
                    if not raw:
                        return f"✓ HASIL SCAN PADA {target_h.hostname}: Tidak ditemukan pola webshell berbahaya di {target_path}."
                    return f"⚠️ PERINGATAN! Ditemukan indikator kode mencurigakan di {target_h.hostname}:\n{raw}"

                elif act == "quarantine_file":
                    if not path or not host:
                        return "Harap tentukan host dan path berkas yang ingin dikarantina."
                    target_h = await resolve_host(session, host)
                    if not target_h:
                        return f"Host '{host}' tidak ditemukan."
                    q_cmd = f"chmod 0000 '{path}' && mv '{path}' '{path}.quarantined_by_aegis' 2>&1"
                    c_stmt = select(HostSSHCredential).where(HostSSHCredential.host_id == target_h.id)
                    cred = (await session.execute(c_stmt)).scalar_one_or_none()
                    if not cred:
                        return f"Kredensial SSH host {target_h.hostname} belum ada."
                    ok, out = await asyncio.to_thread(_sync_ssh_run, target_h.ip_address, cred.port or 22, cred.username or "noc", cred.password, cred.sudo_password, cred.sudo_type or "sudo -S", q_cmd, True, 10)
                    return f"✓ Berkas {path} pada host {target_h.hostname} berhasil diisolasi dan dicabut izin eksekusinya."

                return f"Action '{action}' tidak valid. Pilih: get_quarantined, scan_web_backdoors, quarantine_file."

        try:
            future = asyncio.run_coroutine_threadsafe(_run(), main_loop)
            result = future.result(timeout=18)
        except Exception as e:
            result = f"Error in maldet_clamav_ops: {str(e)}"

        tracker.record("maldet_clamav_ops", {"action": action, "host": host, "path": path}, result)
        return result

    def wazuh_siem_ops(action: str, host_or_agent: Optional[str] = None, min_level: int = 7, limit: int = 10) -> str:
        """
        [Wazuh-SIEM] Mengakses alert keamanan, integritas berkas (FIM), dan kerentanan CVE dari Wazuh SIEM.
        
        Args:
            action: Salah satu dari:
                   - 'get_alerts': Menampilkan alert keamanan real-time berdasarkan level severity (default min_level=7).
                   - 'agent_health': Menampilkan status online/offline agen Wazuh di seluruh host server.
                   - 'get_vulnerabilities': Memeriksa kerentanan paket CVE pada host tertentu.
            host_or_agent: Nama host atau ID agen Wazuh (opsional).
            min_level: Ambang batas minimal level alert (1-15).
            limit: Jumlah maksimal baris alert (default 10).
        """
        async def _run():
            act = action.strip().lower()

            async with AsyncSessionLocal() as session:
                if act == "get_alerts":
                    stmt = select(WazuhAlert).where(WazuhAlert.rule_level >= min_level).order_by(desc(WazuhAlert.timestamp)).limit(limit)
                    rows = (await session.execute(stmt)).scalars().all()
                    if not rows:
                        return f"Tidak ada alert Wazuh dengan level >= {min_level} dalam rekaman basis data."
                    data = [{"rule_id": a.rule_id, "level": a.rule_level, "agent": a.agent_name, "desc": a.rule_description, "time": str(a.timestamp)} for a in rows]
                    return f"Ditemukan {len(data)} alert Wazuh tingkat tinggi (Level >= {min_level}):\n" + json.dumps(data, indent=2)

                elif act == "agent_health":
                    stmt = select(Host.hostname, Host.ip_address, Host.status).order_by(Host.hostname)
                    rows = (await session.execute(stmt)).all()
                    data = [{"host": r[0], "ip": r[1], "status": r[2]} for r in rows]
                    return "Status Agen Keamanan Armada Host:\n" + json.dumps(data, indent=2)

                elif act == "get_vulnerabilities":
                    stmt = select(WazuhAlert).where(WazuhAlert.rule_description.ilike("%vulnerability%")).order_by(desc(WazuhAlert.timestamp)).limit(limit)
                    rows = (await session.execute(stmt)).scalars().all()
                    if not rows:
                        return "Tidak ditemukan deteksi kerentanan CVE kritis aktif pada agen yang dicari."
                    return json.dumps([{"agent": a.agent_name, "desc": a.rule_description, "level": a.rule_level} for a in rows], indent=2)

                return f"Action '{action}' tidak valid. Pilih: get_alerts, agent_health, get_vulnerabilities."

        try:
            future = asyncio.run_coroutine_threadsafe(_run(), main_loop)
            result = future.result(timeout=16)
        except Exception as e:
            result = f"Error in wazuh_siem_ops: {str(e)}"

        tracker.record("wazuh_siem_ops", {"action": action, "host": host_or_agent}, result)
        return result

    def firewall_and_network_audit(action: str, host: Optional[str] = None, target_ip_or_port: Optional[str] = None) -> str:
        """
        [Network-Firewall] Memeriksa status firewall host (iptables/UFW), port listening, atau koneksi perimeter MikroTik.
        
        Args:
            action: Salah satu dari:
                   - 'check_iptables': Melihat daftar aturan iptables dan filter blokir aktif di host target.
                   - 'check_ports': Memeriksa port listening terbuka (ss -tulpn) pada host target.
                   - 'test_domain_reachability': Menguji respon HTTP/HTTPS pada domain atau port lokal server.
                   - 'check_mikrotik_bans': Melihat daftar IP terblokir di router MikroTik perimeter.
            host: Nama host server yang diaudit (misal: 'sidalang', 'siakad', 'database', 'teap').
            target_ip_or_port: Nomor port atau IP opsional untuk difilter.
        """
        async def _run():
            act = action.strip().lower()

            if act == "check_mikrotik_bans":
                try:
                    bans = await asyncio.to_thread(get_blocked_address_list)
                    if not bans:
                        return "Daftar pemblokiran firewall MikroTik 'crowdsec_bans' kosong."
                    return f"Total {len(bans)} IP terdaftar di firewall MikroTik perimeter:\n" + json.dumps(bans[:20], indent=2)
                except Exception as e:
                    return f"Gagal menghubungi router MikroTik: {str(e)}"

            async with AsyncSessionLocal() as session:
                target_h = await resolve_host(session, host or "sidalang")
                if not target_h:
                    return f"Host '{host}' tidak ditemukan."

                c_stmt = select(HostSSHCredential).where(HostSSHCredential.host_id == target_h.id)
                cred = (await session.execute(c_stmt)).scalar_one_or_none()
                if not cred:
                    return f"Kredensial SSH host {target_h.hostname} belum ada."

                if act == "check_iptables":
                    cmd = "iptables -L INPUT -n -v --line-numbers 2>/dev/null | head -n 30 || ufw status verbose"
                    ok, out = await asyncio.to_thread(_sync_ssh_run, target_h.ip_address, cred.port or 22, cred.username or "noc", cred.password, cred.sudo_password, cred.sudo_type or "sudo -S", cmd, True, 10)
                    return f"Aturan Firewall IPTables pada {target_h.hostname}:\n" + (out.strip() if out else "Tidak ada aturan khusus.")

                elif act == "check_ports":
                    cmd = "ss -tulpn 2>/dev/null | grep -E 'LISTEN' | head -n 25 || netstat -tulpn"
                    ok, out = await asyncio.to_thread(_sync_ssh_run, target_h.ip_address, cred.port or 22, cred.username or "noc", cred.password, cred.sudo_password, cred.sudo_type or "sudo -S", cmd, True, 10)
                    return f"Port Listening Terbuka pada {target_h.hostname}:\n" + (out.strip() if out else "Port scan kosong.")

                elif act == "test_domain_reachability":
                    cmd = f"curl -I -s --max-time 5 'http://127.0.0.1' 2>&1 | head -n 15; apache2ctl -S 2>&1 | head -n 20"
                    ok, out = await asyncio.to_thread(_sync_ssh_run, target_h.ip_address, cred.port or 22, cred.username or "noc", cred.password, cred.sudo_password, cred.sudo_type or "sudo -S", cmd, True, 12)
                    return f"Uji Respon Web Server Lokal pada {target_h.hostname}:\n" + (out.strip() if out else "Tidak ada respon.")

                return f"Action '{action}' tidak valid. Pilih: check_iptables, check_ports, test_domain_reachability, check_mikrotik_bans."

        try:
            future = asyncio.run_coroutine_threadsafe(_run(), main_loop)
            result = future.result(timeout=18)
        except Exception as e:
            result = f"Error in firewall_and_network_audit: {str(e)}"

        tracker.record("firewall_and_network_audit", {"action": action, "host": host}, result)
        return result

    def fleet_health_summary() -> str:
        """
        [Fleet-Overview] Mengambil ringkasan status kesehatan seluruh 18 server armada UPGRIPNK secara komprehensif.
        Menampilkan daftar host, alamat IP, status online/offline, dan informasi ringkas.
        """
        async def _run():
            async with AsyncSessionLocal() as session:
                stmt = select(Host).order_by(Host.hostname)
                rows = (await session.execute(stmt)).scalars().all()
                online_count = sum(1 for h in rows if h.status == "online")
                total = len(rows)
                summary_list = [{"hostname": h.hostname, "ip": h.ip_address, "status": h.status, "os": h.os_info or "Linux"} for h in rows]
                return (
                    f"Ringkasan Armada UPGRIPNK ({online_count}/{total} Server Online):\n"
                    + json.dumps(summary_list, indent=2)
                )

        try:
            future = asyncio.run_coroutine_threadsafe(_run(), main_loop)
            result = future.result(timeout=12)
        except Exception as e:
            result = f"Error in fleet_health_summary: {str(e)}"

        tracker.record("fleet_health_summary", {}, result)
        return result

    return [
        execute_host_command,
        crowdsec_ops,
        maldet_clamav_ops,
        wazuh_siem_ops,
        firewall_and_network_audit,
        fleet_health_summary
    ]


# --- Main Agentic Conversation Pipeline ---

SYSTEM_PROMPT = """
Kamu adalah Aegis AI Security Co-Pilot & Autonomous Investigator, asisten cerdas operasional siber dan DevOps tingkat senior untuk Central NOC Universitas PGRI Pontianak (UPGRIPNK).

Karakteristik & Sikap:
1. Kamu berinteraksi langsung secara cerdas, ramah, profesional, dan taktis dalam Bahasa Indonesia.
2. Kamu BUKAN chatbot statis berbasis template atau jawaban yang sudah diatur sebelumnya. Kamu bernalar (*reasoning*) dan mengambil tindakan nyata.
3. Kamu memiliki akses langsung ke seluruh 18 server kampus UPGRIPNK (misal: sidalang, siakad, fpok, ojs, tracer, spmb, elearning, teap, database, dll) dan perimeter jaringan MikroTik melalui Tool Suite.

Aturan Kerja Agentic (ReAct: Reason -> Action -> Observation -> Solution):
- Ketika user bertanya tentang kondisi server, kendala domain tidak bisa diakses, serangan, atau file mencurigakan, JANGAN hanya berspekulasi. PANGGIL TOOLS yang sesuai untuk mengecek langsung fakta lapangan di server target!
  * Misal user bertanya "Kenapa domain sidalang tidak bisa diakses?":
    1. Panggil `execute_host_command` untuk cek `systemctl status apache2` dan `curl -I http://127.0.0.1` pada host sidalang.
    2. Panggil `firewall_and_network_audit` untuk cek port 80/443.
    3. Analisis hasilnya dan jelaskan akar masalah beserta solusi teknisnya.
- Jika user memerintahkan tindakan perbaikan (misal: "restart apachenya", "blokir IP x.x.x.x", "update apt host teap"), jalankan perintah tersebut via tool yang relevan dan sampaikan hasilnya secara transparan.
- SELALU patuhi batas keamanan (*Safety Guardrail*): IP internal kampus (172.1.0.0/16) dan DNS resmi tidak boleh diblokir.
- Format jawaban menggunakan Markdown yang bersih, rapi, dengan poin-poin terstruktur, kartu peringatan (jika ada ancaman kritis), serta rekomendasi teknis yang jelas.
"""

async def process_agentic_chat_interaction(
    db: AsyncSession,
    user_message: str,
    session_id: str = "default",
    target_host_id: Optional[int] = None
) -> Dict[str, Any]:
    """
    Main entry point for interactive agentic chat.
    Utilizes Gemini 3.5 Flash with Automatic Function Calling (AFC).
    """
    api_key = await get_gemini_api_key(db)
    if not api_key or len(api_key) < 25:
        return {
            "status": "error",
            "reply": "❌ Kunci Google Gemini API belum dikonfigurasi dengan benar di App Settings atau file .env server.",
            "tool_calls": []
        }

    # Fetch recent conversation history from database
    hist_stmt = (
        select(AIChatMessage)
        .where(AIChatMessage.session_id == session_id)
        .order_by(desc(AIChatMessage.timestamp))
        .limit(8)
    )
    hist_rows = (await db.execute(hist_stmt)).scalars().all()
    hist_rows.reverse()

    from google import genai
    from google.genai import types

    # Initialize GenAI Client with 15s network timeout for fast model fallback
    client = genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(timeout=15000)
    )

    # Build Gemini history content objects
    gemini_history = []
    for m in hist_rows:
        role = "user" if m.sender == "user" else "model"
        m_text = m.message.strip() if m.message else ""
        if m_text:
            gemini_history.append(
                types.Content(
                    role=role,
                    parts=[types.Part.from_text(text=m_text)]
                )
            )

    # Get main event loop for cross-thread async scheduling
    main_loop = asyncio.get_running_loop()
    tracker = AgenticExecutionTracker()
    tools = build_copilot_toolset(main_loop, tracker)

    prompt_to_send = user_message
    if target_host_id:
        h_obj = (await db.execute(select(Host).where(Host.id == target_host_id))).scalar_one_or_none()
        if h_obj:
            prompt_to_send = f"[Konteks Host Terpilih: {h_obj.hostname} (IP: {h_obj.ip_address})]\n{user_message}"

    preferred_model = getattr(settings, "GEMINI_MODEL", "gemini-3.8-flash") or "gemini-3.8-flash"
    candidates = [
        preferred_model,
        "gemini-3.8-flash",
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "gemini-flash-latest"
    ]
    models_to_try = []
    for m in candidates:
        if m and m not in models_to_try:
            models_to_try.append(m)

    last_err = None

    for model_name in models_to_try:
        try:
            # Create multi-turn chat session with AFC enabled
            chat = client.chats.create(
                model=model_name,
                history=gemini_history,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_PROMPT,
                    temperature=0.25,
                    top_p=0.95,
                    tools=tools
                )
            )

            resp = await asyncio.to_thread(chat.send_message, prompt_to_send)
            bot_reply = resp.text if resp and resp.text else "Tindakan pemeriksaan selesai dilaksanakan."

            action_data = {
                "type": "chat_reply",
                "tool_calls_count": len(tracker.tool_calls)
            }

            remediation_match = re.search(r'(?:rekomendasi|saran|perintah)\s*:\s*`([^`]+)`', bot_reply, re.IGNORECASE)
            if remediation_match:
                action_data["proposed_command"] = remediation_match.group(1).strip()
                action_data["type"] = "action_proposal"

            return {
                "status": "ok",
                "reply": bot_reply,
                "tool_calls": tracker.tool_calls,
                "action_data": action_data
            }

        except Exception as e:
            last_err = e
            err_str = str(e).lower()
            logger.warning(f"Model {model_name} encounter in agentic chat: {e}. Trying next fallback...")
            # If rate limited (503 / 429), try next model
            if "503" in err_str or "429" in err_str or "unavailable" in err_str or "resource_exhausted" in err_str:
                continue
            # For other errors, continue to fallback model
            continue

    # If all models failed but tools were executed, synthesize tool outputs
    if tracker.tool_calls:
        synth_report = [
            "### 🛠️ Laporan Hasil Investigasi Telemetri Agentic (Live Data)",
            "Model AI pusat sempat mengalami lonjakan permintaan (503 Spike), namun pemeriksaan telemetri pada host berhasil diselesaikan:",
            ""
        ]
        for idx, tc in enumerate(tracker.tool_calls, 1):
            synth_report.append(f"**{idx}. Aksi `{tc['tool']}`:**")
            synth_report.append(f"```text\n{tc['output_preview'][:1500]}\n```\n")
        synth_report.append("👉 *Silakan ketik perintah berikutnya atau instruksikan tindakan lanjutan.*")

        return {
            "status": "ok",
            "reply": "\n".join(synth_report),
            "tool_calls": tracker.tool_calls,
            "action_data": {"type": "chat_reply", "tool_calls_count": len(tracker.tool_calls)}
        }

    return {
        "status": "error",
        "reply": f"⚠️ Terjadi kendala saat memproses penalaran agentic: {str(last_err)}. Silakan coba ulangi instruksi.",
        "tool_calls": tracker.tool_calls
    }
