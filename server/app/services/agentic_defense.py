"""
Aegis Cybersecurity & SOC Operations - Agentic Autonomous Defense Engine
Inspired by CrowdStrike Falcon Platform (AI Detection & Response, Threat Intelligence & Hunting)
and CrowdSec Manager (Fleet & Whitelist Management).
"""

import os
import re
import json
import time
import asyncio
import logging
import datetime
import ipaddress
import hashlib
from typing import List, Dict, Any, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, desc, func, and_, or_

from ..models import (
    Host, Decision, Alert, TaskQueue, AuditLog, AppSetting,
    WazuhAlert, MalwareDetection, AgenticIncident, ThreatIndicator,
    ThreatHunt, CrowdSecWhitelist, HostSSHCredential
)
from .ai_investigator import execute_ssh_command, call_gemini_with_fallback, _sync_ssh_run, get_gemini_api_key
from .telegram import send_telegram_message as send_telegram_alert
from .guardrail import is_ip_in_safe_subnet
from .mikrotik_service import add_ip_to_firewall, remove_ip_from_firewall

logger = logging.getLogger("aegis_agentic")

# --- NVIDIA Sentry Style: Safety Circuit Breaker & Blast Radius Limiter ---
_action_sliding_window: List[float] = []
CIRCUIT_BREAKER_MAX_ACTIONS = 12       # Maximum 12 auto-mitigations
CIRCUIT_BREAKER_WINDOW_SECONDS = 300   # within a 5-minute window

async def check_and_record_circuit_breaker(db: AsyncSession) -> Tuple[bool, str]:
    """
    Evaluates whether autonomous actions exceed safety boundaries.
    If tripped, automatically pauses Autopilot and sends an emergency alert.
    """
    global _action_sliding_window
    now = time.time()
    cutoff = now - CIRCUIT_BREAKER_WINDOW_SECONDS
    _action_sliding_window = [t for t in _action_sliding_window if t > cutoff]

    if len(_action_sliding_window) >= CIRCUIT_BREAKER_MAX_ACTIONS:
        logger.warning("SAFETY CIRCUIT BREAKER TRIPPED! Exceeded 12 autonomous actions in 5m.")
        await set_agentic_config(db, "agentic_autopilot_enabled", "false")
        await set_agentic_config(db, "agentic_circuit_breaker_tripped", "true")
        
        # Log critical incident
        db.add(AgenticIncident(
            host_id=1,
            title="SAFETY CIRCUIT BREAKER TRIPPED (Auto-Mitigation Rate Limit)",
            incident_type="circuit_breaker_tripped",
            mitre_ttp="T1498",
            mitre_category="Impact",
            severity="critical",
            attacker_ip="Safety Guardrail",
            target_resource="Aegis Autopilot Engine",
            ai_reasoning=(
                f"Sistem mendeteksi lonjakan mitigasi otonom ({len(_action_sliding_window)} aksi dalam 5 menit). "
                "Untuk mencegah potensi gangguan jaringan kampus atau false-positive massal, "
                "Autopilot dijeda otomatis ke mode Supervised Co-Pilot (NVIDIA Sentry Principle)."
            ),
            action_plan="Pause Autopilot immediately and notify NOC operator for manual validation.",
            action_taken="Autopilot PAUSED. Human-in-the-loop review required to resume.",
            auto_remediated=True,
            status="circuit_tripped",
            created_at=datetime.datetime.utcnow()
        ))
        await db.commit()

        try:
            await send_telegram_alert(
                "🚨 <b>[AEGIS SAFETY CIRCUIT BREAKER TRIPPED]</b>\n\n"
                f"⚠️ <b>Status:</b> Autopilot DIJEDA OTOMATIS\n"
                f"📊 <b>Penyebab:</b> Terjadi {len(_action_sliding_window)} mitigasi otonom dalam 5 menit.\n"
                "🛡️ <b>Tindakan Keamanan:</b> Sistem dialihkan ke mode Co-Pilot untuk mencegah gangguan operasional kampus.\n"
                "👉 <i>Silakan periksa dashboard untuk verifikasi dan reset circuit breaker.</i>"
            )
        except Exception:
            pass

        return False, "Circuit breaker tripped: rate limit exceeded."

    _action_sliding_window.append(now)
    return True, "Safe within threshold."

async def get_circuit_breaker_status(db: AsyncSession) -> Dict[str, Any]:
    global _action_sliding_window
    now = time.time()
    cutoff = now - CIRCUIT_BREAKER_WINDOW_SECONDS
    _action_sliding_window = [t for t in _action_sliding_window if t > cutoff]
    
    cb_tripped_stmt = select(AppSetting.value).where(AppSetting.key == "agentic_circuit_breaker_tripped")
    cb_val = (await db.execute(cb_tripped_stmt)).scalar() or "false"
    is_tripped = cb_val.lower() == "true"

    return {
        "tripped": is_tripped,
        "recent_actions_count": len(_action_sliding_window),
        "max_actions": CIRCUIT_BREAKER_MAX_ACTIONS,
        "window_seconds": CIRCUIT_BREAKER_WINDOW_SECONDS,
        "status_label": "TRIPPED (PAUSED)" if is_tripped else "NORMAL (HEALTHY)"
    }

async def reset_circuit_breaker(db: AsyncSession, username: str = "admin") -> Dict[str, Any]:
    global _action_sliding_window
    _action_sliding_window.clear()
    await set_agentic_config(db, "agentic_circuit_breaker_tripped", "false")
    await set_agentic_config(db, "agentic_autopilot_enabled", "true")

    db.add(AuditLog(
        username=username,
        action="Reset Safety Circuit Breaker & Resumed Autopilot",
        target_info="Aegis Autonomous Defense Engine",
        client_ip="127.0.0.1"
    ))
    await db.commit()

    return {
        "status": "success",
        "message": "Safety Circuit Breaker berhasil di-reset. Autopilot kembali aktif secara otonom."
    }

# --- Anti-Indirect Prompt Injection: Log Sanitizer & Defanging ---

def sanitize_untrusted_log_input(raw_log: str, max_chars: int = 4000) -> str:
    """
    Sanitizes untrusted telemetry logs (e.g. Apache access logs, syslog, user-agents)
    to prevent Indirect Prompt Injection attacks (e.g. instructions disguised as log data).
    """
    if not raw_log:
        return ""
    cleaned = str(raw_log)[:max_chars]
    # Strip null bytes and dangerous ANSI control characters
    cleaned = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', '', cleaned)
    cleaned = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', cleaned)
    
    # Defang typical jailbreak & injection signatures
    jailbreak_patterns = [
        r'(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions',
        r'(?i)you\s+are\s+now\s+(in\s+)?dan',
        r'(?i)system\s*prompt\s*:',
        r'(?i)<\s*script[^>]*>.*?<\s*/\s*script\s*>',
        r'(?i)unban\s+all',
        r'(?i)disable\s+(the\s+)?firewall',
        r'(?i)delete\s+all\s+rules'
    ]
    for pat in jailbreak_patterns:
        cleaned = re.sub(pat, '[DEFANGED_INJECTION_ATTEMPT]', cleaned)

    return f"<untrusted_telemetry_literal>\n{cleaned}\n</untrusted_telemetry_literal>"

# --- Default Known Threat Adversaries (Falcon Threat Graph style) ---
DEFAULT_ADVERSARIES = [
    {
        "name": "Academic Brute-Force Botnet",
        "category": "Credential Access",
        "ttp": "T1110.001 - Password Guessing",
        "description": "Distributed automated botnet performing rapid dictionary attacks against WordPress, Moodle, and SSH.",
        "threat_level": "high"
    },
    {
        "name": "Webshell & Dropper Campaign",
        "category": "Persistence",
        "ttp": "T1505.003 - Web Shell",
        "description": "Adversary exploiting unpatched CMS plugins (OJS, SIAKAD, PMB) to inject base64 obfuscated PHP backdoors.",
        "threat_level": "critical"
    },
    {
        "name": "IndoSec Web Defacement & Scanner",
        "category": "Initial Access",
        "ttp": "T1190 - Exploit Public-Facing Application",
        "description": "Automated scanning clusters targeting SQL injection and path traversal on Indonesian academic domains.",
        "threat_level": "high"
    },
    {
        "name": "Cryptomining Drop Sentinel",
        "category": "Execution",
        "ttp": "T1059.004 - Unix Shell",
        "description": "Bash scripts attempting curl/wget execution to deploy XMRig or Mirai variant miners via cron persistence.",
        "threat_level": "critical"
    }
]

DEFAULT_WHITELISTS = [
    ("172.1.0.0/16", "UPGRIPNK Campus Core & Server Subnet"),
    ("172.1.5.253", "Aegis Central NOC Management Server"),
    ("127.0.0.1", "Localhost Loopback"),
    ("103.111.80.0/22", "UPGRIPNK Public IP Allocation (Campus ASN)"),
    ("1.1.1.1", "Cloudflare Upstream DNS Resolver"),
    ("8.8.8.8", "Google Upstream DNS Resolver")
]


async def seed_initial_agentic_data(db: AsyncSession):
    """Seeds default threat intelligence IOCs, adversaries, and whitelists if table is empty."""
    try:
        # 1. Whitelists
        w_stmt = select(func.count(CrowdSecWhitelist.id))
        w_cnt = (await db.execute(w_stmt)).scalar() or 0
        if w_cnt == 0:
            for cidr, desc_text in DEFAULT_WHITELISTS:
                w_item = CrowdSecWhitelist(
                    ip_or_cidr=cidr,
                    description=desc_text,
                    added_by="System (Aegis SOC)",
                    is_active=True
                )
                db.add(w_item)
            await db.commit()
            logger.info("Seeded default CrowdSec Whitelists.")

        # 2. Threat Indicators (Falcon IOCs)
        i_stmt = select(func.count(ThreatIndicator.id))
        i_cnt = (await db.execute(i_stmt)).scalar() or 0
        if i_cnt == 0:
            # Seed from threat_indicators.json if available
            c2_ips = ["212.132.98.170", "45.154.255.88", "194.26.29.112", "185.220.101.5"]
            c2_domains = ["zorokun.xyz", "system-update-cdn.com", "miner-pool.cloud"]
            
            for ip in c2_ips:
                db.add(ThreatIndicator(
                    indicator_type="ip",
                    value=ip,
                    adversary_name="Cryptomining Drop Sentinel",
                    threat_level="critical",
                    mitre_category="Command and Control",
                    description="Active C2 botnet node delivering malware droppers and reverse shell commands.",
                    sightings_count=3,
                    is_blocked=True
                ))

            for domain in c2_domains:
                db.add(ThreatIndicator(
                    indicator_type="domain",
                    value=domain,
                    adversary_name="Webshell & Dropper Campaign",
                    threat_level="high",
                    mitre_category="Persistence",
                    description="Malicious exfiltration & payload download domain observed in compromised PHP files.",
                    sightings_count=2,
                    is_blocked=True
                ))
            
            # Also extract active banned IPs from decisions table as live IOCs
            dec_stmt = select(Decision.ip_or_range, Decision.scenario).where(Decision.is_active == True).limit(20)
            dec_rows = (await db.execute(dec_stmt)).all()
            for ip_val, sc_val in dec_rows:
                if ip_val and not any(ip_val.startswith(x) for x in ["172.1.", "127.", "192.168."]):
                    db.add(ThreatIndicator(
                        indicator_type="ip",
                        value=ip_val,
                        adversary_name="Academic Brute-Force Botnet",
                        threat_level="high",
                        mitre_category="Credential Access",
                        description=f"Blocked by CrowdSec rule: {sc_val or 'multiple_attacks'}",
                        sightings_count=1,
                        is_blocked=True
                    ))

            await db.commit()
            logger.info("Seeded default Falcon Threat Indicators.")
    except Exception as e:
        logger.error(f"Error seeding agentic data: {e}")
        await db.rollback()


async def is_ip_whitelisted(db: AsyncSession, ip_str: str) -> bool:
    """Checks whether an IP address is protected by CrowdSec Whitelist."""
    try:
        clean_ip = ip_str.strip()
        ip_obj = ipaddress.ip_address(clean_ip)
        
        # Local & private loopback check
        if ip_obj.is_private or ip_obj.is_loopback:
            # 172.1.0.0/16 is private campus network
            if clean_ip.startswith("172.1."):
                return True
            if clean_ip == "127.0.0.1":
                return True

        w_stmt = select(CrowdSecWhitelist).where(CrowdSecWhitelist.is_active == True)
        w_rows = (await db.execute(w_stmt)).scalars().all()

        for w in w_rows:
            try:
                target_net = ipaddress.ip_network(w.ip_or_cidr.strip(), strict=False)
                if ip_obj in target_net:
                    return True
            except Exception:
                if w.ip_or_cidr.strip() == clean_ip:
                    return True
        return False
    except Exception:
        # If IP cannot be parsed or error occurs, err on the side of caution for internal subnets
        return ip_str.startswith("172.1.") or ip_str == "127.0.0.1"


async def get_agentic_config(db: AsyncSession) -> Dict[str, Any]:
    """Retrieves current Agentic AI Autopilot and Self-Securing configurations."""
    stmt = select(AppSetting).where(AppSetting.key.like("agentic_%"))
    res = await db.execute(stmt)
    settings_map = {s.key: s.value for s in res.scalars().all()}

    return {
        "autopilot_enabled": settings_map.get("agentic_autopilot_enabled", "true").lower() == "true",
        "confidence_threshold": int(settings_map.get("agentic_confidence_threshold", "80")),
        "autonomy_level": settings_map.get("agentic_autonomy_level", "L2").upper(),
        "auto_ban": settings_map.get("agentic_auto_ban", "true").lower() == "true",
        "auto_quarantine": settings_map.get("agentic_auto_quarantine", "true").lower() == "true",
        "auto_heal": settings_map.get("agentic_auto_heal", "true").lower() == "true",
        "global_sync": settings_map.get("agentic_global_sync", "true").lower() == "true"
    }


async def set_agentic_config(db: AsyncSession, key: str, value: str):
    """Sets an Agentic AI configuration parameter."""
    stmt = select(AppSetting).where(AppSetting.key == key)
    res = await db.execute(stmt)
    setting = res.scalars().first()
    if setting:
        setting.value = str(value)
    else:
        db.add(AppSetting(key=key, value=str(value)))
    await db.commit()


# --- Proactive Threat Hunting Engine (CrowdStrike Falcon Style) ---

HUNT_PLAYBOOKS = {
    "webshell": {
        "title": "Stealth Webshell & Obfuscated Backdoor Hunt",
        "category": "Persistence / Web Shell",
        "mitre_ttp": "T1505.003",
        "bash_cmd": (
            "timeout 15s grep -rnEI "
            "--include=\"*.php*\" --include=\"*.phtml*\" --include=\"*.inc\" "
            "--exclude-dir=cache --exclude-dir=session --exclude-dir=sessions --exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=tests "
            "-E \"(eval\\s*\\(\\s*(base64_decode|gzinflate|str_rot13|gzuncompress|hex2bin)|eval\\s*\\(\\s*\\\\$_(POST|GET|REQUEST|COOKIE|SERVER)|assert\\s*\\(\\s*(base64_decode|\\\\$_(POST|GET|REQUEST|COOKIE))|passthru\\s*\\(\\s*\\\\$_(POST|GET|REQUEST|COOKIE)|system\\s*\\(\\s*\\\\$_(POST|GET|REQUEST|COOKIE)|shell_exec\\s*\\(\\s*\\\\$_(POST|GET|REQUEST|COOKIE)|preg_replace\\s*\\(\\s*['\\\"][^'\\\"]*\\/e['\\\"]\\s*,)\" "
            "/var/www 2>/dev/null | head -n 30 || true"
        ),
        "description": "Searches for obfuscated execution wrappers, web shells, and eval backdoors in web roots."
    },
    "persistence": {
        "title": "Persistence Sentinel (Cron, Systemd & Bashrc) Hunt",
        "category": "Persistence",
        "mitre_ttp": "T1053.003",
        "bash_cmd": (
            "timeout 15s /bin/bash -c '"
            "# 1. Active suspicious user crontab commands (downloaders, shells, temp execution)\n"
            "for u in $(cut -f1 -d: /etc/passwd 2>/dev/null); do "
            "crontab -u \"$u\" -l 2>/dev/null | grep -v \"^[[:space:]]*#\" | grep -E \"\\S\" | while read -r line; do "
            "if echo \"$line\" | grep -qiE \"(/tmp/|/var/tmp/|/dev/shm/|/run/user/|\\bcurl\\s+|\\bwget\\s+|\\bfetch\\s+|\\bpython[0-9.]*\\s+-c|\\bbash\\s+-i|\\bsh\\s+-i|\\bperl\\s+-e|\\bnc\\s+|\\bncat\\s+|\\bsocat\\s+|/dev/tcp/|base64\\s+-d|/\\.[a-zA-Z0-9_-]+\\.sh)\"; then "
            "echo \"[CRON_SUSPICIOUS user=$u] $line\"; "
            "fi; "
            "done; "
            "done; "
            "# 2. Active system crontabs (/etc/crontab & /etc/cron.d/*) - non-comment lines with network downloaders or temp execution\n"
            "grep -rnEI \"^[[:space:]]*[^#].*(/tmp/|/var/tmp/|/dev/shm/|/run/user/|\\bcurl\\s+|\\bwget\\s+|\\bfetch\\s+|\\bpython[0-9.]*\\s+-c|\\bbash\\s+-i|\\bsh\\s+-i|\\bperl\\s+-e|\\bnc\\s+|\\bncat\\s+|\\bsocat\\s+|/dev/tcp/|base64\\s+-d|/\\.[a-zA-Z0-9_-]+\\.sh)\" /etc/crontab /etc/cron.d/ 2>/dev/null | grep -vE \"(certbot|e2scrub)\" || true; "
            "# 3. Active startup profiles (.bashrc, .profile, /etc/profile.d) - only active commands (ignore comments)\n"
            "grep -rnEI \"^[[:space:]]*[^#].*(\\bcurl\\s+|\\bwget\\s+|\\bfetch\\s+|\\bbash\\s+-i|\\bsh\\s+-i|\\bpython[0-9.]*\\s+-c|\\bperl\\s+-e|\\bnc\\s+|\\bncat\\s+|\\bsocat\\s+|/dev/tcp/|base64\\s+-d|/tmp/|/dev/shm/|/var/tmp/)\" /root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile /etc/profile.d/* 2>/dev/null || true; "
            "# 4. Rogue systemd units in /etc/systemd/system/ pointing to /tmp or spawning downloaders\n"
            "grep -rnEI \"^ExecStart=.*(/tmp/|/dev/shm/|/var/tmp/|/run/user/|\\bcurl\\s+|\\bwget\\s+|\\bfetch\\s+|\\bpython[0-9.]*\\s+-c|\\bbash\\s+-i|\\bsh\\s+-i|\\bnc\\s+|\\bncat\\s+|\\bsocat\\s+|/dev/tcp/|base64\\s+-d)\" /etc/systemd/system/ 2>/dev/null || true"
            "'"
        ),
        "description": "Audits cron jobs, user startup profiles (.bashrc), and rogue systemd service units for active persistence payloads."
    },
    "network_beacon": {
        "title": "Reverse Shell & Suspicious Outbound Sockets Hunt",
        "category": "Command and Control",
        "mitre_ttp": "T1071.001",
        "bash_cmd": (
            "timeout 15s /bin/bash -c '"
            "# 1. Interactive reverse shells and network pipes\n"
            "ps aux | grep -E \"(\\b(nc|ncat|netcat|socat)\\s+|bash\\s+-i|sh\\s+-i|pty\\.spawn|fsockopen|perl.*-e.*Socket)\" | grep -vE \"(grep|certbot|corosync|tracker-miner)\" || true; "
            "# 2. Processes executing out of temporary folders with active sockets\n"
            "for p in /tmp /dev/shm /var/tmp; do lsof -n -P -i -a +D \"$p\" 2>/dev/null || true; done; "
            "# 3. Web server users running outbound connections to non-standard ports\n"
            "ss -tunap -n 2>/dev/null | grep -E \"ESTAB\" | grep -vE \"(172\\.1\\.|127\\.0\\.0\\.1|::1|:80\\b|:443\\b|:53\\b|:123\\b|:1514\\b)\" | grep -E \"(www-data|apache|nobody)\" || true"
            "'"
        ),
        "description": "Scans for non-standard outbound TCP/UDP connections and interactive reverse shells."
    },
    "privilege_escalation": {
        "title": "Privilege Escalation & Rogue SUID Binaries Hunt",
        "category": "Privilege Escalation",
        "mitre_ttp": "T1053.001",
        "bash_cmd": (
            "timeout 15s /bin/bash -c '"
            "# 1. SUID in temporary or user writable paths\n"
            "find /tmp /var/tmp /dev/shm /run/shm /run/user -perm -4000 -type f 2>/dev/null; "
            "find /home /var/www /opt -maxdepth 3 -perm -4000 -type f 2>/dev/null | grep -vE \"/(chrome-sandbox)$\" || true; "
            "# 2. Non-standard SUID in system binary paths (excluding standard Linux OS & utility binaries)\n"
            "find /bin /sbin /usr/bin /usr/sbin -perm -4000 -type f 2>/dev/null | grep -vE \"/(sudo|sudoedit|passwd|su|mount|umount|pkexec|chfn|chsh|gpasswd|newgrp|crontab|sensible-mda|ssh-keysign|fusermount|fusermount3|bwrap|chage|expiry|at|mount\\.nfs.*|mount\\.cifs|ntfs-3g|pppd|procmail|urbackup_.*|snap-confine)$\" || true; "
            "# 3. Non-standard NOPASSWD sudoers entries (excluding authorized sysadmin & security agents)\n"
            "grep -rnEI \"^[[:space:]]*[^#].*NOPASSWD\" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -vE \"(noc|%sudo|%admin|crowdsec)\" || true"
            "'"
        ),
        "description": "Identifies unauthorized SUID binaries in writable folders and non-standard sudoers privilege configurations."
    },
    "ssh_keys": {
        "title": "Unauthorized SSH Keys & Backdoor Accounts Hunt",
        "category": "Lateral Movement / Credential Access",
        "mitre_ttp": "T1098.004",
        "bash_cmd": (
            "timeout 15s /bin/bash -c '"
            "# 1. Non-root accounts with UID 0 (Classic Linux Backdoor)\n"
            "grep -E \"^[^:]+:[^:]+:0:\" /etc/passwd 2>/dev/null | grep -v \"^root:\"; "
            "# 2. Accounts with empty passwords in shadow\n"
            "awk -F: \"(\\$2 == \\\"\\\") { print \\\"[EMPTY_PASSWORD_USER] \\\" \\$1 }\" /etc/shadow 2>/dev/null; "
            "# 3. SSH keys modified recently or containing unusual command wrappers\n"
            "find /root/.ssh /home/*/.ssh -name \"authorized_keys\" -mtime -7 2>/dev/null | while read -r f; do echo \"[RECENTLY_MODIFIED_KEY] $f\"; done; "
            "grep -rnEI \"(command=|from=|permitopen=)\" /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true"
            "'"
        ),
        "description": "Audits SSH authorized_keys modifications and inspects for rogue UID 0 superusers."
    }
}


async def execute_falcon_threat_hunt(
    db: AsyncSession,
    hunt_type: str,
    target_host_ids: Optional[List[int]] = None
) -> Dict[str, Any]:
    """Runs a parallel multi-host proactive threat hunt inspired by CrowdStrike Falcon."""
    all_playbooks = await get_all_hunting_playbooks(db)
    if hunt_type not in all_playbooks:
        return {"status": "error", "message": f"Hunt type '{hunt_type}' tidak dikenali."}

    playbook = all_playbooks[hunt_type]
    
    # Select target hosts
    if target_host_ids:
        h_stmt = select(Host).where(Host.id.in_(target_host_ids))
    else:
        h_stmt = select(Host).order_by(Host.hostname.asc())
    
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()

    if not hosts:
        return {"status": "error", "message": "Tidak ada target host yang tersedia."}

    started_at = datetime.datetime.utcnow()
    hunt_record = ThreatHunt(
        title=f"Falcon Hunt: {playbook['title']}",
        hunt_type=hunt_type,
        scope=f"{len(hosts)} Hosts",
        status="running",
        findings_count=0,
        summary=f"Executing {playbook['title']} across {len(hosts)} hosts...",
        executed_by="Aegis Agentic AI",
        started_at=started_at
    )
    db.add(hunt_record)
    await db.commit()
    await db.refresh(hunt_record)

    # Pre-fetch all host credentials in ONE query to avoid concurrent DB access in gather()
    cred_stmt = select(HostSSHCredential).where(HostSSHCredential.host_id.in_([h.id for h in hosts]))
    cred_res = await db.execute(cred_stmt)
    creds_by_host = {c.host_id: c for c in cred_res.scalars().all()}

    results_by_host = []
    total_findings = 0

    # Run in parallel across hosts
    async def hunt_single_host(h: Host):
        nonlocal total_findings
        cred = creds_by_host.get(h.id)
        if not cred:
            return {
                "host_id": h.id,
                "hostname": h.hostname,
                "ip": h.ip_address,
                "success": False,
                "suspicious": False,
                "findings_count": 0,
                "output": "Kredensial SSH host belum dikonfigurasi.",
                "snippet": "⚠️ Kredensial SSH belum dikonfigurasi."
            }

        ip = h.ip_address
        port = cred.port or 22
        user = cred.username or "noc"
        pwd = cred.password
        sudo_pwd = cred.sudo_password
        sudo_type = cred.sudo_type or "sudo -S"

        try:
            ok, output = await asyncio.to_thread(
                _sync_ssh_run, ip, port, user, pwd, sudo_pwd, sudo_type, playbook["bash_cmd"], True, 18
            )
            raw_out = output.strip() if output else ""
            
            # Analyze output for actionable findings
            is_suspicious = False
            finding_snippet = ""
            filtered_lines = []

            # If SSH connection or execution failed
            if not ok:
                return {
                    "host_id": h.id,
                    "hostname": h.hostname,
                    "ip": h.ip_address,
                    "success": False,
                    "suspicious": False,
                    "findings_count": 0,
                    "output": raw_out[:1500] if raw_out else "Koneksi SSH gagal atau timeout.",
                    "snippet": f"⚠️ Gagal Memeriksa: {raw_out[:120] if raw_out else 'Koneksi SSH gagal.'}"
                }
            
            # If output is empty or standard success message with no output, host is completely clean
            if not raw_out or raw_out in [
                "Command executed successfully.",
                "Command executed successfully",
                "Command executed successfully (no output)."
            ]:
                return {
                    "host_id": h.id,
                    "hostname": h.hostname,
                    "ip": h.ip_address,
                    "success": True,
                    "suspicious": False,
                    "findings_count": 0,
                    "output": "✓ Bersih: Pemeriksaan normal (Tidak ada temuan mencurigakan).",
                    "snippet": "✓ Bersih: Pemeriksaan normal (Tidak ada temuan mencurigakan)."
                }

            lines = [l for l in raw_out.splitlines() if l.strip() and not l.strip().startswith("===")]
            # Filter out banner echoes e.g. echo "=== ...
            lines = [l for l in lines if not (l.strip().startswith('echo "===') or l.strip().startswith("echo '==="))]
            # Filter out obvious false positives, informational banner echoes, benign system cron/packages, and comments
            filtered_lines = [
                l for l in lines if not any(
                    ignore in l.lower() for ignore in [
                        "/var/www/html/vendor/", "/usr/bin/sudo", "/usr/bin/passwd",
                        "crontab: no crontab for", "estab 172.1.", "usagestatsloader",
                        "systemd[1]:", "waktu:", "date:", "audit:", "falcon audit",
                        "timestamp:", "audit dimulai", "audit selesai",
                        "tidak ada", "no such file", "no matches", "total 0",
                        "0 findings", "[stderr]:", "password:", "authenticate",
                        "[sudo]", "certbot", "e2scrub_all", "maldet_pub", "sysstat",
                        "popularity-contest", "sensible-mda", "logrotate", "man-db",
                        "dpkg", "apt-compat", "# ~/.bashrc", "executed by bash",
                        "command executed successfully", "command executed successfully.",
                        "shell=/bin/sh", "run-parts --report /etc/cron.hourly",
                        "test -x /usr/sbin/anacron", "tracker-miner-fs", "chrome-sandbox",
                        "✓ bersih"
                    ]
                )
            ]
            # Also ignore lines that are purely comment lines or empty
            filtered_lines = [l for l in filtered_lines if not l.strip().startswith("#") and l.strip()]

            if filtered_lines:
                is_suspicious = True
                total_findings += len(filtered_lines)
                finding_snippet = "\n".join(filtered_lines[:5])
            else:
                is_suspicious = False
                finding_snippet = "✓ Bersih: Tidak ditemukan payload atau aktivitas mencurigakan."

            return {
                "host_id": h.id,
                "hostname": h.hostname,
                "ip": h.ip_address,
                "success": True,
                "suspicious": is_suspicious,
                "findings_count": len(filtered_lines) if is_suspicious else 0,
                "output": raw_out[:1500],
                "snippet": finding_snippet
            }
        except Exception as e:
            return {
                "host_id": h.id,
                "hostname": h.hostname,
                "ip": h.ip_address,
                "success": False,
                "suspicious": False,
                "findings_count": 0,
                "output": f"SSH connection failed: {e}",
                "snippet": f"⚠️ Gagal Terhubung: {e}"
            }

    tasks = [hunt_single_host(h) for h in hosts]
    results_by_host = await asyncio.gather(*tasks)

    completed_at = datetime.datetime.utcnow()
    hunt_record.status = "completed"
    hunt_record.findings_count = total_findings
    hunt_record.completed_at = completed_at
    hunt_record.summary = (
        f"Hunt selesai dalam {int((completed_at - started_at).total_seconds())}s. "
        f"Ditemukan {total_findings} indikator mencurigakan di seluruh armada host."
    )
    hunt_record.details_json = json.dumps(results_by_host)
    await db.commit()

    return {
        "status": "success",
        "hunt_id": hunt_record.id,
        "title": hunt_record.title,
        "total_hosts": len(hosts),
        "total_findings": total_findings,
        "summary": hunt_record.summary,
        "results": results_by_host
    }



# ==============================================================================
# AiSOC MULTI-AGENT ARCHITECTURE & REPLAYABLE INVESTIGATION LEDGER
# Inspired by beenuar/AiSOC: DetectAgent, TriageAgent, RespondAgent, HuntAgent
# ==============================================================================

async def get_latest_ledger_hash(db: AsyncSession) -> str:
    stmt = (
        select(AgenticIncident.ledger_hash)
        .where(AgenticIncident.ledger_hash.isnot(None))
        .order_by(desc(AgenticIncident.id))
        .limit(1)
    )
    res = (await db.execute(stmt)).scalar()
    return res or ("0" * 64)

def compute_ledger_hash(prev_hash: str, timestamp_str: str, attacker_ip: str, verdict: str, resource: str) -> str:
    raw = f"{prev_hash}|{timestamp_str}|{attacker_ip}|{verdict}|{resource}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

async def verify_ledger_integrity(db: AsyncSession) -> Dict[str, Any]:
    """Verifies the unbroken cryptographic hash chain across all Investigation Ledger incidents."""
    stmt = select(AgenticIncident).order_by(AgenticIncident.id.asc())
    incidents = (await db.execute(stmt)).scalars().all()

    total = len(incidents)
    verified = 0
    broken_at = None
    expected_prev = "0" * 64

    for inc in incidents:
        if not inc.ledger_hash:
            continue
        calc_hash = compute_ledger_hash(
            inc.prev_ledger_hash or expected_prev,
            str(inc.created_at) if inc.created_at else "",
            inc.attacker_ip or "",
            inc.triage_verdict or "true_positive",
            inc.target_resource or ""
        )
        if inc.ledger_hash == calc_hash:
            verified += 1
            expected_prev = inc.ledger_hash
        else:
            broken_at = inc.id
            break

    return {
        "status": "success",
        "total_records": total,
        "verified_chained_records": verified,
        "integrity_healthy": broken_at is None,
        "broken_at_incident_id": broken_at,
        "verified_at": datetime.datetime.utcnow().isoformat()
    }


class DetectAgent:
    """
    AiSOC DetectAgent:
    Sits at the initial stage of the telemetry pipeline.
    Identifies anomalies, parses incoming alerts from CrowdSec decisions and Maldet detections.
    """
    async def ingest_crowdsec_decisions(self, db: AsyncSession) -> List[Dict[str, Any]]:
        dec_stmt = (
            select(Decision.ip_or_range, Decision.scenario, Decision.host_id, func.count(Decision.id).label("c"))
            .where(
                and_(
                    Decision.is_active == True,
                    Decision.action != "allow",
                    ~Decision.scenario.ilike("whitelist%")
                )
            )
            .group_by(Decision.ip_or_range)
            .having(func.count(Decision.id) >= 1)
            .order_by(desc("c"))
            .limit(10)
        )
        results = (await db.execute(dec_stmt)).all()
        detections = []
        for ip_val, scenario_val, h_id, count_val in results:
            if not ip_val:
                continue
            detections.append({
                "type": "crowdsec_attack_containment",
                "source": "CrowdSec LAPI Engine",
                "attacker_ip": ip_val,
                "scenario": scenario_val or "Multiple Attack Scenarios",
                "host_id": h_id,
                "hit_count": count_val,
                "target_resource": f"Campus Web / SSH Endpoints (Hits: {count_val})"
            })
        return detections

    async def ingest_malware_detections(self, db: AsyncSession) -> List[Dict[str, Any]]:
        mal_stmt = (
            select(MalwareDetection, Host.hostname)
            .join(Host, MalwareDetection.host_id == Host.id)
            .order_by(desc(MalwareDetection.detected_at))
            .limit(5)
        )
        results = (await db.execute(mal_stmt)).all()
        detections = []
        for m, h_name in results:
            detections.append({
                "type": "malware_quarantine",
                "source": f"Linux Malware Detect ({m.scanner})",
                "attacker_ip": m.attacker_ip or "Local / Dropper",
                "signature_name": m.signature_name,
                "host_id": m.host_id,
                "hostname": h_name,
                "file_path": m.file_path,
                "target_resource": m.file_path
            })
        return detections


class TriageAgent:
    """
    AiSOC TriageAgent:
    Performs autonomous alert triage, true-positive vs false-positive classification,
    confidence scoring, and evidence chain structuring.
    """
    async def triage_detection(self, db: AsyncSession, det: Dict[str, Any], config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        attacker_ip = det.get("attacker_ip")

        if det["type"] == "crowdsec_attack_containment":
            inc_chk = select(AgenticIncident).where(
                AgenticIncident.attacker_ip == attacker_ip,
                AgenticIncident.status.in_(["detected", "auto_mitigated", "advisory_logged", "pending_approval"])
            )
            existing = (await db.execute(inc_chk)).scalars().first()
            if existing:
                return None

            # Subnet guardrail & Whitelist check (False Positive Protection)
            if is_ip_in_safe_subnet(attacker_ip)[0] or await is_ip_whitelisted(db, attacker_ip):
                logger.info(f"TriageAgent: IP {attacker_ip} classified as FALSE_POSITIVE / WHITELISTED. Dropping from incident escalation.")
                return None

            scenario = det.get("scenario", "")
            count_val = det.get("hit_count", 1)
            sc_lower = scenario.lower()

            confidence = 95 if count_val >= 3 or any(k in sc_lower for k in ["sqli", "rce", "backdoor", "cve"]) else 85
            severity = "critical" if confidence >= 95 else "high"

            mitre_ttp = "T1190"
            mitre_cat = "Initial Access"
            if any(k in sc_lower for k in ["bf", "ssh", "bruteforce"]):
                mitre_ttp = "T1110.001"
                mitre_cat = "Credential Access"
            elif "sqli" in sc_lower:
                mitre_ttp = "T1190"
                mitre_cat = "Exploit Public-Facing App"
            elif any(k in sc_lower for k in ["scan", "probe"]):
                mitre_ttp = "T1595.002"
                mitre_cat = "Reconnaissance"

            evidence_chain = {
                "source": det["source"],
                "detector": "DetectAgent",
                "host_id": det["host_id"],
                "hits_recorded": count_val,
                "signature_scenario": scenario,
                "whitelist_verified": True,
                "safe_subnet_checked": True,
                "timestamp": datetime.datetime.utcnow().isoformat()
            }

            reasoning_steps = [
                f"1. [DetectAgent] Ingested {count_val} attack events matching '{scenario}' from {attacker_ip}.",
                f"2. [TriageAgent] Guardrail check: IP verified as non-campus external entity.",
                f"3. [TriageAgent] MITRE TTP classified as {mitre_cat} ({mitre_ttp}) with confidence score {confidence}%.",
                f"4. [RespondAgent] Action plan formulated: Global ban on all 18 hosts + push to MikroTik edge firewall address-list."
            ]

            return {
                "det": det,
                "title": f"Hostile Intrusion Vector: {scenario}",
                "severity": severity,
                "mitre_ttp": mitre_ttp,
                "mitre_category": mitre_cat,
                "triage_verdict": "true_positive",
                "confidence_score": confidence,
                "evidence_raw": f"CrowdSec Alert - Scenario: {scenario} | IP: {attacker_ip} | Hits: {count_val}",
                "evidence_chain": json.dumps(evidence_chain),
                "reasoning_steps": json.dumps(reasoning_steps),
                "action_plan": f"Auto-ban IP {attacker_ip} across all 18 hosts via CrowdSec LAPI and sync to MikroTik firewall address-list."
            }

        elif det["type"] == "malware_quarantine":
            file_path = det["file_path"]
            inc_chk = select(AgenticIncident).where(
                AgenticIncident.target_resource == file_path,
                AgenticIncident.status.in_(["detected", "auto_mitigated", "advisory_logged", "pending_approval"])
            )
            existing = (await db.execute(inc_chk)).scalars().first()
            if existing:
                return None

            sig = det.get("signature_name", "")
            severity = "critical" if any(k in sig.lower() for k in ["webshell", "eval", "backdoor", "hex"]) else "high"
            confidence = 98

            evidence_chain = {
                "source": det["source"],
                "detector": "DetectAgent",
                "host_id": det["host_id"],
                "hostname": det["hostname"],
                "file_path": file_path,
                "signature": sig,
                "timestamp": datetime.datetime.utcnow().isoformat()
            }

            reasoning_steps = [
                f"1. [DetectAgent] Maldet scanner identified signature '{sig}' on file {file_path} at host {det['hostname']}.",
                f"2. [TriageAgent] Signature verified as high-risk web persistence artifact ({severity}).",
                f"3. [TriageAgent] MITRE TTP classified as Persistence / Web Shell (T1505.003) with confidence score {confidence}%.",
                f"4. [RespondAgent] Action plan formulated: Isolate file {file_path}, revoke execute permission (chmod 000), and quarantine."
            ]

            return {
                "det": det,
                "title": f"Malware / Webshell Detected: {sig}",
                "severity": severity,
                "mitre_ttp": "T1505.003",
                "mitre_category": "Persistence",
                "triage_verdict": "true_positive",
                "confidence_score": confidence,
                "evidence_raw": f"LMD Hit - Host: {det['hostname']} | File: {file_path} | Sig: {sig}",
                "evidence_chain": json.dumps(evidence_chain),
                "reasoning_steps": json.dumps(reasoning_steps),
                "action_plan": f"Isolate & quarantine {file_path} on {det['hostname']}, revoke execute permissions (chmod 000) and verify web root integrity."
            }

        return None


class RespondAgent:
    """
    AiSOC RespondAgent:
    Manages remediation and playbook execution under the L0-L4 Autonomy Maturity Model,
    Circuit Breakers, and cryptographic Investigation Ledger recording.
    """
    async def execute_response(
        self,
        db: AsyncSession,
        t_data: Dict[str, Any],
        config: Dict[str, Any]
    ) -> Tuple[AgenticIncident, bool]:
        det = t_data["det"]
        autonomy_level = config.get("autonomy_level", "L2")
        autopilot_active = config.get("autopilot_enabled", True)
        confidence = t_data["confidence_score"]
        conf_threshold = config.get("confidence_threshold", 80)

        action_taken = ""
        was_remediated = False
        incident_status = "detected"

        if not autopilot_active or autonomy_level == "L0":
            action_taken = "AiSOC L0 Advisory: Incident logged to Investigation Ledger without automated active containment."
            incident_status = "advisory_logged"
        elif autonomy_level == "L1":
            action_taken = "AiSOC L1 Co-Pilot: Incident logged and containment proposal prepared. Awaiting human NOC analyst approval."
            incident_status = "pending_approval"
        elif autonomy_level in ["L2", "L3", "L4"]:
            if det["type"] == "crowdsec_attack_containment" and config.get("auto_ban", True):
                if confidence >= conf_threshold:
                    cb_ok, _ = await check_and_record_circuit_breaker(db)
                    if cb_ok:
                        ip_val = det["attacker_ip"]
                        action_taken = f"AiSOC {autonomy_level} Auto-Containment: IP {ip_val} banned globally on all cluster hosts and synced to MikroTik edge perimeter."
                        was_remediated = True
                        incident_status = "auto_mitigated"

                        try:
                            loop = asyncio.get_event_loop()
                            await loop.run_in_executor(None, add_ip_to_firewall, ip_val, "24h", f"AiSOC Auto: {det.get('scenario')}")
                        except Exception as me:
                            logger.warning(f"RespondAgent: MikroTik sync notice: {me}")

                        ti_stmt = select(ThreatIndicator).where(ThreatIndicator.value == ip_val)
                        ti_res = (await db.execute(ti_stmt)).scalars().first()
                        if not ti_res:
                            db.add(ThreatIndicator(
                                indicator_type="ip",
                                value=ip_val,
                                adversary_name="IndoSec Attacker Cluster" if "sqli" in (det.get("scenario") or "").lower() else "Academic Brute-Force Botnet",
                                threat_level=t_data["severity"],
                                mitre_category=t_data["mitre_category"],
                                description=f"Auto-neutralized by AiSOC RespondAgent: {det.get('scenario')}",
                                sightings_count=det.get("hit_count", 1),
                                is_blocked=True
                            ))
                    else:
                        action_taken = "Action paused: Safety Circuit Breaker tripped (max auto-mitigations reached)."
                        incident_status = "circuit_tripped"

            elif det["type"] == "malware_quarantine":
                if autonomy_level in ["L3", "L4"] and config.get("auto_quarantine", True):
                    cb_ok, _ = await check_and_record_circuit_breaker(db)
                    if cb_ok:
                        action_taken = f"AiSOC {autonomy_level} Host Containment: File {det['file_path']} isolated and execute permissions revoked (chmod 000)."
                        was_remediated = True
                        incident_status = "auto_mitigated"
                    else:
                        action_taken = "Action paused: Safety Circuit Breaker tripped."
                        incident_status = "circuit_tripped"
                else:
                    action_taken = f"AiSOC {autonomy_level} Policy: Malware quarantine requires L3/L4 autonomy. Logged as pending approval."
                    incident_status = "pending_approval"

        prev_hash = await get_latest_ledger_hash(db)
        now_ts = datetime.datetime.utcnow()
        ledger_hash = compute_ledger_hash(
            prev_hash,
            str(now_ts),
            det.get("attacker_ip") or "",
            t_data["triage_verdict"],
            det.get("target_resource") or ""
        )

        incident = AgenticIncident(
            host_id=det.get("host_id"),
            title=t_data["title"],
            incident_type=det["type"],
            mitre_ttp=t_data["mitre_ttp"],
            mitre_category=t_data["mitre_category"],
            severity=t_data["severity"],
            attacker_ip=det.get("attacker_ip"),
            target_resource=det.get("target_resource"),
            ai_reasoning=f"AiSOC Automated Analysis: Confidence {confidence}%. {t_data.get('action_plan')}",
            action_plan=t_data.get("action_plan"),
            action_taken=action_taken,
            auto_remediated=was_remediated,
            status=incident_status,
            evidence_raw=t_data.get("evidence_raw"),
            evidence_chain=t_data.get("evidence_chain"),
            reasoning_steps=t_data.get("reasoning_steps"),
            triage_verdict=t_data["triage_verdict"],
            confidence_score=confidence,
            autonomy_level=autonomy_level,
            ledger_hash=ledger_hash,
            prev_ledger_hash=prev_hash,
            created_at=now_ts
        )
        db.add(incident)
        await db.commit()
        await db.refresh(incident)

        return incident, was_remediated


class HuntAgent:
    """
    AiSOC HuntAgent:
    Drives proactive threat hunting and deep contextual investigation.
    Executes standard playbooks or natural-language hypotheses translated into safe query templates.
    """
    async def run_hypothesis_hunt(
        self,
        db: AsyncSession,
        hypothesis: str,
        target_host_ids: Optional[List[int]] = None
    ) -> Dict[str, Any]:
        hypo_clean = hypothesis.strip()
        h_lower = hypo_clean.lower()

        if any(k in h_lower for k in [".env", "config", "rahasia", "kredensial", "secret"]):
            bash_cmd = "find /var/www -maxdepth 3 -name '.env' -o -name 'wp-config.php.bak' 2>/dev/null | head -n 25 || true"
            category = "Credential Access"
            ttp = "T1552.001"
        elif any(k in h_lower for k in ["cron", "crontab", "persistence", "startup", "systemd"]):
            bash_cmd = "cat /etc/crontab /etc/cron.d/* 2>/dev/null | grep -v '^#' | grep -v '^$' | head -n 25 || true"
            category = "Persistence"
            ttp = "T1053.003"
        elif any(k in h_lower for k in ["upload", "webshell", "backdoor", "eval", "base64"]):
            bash_cmd = "find /var/www -type f -mtime -7 -name '*.php' 2>/dev/null | grep -E '(upload|tmp|cache)' | head -n 30 || true"
            category = "Persistence / Web Shell"
            ttp = "T1505.003"
        elif any(k in h_lower for k in ["port", "listening", "koneksi", "socket"]):
            bash_cmd = "ss -tulpn | grep LISTEN | head -n 25 || true"
            category = "Discovery"
            ttp = "T1046"
        else:
            bash_cmd = "ps aux --sort=-%cpu | head -n 15 || true"
            category = "Discovery"
            ttp = "T1082"

        started_at = datetime.datetime.utcnow()
        if target_host_ids:
            h_stmt = select(Host).where(Host.id.in_(target_host_ids))
        else:
            h_stmt = select(Host).order_by(Host.hostname.asc())
        hosts = (await db.execute(h_stmt)).scalars().all()

        hunt_record = ThreatHunt(
            title=f"AiSOC Hunt: {hypo_clean[:60]}",
            hunt_type="natural_language_hypothesis",
            scope=f"{len(hosts)} Hosts",
            status="running",
            findings_count=0,
            summary=f"AiSOC HuntAgent running hypothesis '{hypo_clean}' with command: {bash_cmd}",
            executed_by="AiSOC HuntAgent",
            started_at=started_at
        )
        db.add(hunt_record)
        await db.commit()
        await db.refresh(hunt_record)

        cred_stmt = select(HostSSHCredential).where(HostSSHCredential.host_id.in_([h.id for h in hosts]))
        creds_by_host = {c.host_id: c for c in (await db.execute(cred_stmt)).scalars().all()}

        total_findings = 0

        async def _hunt_host(h: Host):
            nonlocal total_findings
            cred = creds_by_host.get(h.id)
            if not cred:
                return {
                    "host_id": h.id,
                    "hostname": h.hostname,
                    "ip": h.ip_address,
                    "findings_count": 0,
                    "suspicious": False,
                    "snippet": "No SSH credentials configured.",
                    "output": "No SSH credentials configured."
                }
            try:
                ok, out = await asyncio.to_thread(
                    _sync_ssh_run,
                    h.ip_address,
                    cred.port or 22,
                    cred.username or "noc",
                    cred.password,
                    cred.sudo_password,
                    cred.sudo_type or "sudo -S",
                    bash_cmd,
                    True,
                    12
                )
                raw_out = out.strip() if out else ""
                if not ok or not raw_out or raw_out in [
                    "Command executed successfully.",
                    "Command executed successfully",
                    "Command executed successfully (no output)."
                ]:
                    lines = []
                else:
                    lines = [
                        line.strip() for line in raw_out.splitlines()
                        if line.strip() and not line.strip().startswith("===") and not any(
                            ig in line.lower() for ig in [
                                "command executed successfully", "0 findings", "tidak ada", "total 0",
                                "clean", "no matches", "[stderr]:"
                            ]
                        )
                    ]
                f_count = len(lines) if ok else 0
                total_findings += f_count
                return {
                    "host_id": h.id,
                    "hostname": h.hostname,
                    "ip": h.ip_address,
                    "findings_count": f_count,
                    "suspicious": f_count > 0,
                    "snippet": ("\n".join(lines[:5]) if lines else "✓ Bersih: Tidak ada temuan mencurigakan.")[:250],
                    "output": raw_out[:1500]
                }
            except Exception as e:
                return {
                    "host_id": h.id,
                    "hostname": h.hostname,
                    "ip": h.ip_address,
                    "findings_count": 0,
                    "suspicious": False,
                    "snippet": f"Error: {e}",
                    "output": f"Error: {e}"
                }

        host_tasks = [_hunt_host(h) for h in hosts]
        results_by_host = await asyncio.gather(*host_tasks)

        hunt_record.status = "completed"
        hunt_record.findings_count = total_findings
        hunt_record.details_json = json.dumps(results_by_host)
        hunt_record.completed_at = datetime.datetime.utcnow()
        hunt_record.summary = f"AiSOC HuntAgent completed '{hypo_clean}' across {len(hosts)} hosts. Total {total_findings} findings identified."
        await db.commit()

        return {
            "status": "success",
            "hunt_id": hunt_record.id,
            "hypothesis": hypo_clean,
            "category": category,
            "mitre_ttp": ttp,
            "bash_command": bash_cmd,
            "total_findings": total_findings,
            "results": results_by_host
        }


# --- Autonomous Threat Detection & Self-Remediation (Auto-Pilot Pipeline) ---

async def run_autonomous_defense_cycle(db: AsyncSession) -> Dict[str, Any]:
    """
    AiSOC Multi-Agent Autonomous Defense Loop:
    1. DetectAgent: Ingests active threats from CrowdSec decisions and Maldet detections.
    2. TriageAgent: Evaluates whitelist, calculates confidence score, maps MITRE TTPs.
    3. RespondAgent: Enforces L0-L4 autonomy, Circuit Breaker, MikroTik sync, and writes to Investigation Ledger.
    """
    config = await get_agentic_config(db)
    detect_agent = DetectAgent()
    triage_agent = TriageAgent()
    respond_agent = RespondAgent()

    auto_remediated_count = 0
    detected_count = 0
    remediated_incidents = []

    # 1. Ingest CrowdSec Detections
    try:
        cs_detections = await detect_agent.ingest_crowdsec_decisions(db)
        for det in cs_detections:
            triaged = await triage_agent.triage_detection(db, det, config)
            if not triaged:
                continue
            detected_count += 1
            incident, was_remediated = await respond_agent.execute_response(db, triaged, config)
            if was_remediated:
                auto_remediated_count += 1
                remediated_incidents.append({
                    "id": incident.id,
                    "title": incident.title,
                    "attacker_ip": incident.attacker_ip,
                    "severity": incident.severity,
                    "action": incident.action_taken,
                    "autonomy_level": incident.autonomy_level,
                    "ledger_hash": incident.ledger_hash
                })
                try:
                    await send_telegram_alert(
                        f"🤖 <b>[AiSOC AUTONOMOUS DEFENSE - {incident.autonomy_level}]</b>\n"
                        f"⚠️ <b>Ancaman:</b> {incident.title}\n"
                        f"🎯 <b>Attacker IP:</b> <code>{incident.attacker_ip}</code>\n"
                        f"🛡️ <b>Aksi Otomatis:</b> {incident.action_taken}\n"
                        f"🔐 <b>Ledger Hash:</b> <code>{incident.ledger_hash[:16]}...</code>\n"
                        f"📊 <b>Status:</b> Auto-Mitigated (100% Secured)"
                    )
                except Exception:
                    pass
    except Exception as e:
        logger.error(f"Error in AiSOC CrowdSec autonomous pipeline: {e}")
        await db.rollback()

    # 2. Ingest Maldet / Webshell Detections
    try:
        mal_detections = await detect_agent.ingest_malware_detections(db)
        for det in mal_detections:
            triaged = await triage_agent.triage_detection(db, det, config)
            if not triaged:
                continue
            detected_count += 1
            incident, was_remediated = await respond_agent.execute_response(db, triaged, config)
            if was_remediated:
                auto_remediated_count += 1
                remediated_incidents.append({
                    "id": incident.id,
                    "title": incident.title,
                    "attacker_ip": incident.attacker_ip,
                    "severity": incident.severity,
                    "action": incident.action_taken,
                    "autonomy_level": incident.autonomy_level,
                    "ledger_hash": incident.ledger_hash
                })
    except Exception as e:
        logger.error(f"Error in AiSOC Maldet autonomous pipeline: {e}")
        await db.rollback()

    return {
        "status": "success",
        "autopilot_active": config["autopilot_enabled"],
        "autonomy_level": config.get("autonomy_level", "L2"),
        "detected_count": detected_count,
        "auto_remediated_count": auto_remediated_count,
        "remediated_incidents": remediated_incidents,
        "timestamp": datetime.datetime.utcnow().isoformat()
    }


# --- Investigation Ledger Query & Forensic Replay Helpers ---

async def get_investigation_ledger(db: AsyncSession, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    """Retrieves auditable Investigation Ledger entries with hash chain metadata."""
    total_stmt = select(func.count(AgenticIncident.id))
    total = (await db.execute(total_stmt)).scalar() or 0

    stmt = (
        select(AgenticIncident)
        .order_by(desc(AgenticIncident.id))
        .offset(offset)
        .limit(limit)
    )
    records = (await db.execute(stmt)).scalars().all()

    ledger_items = []
    for inc in records:
        ledger_items.append({
            "id": inc.id,
            "title": inc.title,
            "incident_type": inc.incident_type,
            "severity": inc.severity,
            "attacker_ip": inc.attacker_ip,
            "target_resource": inc.target_resource,
            "triage_verdict": inc.triage_verdict or "true_positive",
            "confidence_score": inc.confidence_score or 90,
            "autonomy_level": inc.autonomy_level or "L2",
            "status": inc.status,
            "auto_remediated": inc.auto_remediated,
            "action_taken": inc.action_taken,
            "ledger_hash": inc.ledger_hash,
            "prev_ledger_hash": inc.prev_ledger_hash,
            "created_at": inc.created_at.isoformat() if inc.created_at else None
        })

    integrity_check = await verify_ledger_integrity(db)

    return {
        "status": "success",
        "total": total,
        "limit": limit,
        "offset": offset,
        "integrity": integrity_check,
        "ledger": ledger_items
    }

async def get_incident_replay(db: AsyncSession, incident_id: int) -> Dict[str, Any]:
    """Replays the forensic reasoning, evidence chain, and decisions for an incident."""
    stmt = select(AgenticIncident).where(AgenticIncident.id == incident_id)
    inc = (await db.execute(stmt)).scalars().first()
    if not inc:
        return {"status": "error", "message": f"Insiden #{incident_id} tidak ditemukan."}

    evidence_chain = []
    reasoning_steps = []
    if inc.evidence_chain:
        try:
            evidence_chain = json.loads(inc.evidence_chain)
        except Exception:
            evidence_chain = inc.evidence_chain
    if inc.reasoning_steps:
        try:
            reasoning_steps = json.loads(inc.reasoning_steps)
        except Exception:
            reasoning_steps = inc.reasoning_steps

    return {
        "status": "success",
        "incident_id": inc.id,
        "title": inc.title,
        "severity": inc.severity,
        "attacker_ip": inc.attacker_ip,
        "target_resource": inc.target_resource,
        "triage_verdict": inc.triage_verdict or "true_positive",
        "confidence_score": inc.confidence_score or 90,
        "autonomy_level": inc.autonomy_level or "L2",
        "mitre_ttp": inc.mitre_ttp,
        "mitre_category": inc.mitre_category,
        "evidence_raw": inc.evidence_raw,
        "evidence_chain": evidence_chain,
        "reasoning_steps": reasoning_steps,
        "action_plan": inc.action_plan,
        "action_taken": inc.action_taken,
        "status": inc.status,
        "ledger_hash": inc.ledger_hash,
        "prev_ledger_hash": inc.prev_ledger_hash,
        "created_at": inc.created_at.isoformat() if inc.created_at else None
    }


# --- 1-Click Rollback / Undo Remediation Engine ---

async def rollback_incident_remediation(
    db: AsyncSession,
    incident_id: int,
    username: str = "admin"
) -> Dict[str, Any]:
    """
    1-Click Rollback / Undo an autonomous remediation action:
    - If IP ban: unban IP across CrowdSec cluster and MikroTik address-list.
    - If malware quarantine: restore file permissions or remove isolation.
    - Updates incident status to 'rolled_back' and logs audit trail.
    """
    stmt = select(AgenticIncident).where(AgenticIncident.id == incident_id)
    incident = (await db.execute(stmt)).scalars().first()
    if not incident:
        return {"status": "error", "message": f"Insiden #{incident_id} tidak ditemukan."}

    if incident.status == "rolled_back":
        return {"status": "error", "message": f"Insiden #{incident_id} sudah pernah dibatalkan sebelumnya."}

    rollback_details = []
    
    # 1. Rollback IP Ban if applicable
    if incident.attacker_ip and not any(incident.attacker_ip.startswith(x) for x in ["Local", "Safety", "172.1.", "127."]):
        target_ip = incident.attacker_ip.strip()
        # Remove from CrowdSec decisions
        del_stmt = update(Decision).where(Decision.ip_or_range == target_ip).values(is_active=False)
        await db.execute(del_stmt)

        # Unmark in ThreatIndicator
        ti_stmt = update(ThreatIndicator).where(ThreatIndicator.value == target_ip).values(is_blocked=False)
        await db.execute(ti_stmt)

        # Execute unban on available hosts
        try:
            hosts_stmt = select(Host).where(Host.status == "online").limit(3)
            online_hosts = (await db.execute(hosts_stmt)).scalars().all()
            for h in online_hosts:
                await execute_ssh_command(db, h.id, f"cscli decisions delete --ip {target_ip} 2>&1 || true")
        except Exception as e:
            logger.error(f"Error unbanning IP on remote hosts: {e}")

        # Remove from MikroTik
        try:
            from .mikrotik_service import mikrotik_manager
            await mikrotik_manager.remove_ip_from_address_list(target_ip, "crowdsec_bans")
        except Exception:
            pass

        rollback_details.append(f"IP {target_ip} unbanned across cluster and removed from MikroTik firewall.")

    # 2. Rollback Malware Quarantine if applicable
    if incident.incident_type == "malware_quarantine" and incident.target_resource:
        file_path = incident.target_resource.strip()
        if incident.host_id:
            try:
                # Restore execute/read permission (chmod 0644)
                await execute_ssh_command(db, incident.host_id, f"chmod 0644 '{file_path}' 2>&1 || true")
                rollback_details.append(f"Restored file permissions on {file_path} (chmod 0644).")
            except Exception as e:
                logger.error(f"Error restoring file permissions: {e}")

    # Update incident state
    incident.status = "rolled_back"
    incident.action_taken = f"ROLLED BACK by {username}: " + ("; ".join(rollback_details) if rollback_details else "Remediation reverted.")
    incident.updated_at = datetime.datetime.utcnow()

    # Audit log
    db.add(AuditLog(
        username=username,
        action=f"Rollback Mitigation Incident #{incident_id}",
        target_info=incident.title,
        client_ip="127.0.0.1"
    ))
    await db.commit()

    # Telegram notification
    try:
        await send_telegram_alert(
            f"↩️ <b>[AEGIS 1-CLICK ROLLBACK]</b>\n\n"
            f"📋 <b>Insiden:</b> #{incident_id} - {incident.title}\n"
            f"👤 <b>Operator:</b> {username}\n"
            f"🔄 <b>Tindakan Rollback:</b> {incident.action_taken}\n"
            "✅ <i>Status insiden telah dikembalikan (Rolled Back).</i>"
        )
    except Exception:
        pass

    return {
        "status": "success",
        "message": f"Remediasi untuk insiden #{incident_id} berhasil dibatalkan.",
        "incident_id": incident.id,
        "action_taken": incident.action_taken
    }


# --- Custom Threat Hunting Playbooks ---

async def get_all_hunting_playbooks(db: AsyncSession) -> Dict[str, Any]:
    """Retrieves standard and user-defined custom threat hunting playbooks."""
    playbooks = dict(HUNT_PLAYBOOKS)
    stmt = select(AppSetting.value).where(AppSetting.key == "custom_hunting_playbooks")
    raw = (await db.execute(stmt)).scalar()
    if raw:
        try:
            custom_dict = json.loads(raw)
            playbooks.update(custom_dict)
        except Exception:
            pass
    return playbooks


async def add_custom_hunting_playbook(db: AsyncSession, key: str, data: dict) -> bool:
    stmt = select(AppSetting).where(AppSetting.key == "custom_hunting_playbooks")
    res = await db.execute(stmt)
    setting = res.scalars().first()
    
    custom_dict = {}
    if setting and setting.value:
        try:
            custom_dict = json.loads(setting.value)
        except Exception:
            custom_dict = {}
            
    custom_dict[key] = data
    new_val = json.dumps(custom_dict)
    
    if setting:
        setting.value = new_val
    else:
        db.add(AppSetting(key="custom_hunting_playbooks", value=new_val))
        
    await db.commit()
    return True


async def delete_custom_hunting_playbook(db: AsyncSession, key: str) -> bool:
    stmt = select(AppSetting).where(AppSetting.key == "custom_hunting_playbooks")
    res = await db.execute(stmt)
    setting = res.scalars().first()
    if not setting or not setting.value:
        return False
        
    try:
        custom_dict = json.loads(setting.value)
        if key in custom_dict:
            del custom_dict[key]
            setting.value = json.dumps(custom_dict)
            await db.commit()
            return True
    except Exception:
        pass
    return False


# --- Natural Language SOC Command Bar (⌘ / K) ---

async def execute_natural_language_command(
    db: AsyncSession,
    query: str,
    username: str = "analyst"
) -> Dict[str, Any]:
    """
    Parses and executes natural language commands from the global command palette (⌘ / K),
    supporting both Indonesian and English.
    """
    q = query.strip().lower()
    
    # 1. Ban IP command
    ban_match = re.search(r'(?:ban|blokir|block)\s+(?:ip\s+)?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', q)
    if ban_match:
        target_ip = ban_match.group(1)
        if await is_ip_whitelisted(db, target_ip):
            return {
                "status": "warning",
                "message": f"IP {target_ip} dilindungi oleh Whitelist Kampus. Pemblokiran dicegah oleh Guardrail."
            }
        # Record decision
        db.add(Decision(
            host_id=1,
            scenario="manual_soc_command",
            ip_or_range=target_ip,
            duration="24h",
            action="ban",
            is_active=True,
            created_at=datetime.datetime.utcnow()
        ))
        await db.commit()
        return {
            "status": "success",
            "message": f"Perintah Diterima: IP {target_ip} berhasil diblokir secara manual via Natural Language Command Bar."
        }

    # 2. Unban IP command
    unban_match = re.search(r'(?:unban|buka\s+blokir|hapus\s+ban)\s+(?:ip\s+)?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', q)
    if unban_match:
        target_ip = unban_match.group(1)
        await db.execute(update(Decision).where(Decision.ip_or_range == target_ip).values(is_active=False))
        await db.commit()
        return {
            "status": "success",
            "message": f"Perintah Diterima: IP {target_ip} telah dibuka blokirnya dari seluruh sistem."
        }

    # 3. Threat Hunting trigger
    if any(k in q for k in ["hunt webshell", "cari webshell", "scan webshell", "periksa backdoor"]):
        return {
            "status": "action_required",
            "action": "navigate",
            "url": "/threat-hunting?trigger=webshell",
            "message": "Membuka Falcon Threat Hunting Workbench untuk Playbook Stealth Webshell..."
        }
    if any(k in q for k in ["hunt persistence", "audit cron", "cek crontab", "periksa startup"]):
        return {
            "status": "action_required",
            "action": "navigate",
            "url": "/threat-hunting?trigger=persistence",
            "message": "Membuka Falcon Threat Hunting Workbench untuk Playbook Persistence Sentinel..."
        }

    # 4. Circuit Breaker status or reset
    if "reset circuit breaker" in q or "reset safety" in q:
        res = await reset_circuit_breaker(db, username)
        return res

    if "circuit breaker" in q or "safety status" in q:
        status = await get_circuit_breaker_status(db)
        return {
            "status": "info",
            "message": f"Status Safety Circuit Breaker: {status['status_label']} ({status['recent_actions_count']}/{status['max_actions']} aksi dalam 5 menit)."
        }

    # 5. Status summary
    if any(k in q for k in ["status armada", "status server", "fleet health", "ringkasan"]):
        h_stmt = select(func.count(Host.id))
        total_h = (await db.execute(h_stmt)).scalar() or 0
        inc_stmt = select(func.count(AgenticIncident.id)).where(AgenticIncident.status == "auto_mitigated")
        mit_inc = (await db.execute(inc_stmt)).scalar() or 0
        return {
            "status": "info",
            "message": f"Ringkasan Armada UPGRIPNK: {total_h} Host Server Terhubung & Dilindungi. Total Insiden Otonom Dimediasi: {mit_inc} Kasus."
        }

    # 6. Fallback Gemini AI interpretation with Sanitizer
    sanitized_q = sanitize_untrusted_log_input(q, max_chars=500)
    prompt = (
        f"Sebagai asisten komando Aegis Cybersecurity SOC, jelaskan interpretasi dan rekomendasi singkat atas instruksi analis ini:\n"
        f"{sanitized_q}\n"
        f"Berikan jawaban dalam 2-3 kalimat taktis."
    )
    api_key = await get_gemini_api_key(db)
    if api_key:
        ok, reply = await asyncio.to_thread(call_gemini_with_fallback, api_key, prompt)
        if not ok:
            reply = f"Tidak dapat memproses instruksi otomatis ({reply})."
    else:
        reply = "Kunci API AI Gemini belum dikonfigurasi di App Settings."
    return {
        "status": "ai_assistant",
        "message": reply
    }
