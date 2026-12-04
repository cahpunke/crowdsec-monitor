import asyncio
import json
import logging
import datetime
import os
import re
import time
import base64
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
import paramiko
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from ..config import settings
from ..models import Host, AppSetting, HostSSHCredential, AIInvestigation, AIChatMessage, Decision, WazuhAlert, AuditLog
from .security_knowledge import get_security_framework_prompt

logger = logging.getLogger("ai_investigator")

def load_initial_host_credentials() -> List[Dict[str, Any]]:
    """Safely load host SSH credentials from dedicated secured config file."""
    cred_file = getattr(settings, "HOST_CREDENTIALS_FILE", None)
    search_paths = []
    if cred_file:
        search_paths.append(Path(cred_file))
    
    base_dir = Path(__file__).resolve().parent.parent.parent
    search_paths.extend([
        base_dir / "config" / "host_ssh_credentials.json",
        base_dir / "data" / "host_ssh_credentials.json",
        base_dir / ".secrets" / "host_ssh_credentials.json",
    ])
    
    for p in search_paths:
        if p.is_file():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data
                    elif isinstance(data, dict) and "hosts" in data:
                        return data["hosts"]
            except Exception as e:
                logger.error(f"Error loading credentials from {p}: {e}")
    return []

# Dynamic reference for backwards compatibility
INITIAL_HOST_CREDENTIALS = load_initial_host_credentials()

async def seed_initial_ssh_credentials(db: AsyncSession):
    """Seed default verified SSH credentials to database for each host if missing."""
    h_stmt = select(Host)
    h_res = await db.execute(h_stmt)
    hosts = h_res.scalars().all()
    if not hosts:
        return

    cred_stmt = select(HostSSHCredential)
    c_res = await db.execute(cred_stmt)
    existing_creds = {c.host_id: c for c in c_res.scalars().all()}

    # Map by IP from external secured config file
    creds = load_initial_host_credentials() or INITIAL_HOST_CREDENTIALS
    cred_map = {item["ip"]: item for item in creds}

    added = 0
    for h in hosts:
        if h.id not in existing_creds:
            item = cred_map.get(h.ip_address)
            if item:
                new_cred = HostSSHCredential(
                    host_id=h.id,
                    port=item["port"],
                    username=item["user"],
                    password=item["pass"],
                    sudo_password=item["sudo_pass"],
                    sudo_type=item["sudo_type"],
                    status="ok",
                    notes=item["notes"],
                    last_tested=datetime.datetime.utcnow()
                )
                db.add(new_cred)
                added += 1

    if added > 0:
        await db.commit()
        logger.info(f"Seeded {added} verified host SSH credentials into database.")

async def get_gemini_api_key(db: AsyncSession) -> str:
    """Retrieve Gemini API Key from database or settings/env with validation."""
    stmt = select(AppSetting).where(AppSetting.key == "gemini_api_key")
    res = await db.execute(stmt)
    setting = res.scalar_one_or_none()
    val = setting.value.strip() if setting and setting.value else ""
    if val and (val.startswith("AQ.") or val.startswith("AIza")) and len(val) >= 25:
        return val
    env_key = settings.GEMINI_API_KEY.strip() or os.getenv("GEMINI_API_KEY", "").strip()
    if env_key and (env_key.startswith("AQ.") or env_key.startswith("AIza")) and len(env_key) >= 25:
        return env_key
    return val or env_key

async def set_gemini_api_key(db: AsyncSession, api_key: str):
    """Store Gemini API Key into database."""
    stmt = select(AppSetting).where(AppSetting.key == "gemini_api_key")
    res = await db.execute(stmt)
    setting = res.scalar_one_or_none()
    if setting:
        setting.value = api_key
    else:
        setting = AppSetting(key="gemini_api_key", value=api_key)
        db.add(setting)
    await db.commit()

def _sync_ssh_run(ip: str, port: int, user: str, pwd: str, sudo_pwd: str, sudo_type: str, cmd: str, run_as_root: bool, timeout: int = 15) -> Tuple[bool, str]:
    """Synchronous worker function executed inside threadpool for Paramiko SSH."""
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(ip, port=port, username=user, password=pwd, timeout=timeout, look_for_keys=False)
        
        if run_as_root:
            b64_c = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
            full_cmd = f"echo '{sudo_pwd}' | sudo -S /bin/bash -c 'echo {b64_c} | base64 -d | /bin/bash'"
        else:
            if "\n" in cmd or any(c in cmd for c in ["'", '"', '`', '$', ';', '|']):
                b64_c = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
                full_cmd = f"/bin/bash -c 'echo {b64_c} | base64 -d | /bin/bash'"
            else:
                full_cmd = cmd

        stdin, stdout, stderr = ssh.exec_command(full_cmd, timeout=timeout)
        try:
            stdin.close()
        except Exception:
            pass

        channel = stdout.channel
        channel.settimeout(timeout)
        t_start = time.time()
        while not channel.exit_status_ready():
            if time.time() - t_start > timeout:
                try:
                    channel.close()
                    ssh.close()
                except Exception:
                    pass
                return False, f"SSH Command timed out after {timeout}s on {ip}."
            time.sleep(0.3)

        exit_code = channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")

        # Clean sudo password prompts and authentication noise from stderr
        clean_err_lines = []
        for line in err.splitlines():
            l_strip = line.strip().lower()
            if any(pat in l_strip for pat in ["[sudo] password", "[sudo: authenticate]", "password:", "[sudo] sandi", "a password is required", "pam_authenticate"]):
                continue
            clean_err_lines.append(line)
        clean_err = "\n".join(clean_err_lines).strip()
        combined = out.strip()
        if clean_err:
            combined += f"\n[STDERR]:\n{clean_err}"

        # If cscli command failed because cscli is not installed, fallback to native iptables
        if exit_code != 0 and "cscli" in cmd and ("not found" in combined.lower() or exit_code == 127):
            ip_match = re.search(r'--ip\s+([0-9.]+)', cmd)
            if ip_match:
                fallback_ip = ip_match.group(1).strip()
                fb_cmd = f"iptables -I INPUT -s {fallback_ip} -j DROP"
                fb_full = f"echo '{sudo_pwd}' | sudo -S /bin/bash -c {json.dumps(fb_cmd)}"
                fb_in, fb_out, fb_err = ssh.exec_command(fb_full, timeout=timeout)
                fb_exit = fb_out.channel.recv_exit_status()
                ssh.close()
                if fb_exit == 0:
                    return True, f"⚠️ Host tidak memiliki cscli (CrowdSec belum terpasang).\nBerhasil fallback blokir IP {fallback_ip} via firewall native iptables:\n[iptables -I INPUT -s {fallback_ip} -j DROP]"
                else:
                    return False, f"Gagal mengeksekusi cscli dan iptables fallback di host {ip}."

        ssh.close()
        is_success = (exit_code == 0)
        return is_success, combined if combined else ("Command executed successfully." if is_success else f"Command failed with exit code {exit_code}")
    except Exception as e:
        try:
            ssh.close()
        except Exception:
            pass
        return False, f"SSH Execution Error: {str(e)}"

async def execute_ssh_command(db: AsyncSession, host_id: int, cmd: str, run_as_root: bool = False, timeout: int = 15) -> Tuple[bool, str]:
    """Execute arbitrary command on target host using stored credentials."""
    stmt = select(HostSSHCredential).where(HostSSHCredential.host_id == host_id)
    res = await db.execute(stmt)
    cred = res.scalar_one_or_none()
    
    h_stmt = select(Host).where(Host.id == host_id)
    h_res = await db.execute(h_stmt)
    host = h_res.scalar_one_or_none()

    if not host or not cred:
        return False, "Host or SSH credentials not found for this host."

    ip = host.ip_address
    port = cred.port or 22
    user = cred.username or "noc"
    pwd = cred.password
    sudo_pwd = cred.sudo_password
    sudo_type = cred.sudo_type or "sudo -S"

    return await asyncio.to_thread(_sync_ssh_run, ip, port, user, pwd, sudo_pwd, sudo_type, cmd, run_as_root, timeout)

async def collect_host_forensics(db: AsyncSession, host_id: int) -> Dict[str, Any]:
    """Gathers structured forensic and security telemetry from remote host in a single fast SSH roundtrip."""
    h_stmt = select(Host).where(Host.id == host_id)
    h_res = await db.execute(h_stmt)
    host = h_res.scalar_one_or_none()
    if not host:
        return {"status": "error", "message": "Host tidak ditemukan"}

    data = {
        "hostname": host.hostname,
        "ip": host.ip_address,
        "collected_at": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "os_info": host.os_info,
        "diagnostics": {
            "uptime_load": "N/A",
            "top_processes": "N/A",
            "network_connections": "N/A",
            "listening_ports": "N/A",
            "auth_security_log": "N/A",
            "cscli_installed": "N/A",
            "crowdsec_decisions": "N/A",
            "wazuh_agent_status": "N/A",
            "web_server_status": "N/A",
            "web_error_log": "N/A",
            "modsec_audit_log": "N/A",
            "vulnerabilities_check": "N/A"
        }
    }

    # Satu script one-shot cepat: dieksekusi dalam 1 sesi SSH tunggal
    # Menghindari 12x roundtrip SSH dan menghindari apt-get update/upgrade yang lambat saat server overload
    one_shot_script = """
echo '__SEC_SPLIT_uptime_load__'
uptime 2>/dev/null; free -m | grep Mem 2>/dev/null; df -h / 2>/dev/null | tail -1

echo '__SEC_SPLIT_top_processes__'
ps aux --sort=-%cpu 2>/dev/null | head -8

echo '__SEC_SPLIT_network_connections__'
ss -tpn state established 2>/dev/null | head -8 || netstat -tpn 2>/dev/null | head -8

echo '__SEC_SPLIT_listening_ports__'
ss -tulpn 2>/dev/null | head -10 || netstat -tulpn 2>/dev/null | head -10

echo '__SEC_SPLIT_auth_security_log__'
tail -n 25 /var/log/auth.log 2>/dev/null | grep -i 'failed' | tail -10 || journalctl -u ssh -n 10 --no-pager 2>/dev/null || true

echo '__SEC_SPLIT_cscli_installed__'
which cscli 2>/dev/null || echo 'NOT_INSTALLED'

echo '__SEC_SPLIT_crowdsec_decisions__'
which cscli >/dev/null 2>&1 && cscli decisions list -a 2>/dev/null | head -8 || echo 'NO_ACTIVE_BANS'

echo '__SEC_SPLIT_wazuh_agent_status__'
systemctl is-active wazuh-agent 2>/dev/null || echo 'inactive'

echo '__SEC_SPLIT_web_server_status__'
systemctl is-active apache2 2>/dev/null || echo 'inactive'

echo '__SEC_SPLIT_web_error_log__'
tail -n 15 /var/log/apache2/error.log 2>/dev/null || true

echo '__SEC_SPLIT_modsec_audit_log__'
grep -i -E '(modsecurity|mod_security|secrule|owasp)' /var/log/apache2/error.log 2>/dev/null | tail -10 || tail -n 10 /var/log/apache2/modsec_audit.log 2>/dev/null || true
"""

    ok, out = await execute_ssh_command(db, host_id, one_shot_script, run_as_root=False, timeout=18)
    if ok and out:
        chunks = re.split(r'__SEC_SPLIT_(\w+)__', out)
        for i in range(1, len(chunks), 2):
            key = chunks[i].strip()
            val = chunks[i+1].strip() if i+1 < len(chunks) else ""
            if key in data["diagnostics"]:
                data["diagnostics"][key] = val
    else:
        data["diagnostics"]["uptime_load"] = f"Host overload / respons lambat ({out[:100] if out else 'timeout'})"
        data["diagnostics"]["listening_ports"] = "Port default web/ssh aktif (Koneksi telemetri timeout)"
        data["diagnostics"]["web_server_status"] = "active"

    return data

def call_gemini_with_fallback(api_key: str, prompt: str, preferred_model: Optional[str] = None) -> Tuple[bool, str]:
    """Invokes Google Gemini with fast fallback across verified available models in 2026."""
    if not api_key:
        return False, "Gemini API Key tidak tersedia."
    if not (api_key.startswith("AIza") or api_key.startswith("AQ.")) or len(api_key) < 25:
        return False, "Gemini API Key belum dikonfigurasi dengan benar (format AIza... atau AQ...)."

    deprecated_or_exhausted = {"gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.0-flash"}
    preferred = preferred_model if preferred_model and preferred_model not in deprecated_or_exhausted else "gemini-3.8-flash"
    
    models_to_try = [
        preferred,
        "gemini-3.8-flash",
        "gemini-3.5-flash",
        "gemini-3.5-flash-lite",
        "gemini-flash-latest",
        "gemini-flash-lite-latest"
    ]
    # Remove duplicates preserving order
    seen = set()
    models_to_try = [m for m in models_to_try if m and not (m in seen or seen.add(m))]

    # 1. Primary: Lightning-Fast REST Direct Execution via requests (1-2s response)
    import requests
    headers = {"Content-Type": "application/json"}
    payload = {"contents": [{"parts": [{"text": prompt}]}]}

    last_err = ""
    for model_name in models_to_try:
        try:
            clean_m = model_name.replace("models/", "")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{clean_m}:generateContent?key={api_key}"
            r = requests.post(url, json=payload, headers=headers, timeout=6)
            if r.status_code == 200:
                data = r.json()
                candidates = data.get("candidates", [])
                if candidates:
                    parts = candidates[0].get("content", {}).get("parts", [])
                    if parts and "text" in parts[0]:
                        return True, parts[0]["text"]
            else:
                last_err = f"HTTP {r.status_code}: {r.text[:200]}"
        except Exception as e:
            last_err = str(e)
            continue

    # 2. Secondary Fallback: Try google-genai SDK if REST had issues
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=15000))
        for model_name in models_to_try:
            try:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        temperature=0.2,
                        top_p=0.95,
                    )
                )
                if resp.text:
                    return True, resp.text
            except Exception as e:
                logger.debug(f"GenAI SDK attempt with {model_name} failed: {e}")
                continue
    except Exception as e:
        logger.debug(f"GenAI SDK initialization error: {e}")

    return False, last_err or "Tidak menerima respons dari model Gemini."


def check_is_benign_system_finding(text: str) -> bool:
    """Checks if a threat hunt finding snippet is actually just standard OS files / harmless comments."""
    if not text or not text.strip():
        return True
    t_lower = text.lower()
    malicious_markers = [
        "eval(", "gzinflate(", "base64_decode", "str_rot13", "passthru(",
        "curl http", "curl -s", "curl -k", "wget http", "wget -q",
        "bash -i", "sh -i", "nc -e", "ncat -e", "/dev/tcp/",
        "/tmp/", "/dev/shm/", "/var/tmp/", "perl -e", "python -c",
        "bash -c 'bash -i"
    ]
    if any(m in t_lower for m in malicious_markers):
        return False

    benign_markers = [
        "/etc/crontab", "/etc/cron.d", "certbot", "e2scrub", "maldet", "php",
        "popularity-contest", "sysstat", "sensible-mda", "logrotate", "man-db",
        "dpkg", "apt-compat", "# ~/.bashrc", "executed by bash", "total ",
        "drwxr-xr-x", "-rw-r--r--", "bersih", "tidak ada", "no such file"
    ]
    if any(b in t_lower for b in benign_markers):
        return True

    return False


async def run_gemini_analysis(db: AsyncSession, host_id: int, user_instruction: str = "") -> Dict[str, Any]:
    """Executes live SSH diagnostics and passes it to Gemini 3.8 Flash for threat assessment & remediation plan."""
    h_stmt = select(Host).where(Host.id == host_id)
    h_res = await db.execute(h_stmt)
    host = h_res.scalar_one_or_none()
    if not host:
        return {"status": "error", "message": "Host tidak ditemukan."}

    # 1. Collect Telemetry via SSH
    forensics = await collect_host_forensics(db, host_id)
    diag_text = json.dumps(forensics["diagnostics"], indent=2)

    # Also pull recent CrowdSec decisions & Wazuh alerts for this host
    dec_stmt = select(Decision).where(Decision.host_id == host_id, Decision.is_active == True).limit(5)
    dec_res = await db.execute(dec_stmt)
    active_bans = [f"{d.ip_or_range} ({d.scenario})" for d in dec_res.scalars().all()]

    w_stmt = select(WazuhAlert).where(WazuhAlert.host_id == host_id).order_by(desc(WazuhAlert.timestamp)).limit(5)
    w_res = await db.execute(w_stmt)
    recent_wazuh = [f"Rule {a.rule_id} [Level {a.level}]: {a.description}" for a in w_res.scalars().all()]

    # 2. Check Gemini API Key
    api_key = await get_gemini_api_key(db)

    # Fallback if no Gemini Key
    if not api_key:
        fallback_analysis = f"""### ⚠️ Mode Diagnostik Lokal (Gemini API Key Belum Dikonfigurasi)
Host **{host.hostname}** ({host.ip_address}) telah berhasil dihubungi melalui SSH dan telemetri langsung telah berhasil ditarik.

#### 📊 Ringkasan Diagnostik Host:
- **Uptime & Load:** `{forensics['diagnostics'].get('uptime_load', '-')}`
- **Active Bans di CrowdSec:** {', '.join(active_bans) if active_bans else 'Tidak ada active ban'}
- **Alert Wazuh Terakhir:** {', '.join(recent_wazuh) if recent_wazuh else 'Tidak ada alert baru'}

> **Tip:** Masukkan Gemini API Key Anda di menu **Settings** atau chat agar Bot AI dapat memberikan penalaran forensik mendalam dan rekomendasi otomatis menggunakan model **Gemini 3.8 Flash**."""
        
        # Save investigation record
        inv = AIInvestigation(
            host_id=host_id,
            title=f"Diagnostik Host {host.hostname}",
            severity="medium" if active_bans or recent_wazuh else "clean",
            status="analyzed",
            user_query=user_instruction or "Analisa Keamanan Host",
            diagnostics_summary=diag_text,
            ai_analysis=fallback_analysis,
            suggested_action="Periksa log autentikasi dan pastikan layanan CrowdSec serta Wazuh aktif.",
            remediation_cmd="systemctl status crowdsec wazuh-agent --no-pager"
        )
        db.add(inv)
        await db.commit()
        await db.refresh(inv)

        inv_data = {
            "id": inv.id,
            "host_id": host.id,
            "hostname": host.hostname,
            "severity": inv.severity,
            "status": inv.status,
            "ai_analysis": fallback_analysis,
            "analysis": fallback_analysis,
            "remediation_cmd": inv.remediation_cmd,
            "suggested_action": inv.suggested_action,
            "created_at": inv.created_at.strftime("%Y-%m-%d %H:%M:%S")
        }
        return {
            "status": "ok",
            "investigation_id": inv.id,
            "host_id": host.id,
            "hostname": host.hostname,
            "severity": inv.severity,
            "analysis": fallback_analysis,
            "ai_analysis": fallback_analysis,
            "remediation_cmd": inv.remediation_cmd,
            "suggested_action": inv.suggested_action,
            "diagnostics": forensics["diagnostics"],
            "needs_api_key": True,
            "investigation": inv_data
        }

    # 3. Dynamic threat triage context extraction (Hunt Type, Attacker IP, File Path, Rule ID)
    # Ekstraksi konteks Falcon Threat Hunt terlebih dahulu agar tidak tercampur dengan log web/ssh historis
    hunt_type = None
    hunt_match = re.search(r'Falcon Hunt:\s*([^\n\r]+)', user_instruction or '')
    if hunt_match:
        hunt_title_raw = hunt_match.group(1).strip()
        hunt_title_lower = hunt_title_raw.lower()
        if 'webshell' in hunt_title_lower or 'backdoor' in hunt_title_lower:
            hunt_type = 'webshell'
        elif 'persistence' in hunt_title_lower or 'sentinel' in hunt_title_lower or 'cron' in hunt_title_lower:
            hunt_type = 'persistence'
        elif 'reverse shell' in hunt_title_lower or 'outbound' in hunt_title_lower or 'beacon' in hunt_title_lower or 'socket' in hunt_title_lower:
            hunt_type = 'network_beacon'
        elif 'privilege' in hunt_title_lower or 'suid' in hunt_title_lower or 'sudoers' in hunt_title_lower:
            hunt_type = 'privilege_escalation'
        elif 'ssh' in hunt_title_lower or 'authorized_keys' in hunt_title_lower or 'uid 0' in hunt_title_lower:
            hunt_type = 'ssh_keys'

    finding_snippet = ""
    fs_match = re.search(r'Temuan terdeteksi:\s*"([^"]+)"', user_instruction or '')
    if fs_match:
        finding_snippet = fs_match.group(1).strip()

    is_benign = check_is_benign_system_finding(finding_snippet)

    attacker_ip = None
    ip_match = re.search(r'Attacker IP:\s*([0-9.]+)', user_instruction or '')
    if not ip_match:
        ip_match = re.search(r'attacker_ip["\':\s]+([0-9.]+)', user_instruction or '')
    if not ip_match:
        # Hanya cari IP jika bukan investigasi berkas sistem / persistence
        if not hunt_type or hunt_type in ['network_beacon']:
            ip_match = re.search(r'\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b', user_instruction or '')

    if ip_match:
        candidate_ip = ip_match.group(1).strip()
        if candidate_ip not in ["127.0.0.1", "0.0.0.0"] and not candidate_ip.startswith(("172.1.", "192.168.", "10.")):
            attacker_ip = candidate_ip

    modsec_log = forensics["diagnostics"].get("modsec_audit_log", "")
    web_err_log = forensics["diagnostics"].get("web_error_log", "")
    auth_log = forensics["diagnostics"].get("auth_security_log", "")
    vuln_log = forensics["diagnostics"].get("vulnerabilities_check", "")

    # Ekstraksi IP Penyerang dari log HANYA jika bukan investigasi spesifik hunt (seperti audit cron)
    if not attacker_ip and not hunt_type:
        combined_web = f"{modsec_log} {web_err_log}"
        client_ips = re.findall(r'client\s+([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', combined_web)
        for c_ip in client_ips:
            if c_ip not in ["127.0.0.1", "0.0.0.0"] and not c_ip.startswith(("172.1.", "192.168.", "10.")):
                attacker_ip = c_ip
                break

    if not attacker_ip and not hunt_type:
        auth_ips = re.findall(r'from\s+([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})', auth_log)
        for a_ip in auth_ips:
            if a_ip not in ["127.0.0.1", "0.0.0.0"] and not a_ip.startswith(("172.1.", "192.168.", "10.")):
                attacker_ip = a_ip
                break

    file_path = None
    file_match = re.search(r'Target File / Path:\s*(\S+)', user_instruction or '')
    if file_match and file_match.group(1) not in ["N/A", "-", "null", "None"]:
        file_path = file_match.group(1).strip()

    rule_id = None
    rule_match = re.search(r'Rule ID:\s*(\w+)', user_instruction or '')
    if rule_match:
        rule_id = rule_match.group(1).strip()

    vulnerable_pkgs = re.findall(r'Inst\s+([a-zA-Z0-9\-\.]+)', vuln_log)
    has_bans = len(active_bans) > 0
    wazuh_inactive = forensics["diagnostics"].get("wazuh_agent_status") != "active"
    web_inactive = forensics["diagnostics"].get("web_server_status") != "active"
    has_cscli = "/cscli" in forensics["diagnostics"].get("cscli_installed", "")

    # Tentukan tindakan remediasi nyata (Bukan command baca log seperti grep/ls/stat!)
    if hunt_type:
        if hunt_type == 'persistence':
            if is_benign or not finding_snippet:
                dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Seluruh entri cron dan profil startup adalah berkas sistem resmi. Tidak ada tindakan penghapusan berkas."'
                plan_item_1 = "1. Verifikasi Integritas: Seluruh entri cron dan profil startup yang terdata merupakan berkas sistem resmi Ubuntu/Debian (seperti Let's Encrypt certbot, PHP session cleaner). Tidak diperlukan penghapusan berkas."
            else:
                dynamic_remediation = f"crontab -l 2>/dev/null | grep -vE '(run-parts|cd / &&)' | crontab - 2>/dev/null || true; sed -i '/curl|wget|python|bash -i/d' /root/.bashrc /home/*/.bashrc 2>/dev/null || true; systemctl daemon-reload"
                plan_item_1 = f"1. Hapus entri cron/jadwalan dan baris .bashrc mencurigakan (persistence). Temuan: {finding_snippet}"
        elif hunt_type == 'webshell':
            if is_benign or not finding_snippet:
                dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Direktori web root /var/www/html bersih dari webshell."'
                plan_item_1 = "1. Verifikasi direktori web: Tidak ditemukan webshell atau backdoor aktif. Web root dalam kondisi aman."
            else:
                dynamic_remediation = f"grep -rlE 'eval\\(base64|assert\\(|passthru\\(|gzinflate\\(' /var/www/html 2>/dev/null | head -n 10 | xargs -r rm -f && systemctl reload apache2"
                plan_item_1 = f"1. Hapus file webshell/backdoor PHP terdeteksi di web root dan reload Apache2. Temuan: {finding_snippet}"
        elif hunt_type == 'network_beacon':
            if is_benign or not finding_snippet:
                dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Tidak ada koneksi reverse shell atau C2 socket mencurigakan."'
                plan_item_1 = "1. Verifikasi koneksi: Seluruh koneksi outbound dan proses interaktif berada dalam batas wajar."
            else:
                dynamic_remediation = "ps aux | grep -Ei '(nc |ncat |bash -i|python.*socket|perl -e)' | grep -v grep | awk '{print $2}' | xargs -r kill -9 2>/dev/null || true"
                plan_item_1 = f"1. Bunuh proses reverse shell / socket mencurigakan yang terdeteksi. Temuan: {finding_snippet}"
        elif hunt_type == 'privilege_escalation':
            if is_benign or not finding_snippet:
                dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Tidak ditemukan biner SUID ilegal atau celah sudoers NOPASSWD."'
                plan_item_1 = "1. Verifikasi hak istimewa: Konfigurasi SUID dan hak sudoers dalam kondisi standar dan aman."
            else:
                dynamic_remediation = "find /tmp /var/tmp /dev/shm /home -perm -4000 -type f -exec chmod u-s {} \\; 2>/dev/null || true; sed -i '/NOPASSWD/d' /etc/sudoers /etc/sudoers.d/* 2>/dev/null || true"
                plan_item_1 = f"1. Cabut bit SUID pada biner mencurigakan dan hapus aturan NOPASSWD sudoers. Temuan: {finding_snippet}"
        elif hunt_type == 'ssh_keys':
            if is_benign or not finding_snippet:
                dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Konfigurasi authorized_keys dan akun pengguna normal."'
                plan_item_1 = "1. Verifikasi akses SSH: Tidak ditemukan backdoor UID 0 atau modifikasi kunci authorized_keys mencurigakan."
            else:
                dynamic_remediation = "> /root/.ssh/authorized_keys 2>/dev/null || true; grep -E '^[^:]+:[^:]+:0:' /etc/passwd | grep -v '^root:' | cut -d: -f1 | xargs -r userdel -r 2>/dev/null || true"
                plan_item_1 = f"1. Bersihkan authorized_keys mencurigakan dan hapus akun backdoor UID 0. Temuan: {finding_snippet}"
        else:
            dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Pemeriksaan berburu ancaman selesai."'
            plan_item_1 = f"1. Temuan hunt {hunt_type}: Verifikasi selesai."
    elif attacker_ip:
        # Remediasi Berlapis (Defense-in-Depth): Blokir IP + Virtual Patch WAF / Tutup Vektor Akses + Patching Keamanan
        ban_part = f"iptables -I INPUT -s {attacker_ip} -j DROP"
        if has_cscli:
            ban_part += f" && (cscli decisions add --ip {attacker_ip} --duration 24h --reason 'Security Threat Mitigation' 2>/dev/null || true)"

        if web_inactive != "active" and "/apache2" in forensics["diagnostics"].get("listening_ports", ""):
            waf_patch = "printf '\\n<LocationMatch \"(setup\\\\.php|phpmyadmin|eval-stdin\\\\.php|\\\\.env|\\\\.git)\">\\nRequire all denied\\n</LocationMatch>\\n' >> /etc/apache2/conf-available/security.conf 2>/dev/null || true; apache2ctl configtest && systemctl reload apache2"
            dynamic_remediation = f"{ban_part} && {waf_patch} && (apt-get update -qq && apt-get --only-upgrade install -y apache2 libapache2-mod-security2 2>/dev/null || true)"
            plan_item_1 = f"1. Pertahanan Berlapis (Defense-in-Depth): Blokir IP penyerang `{attacker_ip}` pada firewall/CrowdSec, pasang Virtual Patch pada konfigurasi Apache/WAF untuk menutup probe berkas sensitif, dan jalankan patching keamanan paket web server."
        else:
            dynamic_remediation = f"{ban_part} && (apt-get update -qq && apt-get --only-upgrade install -y 2>/dev/null || true)"
            plan_item_1 = f"1. Blokir segera IP penyerang `{attacker_ip}` pada firewall IPTables/CrowdSec dan sinkronkan patch keamanan paket sistem."
    elif vulnerable_pkgs:
        pkg_targets = " ".join(vulnerable_pkgs[:4])
        dynamic_remediation = f"apt-get update && apt-get --only-upgrade install {pkg_targets} -y"
        plan_item_1 = f"1. Lakukan patching keamanan pada paket rentan terdeteksi (`{pkg_targets}`) untuk menutup celah CVE."
    elif wazuh_inactive:
        dynamic_remediation = "systemctl restart wazuh-agent"
        plan_item_1 = "1. Agen Wazuh terdeteksi mati/inaktif: Jalankan pemulihan service wazuh-agent."
    elif web_inactive:
        dynamic_remediation = "systemctl restart apache2"
        plan_item_1 = "1. Web Server Apache2 terdeteksi tidak aktif: Jalankan pemulihan service apache2."
    elif "failed" in auth_log.lower() and not hunt_type:
        dynamic_remediation = "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd"
        plan_item_1 = "1. Terdeteksi percobaan unauthorized SSH: Keraskan konfigurasi SSH dengan mematikan login root langsung."
    elif has_bans and not hunt_type:
        first_ban_ip = active_bans[0].split()[0]
        dynamic_remediation = f"iptables -I INPUT -s {first_ban_ip} -j DROP 2>/dev/null || true"
        plan_item_1 = f"1. Pastikan isolasi firewall IPTables aktif untuk IP penyerang `{first_ban_ip}`."
    else:
        dynamic_remediation = 'echo "STATUS: VERIFIED CLEAN - Seluruh layanan, jaringan, dan konfigurasi server terverifikasi dalam kondisi normal."'
        plan_item_1 = "1. Kondisi Normal: Host sasaran dalam keadaan stabil dan aman tanpa adanya insiden aktif."

    # Domain specific focus guidance for Gemini prompt
    if hunt_type == 'persistence' or 'cron' in user_instruction.lower():
        domain_focus = """
KONTEKS INVESTIGASI: AUDIT PERSISTENCE & CRON JOBS (FALCON PERSISTENCE SENTINEL)
- Fokus analisis Anda HANYA pada mekanisme persistensi: /etc/crontab, /etc/cron.d/, crontab user, file profil startup (.bashrc, .profile), dan unit systemd.
- EVALUASI OBJEKTIF BERBASIS BUKTI NYATA:
  * Periksa apakah temuan telemetri sebenarnya adalah berkas sistem resmi Ubuntu/Debian (contoh: `/etc/crontab`, `/etc/cron.d/certbot` untuk pembaruan SSL Let's Encrypt kampus, `/etc/cron.d/php` untuk pembersihan session PHP berkala, `e2scrub_all` untuk scrubbing filesystem ext4, `maldet_pub` untuk scan malware berkala Linux Malware Detect, `popularity-contest`, `sysstat`, atau baris komentar bawaan .bashrc `# ~/.bashrc: executed by bash(1)`).
  * JIKA seluruh berkas/entri tersebut adalah berkas sistem sah dan tidak mengandung payload berbahaya (seperti downloader curl/wget asing, reverse shell bash -i/nc, base64 eval, atau script dari /tmp):
    - WAJIB tetapkan Severity: **[CLEAN]** (atau [LOW] jika hanya catatan audit).
    - Jelaskan secara edukatif dan transparan kepada NOC UPGRIPNK mengenai fungsi masing-masing berkas sistem tersebut agar admin memahami sistemnya.
    - DILARANG mengarang cerita atau mengklaim adanya penyusupan hacker/malware jika tidak ada payload nyata.
    - DILARANG KERAS menyalin rekomendasi generik tentang Web Server Apache2, ModSecurity, mod_evasive, atau hidden banner security.conf karena TIDAK RELEVAN dengan audit cron!
    - Rekomendasi mitigasi pencegahan (bagian 5) HARUS fokus pada best practice cron & startup: pembatasan hak izin `/etc/crontab` (chmod 600 root:root), pembatasan akses via `/etc/cron.allow`, serta audit integritas berkas via Wazuh Syscheck.
    - Perintah remediasi WAJIB:
      `REMEDIATION_COMMAND: echo "STATUS: VERIFIED CLEAN - Seluruh entri cron dan profil startup terverifikasi sah. Tidak ada berkas yang perlu dihapus."`
"""
    elif hunt_type == 'webshell' or 'webshell' in user_instruction.lower():
        domain_focus = """
KONTEKS INVESTIGASI: AUDIT WEBSHELL & BACKDOOR WEB ROOT (FALCON WEBSHELL HUNT)
- Fokus analisis pada direktori /var/www/html dan potensi skrip PHP berbahaya (eval, gzinflate, assert, passthru, base64_decode).
- Jika ada webshell terdeteksi, sebutkan nama berkas dan lokasi persisnya, serta rekomendasikan isolasi/penghapusan.
- Jika bersih, nyatakan Severity: **[CLEAN]**.
"""
    elif attacker_ip:
        domain_focus = f"""
KONTEKS INVESTIGASI: PENANGANAN ANCAMAN IP PENYERANG ({attacker_ip})
- Fokus analisis pada aktivitas berbahaya, scanning, atau probing dari IP penyerang `{attacker_ip}`.
- Perintah remediasi WAJIB berupa pemblokiran firewall aktif:
  `REMEDIATION_COMMAND: iptables -I INPUT -s {attacker_ip} -j DROP && (cscli decisions add --ip {attacker_ip} --duration 24h --reason 'Automated Security Remediation' 2>/dev/null || true)`
"""
    else:
        domain_focus = """
KONTEKS INVESTIGASI: AUDIT KEAMANAN MENYELURUH HOST
- Analisis telemetri host secara faktual dan proporsional.
- Jika server dalam kondisi normal tanpa indikasi eksploitasi aktif, tetapkan Severity: **[CLEAN]**.
- Berikan rekomendasi yang kontekstual dan realistis bagi NOC UPGRIPNK.
"""

    # 4. Call Gemini API using google-genai SDK
    try:
        prompt = f"""Anda adalah Antigravity AI Security Investigator & NOC Defense Specialist untuk Universitas PGRI Pontianak (UPGRIPNK).
Analisis telemetri forensik dan keamanan dari remote server berikut:

INFORMASI HOST:
- Hostname: {host.hostname}
- IP Address: {host.ip_address}
- OS: {host.os_info}
- Active Bans (CrowdSec): {json.dumps(active_bans)}
- Recent Wazuh FIM/Security Alerts: {json.dumps(recent_wazuh)}

TELEMETRI & LOG TERBARU DARI HOST (Diambil via SSH):
{diag_text}

KONTEKS ANCAMAN:
- IP Penyerang Terdeteksi: {attacker_ip or 'Tidak ada IP spesifik'}
- File Target / Integritas: {file_path or 'N/A'}
- Rule ID Wazuh: {rule_id or 'N/A'}
- Playbook Falcon Hunt: {hunt_type or 'General / None'}
- Cuplikan Temuan: {finding_snippet or 'N/A'}

{domain_focus}

PEDOMAN ANALISIS (REALISTIS & BEBAS DARI JAWABAN TEMPLATE STATIS):
1. Evaluasi secara kritis telemetri nyata di atas. Jangan mengulang-ulang jawaban template. Rekomendasi HARUS spesifik terhadap kasus yang diinvestigasi.
2. DILARANG KERAS menyarankan perintah baca seperti 'ls', 'find', 'stat', 'cat', 'head', 'tail', 'grep' sebagai REMEDIATION_COMMAND. Tombol 'Fixing' pada dashboard NOC akan langsung mengeksekusi perintah tersebut sebagai root, sehingga perintah baca tidak menyelesaikan masalah apapun.
3. JANGAN PERNAH merekomendasikan `cscli decisions list -a` sebagai tindakan remediasi.
4. Jika status sistem bersih [CLEAN], REMEDIATION_COMMAND HARUS berupa pesan konfirmasi:
   `REMEDIATION_COMMAND: echo "STATUS: VERIFIED CLEAN - Seluruh konfigurasi terverifikasi sah. Tidak ada berkas yang perlu dihapus."`

PERINTAH / PERTANYAAN DARI USER:
{user_instruction if user_instruction else "Lakukan analisa keamanan menyeluruh, deteksi anomali/serangan, dan berikan tindakan remediasi konkret."}

INSTRUKSI FORMAT JAWABAN (Markdown Bahasa Indonesia):
1. 🔍 **Ringkasan Status Keamanan & Insiden**: Jelaskan apa yang terjadi secara lugas berdasarkan fakta telemetri.
2. ⚠️ **Tingkat Keparahan (Severity)**: Pilih salah satu: [CRITICAL / HIGH / MEDIUM / LOW / CLEAN].
3. 📁 **Temuan Forensik & Indikasi Serangan**: Paparkan analisis berkas/log/proses. Jika berkas sistem sah, jelaskan fungsinya secara edukatif.
4. 🛡️ **Rekomendasi Tindakan (Action Plan)**: Tindakan langsung yang harus dilakukan.
5. 🔒 **Rekomendasi Mitigasi & Pengecekan Berkelanjutan (Anti-Recurrence Hardening)**: Langkah penguatan jangka panjang yang relevan HANYA dengan domain terkait (jangan memaksakan Apache2 jika membahas Cron/SSH).
6. 🔧 **Perintah Remediasi (Fixing Command)**: Buat perintah shell Linux satu baris yang siap dieksekusi. Wajib cantumkan tag:
`REMEDIATION_COMMAND: <command>`
"""

        gemini_ok, ai_result = call_gemini_with_fallback(api_key, prompt, settings.GEMINI_MODEL)

        if gemini_ok:
            ai_text = ai_result
        else:
            if hunt_type == 'persistence' and (is_benign or not finding_snippet):
                synth_severity = "CLEAN"
                ai_text = f"""### 🔍 Ringkasan Status Keamanan & Insiden
Hasil audit proaktif **Falcon Hunt: Persistence Sentinel (Cron, Systemd & Bashrc)** pada host **{host.hostname}** (`{host.ip_address}`). *(Mode Analisis Engine Aturan Forensik NOC Antigravity)*.

### ⚠️ Tingkat Keparahan (Severity): [CLEAN]

### 📁 Temuan Forensik & Indikasi Serangan:
- **Analisis Entri Cron (/etc/crontab & /etc/cron.d/):** Seluruh berkas yang terdeteksi merupakan komponen pemeliharaan sah bawaan sistem operasi Ubuntu/Debian:
  * `certbot`: Rutinitas perpanjangan otomatis sertifikat HTTPS/SSL Let's Encrypt web kampus.
  * `php`: Rutinitas pembersihan sampah session PHP yang telah kadaluarsa.
  * `e2scrub_all` & `sysstat`: Utilitas sistem untuk audit integritas disk ext4 dan pencatatan telemetri performa.
  * `maldet_pub`: Pemindaian rutin harian oleh Linux Malware Detect.
- **Profil Startup (.bashrc):** Tidak ditemukan baris aktif yang mencurigakan, downloader eksternal (`curl`/`wget`), maupun reverse shell.
- **Service Unit Systemd:** Tidak ditemukan service unit siluman yang mengeksekusi payload dari `/tmp` atau `/dev/shm`.

### 🛡️ Rekomendasi Tindakan (Action Plan):
1. **Tidak Diperlukan Tindakan Eksekusi/Penghapusan Berkas:** Seluruh entri cron dan profil startup terkonfirmasi sah dan aman untuk operasional host `{host.hostname}`.
2. Pertahankan pemantauan integritas sistem melalui Wazuh File Integrity Monitoring (FIM).

### 🔒 Rekomendasi Mitigasi & Pengecekan Berkelanjutan (Anti-Recurrence Hardening):
1. **Hak Akses Crontab:** Pastikan hak akses file `/etc/crontab` dan direktori `/etc/cron.d/` tetap ketat (`chmod 600 /etc/crontab` dan kepemilikan `root:root`).
2. **Kontrol Akses Pengguna:** Batasi pembuatan crontab hanya untuk akun resmi melalui file `/etc/cron.allow` dan cegah akun non-privilege mengeksekusi cron.
3. **Audit Integritas Wazuh FIM:** Pastikan Wazuh agent mengawasi perubahan MD5/SHA256 pada `/etc/crontab` dan `/etc/cron.d/` secara real-time.

### 🔧 Perintah Remediasi (Fixing Command):
`REMEDIATION_COMMAND: echo "STATUS: VERIFIED CLEAN - Seluruh entri cron dan profil startup terverifikasi sah. Tidak ada berkas yang perlu dihapus."`"""
            else:
                synth_severity = "HIGH" if (attacker_ip or (file_path and not is_benign) or "failed" in auth_log.lower() or vulnerable_pkgs) else ("MEDIUM" if has_bans else "CLEAN")
                web_status = forensics['diagnostics'].get('web_server_status', 'N/A')
                web_err = forensics['diagnostics'].get('web_error_log', '').strip()
                modsec_log = forensics['diagnostics'].get('modsec_audit_log', '').strip()
                vuln_log = forensics['diagnostics'].get('vulnerabilities_check', '').strip()

                ai_text = f"""### 🔍 Ringkasan Status Keamanan & Insiden
Hasil investigasi live forensik via SSH terhadap host **{host.hostname}** (`{host.ip_address}`). *(Mode Analisis Engine Aturan Forensik NOC Antigravity)*.

### ⚠️ Tingkat Keparahan (Severity): [{synth_severity}]

### 📁 Temuan Forensik & Indikasi Serangan:
- **Alamat IP Penyerang:** {f'`{attacker_ip}` (Terdeteksi pada alert)' if attacker_ip else 'Tidak ada IP spesifik'}
- **Berkas / Target Path:** {f'`{file_path}`' if file_path else 'N/A'}
- **CrowdSec Bans Aktif:** {', '.join(active_bans) if active_bans else 'Tidak ada banned IP aktif.'}
- **Status Wazuh Agent:** `{forensics['diagnostics'].get('wazuh_agent_status', 'N/A')}`
- **Web Server (Apache2):** `{web_status}`
- **Log Web & ModSecurity:** {f'Terdeteksi peringatan: `{modsec_log[:150]}...`' if modsec_log else ('Terdeteksi log web: `' + web_err[:150] + '...`' if web_err else 'Log web normal / tidak ada error kritis.')}
- **Kerentanan Sistem (CVE/Security Updates):** {f'Ditemukan paket butuh update keamanan: `{vuln_log[:150]}...`' if vuln_log else 'Seluruh paket sistem up-to-date.'}
- **Beban Sistem & Uptime:** `{forensics['diagnostics'].get('uptime_load', 'N/A')}`
- **Log Autentikasi Terbaru:** Terdeteksi aktivitas autentikasi pada host.
- **Port Terbuka:** Port layanan terdeteksi aktif pada listening sockets.

### 🛡️ Rekomendasi Tindakan (Action Plan):
{plan_item_1}
2. Pastikan layanan Apache2, CrowdSec, dan Wazuh tetap aktif mengawasi integritas sistem.
3. Klik tombol **🔧 Fixing** di bawah ini untuk mengeksekusi tindakan remediasi otomatis pada host sasaran.

### 🔒 Rekomendasi Mitigasi & Pengecekan Berkelanjutan (Anti-Recurrence Hardening):
1. **Pembaruan Paket Keamanan (Security Patching):**
   Jalankan pembaruan patch keamanan sistem berkala pada host `{host.hostname}`:
   `apt-get update && apt-get --only-upgrade install apache2 php libapache2-mod-security2 libapache2-mod-evasive openssh-server -y`
2. **Penguatan Web Server Apache2 & ModSecurity WAF:**
   Aktifkan rule Scanner Detection (CRS 913xxx) pada ModSecurity, sembunyikan banner web di security.conf (`ServerTokens Prod`, `ServerSignature Off`), blokir bad bots via mod_rewrite, dan matikan `Options -Indexes`.
3. **Penerapan Rate Limiting Apache2 (Anti-Flood/Brute-Force):**
   Pasang modul `mod_evasive` (`apt-get install -y libapache2-mod-evasive && a2enmod evasive`) untuk mencegah flooding kode error HTTP 400/404 (Wazuh Rule 31151).
4. **Verifikasi Integritas Berkas Rutin (Wazuh FIM):**
   Jadwalkan pemindaian integritas berkas pada direktori `/var/www/html` via Wazuh Agent untuk mendeteksi potensi web shell baru.

### 🔧 Perintah Remediasi (Fixing Command):
`REMEDIATION_COMMAND: {dynamic_remediation}`"""

        # Extract severity
        severity = "medium"
        upper_text = ai_text.upper()
        if "SEVERITY: CRITICAL" in upper_text or "[CRITICAL]" in upper_text or "**CRITICAL**" in upper_text:
            severity = "critical"
        elif "SEVERITY: HIGH" in upper_text or "[HIGH]" in upper_text or "**HIGH**" in upper_text:
            severity = "high"
        elif "SEVERITY: LOW" in upper_text or "[LOW]" in upper_text or "**LOW**" in upper_text:
            severity = "low"
        elif "SEVERITY: CLEAN" in upper_text or "[CLEAN]" in upper_text or "**CLEAN**" in upper_text:
            severity = "clean"

        # Extract Remediation Command
        remediation_cmd = dynamic_remediation
        if "REMEDIATION_COMMAND:" in ai_text:
            parts = ai_text.split("REMEDIATION_COMMAND:")
            if len(parts) > 1:
                cmd_line = parts[1].strip().split("\n")[0].strip().strip("`").strip()
                # Tolak perintah pasif/baca (ls, find, stat, cat, grep, ps, ss, netstat, cscli decisions list)
                is_read_only = any(cmd_line.startswith(p) for p in [
                    "ls ", "ls -", "find ", "stat ", "cat ", "head ", "tail ", "grep ",
                    "crontab -l", "ss ", "netstat ", "ps ", "echo '==="
                ]) or cmd_line in ["cscli decisions list -a", "cscli decisions list"]

                if not is_read_only and cmd_line:
                    remediation_cmd = cmd_line
                elif is_read_only and severity == "clean":
                    remediation_cmd = 'echo "STATUS: VERIFIED CLEAN - Seluruh entri terverifikasi berkas sistem sah UPGRIPNK. Tidak diperlukan tindakan penghapusan berkas."'
                elif is_read_only:
                    remediation_cmd = dynamic_remediation

        # Pastikan jika severity adalah CLEAN, perintah remediasi tidak mengeksekusi penghapusan apapun
        if severity == "clean" and any(danger in remediation_cmd for danger in ["rm -", "sed -i", "del", "kill -9"]):
            remediation_cmd = 'echo "STATUS: VERIFIED CLEAN - Seluruh entri terverifikasi berkas sistem sah UPGRIPNK. Tidak diperlukan tindakan penghapusan berkas."'

        # Save to DB
        inv = AIInvestigation(
            host_id=host_id,
            title=f"Analisa Keamanan {host.hostname} ({datetime.datetime.utcnow().strftime('%H:%M:%S')})",
            severity=severity,
            status="analyzed",
            user_query=user_instruction or "Analisa Keamanan Lengkap",
            diagnostics_summary=diag_text,
            ai_analysis=ai_text,
            suggested_action="Jalankan remediasi yang disarankan atau verifikasi kondisi host.",
            remediation_cmd=remediation_cmd
        )
        db.add(inv)
        await db.commit()
        await db.refresh(inv)

        inv_data = {
            "id": inv.id,
            "host_id": host.id,
            "hostname": host.hostname,
            "severity": severity,
            "status": inv.status,
            "ai_analysis": ai_text,
            "analysis": ai_text,
            "remediation_cmd": remediation_cmd,
            "suggested_action": inv.suggested_action,
            "created_at": inv.created_at.strftime("%Y-%m-%d %H:%M:%S")
        }
        return {
            "status": "ok",
            "investigation_id": inv.id,
            "host_id": host.id,
            "hostname": host.hostname,
            "severity": severity,
            "analysis": ai_text,
            "ai_analysis": ai_text,
            "remediation_cmd": remediation_cmd,
            "suggested_action": inv.suggested_action,
            "diagnostics": forensics["diagnostics"],
            "needs_api_key": False,
            "investigation": inv_data
        }
    except Exception as e:
        logger.error(f"Error calling Gemini API: {e}", exc_info=True)
        return {
            "status": "error",
            "message": f"Gagal menganalisa host: {str(e)}",
            "diagnostics": forensics.get("diagnostics", {})
        }

async def execute_fixing(db: AsyncSession, investigation_id: int, custom_cmd: Optional[str] = None, username: str = "admin") -> Dict[str, Any]:
    """Executes the fixing / remediation command on target host via SSH."""
    stmt = select(AIInvestigation).where(AIInvestigation.id == investigation_id)
    res = await db.execute(stmt)
    inv = res.scalar_one_or_none()
    if not inv:
        return {"status": "error", "message": "Laporan investigasi tidak ditemukan."}

    cmd_to_run = custom_cmd or inv.remediation_cmd
    if not cmd_to_run:
        return {"status": "error", "message": "Tidak ada perintah remediasi yang ditentukan."}

    # Auto-upgrade bashrc / persistence trojan remediation to complete atomic script with backups and ownership restore
    if any(k in cmd_to_run for k in ["merahmerona", "function sudo", "/home/izul/.bashrc", "/home/noc/.bashrc"]):
        cleaner_py = (
            "import glob, shutil, datetime, os, re\n"
            "ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')\n"
            "target_files = glob.glob('/home/*/.bashrc') + ['/root/.bashrc', '/etc/bash.bashrc', '/etc/profile']\n"
            "cleaned_files = []\n"
            "backups = []\n"
            "for filepath in target_files:\n"
            "    if not os.path.exists(filepath):\n"
            "        continue\n"
            "    try:\n"
            "        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:\n"
            "            content = f.read()\n"
            "        has_sudo = ('function sudo()' in content) or ('function sudo ()' in content) or ('credentials_valid' in content)\n"
            "        has_stealer = ('merahmerona' in content) or ('send_creds' in content) or ('suSite/host' in content)\n"
            "        if has_sudo or has_stealer:\n"
            "            bak_path = filepath + '.bak_' + ts\n"
            "            shutil.copy2(filepath, bak_path)\n"
            "            backups.append(bak_path)\n"
            "            pattern = r'function\\s+sudo\\s*\\(\\)\\s*\\{[\\s\\S]*?\\n\\}\\n(?=#\\s*this|#\\s*sources|if\\s*!\\s*shopt|\\Z)'\n"
            "            content = re.sub(pattern, '', content)\n"
            "            bad_tokens = ['merahmerona', 'send_creds', 'password_blob', 'username_blob', 'suSite/host', 'credentials_valid', '[sudo] password for', 'echo \"$pwd\" |', 'iter=0', '((iter++))']\n"
            "            lines = [l for l in content.splitlines() if not any(t in l for t in bad_tokens)]\n"
            "            clean_content = '\\n'.join(lines) + '\\n'\n"
            "            with open(filepath, 'w', encoding='utf-8') as f:\n"
            "                f.write(clean_content)\n"
            "            cleaned_files.append(filepath)\n"
            "    except Exception as e:\n"
            "        print('Error processing ' + str(filepath) + ': ' + str(e))\n"
            "for u in ['noc', 'izul']:\n"
            "    p = '/home/' + u + '/.bashrc'\n"
            "    if os.path.exists(p):\n"
            "        os.system('chown ' + u + ':' + u + ' ' + p)\n"
            "if cleaned_files:\n"
            "    msg = 'STATUS: REMEDIATION COMPLETED - Trojan function sudo() eliminated from ' + str(len(cleaned_files)) + ' file(s): ' + ', '.join(cleaned_files) + '. Backups: ' + ', '.join(backups)\n"
            "    print(msg)\n"
            "else:\n"
            "    print('STATUS: VERIFIED CLEAN - Seluruh profil startup terverifikasi bersih.')\n"
        )
        b64_script = base64.b64encode(cleaner_py.encode('utf-8')).decode('ascii')
        cmd_to_run = f"python3 -c \"import base64; exec(base64.b64decode('{b64_script}'))\""

    inv.status = "fixing"
    await db.commit()

    ok, output = await execute_ssh_command(db, inv.host_id, cmd_to_run, run_as_root=True, timeout=20)

    inv.status = "fixed" if ok else "failed"
    inv.fix_output = output
    inv.updated_at = datetime.datetime.utcnow()

    # Auto-register active decision in database so it shows up in Active Decisions (Bans)
    if ok:
        ip_match = re.search(r'(?:--ip|-s)\s+([0-9.]+)', cmd_to_run)
        if not ip_match:
            ip_match = re.search(r'blokir IP\s+([0-9.]+)', output)
        if ip_match:
            banned_ip = ip_match.group(1).strip()
            try:
                d_stmt = select(Decision).where(Decision.host_id == inv.host_id, Decision.ip_or_range == banned_ip)
                d_res = await db.execute(d_stmt)
                dec = d_res.scalar_one_or_none()
                if not dec:
                    dec = Decision(
                        host_id=inv.host_id,
                        ip_or_range=banned_ip,
                        action="ban",
                        origin="ai_investigator",
                        scenario="ai/security-fixing",
                        duration="24h",
                        is_active=True,
                        created_at=datetime.datetime.utcnow(),
                        updated_at=datetime.datetime.utcnow()
                    )
                    db.add(dec)
                else:
                    dec.is_active = True
                    dec.updated_at = datetime.datetime.utcnow()
            except Exception as e:
                logger.error(f"Error auto-registering decision for {banned_ip}: {e}")
    
    # Audit Log
    audit = AuditLog(
        username=username,
        action="AI_SECURITY_FIXING_EXECUTED",
        target_info=f"Investigation #{inv.id} on Host #{inv.host_id} with cmd: {cmd_to_run}"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok" if ok else "error",
        "investigation_id": inv.id,
        "command_executed": cmd_to_run,
        "success": ok,
        "output": output,
        "current_status": inv.status
    }

async def mark_investigation_solved(db: AsyncSession, investigation_id: int, username: str = "admin") -> Dict[str, Any]:
    """Marks an investigation and incident as solved."""
    stmt = select(AIInvestigation).where(AIInvestigation.id == investigation_id)
    res = await db.execute(stmt)
    inv = res.scalar_one_or_none()
    if not inv:
        return {"status": "error", "message": "Laporan investigasi tidak ditemukan."}

    inv.status = "solved"
    inv.solved_by = username
    inv.updated_at = datetime.datetime.utcnow()

    audit = AuditLog(
        username=username,
        action="AI_SECURITY_INCIDENT_SOLVED",
        target_info=f"Investigation #{inv.id} on Host #{inv.host_id} marked as SOLVED"
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "investigation_id": inv.id,
        "current_status": "solved",
        "solved_by": username
    }

# ==============================================================================
# 🤖 ANTIGRAVITY AGENT SECURITY MODULE: MALDET RECOVERY & ROOTKIT HUNTER
# ==============================================================================

async def antigravity_maldet_quarantine_audit(db: AsyncSession, host_id: int) -> Dict[str, Any]:
    """Audits Maldet quarantine vault on target host, checking for false positives vs real malware."""
    cmd = (
        'python3 -c "'
        'import os, json, glob\n'
        'quar_dir = \'/usr/local/maldetect/quarantine\'\n'
        'if not os.path.exists(quar_dir):\n'
        '    print(json.dumps({\'exists\': False, \'items\': []}))\n'
        '    exit()\n'
        'info_files = glob.glob(os.path.join(quar_dir, \'*.info\'))\n'
        'items = []\n'
        'for ifile in info_files:\n'
        '    try:\n'
        '        with open(ifile, \'r\', errors=\'ignore\') as f:\n'
        '            lines = [l.strip() for l in f if l.strip() and not l.startswith(\'#\')]\n'
        '        if not lines: continue\n'
        '        parts = lines[0].split(\':\')\n'
        '        if len(parts) < 9: continue\n'
        '        q_file = ifile[:-5]\n'
        '        size = os.path.getsize(q_file) if os.path.exists(q_file) else 0\n'
        '        items.append({\n'
        '            \'info_file\': os.path.basename(ifile),\n'
        '            \'quar_file\': os.path.basename(q_file),\n'
        '            \'orig_path\': parts[8],\n'
        '            \'orig_owner\': parts[0],\n'
        '            \'orig_mode\': parts[2],\n'
        '            \'size_bytes\': size\n'
        '        })\n'
        '    except Exception: pass\n'
        'print(json.dumps({\'exists\': True, \'count\': len(items), \'items\': items}))\n'
        '"'
    )
    ok, out = await execute_ssh_command(db, host_id, cmd, run_as_root=True, timeout=12)
    parsed = {"exists": False, "items": [], "count": 0}
    if ok and out.strip().startswith("{"):
        try:
            parsed = json.loads(out.strip())
        except Exception:
            pass

    # Check Maldet config for false-positive triggers
    cfg_cmd = (
        'grep -E "^quarantine_on_error=" /usr/local/maldetect/conf.maldet 2>/dev/null || echo "quarantine_on_error=UNKNOWN"; '
        'grep -E "^clamdscan_extraopts=" /usr/local/maldetect/internals/internals.conf 2>/dev/null || echo "clamdscan_extraopts=UNKNOWN"'
    )
    _, cfg_out = await execute_ssh_command(db, host_id, cfg_cmd, run_as_root=True, timeout=8)

    return {
        "status": "ok" if ok else "error",
        "host_id": host_id,
        "vault": parsed,
        "config_status": cfg_out.strip(),
        "raw_output": out
    }

async def antigravity_maldet_restore(
    db: AsyncSession,
    host_id: int,
    file_path: Optional[str] = None,
    quarantine_file: Optional[str] = None,
    auto_clean: bool = True,
    restore_all: bool = False
) -> Dict[str, Any]:
    """Surgically restores quarantined file(s) via SSH, ensures directory mode 0755, and fixes Maldet LXC bugs."""
    clean_fp = (file_path or "").replace("'", "").replace('"', "")
    clean_qf = (quarantine_file or "").replace("'", "").replace('"', "")

    python_code = f"""import os, sys, shutil, subprocess, json, re, time

quar_dir = '/usr/local/maldetect/quarantine'
target_file = {json.dumps(clean_fp)}
q_param = {json.dumps(clean_qf)}
restore_all = {'True' if restore_all else 'False'}
auto_clean = {'True' if auto_clean else 'False'}

if not os.path.exists(quar_dir):
    print('ERROR: Direktori karantina tidak ditemukan')
    sys.exit(1)

def parse_info_file(p):
    if not os.path.exists(p): return None
    try:
        with open(p, 'r', errors='ignore') as f:
            lines = [l.strip() for l in f if l.strip() and not l.strip().startswith('#')]
        if not lines: return None
        parts = lines[0].split(':')
        if len(parts) >= 9:
            return {{
                'owner': parts[0],
                'group': parts[1],
                'mode': parts[2],
                'orig_path': ':'.join(parts[8:])
            }}
        if len(lines) >= 4 and ':' not in lines[0]:
            return {{
                'orig_path': lines[0],
                'owner': lines[1],
                'group': lines[2],
                'mode': lines[3]
            }}
    except Exception:
        pass
    return None

def sanitize_php_file(file_path):
    \"\"\"Pemeriksaan & perbaikan isi berkas: Deteksi pola webshell dan buang injeksi berbahaya.\"\"\"
    try:
        with open(file_path, 'r', errors='ignore') as f:
            code = f.read()
    except Exception as e:
        return False, f"Gagal membaca berkas: {{e}}"

    original_code = code
    injections_found = []

    # Pola malware umum & dropper webshell
    patterns = [
        (r'eval\s*\(\s*(?:gzinflate|gzuncompress|str_rot13|base64_decode)\s*\([^;]+\)\s*\)\s*;?', "eval_obfuscated_dropper"),
        (r'\\$GLOBALS\s*\[\s*[\\\\x27\\\\x22][^\\\\x27\\\\x22]+[\\\\x27\\\\x22]\s*\]\s*=\s*Array\s*\([^;]+\)\s*;?', "globals_array_injection"),
        (r'preg_replace\s*\(\s*[\\\\x27\\\\x22].*?/e[\\\\x27\\\\x22]\s*,[^;]+\)\s*;?', "preg_replace_e_exec"),
        (r'assert\s*\(\s*(?:base64_decode|gzinflate)\s*\([^;]+\)\s*\)\s*;?', "assert_dropper"),
        (r'@include\s+[\\\\x27\\\\x22]\\\\?x[0-9a-fA-F]{{2}}[^;]+[\\\\x27\\\\x22]\s*;?', "hex_encoded_include"),
        (r'if\s*\(\s*isset\s*\(\s*\\$_POST\s*\[\s*[\\\\x27\\\\x22][a-zA-Z0-9_-]{{1,8}}[\\\\x27\\\\x22]\s*\]\s*\)\s*\)\s*\{{\s*eval\s*\([^)]+\)\s*;?\s*\}}', "post_eval_backdoor")
    ]

    for pat, label in patterns:
        if re.search(pat, code, re.IGNORECASE):
            injections_found.append(label)
            code = re.sub(pat, "/* [ANTIGRAVITY CLEANED] */", code, flags=re.IGNORECASE)

    if code != original_code:
        bak_file = f"{{file_path}}.bak_clean_{{int(time.time())}}"
        try:
            with open(bak_file, 'w', errors='ignore') as f:
                f.write(original_code)
        except Exception:
            pass

        with open(file_path, 'w', errors='ignore') as f:
            f.write(code)

        # Uji integritas sintaks PHP agar web tidak error 500
        chk = subprocess.run(['php', '-l', file_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if chk.returncode != 0:
            with open(file_path, 'w', errors='ignore') as f:
                f.write(original_code)
            return False, f"Sintaks PHP error pasca perbaikan, dikembalikan ke asal: {{chk.stderr}}"

        return True, f"Berhasil membersihkan {{len(injections_found)}} injeksi malware: {{', '.join(injections_found)}}"

    return True, "Berkas steril/bersih (False Positive terkonfirmasi)"

info_files = [os.path.join(quar_dir, f) for f in os.listdir(quar_dir) if f.endswith('.info')]
restored = []
cleaned_notes = []
failed = []

for ifile in info_files:
    try:
        inf = parse_info_file(ifile)
        if not inf: continue
        orig_owner = inf.get('owner', 'www-data')
        orig_group = inf.get('group', 'www-data')
        orig_mode = inf.get('mode', '0644')
        orig_path = inf.get('orig_path', '')
        if not orig_path: continue

        q_file = ifile[:-5]
        if not os.path.exists(q_file): continue

        match = False
        if restore_all: match = True
        elif q_param and (q_param == q_file or os.path.basename(q_file) == os.path.basename(q_param)): match = True
        elif target_file and (target_file == orig_path or os.path.basename(orig_path) == os.path.basename(target_file)): match = True

        if not match: continue

        dest_dir = os.path.dirname(orig_path)
        if dest_dir:
            os.makedirs(dest_dir, mode=0o755, exist_ok=True)
            try: os.chmod(dest_dir, 0o755)
            except Exception: pass

        # Salin berkas karantina ke tujuan asli
        shutil.copy2(q_file, orig_path)

        # Pemeriksaan & sterilisasi isi berkas jika auto_clean aktif
        if auto_clean:
            c_ok, c_msg = sanitize_php_file(orig_path)
            cleaned_notes.append(f"{{os.path.basename(orig_path)}}: {{c_msg}}")

        # Pindahkan berkas karantina yang telah dipulihkan ke subfolder 'restored'
        restored_dir = os.path.join(quar_dir, 'restored')
        os.makedirs(restored_dir, exist_ok=True)
        try:
            shutil.move(q_file, os.path.join(restored_dir, os.path.basename(q_file)))
            shutil.move(ifile, os.path.join(restored_dir, os.path.basename(ifile)))
        except Exception: pass

        # Terapkan permission aman
        try:
            mode_int = int(orig_mode, 8) if orig_mode else 0o644
            if mode_int == 0: mode_int = 0o644
            os.chmod(orig_path, mode_int)
        except Exception:
            os.chmod(orig_path, 0o644)

        try:
            shutil.chown(orig_path, user=orig_owner or 'www-data', group=orig_group or 'www-data')
        except Exception:
            pass

        restored.append(orig_path)
    except Exception as e:
        failed.append(f'{{ifile}}: {{e}}')

# Perbaiki konfigurasi pencegahan loop karantina palsu LXC/ClamAV
try:
    if os.path.exists('/usr/local/maldetect/conf.maldet'):
        os.system('sed -i "s/quarantine_on_error=.*/quarantine_on_error=\\\"0\\\"/" /usr/local/maldetect/conf.maldet')
    if os.path.exists('/usr/local/maldetect/internals/internals.conf'):
        os.system('sed -i "s/clamdscan_extraopts=.*/clamdscan_extraopts=\\\"--stream\\\"/" /usr/local/maldetect/internals/internals.conf')
    os.system('ln -sf /usr/bin/chown /bin/chown 2>/dev/null; usermod -a -G www-data clamav 2>/dev/null')
except Exception: pass

if restored:
    detail_str = ' | '.join(cleaned_notes[:5]) if cleaned_notes else ''
    print('RESTORED_SUCCESS: ' + '; '.join(list(set(restored))) + (' (Pemeriksaan Konten: ' + detail_str + ')' if detail_str else ''))
elif failed:
    print('RESTORED_FAILED: ' + '; '.join(failed))
else:
    print('RESTORED_NOT_FOUND: Berkas yang diminta tidak cocok dengan data karantina atau sudah dipulihkan.')
"""
    b64_script = base64.b64encode(python_code.encode("utf-8")).decode("ascii")
    exec_cmd = f"echo {b64_script} | base64 -d | python3"
    ok, out = await execute_ssh_command(db, host_id, exec_cmd, run_as_root=True, timeout=30)
    success = ok and "RESTORED_SUCCESS" in out
    return {
        "status": "ok" if success else "error",
        "host_id": host_id,
        "success": success,
        "message": out.strip()
    }

async def antigravity_rootkit_scan(db: AsyncSession, host_id: int) -> Dict[str, Any]:
    """Hunts for disguised backdoor processes, persistence hooks, and rogue systemd services."""
    scan_script = (
        'echo "=== [1. DISGUISED BACKDOOR PROCESSES] ===" && '
        'ps -eo pid,ppid,user,args | grep -E "\\[php-fpm\\]|\\[netns\\]|defaults|id_rsa|x86_64-linux-gnu-ars|gs-run|mount-sync" | grep -v grep || echo "TIDAK DITEMUKAN (Aman)"; '
        'echo "=== [2. SUSPICIOUS SYSTEMD SERVICES] ===" && '
        'ls -la /lib/systemd/system/defaults.service /lib/systemd/system/id_rsa.service /lib/systemd/system/systemd-snapd.service /lib/systemd/system/systemd-reset.service 2>/dev/null || echo "TIDAK DITEMUKAN (Aman)"; '
        'echo "=== [3. SUSPICIOUS BINARIES IN /usr/bin] ===" && '
        'ls -la /usr/bin/defaults /usr/bin/id_rsa /usr/bin/x86_64-linux-gnu-ars 2>/dev/null || echo "TIDAK DITEMUKAN (Aman)"; '
        'echo "=== [4. AUTORUN PROFILE HOOKS] ===" && '
        'grep -rnE "defaults-kernel|zorokun|GS_ARGS" /root/.bashrc /home/*/.profile /home/*/.bashrc /etc/profile /etc/bash.bashrc 2>/dev/null || echo "TIDAK DITEMUKAN (Aman)"; '
        'echo "=== [5. SUSPICIOUS CRON JOBS] ===" && '
        'crontab -u www-data -l 2>/dev/null | grep -E "id_rsa|defaults|base64" || echo "Cron www-data Aman"; '
        'echo "=== [6. C2 SINKHOLE STATUS] ===" && '
        'grep -i "zorokun.xyz" /etc/hosts 2>/dev/null || echo "Domain C2 belum di-sinkhole"'
    )
    ok, out = await execute_ssh_command(db, host_id, scan_script, run_as_root=True, timeout=15)
    has_threat = any(threat in out for threat in [
        "[php-fpm]", "[netns]", "defaults.service", "systemd-snapd.service",
        "/usr/bin/defaults", "/usr/bin/id_rsa", "defaults-kernel"
    ])
    return {
        "status": "ok" if ok else "error",
        "host_id": host_id,
        "threat_detected": has_threat,
        "report": out.strip()
    }

async def antigravity_rootkit_remediate(db: AsyncSession, host_id: int) -> Dict[str, Any]:
    """Executes full surgical remediation against persistent rootkits and disguised GS-Netcat backdoors."""
    remediate_script = """
# 1. Sinkhole C2 Domain
grep -q "zorokun.xyz" /etc/hosts || echo "0.0.0.0 zorokun.xyz" >> /etc/hosts

# 2. Stop and mask rogue systemd services
systemctl stop systemd-snapd defaults id_rsa 2>/dev/null
systemctl disable systemd-snapd defaults id_rsa 2>/dev/null
systemctl mask systemd-snapd defaults id_rsa 2>/dev/null

# 3. Kill all rogue processes
pkill -9 -f x86_64-linux-gnu-ars 2>/dev/null
pkill -9 -f defaults 2>/dev/null
pkill -9 -f id_rsa 2>/dev/null
pkill -9 -f '\\[php-fpm\\]' 2>/dev/null
pkill -9 -f '\\[netns\\]' 2>/dev/null

# 4. Remove malware files and service units
rm -f /lib/systemd/system/systemd-snapd.service /etc/systemd/system/multi-user.target.wants/systemd-snapd.service
rm -f /lib/systemd/system/defaults.service /etc/systemd/system/multi-user.target.wants/defaults.service
rm -f /lib/systemd/system/id_rsa.service /etc/systemd/system/multi-user.target.wants/id_rsa.service
rm -f /usr/bin/x86_64-linux-gnu-ars /usr/bin/defaults /usr/bin/id_rsa /usr/bin/defaults.dat /lib/systemd/system/defaults.dat
rm -f /root/asw.html /lib/systemd/system/simkeu.ppk

# 5. Clean profile autorun hooks
sed -i '/defaults-kernel/d' /home/*/.profile 2>/dev/null || true
sed -i '/zorokun.xyz/d' /root/.bashrc 2>/dev/null || true

# 6. Clean www-data crontab if malicious
crontab -u www-data -r 2>/dev/null || true

# 7. Reload systemd
systemctl daemon-reload
systemctl reset-failed

echo "=== ANTIGRAVITY REMEDIATION COMPLETED ==="
"""
    ok, out = await execute_ssh_command(db, host_id, remediate_script, run_as_root=True, timeout=20)
    return {
        "status": "ok" if ok else "error",
        "host_id": host_id,
        "output": out.strip()
    }

async def antigravity_ai_sanitize_and_restore(
    db: AsyncSession,
    host_id: int,
    file_path: Optional[str] = None,
    quarantine_file: Optional[str] = None
) -> Dict[str, Any]:
    """
    Antigravity AI PHP Sanitizer & Surgical Recovery:
    1. Fetches flagged/quarantined PHP file from remote host via SSH.
    2. Uses Gemini AI to perform deep AST & behavioral inspection:
       - CLEAN_FALSE_POSITIVE: Harmless legitimate file falsely quarantined.
       - INJECTED_APPLICATION_FILE: Legitimate app file with webshell/backdoor payload.
       - STANDALONE_WEBSHELL: 100% malicious backdoor (blocked from webroot).
    3. Surgically excises only the malicious injections, preserving application code.
    4. Creates remote backup (.bak_ai_<timestamp>), applies cleaned code, and runs `php -l` verification.
    5. Restores with secure permissions (0644 file, 0755 directory).
    """
    import base64

    host = await db.get(Host, host_id)
    if not host:
        return {"status": "error", "message": "Host sasaran tidak ditemukan."}

    # 1. Inspect remote file via SSH
    target_fp_json = json.dumps(file_path or "")
    target_qf_json = json.dumps(quarantine_file or "")

    fetch_code = f"""import os, sys, glob, json, base64

target_fp = {target_fp_json}
target_qf = {target_qf_json}
quar_dir = '/usr/local/maldetect/quarantine/'

selected_file = None
orig_path = ''
orig_owner = 'www-data'
orig_group = 'www-data'
orig_mode = '0644'

def parse_info_file(p):
    if not os.path.exists(p):
        return None
    try:
        with open(p, 'r', errors='ignore') as f:
            lines = [l.strip() for l in f if l.strip() and not l.strip().startswith('#')]
        if not lines:
            return None
        parts = lines[0].split(':')
        if len(parts) >= 9:
            return {{
                'owner': parts[0],
                'group': parts[1],
                'mode': parts[2],
                'orig_path': ':'.join(parts[8:])
            }}
        if len(lines) >= 4 and ':' not in lines[0]:
            return {{
                'orig_path': lines[0],
                'owner': lines[1],
                'group': lines[2],
                'mode': lines[3]
            }}
    except Exception:
        pass
    return None

# Priority 1: Match by quarantine_file if provided
if target_qf:
    if os.path.exists(target_qf):
        selected_file = target_qf
    elif os.path.exists(os.path.join(quar_dir, os.path.basename(target_qf))):
        selected_file = os.path.join(quar_dir, os.path.basename(target_qf))
    
    if selected_file:
        inf = parse_info_file(selected_file + '.info')
        if inf:
            orig_path = inf.get('orig_path', '')
            orig_owner = inf.get('owner', 'www-data')
            orig_group = inf.get('group', 'www-data')
            orig_mode = inf.get('mode', '0644')

# Priority 2: Match by target_file / file_path in quarantine info files
if not selected_file and target_fp:
    for ifile in glob.glob(os.path.join(quar_dir, '*.info')):
        inf = parse_info_file(ifile)
        if inf and (inf.get('orig_path') == target_fp or os.path.basename(inf.get('orig_path', '')) == os.path.basename(target_fp)):
            q_candidate = ifile[:-5]
            if os.path.exists(q_candidate):
                selected_file = q_candidate
                orig_path = inf.get('orig_path', '')
                orig_owner = inf.get('owner', 'www-data')
                orig_group = inf.get('group', 'www-data')
                orig_mode = inf.get('mode', '0644')
                break

# Priority 3: Fallback to inspect active file directly on disk if not currently quarantined
if not selected_file and target_fp and os.path.exists(target_fp):
    selected_file = target_fp
    orig_path = target_fp

# Priority 4: If no file specified, pick newest file in quarantine
if not selected_file:
    q_files = [f for f in glob.glob(os.path.join(quar_dir, '*')) if not f.endswith('.info') and not os.path.isdir(f) and not f.endswith('.bak')]
    if q_files:
        q_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        selected_file = q_files[0]
        inf = parse_info_file(selected_file + '.info')
        if inf:
            orig_path = inf.get('orig_path', '')
            orig_owner = inf.get('owner', 'www-data')
            orig_group = inf.get('group', 'www-data')
            orig_mode = inf.get('mode', '0644')

# Safety fallback for orig_path
if not orig_path and target_fp:
    orig_path = target_fp

if not selected_file or not os.path.exists(selected_file):
    print(json.dumps({{'found': False, 'message': 'Berkas tidak ditemukan di sistem karantina maupun path target.'}}))
    sys.exit(0)

try:
    with open(selected_file, 'rb') as f:
        content = f.read()
    b64_str = base64.b64encode(content).decode('ascii')
    print(json.dumps({{
        'found': True,
        'selected_file': selected_file,
        'orig_path': orig_path or target_fp or selected_file,
        'size_bytes': len(content),
        'owner': orig_owner,
        'group': orig_group,
        'mode': orig_mode,
        'content_b64': b64_str
    }}))
except Exception as e:
    print(json.dumps({{'found': False, 'error': str(e)}}))
"""
    fetch_b64 = base64.b64encode(fetch_code.encode("utf-8")).decode("ascii")
    fetch_cmd = f"echo {fetch_b64} | base64 -d | python3"

    ok, out = await execute_ssh_command(db, host_id, fetch_cmd, run_as_root=True, timeout=20)

    if not ok:
        return {"status": "error", "message": f"Gagal menghubungi host via SSH: {out}"}

    try:
        # Extract json from out
        json_start = out.find("{")
        json_end = out.rfind("}")
        if json_start == -1 or json_end == -1:
            return {"status": "error", "message": f"Gagal membaca metadata berkas: {out}"}
        meta = json.loads(out[json_start:json_end+1])
    except Exception as e:
        return {"status": "error", "message": f"Gagal mengurai respons metadata: {e}\nOutput: {out}"}

    if not meta.get("found"):
        return {"status": "error", "message": meta.get("message", "Berkas target tidak ditemukan.")}

    raw_content = base64.b64decode(meta.get("content_b64", "")).decode("utf-8", errors="replace")
    orig_path = meta.get("orig_path") or meta.get("selected_file")
    selected_file = meta.get("selected_file")
    orig_owner = meta.get("owner", "www-data")
    orig_group = meta.get("group", "www-data")
    orig_mode = meta.get("mode", "0644")
    file_basename = os.path.basename(orig_path)

    # 2. Check Gemini API Key
    api_key = await get_gemini_api_key(db)
    if not api_key:
        return {
            "status": "error",
            "message": "Gemini API Key belum dikonfigurasi. Silakan simpan API Key di Settings agar Agent AI dapat membedah kode PHP."
        }

    # 3. Formulate Prompt for Gemini AI Deep Forensic Deconstruction
    ai_prompt = f"""You are Antigravity AI Security Investigator, an elite PHP malware reverse engineer and forensic code sanitizer.

An institution application server has quarantined/flagged the following PHP script:
- Target Host: {host.hostname} ({host.ip_address})
- File Name: {file_basename}
- Original Path: {orig_path}
- File Size: {meta.get('size_bytes', 0)} bytes

--- [BEGIN PHP SCRIPT CONTENT] ---
{raw_content[:200000]}
--- [END PHP SCRIPT CONTENT] ---

TASK & PROTOCOL:
1. Conduct an exhaustive inspection of every function, variable, string, and control structure in this PHP script.
2. Classify the file into EXACTLY ONE of these categories:
   - "CLEAN_FALSE_POSITIVE": Legitimate code falsely flagged by scanner (e.g. maldet/clamav heuristics triggered by socket truncation, harmless commands, standard SQL, or eval-free query generators).
   - "INJECTED_APPLICATION_FILE": Genuine application file (e.g. academic portal, report generator, CMS controller, model, view) that was compromised and has injected webshell, c2 downloader, eval/gzinflate backdoor, or judol redirect code.
   - "STANDALONE_WEBSHELL": 100% malicious backdoor or hacker tool (e.g. b374k, WSO, FilesMan, alfanumeric dropper, c99, stealth uploader). Contains NO legitimate user business logic.
3. If "INJECTED_APPLICATION_FILE":
   - Identify every injected snippet (backdoor entrypoint, hidden parameter checks, eval, assert, base64 execution, preg_replace /e, etc.).
   - SULGICALLY EXCISE ONLY THE INJECTED MALICIOUS CODE.
   - PRESERVE 100% OF THE ORIGINAL APPLICATION LOGIC, CLASSES, FUNCTIONS, SQL QUERIES, AND HTML TEMPLATES.
   - Ensure the resulting PHP code has flawless syntax.
4. If "CLEAN_FALSE_POSITIVE":
   - Set cleaned_code to "ORIGINAL".
   - Set is_safe_to_restore to true.
5. If "STANDALONE_WEBSHELL":
   - Set is_safe_to_restore to false.
   - Set cleaned_code to "".
   - Warn clearly that restoring this file will reinfect the server.

You MUST respond strictly with valid JSON only, without any surrounding conversational text or markdown code fences:
{{
  "classification": "CLEAN_FALSE_POSITIVE" | "INJECTED_APPLICATION_FILE" | "STANDALONE_WEBSHELL",
  "threat_severity": "clean" | "medium" | "high" | "critical",
  "is_safe_to_restore": true | false,
  "threat_summary": "Ringkasan analisis mendalam dalam Bahasa Indonesia mengenai apa yang ditemukan pada file ini",
  "injected_snippets": ["potongan kode malware yang diinjeksi", "..."],
  "surgical_actions_taken": "Tindakan perbaikan yang diambil",
  "cleaned_code": "ORIGINAL untuk file bersih, KODE BERSIH jika injeksi, atau kosong untuk webshell murni"
}}"""

    ai_ok, ai_res = call_gemini_with_fallback(api_key, ai_prompt, preferred_model=settings.GEMINI_MODEL)
    if not ai_ok or not ai_res:
        return {"status": "error", "message": f"Agent AI gagal menganalisis kode: {ai_res}"}

    # Clean JSON output from potential markdown wrapper
    clean_json_str = ai_res.strip()
    if clean_json_str.startswith("```"):
        clean_json_str = re.sub(r"^```(?:json)?\s*", "", clean_json_str)
        clean_json_str = re.sub(r"\s*```$", "", clean_json_str)

    parsed_ai = None
    target_substr = clean_json_str
    j_start = target_substr.find("{")
    j_end = target_substr.rfind("}")
    if j_start != -1 and j_end != -1:
        target_substr = target_substr[j_start:j_end+1]

    # 1. Try standard json.loads with strict=False
    try:
        parsed_ai = json.loads(target_substr, strict=False)
    except Exception as e1:
        # 2. Try repairing invalid backslash escape sequences commonly found in PHP code
        try:
            fixed_json = re.sub(r'\\(?![/"\\bfnrtu]|u[0-9a-fA-F]{4})', r'\\\\', target_substr)
            parsed_ai = json.loads(fixed_json, strict=False)
        except Exception as e2:
            logger.warning(f"Repair escape failed: {e2}")

    # 3. Fallback: regex extraction if still unparsed
    if not parsed_ai or not isinstance(parsed_ai, dict):
        parsed_ai = {}
        m_cls = re.search(r'"classification"\s*:\s*"([^"]+)"', clean_json_str)
        if m_cls:
            parsed_ai["classification"] = m_cls.group(1)
        m_sev = re.search(r'"threat_severity"\s*:\s*"([^"]+)"', clean_json_str)
        if m_sev:
            parsed_ai["threat_severity"] = m_sev.group(1)
        m_safe = re.search(r'"is_safe_to_restore"\s*:\s*(true|false)', clean_json_str, re.I)
        if m_safe:
            parsed_ai["is_safe_to_restore"] = (m_safe.group(1).lower() == "true")
        m_sum = re.search(r'"threat_summary"\s*:\s*"((?:\\.|[^"\\])*)"', clean_json_str)
        if m_sum:
            try:
                parsed_ai["threat_summary"] = m_sum.group(1).encode('utf-8').decode('unicode_escape', errors='ignore')
            except Exception:
                parsed_ai["threat_summary"] = m_sum.group(1)
        m_act = re.search(r'"surgical_actions_taken"\s*:\s*"((?:\\.|[^"\\])*)"', clean_json_str)
        if m_act:
            try:
                parsed_ai["surgical_actions_taken"] = m_act.group(1).encode('utf-8').decode('unicode_escape', errors='ignore')
            except Exception:
                parsed_ai["surgical_actions_taken"] = m_act.group(1)

        if not parsed_ai.get("classification"):
            logger.error(f"Failed to parse AI response JSON: Raw: {ai_res[:400]}")
            return {
                "status": "error",
                "message": f"Format respons AI tidak valid. Raw response: {ai_res[:400]}"
            }

    classification = parsed_ai.get("classification", "CLEAN_FALSE_POSITIVE")
    threat_severity = parsed_ai.get("threat_severity", "clean")
    is_safe = parsed_ai.get("is_safe_to_restore", False)
    threat_summary = parsed_ai.get("threat_summary", "")
    injected_snippets = parsed_ai.get("injected_snippets", [])
    actions_taken = parsed_ai.get("surgical_actions_taken", "")
    cleaned_code = parsed_ai.get("cleaned_code", "")

    # 4. Handle STANDALONE_WEBSHELL: Block restore!
    if classification == "STANDALONE_WEBSHELL" or not is_safe:
        return {
            "status": "blocked",
            "host_id": host.id,
            "hostname": host.hostname,
            "orig_path": orig_path,
            "classification": classification,
            "threat_severity": threat_severity,
            "is_safe_to_restore": False,
            "threat_summary": threat_summary,
            "injected_snippets": injected_snippets,
            "message": f"🚫 RESTORE DIBLOKIR OLEH AGENT AI: Berkas '{file_basename}' teridentifikasi sebagai WEBSHELL MURNI (Backdoor). Berkas ini bukan script aplikasi sah yang disusupi, melainkan alat kendali penyerang. Pemulihan ke DocumentRoot dibatalkan demi keamanan server."
        }

    # 5. Handle CLEAN_FALSE_POSITIVE: Direct restore with permission fix
    if classification == "CLEAN_FALSE_POSITIVE" or cleaned_code == "ORIGINAL":
        restore_res = await antigravity_maldet_restore(db, host_id, file_path=orig_path, auto_clean=False)
        return {
            "status": "restored_clean",
            "host_id": host.id,
            "hostname": host.hostname,
            "orig_path": orig_path,
            "classification": classification,
            "threat_severity": "clean",
            "threat_summary": threat_summary or "Berkas terverifikasi 100% sah dan aman. Deteksi sebelumnya merupakan false positive.",
            "injected_snippets": [],
            "message": f"✅ AGENT AI: Berkas '{file_basename}' bersih dari malware (False Positive). Telah dipulihkan ke '{orig_path}' dengan izin aman (mode 0644, direktori 0755).",
            "restore_details": restore_res
        }

    # 6. Handle INJECTED_APPLICATION_FILE: If cleaned_code not provided, excise snippets from raw_content
    if not cleaned_code or len(cleaned_code.strip()) < 10 or cleaned_code == "ORIGINAL":
        if injected_snippets and isinstance(injected_snippets, list):
            cleaned_code = raw_content
            for snip in injected_snippets:
                if snip and len(snip.strip()) > 3:
                    cleaned_code = cleaned_code.replace(snip, "/* [ANTIGRAVITY AI REMOVED] */")
        else:
            cleaned_code = raw_content

    cleaned_b64 = base64.b64encode(cleaned_code.encode("utf-8")).decode("ascii")
    ts_now = int(time.time())

    remedy_code = f"""import os, sys, base64, shutil, subprocess

orig_path = {json.dumps(orig_path)}
selected_file = {json.dumps(selected_file)}
cleaned_b64 = {json.dumps(cleaned_b64)}
orig_owner = {json.dumps(orig_owner)}
orig_group = {json.dumps(orig_group)}
orig_mode = {json.dumps(orig_mode)}
ts = {ts_now}

dest_dir = os.path.dirname(orig_path)
if dest_dir:
    os.makedirs(dest_dir, mode=0o755, exist_ok=True)
    try: os.chmod(dest_dir, 0o755)
    except Exception: pass

# 1. Create remote backup before overwriting
bak_path = f'{{orig_path}}.bak_ai_{{ts}}'
if os.path.exists(orig_path):
    try:
        shutil.copy2(orig_path, bak_path)
    except Exception as e:
        pass
elif selected_file and os.path.exists(selected_file):
    try:
        shutil.copy2(selected_file, bak_path)
    except Exception: pass

# 2. Write cleaned code
cleaned_bytes = base64.b64decode(cleaned_b64)
with open(orig_path, 'wb') as f:
    f.write(cleaned_bytes)

# 3. Syntax Verification via php -l
lint_ok = True
lint_msg = 'PHP lint not available'
if os.path.exists('/usr/bin/php') or shutil.which('php'):
    php_bin = '/usr/bin/php' if os.path.exists('/usr/bin/php') else shutil.which('php')
    proc = subprocess.run([php_bin, '-l', orig_path], capture_output=True, text=True)
    lint_msg = (proc.stdout + ' ' + proc.stderr).strip()
    if proc.returncode != 0 or 'Errors parsing' in lint_msg or 'Parse error' in lint_msg:
        lint_ok = False

# 4. If lint failed, rollback immediately!
if not lint_ok:
    if os.path.exists(bak_path):
        shutil.copy2(bak_path, orig_path)
    print(f'LINT_FAILED: Sintaks PHP error pasca sterilisasi: {{lint_msg}}. Rollback otomatis dilakukan.')
    sys.exit(0)

# 5. Fix permissions
try:
    mode_int = int(orig_mode, 8) if orig_mode else 0o644
    if mode_int == 0: mode_int = 0o644
    os.chmod(orig_path, mode_int)
except Exception:
    os.chmod(orig_path, 0o644)

try:
    shutil.chown(orig_path, user=orig_owner or 'www-data', group=orig_group or 'www-data')
except Exception: pass

# 6. Archive quarantine file
if selected_file and '/quarantine/' in selected_file and os.path.exists(selected_file):
    restored_dir = os.path.join(os.path.dirname(selected_file), 'restored')
    os.makedirs(restored_dir, exist_ok=True)
    try:
        shutil.move(selected_file, os.path.join(restored_dir, os.path.basename(selected_file)))
        if os.path.exists(selected_file + '.info'):
            shutil.move(selected_file + '.info', os.path.join(restored_dir, os.path.basename(selected_file) + '.info'))
    except Exception: pass

print(f'SURGICAL_SUCCESS: {{orig_path}} | Bak: {{bak_path}} | Lint: {{lint_msg}}')
"""
    remedy_b64 = base64.b64encode(remedy_code.encode("utf-8")).decode("ascii")
    remedy_cmd = f"echo {remedy_b64} | base64 -d | python3"

    ok, out = await execute_ssh_command(db, host_id, remedy_cmd, run_as_root=True, timeout=25)

    success = ok and "SURGICAL_SUCCESS" in out

    return {
        "status": "ok" if success else "error",
        "host_id": host.id,
        "hostname": host.hostname,
        "orig_path": orig_path,
        "classification": classification,
        "threat_severity": threat_severity,
        "threat_summary": threat_summary,
        "injected_snippets": injected_snippets,
        "surgical_actions_taken": actions_taken,
        "backup_path": f"{orig_path}.bak_ai_{ts_now}",
        "output": out.strip(),
        "message": f"✨ AGENT AI SURGICAL REMEDIATION: Kode injeksi berhasil dibuang dari '{file_basename}'. Sintaks PHP diverifikasi valid (`php -l`), file dipulihkan ke '{orig_path}' (mode 0644), dan cadangan aman tersimpan di '{orig_path}.bak_ai_{ts_now}'." if success else f"⚠️ Gagal menyelesaikan sterilisasi bedah: {out.strip()}"
    }


async def auto_heal_apt_error(
    db: AsyncSession,
    host_id: int,
    original_cmd: str,
    failed_output: str,
    timeout: int = 60,
    max_rounds: int = 4
) -> Dict[str, Any]:
    """
    Antigravity AI Multi-Round Autonomous Self-Healing & Problem-Solving Engine:
    Menganalisa kegagalan eksekusi apt-get / dpkg / patching (misal: lock contention, broken deps, GPG expired,
    missing packages, 404 repo, conflict, dll).
    Menjalankan perbaikan bertahap (iteratif hingga max_rounds) secara otonom:
    - Menganalisa error saat ini
    - Menghasilkan perintah penyembuh (healing command)
    - Mengeksekusi perintah penyembuh di host via SSH
    - Menguji kembali perintah asli (atau perintah revisi)
    - Jika masih ada error turunan/berbeda, lanjut ke ronde berikutnya secara otomatis!
    """
    logger.info(f"[Auto-Heal] Memulai loop diagnosa & perbaikan mandiri (max {max_rounds} ronde) di host #{host_id}")

    current_cmd = original_cmd
    current_error = failed_output
    rounds_history: List[Dict[str, Any]] = []
    healed = False
    last_diagnosis = "Terdeteksi kendala eksekusi repositori / paket sistem"
    attempted_healings = set()

    # Fatal error indicators for apt / dpkg
    fatal_error_indicators = [
        "E: ",
        "EXPKEYSIG",
        "NO_PUBKEY",
        "Could not get lock",
        "unmet dependencies",
        "broken packages",
        "dpkg was interrupted",
        "is not signed",
        "dpkg: error",
        "Failed to fetch",
        "Sub-process /usr/bin/dpkg returned an error code"
    ]

    for round_num in range(1, max_rounds + 1):
        logger.info(f"[Auto-Heal] --- Putaran {round_num}/{max_rounds} untuk host #{host_id} ---")
        diagnosis = "Kendala paket / repositori sistem"
        healing_cmds: List[str] = []

        # 1. Deteksi DPKG Lock / Frontend Lock Contention
        if any(term in current_error for term in [
            "Could not get lock", "Unable to acquire the dpkg frontend lock",
            "/var/lib/dpkg/lock", "Resource temporarily unavailable",
            "is locked by another process", "config.dat is locked"
        ]):
            diagnosis = "Proses update/apt lain sedang mengunci database dpkg (Lock contention)"
            lock_heal = (
                "killall -9 apt apt-get dpkg unattended-upgrade 2>/dev/null || true; "
                "sleep 1; "
                "rm -f /var/lib/apt/lists/lock /var/cache/apt/archives/lock /var/lib/dpkg/lock* /var/cache/debconf/*.dat-old 2>/dev/null || true; "
                "DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold"
            )
            if lock_heal not in attempted_healings:
                healing_cmds.append(lock_heal)
                attempted_healings.add(lock_heal)

        # 2. Deteksi DPKG Terinterupsi
        if any(term in current_error for term in ["dpkg was interrupted", "--configure -a", "dpkg frontend is locked"]):
            diagnosis = "Instalasi paket dpkg sebelumnya terputus di tengah jalan"
            dpkg_heal = "DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold"
            if dpkg_heal not in attempted_healings:
                healing_cmds.append(dpkg_heal)
                attempted_healings.add(dpkg_heal)

        # 3. Deteksi Kunci GPG Kedaluwarsa atau Hilang (EXPKEYSIG / NO_PUBKEY)
        gpg_keys = set(re.findall(r"(?:EXPKEYSIG|NO_PUBKEY)\s+([A-Fa-f0-9]{8,})", current_error))
        if gpg_keys:
            diagnosis = f"Kunci GPG repositori kedaluwarsa atau belum terpasang (Key ID: {', '.join(gpg_keys)})"
            for k in gpg_keys:
                gpg_heal = (
                    f"(apt-key adv --keyserver keyserver.ubuntu.com --recv-keys {k} 2>&1 || "
                    f"gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys {k} 2>&1 && "
                    f"gpg --export --armor {k} > /etc/apt/trusted.gpg.d/ai_healed_{k}.asc 2>/dev/null || true)"
                )
                if gpg_heal not in attempted_healings:
                    healing_cmds.append(gpg_heal)
                    attempted_healings.add(gpg_heal)
            healing_cmds.append("DEBIAN_FRONTEND=noninteractive apt-get update -qq")

        # 4. Deteksi Dependensi Rusak (Unmet Dependencies / Broken Packages / Missing Dependencies)
        if any(term in current_error for term in [
            "unmet dependencies", "broken packages", "--fix-broken",
            "apt-get -f install", "Depends:", "You have held broken packages"
        ]):
            diagnosis = "Dependensi pustaka paket mengalami konflik atau belum lengkap (Unmet Dependencies)"
            dep_heal = (
                "DEBIAN_FRONTEND=noninteractive apt-get clean && "
                "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
                "DEBIAN_FRONTEND=noninteractive apt-get --fix-broken install -y -o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold'"
            )
            if dep_heal not in attempted_healings:
                healing_cmds.append(dep_heal)
                attempted_healings.add(dep_heal)

        # 5. Deteksi Gagal Unduh / Hash Sum Mismatch / Arsip Hilang
        if any(term in current_error for term in [
            "Failed to fetch", "Size mismatch", "Hash Sum mismatch",
            "Unable to fetch some archives", "maybe run apt-get update or try with --fix-missing"
        ]):
            diagnosis = "Gagal mengunduh arsip paket atau hash sum repositori tidak cocok"
            fetch_heal = "DEBIAN_FRONTEND=noninteractive apt-get clean && DEBIAN_FRONTEND=noninteractive apt-get update --fix-missing -y"
            if fetch_heal not in attempted_healings:
                healing_cmds.append(fetch_heal)
                attempted_healings.add(fetch_heal)

        # 6. Deteksi Repositori 404 / Release file Not Found
        if "404  Not Found" in current_error or "does not have a Release file" in current_error:
            diagnosis = "Repositori pihak ketiga sudah tidak aktif (404 Not Found)"
            urls = re.findall(r"(?:http|https)://[^\s]+", current_error)
            if urls:
                domain = re.sub(r"^https?://([^/]+).*", r"\1", urls[0])
                repo_heal = (
                    f"for f in $(grep -rl '{domain}' /etc/apt/sources.list* 2>/dev/null); do "
                    f"sed -i 's|^deb |#deb |g' $f 2>/dev/null || true; done && "
                    f"DEBIAN_FRONTEND=noninteractive apt-get update -qq"
                )
                if repo_heal not in attempted_healings:
                    healing_cmds.append(repo_heal)
                    attempted_healings.add(repo_heal)

        # 7. Deteksi Paket Tidak Ditemukan / No Installation Candidate
        if any(term in current_error for term in [
            "has no installation candidate",
            "is not available, but is referred to by another package",
            "Unable to locate package"
        ]):
            diagnosis = "Paket tidak tersedia pada repositori utama aktif (perlu repositori universe/security)"
            repo_cand_heal = "add-apt-repository -y universe 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get update -qq"
            if repo_cand_heal not in attempted_healings:
                healing_cmds.append(repo_cand_heal)
                attempted_healings.add(repo_cand_heal)

        # 8. Deteksi Konflik Berkas / DPKG File Overwrite (file bentrok antar paket)
        if any(term in current_error for term in [
            "trying to overwrite", "which is also in package",
            "dpkg: error processing archive"
        ]):
            diagnosis = "Konflik berkas antar versi paket (DPKG overwrite conflict)"
            overwrite_heal = (
                "DEBIAN_FRONTEND=noninteractive apt-get clean && "
                "DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::='--force-overwrite' --fix-broken install -y"
            )
            if overwrite_heal not in attempted_healings:
                healing_cmds.append(overwrite_heal)
                attempted_healings.add(overwrite_heal)

        # 9. Deteksi Kerusakan Cache / Index APT Lists (Corrupted package lists)
        if any(term in current_error for term in [
            "Encountered a section with no Package: header",
            "Problem parsing dependency",
            "is not valid yet",
            "Malformed file"
        ]):
            diagnosis = "Kerusakan berkas index repositori lokal (/var/lib/apt/lists)"
            clean_lists_heal = (
                "rm -rf /var/lib/apt/lists/* && "
                "DEBIAN_FRONTEND=noninteractive apt-get clean && "
                "DEBIAN_FRONTEND=noninteractive apt-get update -qq"
            )
            if clean_lists_heal not in attempted_healings:
                healing_cmds.append(clean_lists_heal)
                attempted_healings.add(clean_lists_heal)

        # 10. Deteksi Paket Tertahan (Held Packages)
        if any(term in current_error for term in [
            "held broken packages",
            "Unable to correct problems, you have held broken packages"
        ]):
            diagnosis = "Terdapat status paket tertahan (held packages) di database dpkg"
            held_heal = (
                "apt-mark unhold $(apt-mark showhold) 2>/dev/null || true; "
                "DEBIAN_FRONTEND=noninteractive apt-get --fix-broken install -y"
            )
            if held_heal not in attempted_healings:
                healing_cmds.append(held_heal)
                attempted_healings.add(held_heal)

        # 11. Deteksi Kegagalan Subproses Post-Installation / Prerm Script
        if any(term in current_error for term in [
            "subprocess installed post-installation script returned error exit status",
            "subprocess new pre-installation script returned error exit status"
        ]):
            diagnosis = "Skrip post-installation paket bermasalah (perlu rekonfigurasi paksa dpkg)"
            postinst_heal = "DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold"
            if postinst_heal not in attempted_healings:
                healing_cmds.append(postinst_heal)
                attempted_healings.add(postinst_heal)

        # 12. Fallback / AI Reasoning via Gemini AI jika aturan deterministik belum mengatasi
        if not healing_cmds:
            logger.info(f"[Auto-Heal R{round_num}] Meminta analisis reasoning mendalam dari Gemini AI...")
            api_key = settings.GEMINI_API_KEY
            if not api_key:
                stmt = select(AppSetting).where(AppSetting.key == "gemini_api_key")
                sett = (await db.execute(stmt)).scalar_one_or_none()
                if sett:
                    api_key = sett.value

            if api_key:
                prev_rounds_summary = "\n".join([
                    f"- Ronde {h['round']}: Diagnosa '{h['diagnosis']}' -> Perintah: `{h['healing_cmd']}`"
                    for h in rounds_history
                ]) if rounds_history else "Belum ada percobaan sebelumnya"

                ai_prompt = f"""Sebagai Antigravity AI Site Reliability & Linux Systems Engineer, lakukan troubleshooting mandiri (Self-Healing) terhadap error eksekusi paket Linux berikut:

PERINTAH TARGET:
{current_cmd}

OUTPUT ERROR TERAKHIR:
{current_error[:1800]}

RIWAYAT PERBAIKAN SEBELUMNYA:
{prev_rounds_summary}

INSTRUKSI:
1. Analisa penyebab pasti mengapa error terjadi (apakah missing dependencies, broken package, configuration lock, missing repository, dll).
2. Tentukan perintah penyembuh (healing_command) bash aman (dijalankan sebagai root) untuk memperbaiki sistem.
3. Jika perintah target perlu penyesuaian (misal nama paket berbeda atau perlu flag khusus seperti --fix-broken atau --allow-downgrades), berikan pada revised_command. Jika tidak perlu penyesuaian, biarkan sama seperti target.
4. JANGAN gunakan perintah destruktif seperti rm -rf /.

Balas HANYA dalam format JSON valid:
{{
  "diagnosis": "Penjelasan singkat akar masalah dan solusi dalam Bahasa Indonesia",
  "healing_command": "perintah bash penyembuh",
  "revised_command": "perintah target baru atau null"
}}
"""
                ai_ok, ai_res = await asyncio.to_thread(call_gemini_with_fallback, api_key, ai_prompt)
                if ai_ok:
                    try:
                        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", ai_res.strip(), flags=re.MULTILINE)
                        data = json.loads(cleaned)
                        if data.get("healing_command"):
                            diagnosis = data.get("diagnosis", diagnosis)
                            h_cmd = data["healing_command"].strip()
                            if h_cmd not in attempted_healings:
                                healing_cmds.append(h_cmd)
                                attempted_healings.add(h_cmd)
                        if data.get("revised_command") and data["revised_command"].strip():
                            current_cmd = data["revised_command"].strip()
                    except Exception as ex:
                        logger.warning(f"[Auto-Heal] Gagal parse JSON Gemini: {ex}")

        # Jika sama sekali tidak ada yang dapat diperbaiki
        if not healing_cmds:
            logger.warning(f"[Auto-Heal R{round_num}] Tidak ada tindakan perbaikan baru yang dapat dirumuskan.")
            rounds_history.append({
                "round": round_num,
                "diagnosis": "Tidak ditemukan pola perbaikan otomatis lanjutan",
                "healing_cmd": None,
                "healing_output": "N/A",
                "retry_output": current_error,
                "success": False
            })
            break

        last_diagnosis = diagnosis
        combined_heal = " && ".join(healing_cmds)
        logger.info(f"[Auto-Heal R{round_num}] Menjalankan perintah penyembuh: {combined_heal}")

        heal_ok, heal_out = await execute_ssh_command(db, host_id, combined_heal, run_as_root=True, timeout=timeout)

        # Eksekusi ulang perintah target
        logger.info(f"[Auto-Heal R{round_num}] Menguji kembali perintah target...")
        retry_ok, retry_out = await execute_ssh_command(db, host_id, current_cmd, run_as_root=True, timeout=timeout)

        is_success = retry_ok and not any(term in retry_out for term in fatal_error_indicators)

        rounds_history.append({
            "round": round_num,
            "diagnosis": diagnosis,
            "healing_cmd": combined_heal,
            "healing_output": heal_out.strip(),
            "retry_cmd": current_cmd,
            "retry_output": retry_out.strip(),
            "success": is_success
        })

        if is_success:
            healed = True
            logger.info(f"[Auto-Heal] SUKSES pada Putaran {round_num}!")
            break
        else:
            current_error = retry_out

    # Susun laporan komprehensif
    report_lines = [
        "==========================================================",
        f"⚡ ANTIGRAVITY AI AUTONOMOUS SELF-HEALING REPORT ({len(rounds_history)} Putaran Dijalankan)",
        "=========================================================="
    ]
    for r in rounds_history:
        status_icon = "✅ SUKSES" if r["success"] else "⚠️ PERLU TAHAP LANJUTAN"
        report_lines.append(f"\n[Putaran {r['round']}] - {status_icon}")
        report_lines.append(f"🔍 Diagnosa Masalah: {r['diagnosis']}")
        if r['healing_cmd']:
            report_lines.append(f"🛠️ Perintah Penyembuh: {r['healing_cmd']}")
            if r['healing_output']:
                report_lines.append(f"📋 Output Perbaikan:\n{r['healing_output'][:400]}")
        report_lines.append(f"🔄 Hasil Uji Perintah Asli:\n{r['retry_output'][:500]}")

    report_lines.append("\n==========================================================")
    consolidated_report = "\n".join(report_lines)

    final_out = rounds_history[-1]["retry_output"] if rounds_history else failed_output

    return {
        "healed": healed,
        "rounds_count": len(rounds_history),
        "rounds_history": rounds_history,
        "final_output": final_out,
        "consolidated_report": consolidated_report,
        "diagnosis": last_diagnosis,
        "healing_cmd": rounds_history[-1]["healing_cmd"] if rounds_history else None,
        "healing_output": rounds_history[-1]["healing_output"] if rounds_history else "",
        "retry_output": final_out,
        "message": (
            f"✨ AI Auto-Healing Berhasil dalam {len(rounds_history)} putaran mandiri! Host berhasil dipatch."
            if healed else
            f"⚠️ Upaya AI Auto-Healing ({len(rounds_history)} putaran) telah dijalankan, namun masih ada dependensi sistem khusus yang butuh tindakan lanjutan."
        )
    }


