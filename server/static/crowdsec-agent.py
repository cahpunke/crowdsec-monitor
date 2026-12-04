#!/usr/bin/env python3
"""
CrowdSec Central NOC - Client Agent
Lightweight agent to monitor local CrowdSec instances and execute remote NOC tasks.
Zero external dependencies (uses standard library Python 3).
"""

import os
import sys
import json
import time
import datetime
import re
import socket
import argparse
import platform
import subprocess
import urllib.request
import urllib.error
import threading

DEFAULT_CONFIG_PATH = "/etc/crowdsec-agent/config.json"
LOCAL_CONFIG_PATH = "config.json"

def get_config_file():
    if os.path.exists(DEFAULT_CONFIG_PATH):
        return DEFAULT_CONFIG_PATH
    return LOCAL_CONFIG_PATH

def load_config(path):
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                return json.load(f)
        except Exception as e:
            print(f"[!] Error loading config {path}: {e}")
    return {}

def save_config(path, data):
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[*] Config saved to {path}")
    except Exception as e:
        print(f"[!] Error saving config to {path}: {e}")

def get_primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"

def get_os_info():
    if os.path.exists("/etc/os-release"):
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
        except Exception:
            pass
    return f"{platform.system()} {platform.release()}"

def run_cmd(cmd, timeout=15):
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
        return res.returncode, res.stdout, res.stderr
    except Exception as e:
        return 1, "", str(e)

def get_crowdsec_version():
    code, stdout, _ = run_cmd(["cscli", "version"])
    if code == 0:
        for line in stdout.splitlines():
            if "version:" in line.lower():
                return line.split(":")[-1].strip()
        return stdout.splitlines()[0] if stdout else "v1.x"
    return "unknown"

def http_post(url, data_dict, timeout=10):
    payload = json.dumps(data_dict).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "CrowdSec-Agent/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            res_body = response.read().decode("utf-8")
            return json.loads(res_body)
    except urllib.error.HTTPError as e:
        err_msg = e.read().decode("utf-8")
        print(f"[!] HTTP Error {e.code}: {err_msg}")
        return None
    except Exception as e:
        print(f"[!] Network Error: {e}")
        return None

# --- Mock Data Provider for Testing Environments without cscli ---
def get_mock_data():
    return {
        "decisions": [
            {
                "id": 101,
                "value": "194.26.29.112",
                "type": "ban",
                "origin": "crowdsec",
                "scenario": "crowdsecurity/modsecurity",
                "duration": "4h0m0s"
            },
            {
                "id": 102,
                "value": "45.154.255.87",
                "type": "ban",
                "origin": "crowdsec",
                "scenario": "crowdsecurity/http-bad-user-agent",
                "duration": "8h0m0s"
            },
            {
                "id": 103,
                "value": "185.220.101.5",
                "type": "ban",
                "origin": "crowdsec",
                "scenario": "crowdsecurity/ssh-bf",
                "duration": "24h0m0s"
            }
        ],
        "alerts": [],
        "bouncers": [
            {
                "name": "cs-firewall-bouncer",
                "type": "firewall",
                "ip_address": "127.0.0.1",
                "revoked": False
            },
            {
                "name": "cs-apache-bouncer",
                "type": "apache",
                "ip_address": "127.0.0.1",
                "revoked": False
            }
        ],
        "collections": [
            {
                "name": "crowdsecurity/linux",
                "status": "enabled",
                "version": "0.2",
                "description": "linux support : syslog, sshd..."
            },
            {
                "name": "crowdsecurity/apache2",
                "status": "enabled",
                "version": "0.1",
                "description": "apache2 support : access and error logs"
            },
            {
                "name": "crowdsecurity/modsecurity",
                "status": "enabled",
                "version": "0.2",
                "description": "modsecurity support : audit log parser and scenario"
            }
        ],
        "wazuh": {
            "installed": False,
            "status": "not_installed",
            "version": "",
            "manager_ip": "",
            "agent_id": None,
            "last_syscheck": None
        },
        "maldet": {
            "installed": True,
            "version": "v1.6.5 (Mock)",
            "clamav_installed": True,
            "clamav_version": "1.4.1",
            "inotify_active": True,
            "quarantine_hits": 2,
            "last_scan": "2026-10-20T12:00:00",
            "monitor_paths": ["/var/www/html", "/var/www"],
            "recent_hits": [
                {
                    "file_path": "/var/www/html/wp-content/uploads/2026/10/shell_c99.php",
                    "signature": "{HEX}php.cmdshell.cih.291",
                    "quarantined": True,
                    "quarantine_path": "/usr/local/maldetect/quarantine/shell_c99.php.102026",
                    "attacker_ip": "194.26.29.112",
                    "detected_at": "2026-10-20T12:00:00"
                }
            ]
        }
    }

def get_wazuh_info(use_mock=False):
    has_wazuh = os.path.exists("/var/ossec/bin/wazuh-control") or os.path.exists("/var/ossec/etc/ossec.conf")
    status = "not_installed"
    version = ""
    manager_ip = ""
    agent_id = ""
    last_syscheck = None

    if has_wazuh:
        code, out, _ = run_cmd(["systemctl", "is-active", "wazuh-agent"])
        status = "active" if (code == 0 and "active" in out) else "inactive"

        if os.path.exists("/var/ossec/bin/wazuh-control"):
            code, out, _ = run_cmd(["/var/ossec/bin/wazuh-control", "info"])
            for line in out.splitlines():
                if "WAZUH_VERSION" in line:
                    version = line.split("=")[-1].strip().strip('"')

        if os.path.exists("/var/ossec/etc/ossec.conf"):
            try:
                with open("/var/ossec/etc/ossec.conf", "r") as f:
                    content = f.read()
                    if "<address>" in content:
                        manager_ip = content.split("<address>")[1].split("</address>")[0].strip()
            except Exception:
                pass

        if os.path.exists("/var/ossec/etc/client.keys"):
            try:
                with open("/var/ossec/etc/client.keys", "r") as f:
                    line = f.readline().strip()
                    if line:
                        agent_id = line.split()[0]
            except Exception:
                pass

        if os.path.exists("/var/ossec/logs/ossec.log"):
            try:
                code, out, _ = run_cmd(["grep", "-E", "File integrity monitoring scan (started|ended)", "/var/ossec/logs/ossec.log"])
                if code == 0 and out.strip():
                    last_line = out.strip().splitlines()[-1]
                    parts = last_line.split()
                    if len(parts) >= 2:
                        date_str = parts[0].replace("/", "-")
                        time_str = parts[1]
                        last_syscheck = f"{date_str}T{time_str}"
            except Exception:
                pass

    return {
        "installed": has_wazuh,
        "status": status,
        "version": version or ("v4.14.8" if has_wazuh else ""),
        "manager_ip": manager_ip,
        "agent_id": agent_id,
        "last_syscheck": last_syscheck
    }

def detect_apache_document_roots():
    """
    Mendeteksi seluruh DocumentRoot aktif dari konfigurasi Apache2 di /etc/apache2/sites-enabled/
    Fallback ke Nginx jika Apache tidak ditemukan, atau direktori web standar (/var/www/html).
    """
    roots = set()

    # 1. Apache2 sites-enabled (Membaca file konfigurasi VirtualHost aktif)
    apache_dir = "/etc/apache2/sites-enabled"
    if os.path.isdir(apache_dir):
        try:
            for fname in os.listdir(apache_dir):
                fpath = os.path.join(apache_dir, fname)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            clean = line.strip()
                            if clean.startswith("#"):
                                continue
                            parts = clean.split()
                            if len(parts) >= 2 and parts[0].lower() == "documentroot":
                                doc_root = parts[1].strip('"\'').rstrip("/")
                                if doc_root and os.path.isdir(doc_root):
                                    roots.add(doc_root)
                except Exception:
                    pass
        except Exception:
            pass

    # 2. Nginx sites-enabled fallback
    if not roots:
        nginx_dir = "/etc/nginx/sites-enabled"
        if os.path.isdir(nginx_dir):
            try:
                for fname in os.listdir(nginx_dir):
                    fpath = os.path.join(nginx_dir, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            for line in f:
                                clean = line.strip()
                                if clean.startswith("#"):
                                    continue
                                parts = clean.split()
                                if len(parts) >= 2 and parts[0].lower() == "root":
                                    doc_root = parts[1].rstrip(";").strip('"\'').rstrip("/")
                                    if doc_root and os.path.isdir(doc_root):
                                        roots.add(doc_root)
                    except Exception:
                        pass
            except Exception:
                pass

    # 3. Fallback direktori web umum jika tidak ada VirtualHost terdeteksi
    if not roots:
        for default_p in ["/var/www/html", "/var/www"]:
            if os.path.isdir(default_p):
                roots.add(default_p)

    return sorted(list(roots))

def get_maldet_info(use_mock=False):
    has_maldet = os.path.exists("/usr/local/maldetect/maldet") or (run_cmd(["which", "maldet"])[0] == 0)
    has_clamav = (run_cmd(["which", "clamdscan"])[0] == 0) or (run_cmd(["which", "clamscan"])[0] == 0)

    maldet_ver = ""
    clamav_ver = ""
    inotify_active = False
    quarantine_hits = 0
    last_scan = None
    web_paths = detect_apache_document_roots()
    monitor_paths = web_paths if web_paths else ["/var/www/html", "/var/www"]
    recent_hits = []

    if has_maldet:
        # 1. Version
        if os.path.exists("/usr/local/maldetect/version"):
            try:
                with open("/usr/local/maldetect/version", "r") as f:
                    maldet_ver = f.read().strip()
            except Exception:
                pass
        if not maldet_ver:
            code, out, _ = run_cmd(["maldet", "--version"])
            if code == 0 and out.strip():
                maldet_ver = out.strip().splitlines()[0]

        # 2. Inotify Monitoring Check
        code_pg, _, _ = run_cmd(["pgrep", "-f", "inotifywait.*maldet"])
        code_sys, out_sys, _ = run_cmd(["systemctl", "is-active", "maldet"])
        if code_pg == 0 or (code_sys == 0 and "active" in out_sys):
            inotify_active = True

        # 3. ClamAV Version
        if has_clamav:
            code_c, out_c, _ = run_cmd(["clamscan", "--version"])
            if code_c == 0 and out_c.strip():
                clamav_ver = out_c.strip().split()[1] if len(out_c.strip().split()) > 1 else out_c.strip()

        # 4. Quarantine Count
        quar_dir = "/usr/local/maldetect/quarantine"
        if os.path.exists(quar_dir):
            try:
                files = [f for f in os.listdir(quar_dir) if not f.startswith(".")]
                quarantine_hits = len(files)
            except Exception:
                pass

        # 5. Monitor Paths from conf.maldet
        conf_file = "/usr/local/maldetect/conf.maldet"
        if os.path.exists(conf_file):
            try:
                with open(conf_file, "r") as f:
                    for line in f:
                        if line.startswith("default_monitor_mode="):
                            val = line.split("=", 1)[1].strip().strip('"').strip("'")
                            monitor_paths = [p.strip() for p in val.split(",") if p.strip()]
            except Exception:
                pass

        # 6. Recent Hits & Web Log Attacker Correlation
        event_log = "/usr/local/maldetect/logs/event_log"
        sig_map = {}
        if os.path.exists(event_log):
            try:
                code_t, out_t, _ = run_cmd(["tail", "-n", "200", event_log])
                if code_t == 0 and out_t.strip():
                    import re
                    for line in out_t.strip().splitlines():
                        if "{hit}" in line:
                            m = re.search(r"malware hit\s+(\S+)\s+found for\s+(\S+)", line)
                            if m:
                                sig_map[m.group(2)] = m.group(1)
            except Exception:
                pass

        quar_dir = "/usr/local/maldetect/quarantine"
        if os.path.exists(quar_dir):
            try:
                import glob
                info_files = glob.glob(os.path.join(quar_dir, "*.info"))
                info_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
                for ifile in info_files[:25]:
                    try:
                        with open(ifile, "r", errors="ignore") as f:
                            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
                        if not lines: continue
                        parts = lines[0].split(":")
                        if len(parts) < 9: continue

                        orig_path = parts[8]
                        q_file = ifile[:-5]
                        mtime_epoch = float(parts[6]) if len(parts) > 6 and parts[6].isdigit() else os.path.getmtime(ifile)
                        dt_str = datetime.datetime.fromtimestamp(mtime_epoch).isoformat()
                        sig = sig_map.get(orig_path, "{HEX}Malware.Webshell")

                        attacker_ip = None
                        if orig_path and os.path.exists("/var/log/apache2"):
                            base_target = os.path.basename(orig_path)
                            code_g, out_g, _ = run_cmd([
                                "grep", "-E", f"(POST|PUT).*({base_target}|upload)",
                                "/var/log/apache2/access.log", "/var/log/apache2/other_vhosts_access.log"
                            ])
                            if code_g == 0 and out_g.strip():
                                last_hit = out_g.strip().splitlines()[-1]
                                import re
                                ip_match = re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", last_hit)
                                if ip_match:
                                    attacker_ip = ip_match.group(0)

                        recent_hits.append({
                            "file_path": orig_path,
                            "signature": sig,
                            "quarantined": os.path.exists(q_file),
                            "quarantine_path": q_file,
                            "attacker_ip": attacker_ip,
                            "detected_at": dt_str
                        })
                    except Exception: pass
            except Exception:
                pass

        # 7. Last Scan
        code_rep, out_rep, _ = run_cmd(["maldet", "--report", "list"])
        if code_rep == 0 and out_rep.strip():
            months = {'Jan':1,'Feb':2,'Mar':3,'Apr':4,'May':5,'Jun':6,'Jul':7,'Aug':8,'Sep':9,'Oct':10,'Nov':11,'Dec':12}
            for line in reversed(out_rep.strip().splitlines()):
                if "SCANID" in line:
                    m_d = re.search(r'([A-Za-z]{3})\s+(\d{1,2})\s+(\d{4})\s+(\d{2}:\d{2}:\d{2})', line)
                    if m_d:
                        try:
                            mon_s, day_s, yr_s, tm_s = m_d.groups()
                            hh, mm, ss = [int(x) for x in tm_s.split(':')]
                            dt_scan = datetime.datetime(int(yr_s), months.get(mon_s, 1), int(day_s), hh, mm, ss)
                            last_scan = dt_scan.isoformat()
                            break
                        except Exception: pass
        if not last_scan and os.path.exists('/usr/local/maldetect/sess/session.last'):
            try:
                with open('/usr/local/maldetect/sess/session.last', 'r') as f:
                    sid = f.read().strip()
                    m_s = re.search(r'(\d{2})(\d{2})(\d{2})-(\d{2})(\d{2})', sid)
                    if m_s:
                        dt_s = datetime.datetime(2000 + int(m_s.group(1)), int(m_s.group(2)), int(m_s.group(3)), int(m_s.group(4)), int(m_s.group(5)))
                        last_scan = dt_s.isoformat()
            except Exception: pass
    elif use_mock:
        maldet_ver = "v1.6.5 (Mock)"
        clamav_ver = "1.4.1"
        inotify_active = True
        quarantine_hits = 2
        last_scan = datetime.datetime.utcnow().isoformat()
        recent_hits = [
            {
                "file_path": "/var/www/html/wp-content/uploads/2026/10/shell_c99.php",
                "signature": "{HEX}php.cmdshell.cih.291",
                "quarantined": True,
                "quarantine_path": "/usr/local/maldetect/quarantine/shell_c99.php.102026",
                "attacker_ip": "194.26.29.112",
                "detected_at": datetime.datetime.utcnow().isoformat()
            }
        ]

    return {
        "installed": has_maldet or use_mock,
        "version": maldet_ver,
        "clamav_installed": has_clamav or use_mock,
        "clamav_version": clamav_ver,
        "inotify_active": inotify_active,
        "quarantine_hits": quarantine_hits,
        "last_scan": last_scan,
        "monitor_paths": monitor_paths,
        "web_paths": web_paths,
        "recent_hits": recent_hits
    }

def sanitize_malicious_code(filepath, backup=True):
    """
    Membersihkan injeksi kode webshell, cloaking SEO, dan payload berbahaya dari berkas PHP/HTML/JS.
    Membuat backup (.bak_<timestamp>) dan memvalidasi sintaks (php -l) jika file adalah PHP.
    """
    if not os.path.exists(filepath):
        return False, f"File {filepath} tidak ditemukan."

    try:
        with open(filepath, "rb") as f:
            raw_bytes = f.read()
    except Exception as e:
        return False, f"Gagal membaca file: {e}"

    try:
        content = raw_bytes.decode("utf-8", errors="ignore")
    except Exception as e:
        return False, f"Gagal decode teks: {e}"

    original_content = content

    # 1. Cloaking Googlebot / SEO Judi Online redirection
    content = re.sub(
        r"(?is)(?:\$u\s*=\s*isset\(\$_SERVER.*?)?if\s*\([^)]*preg_match\s*\(\s*['\"][^'\"]*(?:Googlebot|Yahoo|Bingbot|Baiduspider)[^'\"]*['\"].*?\).*?exit\s*\(\s*\)\s*;\s*\}",
        "",
        content
    )
    content = re.sub(r"\$u\s*=\s*isset\(\$_SERVER[^\n]+;\s*", "", content)
    content = re.sub(r"\$a\s*=\s*isset\(\$_SERVER[^\n]+;\s*", "", content)

    # 2. Obfuscated webshell evals (base64, gzinflate, assert, rot13)
    content = re.sub(r"(?is)<\?php\s*eval\s*\(\s*base64_decode\s*\([^\)]+\)\s*\)\s*;\s*\?>", "", content)
    content = re.sub(r"(?is)eval\s*\(\s*base64_decode\s*\([^\)]+\)\s*\)\s*;?", "", content)
    content = re.sub(r"(?is)eval\s*\(\s*gzinflate\s*\(\s*base64_decode\s*\([^\)]+\)\s*\)\s*\)\s*;?", "", content)
    content = re.sub(r"(?is)assert\s*\(\s*base64_decode\s*\([^\)]+\)\s*\)\s*;?", "", content)
    content = re.sub(r"(?is)@?eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\[[^\]]+\]\s*\)\s*;?", "", content)
    content = re.sub(r"(?is)@?assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\[[^\]]+\]\s*\)\s*;?", "", content)
    content = re.sub(r"(?is)@?(system|shell_exec|passthru)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\[[^\]]+\]\s*\)\s*;?", "", content)
    content = re.sub(r"(?is)\$GLOBALS\[['\"][a-zA-Z0-9_]+['\"]\]\s*=\s*Array\(.*?\);\s*eval\(.*?\);?", "", content)

    # 3. Known Judol spam script tags / comments
    content = re.sub(r"#\s*<script[^\n]+challenges\.cloudflare\.com/turnstile[^\n]+", "", content)
    content = re.sub(r"#\s*<script[^\n]+catchdream[^\n]+", "", content)
    content = re.sub(r"(?is)<script[^>]*catchdream\.art[^>]*>.*?</script>", "", content)
    content = re.sub(r"(?is)<link[^>]*rajakentang[^>]*>", "", content)

    if content == original_content:
        return True, "Berkas sudah bersih, tidak ditemukan pola injeksi berbahaya."

    # Backup original before overwriting
    bak_path = ""
    if backup:
        bak_path = f"{filepath}.bak_{int(time.time())}"
        try:
            with open(bak_path, "wb") as bf:
                bf.write(raw_bytes)
        except Exception as e:
            return False, f"Gagal membuat backup berkas: {e}"

    # Write cleaned content
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception as e:
        return False, f"Gagal menulis berkas yang dibersihkan: {e}"

    # Verify PHP syntax if PHP file
    if filepath.endswith(".php"):
        code_l, out_l, err_l = run_cmd(["php", "-l", filepath])
        if code_l != 0:
            if backup and os.path.exists(bak_path):
                with open(bak_path, "rb") as bf:
                    with open(filepath, "wb") as f:
                        f.write(bf.read())
            return False, f"Sintaks PHP error setelah pembersihan (di-revert): {err_l or out_l}"

    return True, f"Berkas berhasil dibersihkan dari kode injeksi malware. Backup: {bak_path if backup else 'none'}."

def restore_maldet_quarantine(target_file=None, quarantine_file=None, auto_clean=True, restore_all=False):
    quar_dir = "/usr/local/maldetect/quarantine"
    if not os.path.exists(quar_dir):
        return False, f"Direktori karantina tidak ditemukan ({quar_dir})."

    info_files = [os.path.join(quar_dir, f) for f in os.listdir(quar_dir) if f.endswith(".info")]
    if not info_files:
        return False, "Tidak ada berkas di dalam karantina Maldet."

    restored_items = []
    failed_items = []

    for ifile in info_files:
        try:
            with open(ifile, "r", encoding="utf-8", errors="ignore") as f:
                # Filter out comment lines (e.g. # owner:group:mode...) and empty lines
                data_lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
            if not data_lines:
                continue
            parts = data_lines[0].split(":")
            if len(parts) < 9:
                continue
            orig_owner = parts[0].strip()
            orig_group = parts[1].strip()
            orig_mode = parts[2].strip()
            orig_path = parts[8].strip()

            q_file = ifile[:-5]
            if not os.path.exists(q_file):
                continue

            match = False
            if restore_all:
                match = True
            elif quarantine_file and (quarantine_file == q_file or os.path.basename(q_file) == os.path.basename(quarantine_file)):
                match = True
            elif target_file and (target_file == orig_path or os.path.basename(orig_path) == os.path.basename(target_file)):
                match = True

            if not match:
                continue

            dest_dir = os.path.dirname(orig_path)
            if dest_dir:
                os.makedirs(dest_dir, mode=0o755, exist_ok=True)
                try:
                    os.chmod(dest_dir, 0o755)
                except Exception:
                    pass

            clean_msg = ""
            if auto_clean:
                c_ok, c_msg = sanitize_malicious_code(q_file, backup=False)
                clean_msg = f" (Sanitized: {c_msg})"

            # Try native maldet restore first if not modified by sanitization
            restored_via_maldet = False
            if not auto_clean or "sudah bersih" in clean_msg:
                if os.path.exists("/usr/local/maldetect/maldet"):
                    code_m, out_m, err_m = run_cmd(["/usr/local/maldetect/maldet", "--restore", q_file])
                    if code_m == 0 and os.path.exists(orig_path):
                        restored_via_maldet = True

            if not restored_via_maldet:
                import shutil
                shutil.copy2(q_file, orig_path)

                try:
                    mode_int = int(orig_mode, 8) if orig_mode else 0o644
                    if mode_int == 0:
                        mode_int = 0o644
                    os.chmod(orig_path, mode_int)
                except Exception:
                    os.chmod(orig_path, 0o644)

                try:
                    shutil.chown(orig_path, user=orig_owner or "www-data", group=orig_group or "www-data")
                except Exception:
                    pass

                restored_dir = os.path.join(quar_dir, "restored")
                os.makedirs(restored_dir, exist_ok=True)
                try:
                    shutil.move(q_file, os.path.join(restored_dir, os.path.basename(q_file)))
                    shutil.move(ifile, os.path.join(restored_dir, os.path.basename(ifile)))
                except Exception:
                    pass

            # Make sure destination file is readable by web server
            try:
                os.chmod(orig_path, 0o644)
            except Exception:
                pass

            restored_items.append(f"{orig_path}{clean_msg}")

        except Exception as e:
            failed_items.append(f"{ifile}: {e}")

    if not restored_items and not failed_items:
        return False, f"Berkas yang dicari tidak ditemukan di karantina (target={target_file or quarantine_file})."

    msg = f"Berhasil memulihkan {len(restored_items)} berkas: " + "; ".join(restored_items)
    if failed_items:
        msg += f" | Gagal {len(failed_items)} berkas: " + "; ".join(failed_items)
    return len(restored_items) > 0, msg

def collect_crowdsec_data(use_mock=False):
    if use_mock:
        return get_mock_data()

    decisions = []
    alerts = []
    bouncers = []
    collections = []

    # 1. Decisions (Bans)
    code, out, _ = run_cmd(["cscli", "decisions", "list", "-o", "json"])
    if code == 0 and out.strip():
        try:
            raw_dec = json.loads(out)
            if isinstance(raw_dec, list):
                for item in raw_dec:
                    if not isinstance(item, dict):
                        continue
                    
                    # CrowdSec standard: alerts containing nested decisions array
                    sub_decisions = item.get("decisions")
                    if isinstance(sub_decisions, list) and len(sub_decisions) > 0:
                        for sub_d in sub_decisions:
                            if not isinstance(sub_d, dict):
                                continue
                            val = sub_d.get("value") or ""
                            if not val and isinstance(item.get("source"), dict):
                                val = item["source"].get("value") or item["source"].get("ip") or ""
                            val = str(val or "").strip()
                            if not val:
                                continue
                            
                            decisions.append({
                                "id": sub_d.get("id"),
                                "value": val,
                                "type": sub_d.get("type") or "ban",
                                "origin": sub_d.get("origin") or item.get("origin") or "crowdsec",
                                "scenario": sub_d.get("scenario") or item.get("scenario") or "custom",
                                "duration": sub_d.get("duration") or "4h",
                                "until": sub_d.get("until")
                            })
                    else:
                        # Direct flat decision format
                        val = item.get("value") or ""
                        if not val and isinstance(item.get("source"), dict):
                            val = item["source"].get("value") or item["source"].get("ip") or ""
                        val = str(val or "").strip()
                        if val:
                            decisions.append({
                                "id": item.get("id"),
                                "value": val,
                                "type": item.get("type") or "ban",
                                "origin": item.get("origin") or "crowdsec",
                                "scenario": item.get("scenario") or "custom",
                                "duration": item.get("duration") or "4h",
                                "until": item.get("until")
                            })
        except Exception as e:
            print(f"[!] Error parsing decisions JSON: {e}")

    # 2. Alerts (Recent Events)
    code, out, _ = run_cmd(["cscli", "alerts", "list", "-o", "json", "-l", "20"])
    if code == 0 and out.strip():
        try:
            raw_alerts = json.loads(out)
            if isinstance(raw_alerts, list):
                for a in raw_alerts:
                    if not isinstance(a, dict):
                        continue
                    src = a.get("source") or {}
                    src_ip = src.get("value") or src.get("ip") or ""
                    if not src_ip:
                        continue
                    alerts.append({
                        "id": a.get("id"),
                        "scenario": a.get("scenario") or "custom",
                        "source_ip": str(src_ip).strip(),
                        "country": src.get("cn") or "",
                        "events_count": a.get("events_count") or 1,
                        "created_at": a.get("created_at")
                    })
        except Exception as e:
            print(f"[!] Error parsing alerts JSON: {e}")

    # 3. Bouncers
    code, out, _ = run_cmd(["cscli", "bouncers", "list", "-o", "json"])
    if code == 0 and out.strip():
        try:
            raw_bnc = json.loads(out)
            if isinstance(raw_bnc, list):
                for b in raw_bnc:
                    bouncers.append({
                        "name": b.get("name", "unnamed"),
                        "type": b.get("type", "custom"),
                        "ip_address": b.get("ip_address"),
                        "revoked": b.get("revoked", False),
                        "last_pull": b.get("last_pull")
                    })
        except Exception as e:
            print(f"[!] Error parsing bouncers JSON: {e}")

    # 4. Collections
    code, out, _ = run_cmd(["cscli", "collections", "list", "-o", "json"])
    if code == 0 and out.strip():
        try:
            raw_col = json.loads(out)
            items_list = []
            if isinstance(raw_col, list):
                items_list = raw_col
            elif isinstance(raw_col, dict):
                items_list = raw_col.get("collections") or raw_col.get("items") or []

            for c in items_list:
                if not isinstance(c, dict):
                    continue
                c_name = (c.get("name") or "").strip()
                if not c_name:
                    continue
                if c_name.endswith(".yaml") or c_name.endswith(".yml"):
                    c_name = c_name.rsplit(".", 1)[0]
                if "/" not in c_name:
                    c_name = f"crowdsecurity/{c_name}"
                collections.append({
                    "name": c_name,
                    "status": c.get("status") or "enabled",
                    "version": c.get("local_version") or c.get("version") or "",
                    "description": c.get("description") or ""
                })
        except Exception as e:
            print(f"[!] Error parsing collections JSON: {e}")

    return {
        "decisions": decisions,
        "alerts": alerts,
        "bouncers": bouncers,
        "collections": collections,
        "wazuh": get_wazuh_info(use_mock=use_mock),
        "maldet": get_maldet_info(use_mock=use_mock)
    }

def execute_task(task, server_url, agent_token, use_mock=False):
    task_id = task.get("id")
    task_type = task.get("task_type")
    payload = task.get("payload", {})
    print(f"[*] Received Task #{task_id}: {task_type} with payload: {payload}")

    status = "completed"
    result_msg = ""

    if task_type == "unban_ip":
        target_ip = payload.get("ip")
        if not target_ip:
            status = "failed"
            result_msg = "IP parameter missing in unban task."
        elif use_mock:
            result_msg = f"[MOCK] Successfully unbanned IP {target_ip}"
        else:
            code, stdout, stderr = run_cmd(["cscli", "decisions", "delete", "--ip", target_ip])
            if code == 0:
                result_msg = f"Successfully unbanned IP {target_ip}"
            else:
                status = "failed"
                result_msg = f"Error: {stderr or stdout}"

    elif task_type == "ban_ip":
        target_ip = payload.get("ip")
        duration = payload.get("duration", "4h")
        reason = payload.get("reason", "Manual ban via Central NOC")
        if not target_ip:
            status = "failed"
            result_msg = "IP parameter missing in ban task."
        elif use_mock:
            result_msg = f"[MOCK] Successfully banned IP {target_ip} for {duration}"
        else:
            code, stdout, stderr = run_cmd([
                "cscli", "decisions", "add",
                "--ip", target_ip,
                "--duration", duration,
                "--reason", reason
            ])
            if code == 0:
                result_msg = f"Successfully banned IP {target_ip} ({duration})"
            else:
                status = "failed"
                result_msg = f"Error: {stderr or stdout}"

    elif task_type == "restart_crowdsec":
        if use_mock:
            result_msg = "[MOCK] Restarted crowdsec service"
        else:
            code, stdout, stderr = run_cmd(["systemctl", "restart", "crowdsec"])
            if code == 0:
                result_msg = "CrowdSec service restarted successfully"
            else:
                status = "failed"
                result_msg = f"Failed to restart service: {stderr or stdout}"

    elif task_type == "hub_update":
        if use_mock:
            result_msg = "[MOCK] Updated crowdsec hub scenarios"
        else:
            code, stdout, stderr = run_cmd(["cscli", "hub", "update"])
            if code == 0:
                run_cmd(["cscli", "hub", "upgrade"])
                result_msg = "CrowdSec hub updated and upgraded successfully"
            else:
                status = "failed"
                result_msg = f"Failed hub update: {stderr or stdout}"

    elif task_type == "install_collection":
        col_name = payload.get("collection")
        if not col_name:
            status = "failed"
            result_msg = "Collection parameter missing."
        elif use_mock:
            result_msg = f"[MOCK] Successfully installed collection {col_name}"
        else:
            code, stdout, stderr = run_cmd(["cscli", "collections", "install", col_name])
            if code == 0:
                run_cmd(["systemctl", "reload", "crowdsec"])
                result_msg = f"Successfully installed collection {col_name} and reloaded crowdsec"
            else:
                status = "failed"
                result_msg = f"Failed to install collection: {stderr or stdout}"

    elif task_type == "remove_collection":
        col_name = payload.get("collection")
        if not col_name:
            status = "failed"
            result_msg = "Collection parameter missing."
        elif use_mock:
            result_msg = f"[MOCK] Successfully removed collection {col_name}"
        else:
            code, stdout, stderr = run_cmd(["cscli", "collections", "remove", col_name])
            if code == 0:
                run_cmd(["systemctl", "reload", "crowdsec"])
                result_msg = f"Successfully removed collection {col_name} and reloaded crowdsec"
            else:
                status = "failed"
                result_msg = f"Failed to remove collection: {stderr or stdout}"

    elif task_type == "upgrade_collection":
        col_name = payload.get("collection")
        if not col_name:
            status = "failed"
            result_msg = "Collection parameter missing."
        elif use_mock:
            result_msg = f"[MOCK] Successfully upgraded collection {col_name}"
        else:
            code, stdout, stderr = run_cmd(["cscli", "collections", "upgrade", col_name])
            if code == 0:
                run_cmd(["systemctl", "reload", "crowdsec"])
                result_msg = f"Successfully upgraded collection {col_name} and reloaded crowdsec"
            else:
                status = "failed"
                result_msg = f"Failed to upgrade collection: {stderr or stdout}"

    elif task_type == "update_agent":
        dl_url = f"{server_url}/static/crowdsec-agent.py"
        target_bin = "/usr/local/bin/crowdsec-agent"
        code, stdout, stderr = run_cmd(["curl", "-sSLf", dl_url, "-o", target_bin])
        if code == 0:
            run_cmd(["chmod", "+x", target_bin])
            result_msg = "Agent script successfully updated to latest version."
            # Lapor status completed ke server terlebih dahulu sebelum restart service
            report_url = f"{server_url}/api/v1/agent/task-result"
            http_post(report_url, {
                "agent_token": agent_token,
                "task_id": task_id,
                "status": "completed",
                "result": result_msg
            })
            print(f"[*] Task #{task_id} update_agent reported completed. Triggering background restart...")
            run_cmd(["bash", "-c", "sleep 1 && systemctl restart crowdsec-agent &"])
            return
        else:
            status = "failed"
            result_msg = f"Failed to download agent update: {stderr or stdout}"

    elif task_type == "upgrade_crowdsec_engine":
        if use_mock:
            result_msg = "[MOCK] CrowdSec engine upgraded to latest version."
        else:
            upgrade_cmd = (
                "export DEBIAN_FRONTEND=noninteractive\n"
                "apt-get update -qq\n"
                "apt-get --only-upgrade install -y -qq -o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold' crowdsec crowdsec-firewall-bouncer-iptables || dpkg --configure -a --force-confdef --force-confold\n"
                "systemctl restart crowdsec || true\n"
            )
            code, stdout, stderr = run_cmd(["bash", "-c", upgrade_cmd], timeout=300)
            if code == 0:
                result_msg = "CrowdSec engine package successfully upgraded and service restarted."
            else:
                status = "failed"
                result_msg = f"Failed to upgrade CrowdSec engine: {stderr or stdout}"

    elif task_type == "wazuh_install":
        mgr_ip = payload.get("manager_ip") or "172.1.5.44"
        is_linux_root = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0)
        if use_mock and not is_linux_root:
            result_msg = f"[MOCK] Wazuh agent package configured and enrolled to Manager at {mgr_ip}."
        else:
            setup_script = (
                "set -e\n"
                "export DEBIAN_FRONTEND=noninteractive\n"
                "export UCF_FORCE_CONFFOLD=1\n"
                "dpkg --configure -a --force-confdef --force-confold || true\n"
                "apt-get -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" install -f -y || true\n"
                "if ! command -v curl >/dev/null 2>&1 || ! command -v gpg >/dev/null 2>&1; then\n"
                "    apt-get update -y --allow-releaseinfo-change || true\n"
                "    apt-get -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" install -y curl gnupg apt-transport-https || true\n"
                "fi\n"
                "if [ ! -f /usr/share/keyrings/wazuh.gpg ]; then\n"
                "    curl -sSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import\n"
                "    chmod 644 /usr/share/keyrings/wazuh.gpg\n"
                "fi\n"
                "echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list\n"
                "apt-get update -y --allow-releaseinfo-change -o Dir::Etc::sourcelist='sources.list.d/wazuh.list' -o Dir::Etc::sourceparts='-' || apt-get update -y --allow-releaseinfo-change || true\n"
                "dpkg --configure -a --force-confdef --force-confold || true\n"
                f"WAZUH_MANAGER='{mgr_ip}' apt-get -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" install -y --reinstall wazuh-agent\n"
                "if [ -f /var/ossec/etc/ossec.conf ]; then\n"
                f"    sed -i 's|<address>.*</address>|<address>{mgr_ip}</address>|g' /var/ossec/etc/ossec.conf\n"
                "fi\n"
                f"if [ -f /var/ossec/bin/agent-auth ]; then\n"
                f"    /var/ossec/bin/agent-auth -m '{mgr_ip}' || true\n"
                "fi\n"
                "systemctl daemon-reload\n"
                "systemctl enable wazuh-agent\n"
                "systemctl restart wazuh-agent\n"
                "systemctl status wazuh-agent --no-pager || true\n"
            )
            code, stdout, stderr = run_cmd(["bash", "-c", setup_script], timeout=180)
            if code == 0:
                result_msg = f"Wazuh agent installed successfully and connected to {mgr_ip}."
            else:
                status = "failed"
                result_msg = f"Wazuh install failed: {stderr or stdout}"

    elif task_type == "wazuh_restart":
        mgr_ip = payload.get("manager_ip") or "172.1.5.44"
        is_linux_root = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0)
        if use_mock and not is_linux_root:
            result_msg = "[MOCK] Wazuh agent daemon restarted successfully."
        else:
            conf_path = "/var/ossec/etc/ossec.conf"
            if os.path.exists(conf_path):
                try:
                    with open(conf_path, "r") as f:
                        c = f.read()
                    if f"<address>{mgr_ip}</address>" not in c and "<address>" in c:
                        import re
                        c_new = re.sub(r"<address>.*?</address>", f"<address>{mgr_ip}</address>", c)
                        with open(conf_path, "w") as f:
                            f.write(c_new)
                except Exception:
                    pass
            if os.path.exists("/var/ossec/bin/agent-auth"):
                run_cmd(["/var/ossec/bin/agent-auth", "-m", mgr_ip], timeout=30)
            run_cmd(["systemctl", "daemon-reload"])
            code, stdout, stderr = run_cmd(["systemctl", "restart", "wazuh-agent"], timeout=45)
            if code == 0:
                result_msg = "Wazuh agent daemon restarted successfully."
            else:
                status = "failed"
                result_msg = f"Failed to restart wazuh-agent: {stderr or stdout}"

    elif task_type == "wazuh_fim_scan":
        is_linux_root = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0)
        if use_mock and not is_linux_root:
            result_msg = "[MOCK] Wazuh File Integrity Monitoring (FIM / Syscheck) scan initiated."
        else:
            # Trigger immediate syscheck
            if os.path.exists("/var/ossec/bin/agent_control"):
                code, stdout, stderr = run_cmd(["/var/ossec/bin/agent_control", "-r", "-a"], timeout=30)
            else:
                run_cmd(["systemctl", "daemon-reload"])
                code, stdout, stderr = run_cmd(["systemctl", "restart", "wazuh-agent"], timeout=45)
            if code == 0:
                result_msg = "Wazuh FIM syscheck scan triggered."
            else:
                status = "failed"
                result_msg = f"Failed to trigger FIM scan: {stderr or stdout}"

    elif task_type == "wazuh_sync_crowdsec":
        is_linux_root = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0)
        if use_mock and not is_linux_root:
            result_msg = "[MOCK] Wazuh localfile integration for CrowdSec log (/var/log/crowdsec.log) synchronized."
        else:
            conf_path = "/var/ossec/etc/ossec.conf"
            if os.path.exists(conf_path):
                try:
                    with open(conf_path, "r") as f:
                        content = f.read()
                    if "/var/log/crowdsec.log" not in content and "</ossec_config>" in content:
                        snippet = "\n  <!-- CrowdSec Ingestion -->\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/crowdsec.log</location>\n  </localfile>\n"
                        new_content = content.replace("</ossec_config>", snippet + "</ossec_config>")
                        with open(conf_path, "w") as f:
                            f.write(new_content)
                        run_cmd(["systemctl", "daemon-reload"])
                        run_cmd(["systemctl", "restart", "wazuh-agent"])
                        result_msg = "CrowdSec log ingestion added to ossec.conf and Wazuh restarted."
                    else:
                        result_msg = "CrowdSec log ingestion already configured in Wazuh."
                except Exception as e:
                    status = "failed"
                    result_msg = f"Failed editing ossec.conf: {e}"
            else:
                status = "failed"
                result_msg = "Wazuh configuration file not found (/var/ossec/etc/ossec.conf)."

    elif task_type == "modsec_set_engine":
        mode = payload.get("engine_mode", "On")
        if use_mock:
            result_msg = f"[MOCK] ModSecurity SecRuleEngine set to '{mode}' and Apache reloaded."
        else:
            conf_paths = ["/etc/apache2/mods-available/security2.conf", "/etc/modsecurity/modsecurity.conf"]
            target_conf = next((p for p in conf_paths if os.path.exists(p)), None)
            if not target_conf:
                status = "failed"
                result_msg = "ModSecurity config not found (/etc/apache2/mods-available/security2.conf)."
            else:
                try:
                    with open(target_conf, "r") as f:
                        content = f.read()
                    import re
                    if "SecRuleEngine" in content:
                        new_content = re.sub(r"SecRuleEngine\s+\w+", f"SecRuleEngine {mode}", content, flags=re.IGNORECASE)
                    else:
                        new_content = content + f"\nSecRuleEngine {mode}\n"
                    
                    with open(target_conf, "w") as f:
                        f.write(new_content)
                    
                    # Test syntax
                    c_code, c_out, c_err = run_cmd(["apache2ctl", "configtest"])
                    if c_code != 0:
                        # Rollback
                        with open(target_conf, "w") as f:
                            f.write(content)
                        status = "failed"
                        result_msg = f"Apache configtest failed (reverted): {c_err or c_out}"
                    else:
                        run_cmd(["systemctl", "reload", "apache2"])
                        result_msg = f"SecRuleEngine successfully changed to '{mode}' and Apache2 reloaded."
                except Exception as e:
                    status = "failed"
                    result_msg = f"Error updating SecRuleEngine: {e}"

    elif task_type == "modsec_whitelist_rule":
        rule_id = payload.get("rule_id", "")
        directive = payload.get("directive", "") or f"SecRuleRemoveById {rule_id}\n"
        if not rule_id:
            status = "failed"
            result_msg = "Parameter rule_id tidak ditemukan."
        elif use_mock:
            result_msg = f"[MOCK] ModSecurity Rule ID {rule_id} whitelisted successfully."
        else:
            crs_dir = "/etc/apache2/modsecurity-crs"
            whitelist_file = f"{crs_dir}/whitelist.conf"
            try:
                os.makedirs(crs_dir, exist_ok=True)
                # Ensure whitelist is included in security2.conf
                sec2_path = "/etc/apache2/mods-available/security2.conf"
                if os.path.exists(sec2_path):
                    with open(sec2_path, "r") as f:
                        s2_content = f.read()
                    if "whitelist.conf" not in s2_content:
                        with open(sec2_path, "a") as f:
                            f.write(f"\nIncludeOptional {whitelist_file}\n")

                # Read existing
                existing = ""
                if os.path.exists(whitelist_file):
                    with open(whitelist_file, "r") as f:
                        existing = f.read()
                
                # Append rule
                with open(whitelist_file, "a") as f:
                    f.write(f"\n# Whitelist Rule {rule_id} by Central NOC ({time.strftime('%Y-%m-%d %H:%M')})\n{directive.strip()}\n")

                c_code, c_out, c_err = run_cmd(["apache2ctl", "configtest"])
                if c_code != 0:
                    with open(whitelist_file, "w") as f:
                        f.write(existing)
                    status = "failed"
                    result_msg = f"Syntax error in Apache config (reverted): {c_err or c_out}"
                else:
                    run_cmd(["systemctl", "reload", "apache2"])
                    result_msg = f"Rule ID {rule_id} whitelisted successfully in {whitelist_file} and Apache2 reloaded."
            except Exception as e:
                status = "failed"
                result_msg = f"Failed applying rule whitelist: {e}"

    elif task_type == "modsec_apply_profile":
        profile_name = payload.get("profile_name", "WAF Profile")
        directives = payload.get("directives", "")
        if use_mock:
            result_msg = f"[MOCK] WAF Profile '{profile_name}' applied successfully."
        else:
            crs_dir = "/etc/apache2/modsecurity-crs"
            whitelist_file = f"{crs_dir}/whitelist.conf"
            try:
                os.makedirs(crs_dir, exist_ok=True)
                sec2_path = "/etc/apache2/mods-available/security2.conf"
                if os.path.exists(sec2_path):
                    with open(sec2_path, "r") as f:
                        s2_content = f.read()
                    if "whitelist.conf" not in s2_content:
                        with open(sec2_path, "a") as f:
                            f.write(f"\nIncludeOptional {whitelist_file}\n")

                existing = ""
                if os.path.exists(whitelist_file):
                    with open(whitelist_file, "r") as f:
                        existing = f.read()

                with open(whitelist_file, "a") as f:
                    f.write(f"\n\n### {profile_name} (Applied {time.strftime('%Y-%m-%d %H:%M')}) ###\n{directives}\n")

                c_code, c_out, c_err = run_cmd(["apache2ctl", "configtest"])
                if c_code != 0:
                    with open(whitelist_file, "w") as f:
                        f.write(existing)
                    status = "failed"
                    result_msg = f"Syntax error in Apache config (reverted): {c_err or c_out}"
                else:
                    run_cmd(["systemctl", "reload", "apache2"])
                    result_msg = f"Profile '{profile_name}' applied successfully and Apache2 reloaded."
            except Exception as e:
                status = "failed"
                result_msg = f"Failed applying profile: {e}"

    elif task_type == "quarantine_file":
        target_file = payload.get("file_path", "")
        if not target_file:
            status = "failed"
            result_msg = "File path is required."
        elif use_mock:
            result_msg = f"[MOCK] File {target_file} permissions changed to 0000 and quarantined."
        else:
            if not os.path.exists(target_file):
                status = "failed"
                result_msg = f"File {target_file} not found."
            else:
                try:
                    # Chmod 0000 to prevent execution
                    os.chmod(target_file, 0o000)
                    quarantine_dir = "/var/quarantine"
                    os.makedirs(quarantine_dir, exist_ok=True)
                    dest_name = f"{int(time.time())}_{os.path.basename(target_file)}"
                    dest_path = os.path.join(quarantine_dir, dest_name)
                    # Move file
                    import shutil
                    shutil.move(target_file, dest_path)
                    os.chmod(dest_path, 0o000)
                    result_msg = f"File quarantined successfully to {dest_path} (mode 0000)."
                except Exception as e:
                    status = "failed"
                    result_msg = f"Quarantine failed: {e}"

    elif task_type == "delete_file":
        target_file = payload.get("file_path", "")
        if not target_file:
            status = "failed"
            result_msg = "File path is required."
        elif use_mock:
            result_msg = f"[MOCK] File {target_file} deleted."
        else:
            # Safety checks: cannot delete root or system directories
            forbidden_prefixes = ["/etc", "/bin", "/sbin", "/usr", "/boot", "/dev", "/sys", "/proc", "/lib"]
            if any(target_file.startswith(p) for p in forbidden_prefixes) or target_file == "/":
                status = "failed"
                result_msg = f"Deletion denied by safety policy: {target_file}"
            elif not os.path.exists(target_file):
                status = "failed"
                result_msg = f"File {target_file} does not exist."
            else:
                try:
                    os.remove(target_file)
                    result_msg = f"File {target_file} permanently deleted."
                except Exception as e:
                    status = "failed"
                    result_msg = f"Delete error: {e}"

    elif task_type == "isolate_host":
        if use_mock:
            result_msg = "[MOCK] Host network isolated. Management ports kept open."
        else:
            # Emergency Containment via IPTables
            isolate_script = (
                "iptables -N NOC_ISOLATE 2>/dev/null || true\n"
                "iptables -F NOC_ISOLATE\n"
                "iptables -A NOC_ISOLATE -i lo -j ACCEPT\n"
                "iptables -A NOC_ISOLATE -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
                "iptables -A NOC_ISOLATE -p tcp --dport 22 -j ACCEPT\n"
                "iptables -A NOC_ISOLATE -s 172.1.5.0/24 -j ACCEPT\n"
                "iptables -A NOC_ISOLATE -j DROP\n"
                "iptables -D INPUT -j NOC_ISOLATE 2>/dev/null || true\n"
                "iptables -I INPUT 1 -j NOC_ISOLATE\n"
            )
            code, stdout, stderr = run_cmd(["bash", "-c", isolate_script])
            if code == 0:
                result_msg = "Emergency containment activated. Host isolated from external traffic (management intact)."
            else:
                status = "failed"
                result_msg = f"Isolation failed: {stderr or stdout}"

    elif task_type == "unisolate_host":
        if use_mock:
            result_msg = "[MOCK] Host network isolation lifted."
        else:
            unisolate_script = (
                "iptables -D INPUT -j NOC_ISOLATE 2>/dev/null || true\n"
                "iptables -F NOC_ISOLATE 2>/dev/null || true\n"
                "iptables -X NOC_ISOLATE 2>/dev/null || true\n"
            )
            code, stdout, stderr = run_cmd(["bash", "-c", unisolate_script])
            if code == 0:
                result_msg = "Host network isolation lifted. Normal traffic restored."
            else:
                status = "failed"
                result_msg = f"Unisolation failed: {stderr or stdout}"

    elif task_type == "maldet_install":
        is_linux_root = (os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0)
        detected_roots = detect_apache_document_roots()
        doc_roots_str = ",".join(detected_roots) if detected_roots else "/var/www/html,/var/www"
        if use_mock and not is_linux_root:
            result_msg = f"[MOCK] Maldet + ClamAV + Inotify successfully installed and monitoring activated on {doc_roots_str}."
        else:
            setup_script = (
                "set -e\n"
                "export DEBIAN_FRONTEND=noninteractive\n"
                "export UCF_FORCE_CONFFOLD=1\n"
                "dpkg --configure -a --force-confdef --force-confold || true\n"
                "apt-get -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" install -f -y || true\n"
                "apt-get update -qq || true\n"
                "apt-get -o Dpkg::Options::=\"--force-confdef\" -o Dpkg::Options::=\"--force-confold\" install -y clamav clamav-daemon inotify-tools cpio wget curl tar || true\n"
                "systemctl enable --now clamav-freshclam 2>/dev/null || true\n"
                "timeout 35 freshclam --quiet 2>/dev/null || true\n"
                "systemctl enable --now clamav-daemon 2>/dev/null || true\n"
                "if [ ! -f /usr/local/maldetect/maldet ]; then\n"
                "    TMP_BUILD=$(mktemp -d /tmp/maldet_build_XXXXXX)\n"
                "    cd \"$TMP_BUILD\"\n"
                "    if ! wget -q --no-check-certificate -O maldetect.tar.gz https://www.rfxn.com/downloads/maldetect-current.tar.gz; then\n"
                "        curl -skSL -o maldetect.tar.gz https://www.rfxn.com/downloads/maldetect-current.tar.gz\n"
                "    fi\n"
                "    tar -xzf maldetect.tar.gz --strip-components=1\n"
                "    ./install.sh\n"
                "    cd /tmp\n"
                "    rm -rf \"$TMP_BUILD\"\n"
                "fi\n"
                "CONF=\"/usr/local/maldetect/conf.maldet\"\n"
                "if [ -f \"$CONF\" ]; then\n"
                "    sed -i 's/^scan_clamav=.*/scan_clamav=\"0\"/' \"$CONF\"\n"
                "    sed -i 's/^quarantine_hits=.*/quarantine_hits=\"1\"/' \"$CONF\"\n"
                "    sed -i 's/^quarantine_clean=.*/quarantine_clean=\"1\"/' \"$CONF\"\n"
                "    sed -i 's/^quarantine_on_error=.*/quarantine_on_error=\"0\"/' \"$CONF\"\n"
                "    sed -i 's/^clamav_scan_cpulimit=.*/clamav_scan_cpulimit=\"50\"/' \"$CONF\"\n"
                f"    sed -i 's|^default_monitor_mode=.*|default_monitor_mode=\"{doc_roots_str}\"|' \"$CONF\"\n"
                "fi\n"
                "sysctl -w fs.inotify.max_user_watches=524288 || true\n"
                "echo \"fs.inotify.max_user_watches = 524288\" > /etc/sysctl.d/99-maldet-inotify.conf || true\n"
                "systemctl daemon-reload || true\n"
                f"systemctl enable --now maldet 2>/dev/null || /usr/local/maldetect/maldet -m {doc_roots_str} || true\n"
            )
            code, stdout, stderr = run_cmd(["bash", "-c", setup_script], timeout=600)
            if code == 0:
                result_msg = f"Maldet + ClamAV + Inotify installed successfully and real-time monitoring enabled on {doc_roots_str}."
            else:
                status = "failed"
                result_msg = f"Maldet installation failed: {stderr or stdout}"

    elif task_type == "maldet_scan":
        raw_target = payload.get("scan_path", "auto")
        if not raw_target or raw_target in ["auto", "default"]:
            detected = detect_apache_document_roots()
            scan_targets = detected if detected else ["/var/www/html"]
        else:
            scan_targets = [p.strip() for p in raw_target.split(",") if p.strip()]

        if use_mock:
            result_msg = f"[MOCK] Scanned {', '.join(scan_targets)} with Maldet + ClamAV. No active infections found."
        else:
            if not os.path.exists("/usr/local/maldetect/maldet"):
                status = "failed"
                result_msg = "Maldet is not installed on this host."
            else:
                scan_summaries = []
                all_ok = True
                for target in scan_targets:
                    code, stdout, stderr = run_cmd(["maldet", "-a", target], timeout=300)
                    last_out = stdout.strip().splitlines()[-1] if stdout.strip() else ("OK" if code == 0 else stderr.strip())
                    if code == 0:
                        scan_summaries.append(f"{target}: {last_out}")
                    else:
                        all_ok = False
                        scan_summaries.append(f"{target} (Err): {stderr or stdout}")
                if all_ok:
                    result_msg = f"Maldet scan completed: " + "; ".join(scan_summaries)
                else:
                    status = "failed"
                    result_msg = f"Maldet scan failed for some targets: " + "; ".join(scan_summaries)

    elif task_type == "maldet_monitor_start":
        raw_mon = payload.get("monitor_paths", "auto")
        if not raw_mon or raw_mon in ["auto", "default"]:
            detected = detect_apache_document_roots()
            mon_paths = ",".join(detected) if detected else "/var/www/html,/var/www"
        else:
            mon_paths = raw_mon

        if use_mock:
            result_msg = f"[MOCK] Inotify real-time monitoring started for {mon_paths}."
        else:
            if not os.path.exists("/usr/local/maldetect/maldet"):
                status = "failed"
                result_msg = "Maldet is not installed."
            else:
                conf_file = "/usr/local/maldetect/conf.maldet"
                if os.path.exists(conf_file):
                    run_cmd(["sed", "-i", f"s|^default_monitor_mode=.*|default_monitor_mode=\"{mon_paths}\"|", conf_file])
                code, stdout, stderr = run_cmd(["maldet", "-m", mon_paths])
                if code == 0:
                    result_msg = f"Inotify real-time monitoring active on {mon_paths}."
                else:
                    status = "failed"
                    result_msg = f"Failed to start inotify monitor: {stderr or stdout}"

    elif task_type == "maldet_monitor_stop":
        if use_mock:
            result_msg = "[MOCK] Inotify real-time monitoring stopped."
        else:
            if not os.path.exists("/usr/local/maldetect/maldet"):
                status = "failed"
                result_msg = "Maldet is not installed."
            else:
                code, stdout, stderr = run_cmd(["maldet", "-k"])
                run_cmd(["systemctl", "stop", "maldet"])
                result_msg = "Inotify real-time monitoring stopped."

    elif task_type == "maldet_update_sigs":
        if use_mock:
            result_msg = "[MOCK] Maldet and ClamAV signatures updated to latest definitions."
        else:
            code, stdout, stderr = run_cmd(["bash", "-c", "maldet -u && freshclam --quiet"], timeout=120)
            if code == 0:
                result_msg = "Maldet LMD & ClamAV signatures updated successfully."
            else:
                result_msg = f"Signature update notice: {stdout or stderr}"

    elif task_type == "maldet_restore":
        target_file = payload.get("file_path")
        q_file = payload.get("quarantine_file")
        auto_clean = payload.get("auto_clean", True)
        restore_all = payload.get("restore_all", False)

        if use_mock:
            result_msg = f"[MOCK] Berkas {target_file or q_file or 'seluruh karantina'} berhasil dipulihkan (auto_clean={auto_clean})."
        else:
            success, msg = restore_maldet_quarantine(
                target_file=target_file,
                quarantine_file=q_file,
                auto_clean=auto_clean,
                restore_all=restore_all
            )
            if success:
                result_msg = msg
            else:
                status = "failed"
                result_msg = msg

    elif task_type == "maldet_clean":
        target_file = payload.get("file_path")
        clean_all = payload.get("clean_all", False)

        if use_mock:
            result_msg = f"[MOCK] Berkas {target_file or 'seluruh berkas'} berhasil dibersihkan dari malware."
        else:
            if clean_all:
                code_c, out_c, err_c = run_cmd(["maldet", "--clean", "all"], timeout=180)
                result_msg = f"Maldet batch clean executed: {out_c or err_c or 'OK'}"
            elif target_file:
                c_ok, c_msg = sanitize_malicious_code(target_file, backup=True)
                if c_ok:
                    result_msg = c_msg
                else:
                    status = "failed"
                    result_msg = c_msg
            else:
                status = "failed"
                result_msg = "Target file_path diperlukan untuk aksi maldet_clean."

    else:
        status = "failed"
        result_msg = f"Unknown task type: {task_type}"

    # Report result back to server
    report_url = f"{server_url}/api/v1/agent/task-result"
    http_post(report_url, {
        "agent_token": agent_token,
        "task_id": task_id,
        "status": status,
        "result": result_msg
    })
    print(f"[*] Task #{task_id} result reported: {status} ({result_msg})")

    if task_type == "update_agent" and status == "completed":
        print("[*] Reloading agent process with new version...")
        time.sleep(1)
        try:
            os.execv(sys.executable, [sys.executable] + sys.argv)
        except Exception as e:
            print(f"[!] Execv failed: {e}")

def main():
    parser = argparse.ArgumentParser(description="CrowdSec Client Agent")
    parser.add_argument("--server", help="Central NOC Server URL (e.g. http://172.16.10.1:8000)")
    parser.add_argument("--token", help="Enrollment Token")
    parser.add_argument("--hostname", help="Override local hostname")
    parser.add_argument("--interval", type=int, default=20, help="Heartbeat interval in seconds (default: 20)")
    parser.add_argument("--config", default=get_config_file(), help="Path to config file")
    parser.add_argument("--mock", action="store_true", help="Run with simulated mock CrowdSec data for testing")
    parser.add_argument("--oneshot", action="store_true", help="Run one heartbeat cycle and exit")
    args = parser.parse_args()

    cfg = load_config(args.config)
    server_url = args.server or cfg.get("server_url")
    enrollment_token = args.token or cfg.get("enrollment_token")
    agent_token = cfg.get("agent_token")
    hostname = args.hostname or cfg.get("hostname") or socket.gethostname()
    ip_address = get_primary_ip()
    use_mock = args.mock or cfg.get("mock", False)

    if not server_url:
        print("[!] Error: Server URL required. Provide via --server or config file.")
        sys.exit(1)

    server_url = server_url.rstrip("/")

    # Check if cscli exists; if not and not explicitly non-mock, advise or enable mock
    code, _, _ = run_cmd(["which", "cscli"])
    if code != 0 and not use_mock:
        print("[*] cscli not detected on this machine. Enabling --mock simulation mode.")
        use_mock = True

    # 1. Registration Phase if agent_token is missing
    if not agent_token:
        if not enrollment_token:
            print("[!] Error: Enrollment token required for initial registration.")
            sys.exit(1)

        print(f"[*] Registering host '{hostname}' ({ip_address}) with {server_url}...")
        reg_url = f"{server_url}/api/v1/agent/register"
        reg_data = {
            "hostname": hostname,
            "ip_address": ip_address,
            "enrollment_token": enrollment_token,
            "crowdsec_version": "v1.6.4 (Mock)" if use_mock else get_crowdsec_version(),
            "os_info": get_os_info()
        }
        res = http_post(reg_url, reg_data)
        if not res or res.get("status") != "registered":
            print(f"[!] Registration failed: {res}")
            sys.exit(1)

        agent_token = res.get("agent_token")
        cfg["server_url"] = server_url
        cfg["agent_token"] = agent_token
        cfg["hostname"] = hostname
        cfg["mock"] = use_mock
        save_config(args.config, cfg)
        print(f"[+] Registration SUCCESSFUL! Host ID: {res.get('host_id')}")

    # 2. Main Monitoring & Heartbeat Loop
    print(f"[*] Starting CrowdSec Agent loop (Interval: {args.interval}s, Host: {hostname})...")
    heartbeat_url = f"{server_url}/api/v1/agent/heartbeat"

    while True:
        try:
            cs_data = collect_crowdsec_data(use_mock=use_mock)
            
            # Simple CPU/mem estimate via /proc/loadavg if linux
            load_avg = 0.0
            if os.path.exists("/proc/loadavg"):
                try:
                    with open("/proc/loadavg") as f:
                        load_avg = float(f.read().split()[0])
                except Exception:
                    pass

            hb_payload = {
                "agent_token": agent_token,
                "hostname": hostname,
                "ip_address": ip_address,
                "crowdsec_version": "v1.6.4" if use_mock else get_crowdsec_version(),
                "cpu_usage": load_avg,
                "memory_usage": 0.0,
                "decisions": cs_data["decisions"],
                "alerts": cs_data["alerts"],
                "bouncers": cs_data["bouncers"],
                "collections": cs_data.get("collections", []),
                "wazuh": cs_data.get("wazuh"),
                "maldet": cs_data.get("maldet")
            }

            resp = http_post(heartbeat_url, hb_payload)
            if resp and resp.get("status") == "ok":
                pending = resp.get("pending_tasks", [])
                if pending:
                    print(f"[*] {len(pending)} pending task(s) received from server.")
                    for task in pending:
                        t = threading.Thread(
                            target=execute_task,
                            args=(task, server_url, agent_token),
                            kwargs={"use_mock": use_mock},
                            daemon=True
                        )
                        t.start()
            else:
                print(f"[!] Heartbeat error: {resp}")

            if args.oneshot:
                break

            time.sleep(args.interval)

        except KeyboardInterrupt:
            print("\n[*] Agent stopped by user.")
            break
        except Exception as e:
            print(f"[!] Unexpected error in agent loop: {e}")
            time.sleep(args.interval)

if __name__ == "__main__":
    main()
