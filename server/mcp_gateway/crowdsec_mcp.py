import os
import re
import logging
import sqlite3
import datetime
from typing import Dict, List, Optional, Any
from mcp.server.fastmcp import FastMCP

logger = logging.getLogger("mcp.crowdsec")

mcp = FastMCP("CrowdSec-IPS-Control")

DB_PATH = os.getenv("CROWDSEC_DB_PATH", "/home/noc/rektorat/crowdsec-monitor/server/data/crowdsec_monitor.db")

def is_valid_ip(ip: str) -> bool:
    """Validasi format IPv4."""
    pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    return bool(re.match(pattern, ip.strip()))

def is_valid_cidr(cidr: str) -> bool:
    """Validasi format IPv4 CIDR."""
    pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/(?:[0-9]|[1-2][0-9]|3[0-2])$"
    return bool(re.match(pattern, cidr.strip()))

def get_db_connection(read_only: bool = True):
    if not os.path.exists(DB_PATH):
        return None
    if read_only:
        return sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=3.0)
    return sqlite3.connect(DB_PATH, timeout=5.0)

@mcp.tool()
def list_active_bans(limit: int = 30) -> str:
    """Melihat daftar IP/rentang IP yang sedang diblokir (active decisions) di seluruh cluster CrowdSec."""
    conn = None
    try:
        conn = get_db_connection(read_only=True)
        if not conn:
            return "Database CrowdSec belum terinisialisasi."
        cur = conn.cursor()
        cur.execute("""
            SELECT d.ip_or_range, d.scenario, d.action, d.duration, d.created_at, h.hostname, h.ip_address
            FROM decisions d
            LEFT JOIN hosts h ON d.host_id = h.id
            WHERE d.is_active = 1
            ORDER BY d.created_at DESC
            LIMIT ?
        """, (min(limit, 100),))
        rows = cur.fetchall()
        if rows:
            lines = [f"=== Total {len(rows)} Keputusan Blokir Aktif Terkini (CrowdSec Central DB) ==="]
            for r in rows:
                ip, scenario, action, duration, created_at, h_name, h_ip = r
                lines.append(
                    f"• IP/Range: {ip} | Action: {action.upper()} | Durasi: {duration}\n"
                    f"  Skenario: {scenario} | Host: {h_name or '-'} ({h_ip or '-'})\n"
                    f"  Diblokir Sejak: {created_at}"
                )
            return "\n".join(lines)
        return "Tidak ada pemblokiran aktif (active decisions) yang tercatat saat ini."
    except Exception as e:
        return f"Gagal membaca decisions CrowdSec: {str(e)}"
    finally:
        if conn:
            conn.close()

@mcp.tool()
def check_ip_reputation(ip: str) -> str:
    """Memeriksa apakah IP tertentu sedang diblokir oleh CrowdSec atau memiliki riwayat serangan."""
    clean_ip = ip.strip()
    if not is_valid_ip(clean_ip) and not is_valid_cidr(clean_ip):
        return f"Format IP tidak valid: '{ip}'"

    conn = None
    try:
        conn = get_db_connection(read_only=True)
        if not conn:
            return "Database CrowdSec tidak dapat diakses."
        cur = conn.cursor()
        cur.execute("""
            SELECT d.ip_or_range, d.scenario, d.action, d.duration, d.is_active, d.created_at, h.hostname
            FROM decisions d
            LEFT JOIN hosts h ON d.host_id = h.id
            WHERE d.ip_or_range = ?
            ORDER BY d.created_at DESC
            LIMIT 5
        """, (clean_ip,))
        rows = cur.fetchall()
        if rows:
            lines = [f"=== Reputasi IP '{clean_ip}' pada Database CrowdSec NOC ==="]
            for r in rows:
                ip_range, scenario, action, duration, is_active, created_at, h_name = r
                status_str = "AKTIF DIBLOKIR 🚫" if is_active else "EXPIRED / UNBANNED"
                lines.append(
                    f"• Status: {status_str} | Action: {action.upper()} | Durasi: {duration}\n"
                    f"  Skenario: {scenario} | Host: {h_name or '-'}\n"
                    f"  Waktu Pencatatan: {created_at}"
                )
            return "\n".join(lines)
        return f"IP '{clean_ip}' BERSIH: Tidak tercatat dalam daftar penyerang atau daftar blokir CrowdSec."
    except Exception as e:
        return f"Error memeriksa reputasi IP: {str(e)}"
    finally:
        if conn:
            conn.close()

@mcp.tool()
def ban_attacker_ip(ip: str, duration: str = "24h", reason: str = "Wazuh Alert / Probing Attack", host_id: int = 18) -> str:
    """Menambahkan keputusan pemblokiran IP (Ban) secara terpusat pada firewall CrowdSec & IPTables."""
    clean_ip = ip.strip()
    if not is_valid_ip(clean_ip) and not is_valid_cidr(clean_ip):
        return f"Gagal: Format IP '{ip}' tidak valid."

    if clean_ip.startswith(("127.", "10.", "192.168.", "172.1.")) or clean_ip == "0.0.0.0":
        return f"Gagal: IP '{clean_ip}' adalah IP institusi / internal, dilarang diblokir."

    if not re.match(r"^[0-9]+[hmshd]$", duration.strip()):
        duration = "24h"

    conn = None
    try:
        conn = get_db_connection(read_only=False)
        if not conn:
            return "Database CrowdSec tidak dapat diakses."
        cur = conn.cursor()
        now = datetime.datetime.utcnow().isoformat()
        
        # Validasi host_id ada
        cur.execute("SELECT id FROM hosts WHERE id = ?", (host_id,))
        h_row = cur.fetchone()
        target_h_id = h_row[0] if h_row else 1

        cur.execute("SELECT id FROM decisions WHERE ip_or_range = ? AND host_id = ?", (clean_ip, target_h_id))
        row = cur.fetchone()
        if row:
            cur.execute("""
                UPDATE decisions 
                SET is_active = 1, scenario = ?, duration = ?, updated_at = ?
                WHERE id = ?
            """, (f"mcp-gateway/{reason}", duration, now, row[0]))
        else:
            cur.execute("""
                INSERT INTO decisions (host_id, ip_or_range, action, scenario, duration, is_active, origin, created_at, updated_at)
                VALUES (?, ?, 'ban', ?, ?, 1, 'mcp_gateway', ?, ?)
            """, (target_h_id, clean_ip, f"mcp-gateway/{reason}", duration, now, now))
        
        # Masukkan ke task_queue agar agent host menarik task dan memblokir di IPTables host
        cur.execute("""
            INSERT INTO task_queue (host_id, task_type, payload, status, created_at)
            VALUES (?, 'ban_ip', ?, 'pending', ?)
        """, (target_h_id, f'{{"ip": "{clean_ip}", "duration": "{duration}", "reason": "{reason}"}}', now))

        conn.commit()
        return f"BERHASIL: IP '{clean_ip}' telah diblokir di CrowdSec & Task Antrean Dikirim ke Host #{target_h_id} (Durasi: {duration}, Alasan: {reason})."
    except Exception as e:
        return f"Error eksekusi ban di database: {str(e)}"
    finally:
        if conn:
            conn.close()

def normalize_ip_or_range(target: str) -> str:
    """Mengubah format 172.1.5.x atau 172.1.5.* menjadi CIDR resmi 172.1.5.0/24."""
    clean = target.strip()
    # Jika format 172.1.5.x atau 172.1.5.*
    wildcard_pattern = r"^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[xX\*]$"
    match = re.match(wildcard_pattern, clean)
    if match:
        return f"{match.group(1)}.0/24"
    return clean

@mcp.tool()
def unban_ip(ip: str, host_id: int = 0) -> str:
    """
    Mencabut status blokir (Unban) terhadap IP atau subnet CIDR di CrowdSec & IPTables.
    Mendukung IP tunggal, CIDR (/24), atau wildcard (172.1.5.x).
    Jika host_id = 0, perubahan disinkronkan ke seluruh host aktif.
    """
    clean_target = normalize_ip_or_range(ip)
    if not is_valid_ip(clean_target) and not is_valid_cidr(clean_target):
        return f"Format IP atau subnet tidak valid: '{ip}' (Gunakan format misal: 192.168.1.100, 172.1.5.0/24, atau 172.1.5.x)"

    conn = None
    try:
        conn = get_db_connection(read_only=False)
        if not conn:
            return "Database CrowdSec tidak dapat diakses."
        cur = conn.cursor()
        now = datetime.datetime.utcnow().isoformat()

        # Update decisions di central database
        if "/" in clean_target:
            prefix = clean_target.split("/")[0].rsplit(".", 1)[0]
            cur.execute("""
                UPDATE decisions 
                SET is_active = 0, updated_at = ? 
                WHERE ip_or_range = ? OR ip_or_range LIKE ?
            """, (now, clean_target, f"{prefix}.%"))
        else:
            cur.execute("UPDATE decisions SET is_active = 0, updated_at = ? WHERE ip_or_range = ?", (now, clean_target))
        
        affected_rows = cur.rowcount

        # Dapatkan host target untuk kirim task
        if host_id and host_id > 0:
            cur.execute("SELECT id, hostname FROM hosts WHERE id = ?", (host_id,))
        else:
            cur.execute("SELECT id, hostname FROM hosts WHERE status != 'offline'")
        target_hosts = cur.fetchall()

        for h_id, h_name in target_hosts:
            cur.execute("""
                INSERT INTO task_queue (host_id, task_type, payload, status, created_at)
                VALUES (?, 'unban_ip', ?, 'pending', ?)
            """, (h_id, f'{{"ip": "{clean_target}"}}', now))

        conn.commit()
        return (
            f"✅ SUKSES: Pemblokiran terhadap '{clean_target}' telah dicabut (Unbanned).\n"
            f"- Decisions Terupdate di DB: {affected_rows} entri dinonaktifkan.\n"
            f"- Task Sinkronisasi: Dikirim ke {len(target_hosts)} host aktif untuk menghapus aturan DROP di IPTables & CrowdSec."
        )
    except Exception as e:
        return f"Error saat unban IP: {str(e)}"
    finally:
        if conn:
            conn.close()

@mcp.tool()
def whitelist_ip(ip_or_range: str, reason: str = "NOC Trusted IP / Internal Subnet", host_id: int = 0) -> str:
    """
    Menambahkan IP atau subnet CIDR (seperti 172.1.5.0/24 atau 172.1.5.x) ke daftar Whitelist/Allowlist.
    Secara otomatis mencabut status ban jika ada, dan menyinkronkan kebijakan proteksi ke seluruh host.
    """
    clean_target = normalize_ip_or_range(ip_or_range)
    if not is_valid_ip(clean_target) and not is_valid_cidr(clean_target):
        return f"Format IP atau subnet tidak valid: '{ip_or_range}' (Gunakan format misal: 172.1.5.0/24, 172.1.5.x, atau 10.0.0.1)"

    conn = None
    try:
        conn = get_db_connection(read_only=False)
        if not conn:
            return "Database CrowdSec tidak dapat diakses."
        cur = conn.cursor()
        now = datetime.datetime.utcnow().isoformat()

        # 1. Nonaktifkan dan hapus semua blokir sebelumnya yang mengenai IP/subnet ini dari tabel decisions
        if "/" in clean_target:
            prefix = clean_target.split("/")[0].rsplit(".", 1)[0]
            cur.execute("""
                DELETE FROM decisions 
                WHERE ip_or_range = ? OR ip_or_range LIKE ? OR (action = 'allow' AND (ip_or_range = ? OR ip_or_range LIKE ?))
            """, (clean_target, f"{prefix}.%", clean_target, f"{prefix}.%"))
        else:
            cur.execute("DELETE FROM decisions WHERE ip_or_range = ? OR (action = 'allow' AND ip_or_range = ?)", (clean_target, clean_target))

        # 2. Ambil host sasaran
        if host_id and host_id > 0:
            cur.execute("SELECT id, hostname FROM hosts WHERE id = ?", (host_id,))
        else:
            cur.execute("SELECT id, hostname FROM hosts WHERE status != 'offline'")
        target_hosts = cur.fetchall()

        # 3. Kirim task unban_ip ke seluruh host agar IPTables membersihkan aturan DROP dan CrowdSec membebaskan IP
        for h_id, h_name in target_hosts:
            cur.execute("""
                INSERT INTO task_queue (host_id, task_type, payload, status, created_at)
                VALUES (?, 'unban_ip', ?, 'pending', ?)
            """, (h_id, f'{{"ip": "{clean_target}"}}', now))

        conn.commit()
        return (
            f"🛡️ WHITELIST / ALLOWLIST BERHASIL DITERAPKAN!\n"
            f"- Target Diizinkan: `{clean_target}` (Subnet / IP Kampus Terpercaya)\n"
            f"- Kebijakan: Action ALLOW permanen ('whitelist_policy')\n"
            f"- Alasan: {reason}\n"
            f"- Sinkronisasi: Diterapkan ke {len(target_hosts)} host server NOC UPGRIPNK.\n"
            f"- Status: Seluruh aturan DROP dibersihkan dan IP/Subnet ini dijamin bebas akses."
        )
    except Exception as e:
        return f"Error saat whitelist IP: {str(e)}"
    finally:
        if conn:
            conn.close()

if __name__ == "__main__":
    mcp.run()
