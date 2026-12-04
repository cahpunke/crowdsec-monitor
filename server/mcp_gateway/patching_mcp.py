import os
import re
import subprocess
import logging
from typing import Optional
from mcp.server.fastmcp import FastMCP

logger = logging.getLogger("mcp.patching")

mcp = FastMCP("Controlled-Patching-Engine")

ALLOWED_SERVICES = {"apache2", "crowdsec", "crowdsec-agent", "wazuh-agent"}

@mcp.tool()
def check_package_upgradeable() -> str:
    """Memeriksa daftar paket Linux yang memiliki pembaruan keamanan (apt list --upgradable)."""
    try:
        res = subprocess.run(
            ["apt", "list", "--upgradable"],
            capture_output=True, text=True, timeout=15
        )
        if res.returncode == 0:
            lines = res.stdout.strip().split("\n")
            if len(lines) <= 1:
                return "Semua paket sistem up-to-date. Tidak ada pembaruan pending."
            return f"=== Daftar Paket yang Memiliki Pembaruan ({len(lines)-1} Paket) ===\n" + "\n".join(lines[:20])
        return f"Gagal mengecek paket: {res.stderr}"
    except Exception as e:
        return f"Exception saat memeriksa paket upgradable: {str(e)}"

@mcp.tool()
def apply_package_update(package_name: str) -> str:
    """Mengupdate paket tertentu untuk menutup CVE setelah diverifikasi (Controlled Human-in-the-Loop)."""
    clean_pkg = package_name.strip()
    # Strict regex validation to prevent shell injection
    if not re.match(r"^[a-zA-Z0-9\-\.\+]+$", clean_pkg):
        return f"GAGAL: Nama paket '{package_name}' tidak valid atau mengandung karakter terlarang."

    # Prevent updating critical system packages blindly
    blocked_pkgs = {"linux-image", "grub", "systemd", "libc6", "init"}
    if clean_pkg in blocked_pkgs:
        return f"KEBIJAKAN KEAMANAN: Paket kritis '{clean_pkg}' memerlukan intervensi manual via konsol fisik."

    try:
        cmd = ["sudo", "apt-get", "--only-upgrade", "install", "-y", clean_pkg]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if res.returncode == 0:
            return f"BERHASIL UPDATE PAKET '{clean_pkg}':\n" + res.stdout[-500:]
        return f"GAGAL UPDATE PAKET '{clean_pkg}' (Exit code {res.returncode}):\n{res.stderr[-400:]}"
    except Exception as e:
        return f"Exception saat mengeksekusi update: {str(e)}"

@mcp.tool()
def restart_service(service_name: str) -> str:
    """Merestart service keamanan tertentu secara terkontrol (Hanya apache2, crowdsec, wazuh-agent)."""
    clean_svc = service_name.strip().lower()
    if clean_svc not in ALLOWED_SERVICES:
        return f"DITOLAK: Service '{service_name}' tidak ada dalam whitelist keamanan. Hanya diizinkan: {', '.join(sorted(ALLOWED_SERVICES))}"

    try:
        cmd = ["sudo", "systemctl", "restart", clean_svc]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if res.returncode == 0:
            status_res = subprocess.run(["systemctl", "is-active", clean_svc], capture_output=True, text=True)
            return f"BERHASIL: Service '{clean_svc}' telah direstart. Status aktif: {status_res.stdout.strip()}"
        return f"GAGAL: Restart service '{clean_svc}' gagal: {res.stderr}"
    except Exception as e:
        return f"Exception saat restart service: {str(e)}"

if __name__ == "__main__":
    mcp.run()
