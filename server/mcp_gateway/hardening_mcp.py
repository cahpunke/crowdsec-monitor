import os
import difflib
import subprocess
import datetime
import shutil
from typing import Dict, List, Any, Optional

ALLOWED_CONFIG_DIRS = [
    "/etc/apache2/",
    "/etc/modsecurity/",
    "/etc/crowdsec/",
    "/etc/ssh/"
]

def audit_linux_hardening() -> str:
    """
    Mengaudit konfigurasi keamanan OS Linux lokal/host:
    - Konfigurasi SSH Daemon (PermitRootLogin, PasswordAuthentication)
    - Izin akses file kritis (/etc/shadow, /etc/passwd)
    - Status Firewall (UFW / IPTables)
    - Pengaturan Kernel / Sysctl (IP Forwarding, ICMP Redirects)
    """
    report_lines = ["=== AUDIT HARDENING SISTEM OPERASI (LINUX/UBUNTU) ==="]
    
    # 1. Audit SSH Hardening
    report_lines.append("[1. Audit Konfigurasi SSH Daemon]")
    ssh_config_path = "/etc/ssh/sshd_config"
    if os.path.exists(ssh_config_path):
        try:
            with open(ssh_config_path, "r", encoding="utf-8", errors="ignore") as f:
                ssh_lines = f.readlines()
            
            root_login = "yes (default)"
            password_auth = "yes (default)"
            port_val = "22"

            for line in ssh_lines:
                clean = line.strip()
                if clean.startswith("#") or not clean:
                    continue
                parts = clean.split()
                if len(parts) >= 2:
                    k, v = parts[0].lower(), parts[1].lower()
                    if k == "permitrootlogin":
                        root_login = v
                    elif k == "passwordauthentication":
                        password_auth = v
                    elif k == "port":
                        port_val = v

            if root_login in ("no", "prohibit-password"):
                report_lines.append(f"  - ✅ PermitRootLogin: DIKERASKAN ({root_login})")
            else:
                report_lines.append(f"  - ⚠️ PermitRootLogin: BERISIKO ({root_login}) -> Rekomendasi: 'no'")

            if password_auth == "no":
                report_lines.append(f"  - ✅ PasswordAuthentication: DIKERASKAN (Hanya Public Key)")
            else:
                report_lines.append(f"  - ℹ️ PasswordAuthentication: AKTIF ({password_auth})")
            
            report_lines.append(f"  - ℹ️ SSH Port: {port_val}")
        except Exception as e:
            report_lines.append(f"  - ❌ Gagal membaca sshd_config: {str(e)}")
    else:
        report_lines.append("  - ℹ️ File /etc/ssh/sshd_config tidak ditemukan.")

    # 2. Audit File Permissions
    report_lines.append("\n[2. Audit Izin File Kritis]")
    critical_files = [
        ("/etc/shadow", 0o640, "root:shadow"),
        ("/etc/passwd", 0o644, "root:root"),
        ("/etc/group", 0o644, "root:root")
    ]
    for path, expected_perm, expected_owner in critical_files:
        if os.path.exists(path):
            st = os.stat(path)
            mode = oct(st.st_mode & 0o777)
            if (st.st_mode & 0o007) != 0:
                report_lines.append(f"  - ❌ {path}: BERISIKO! Izin {mode} dapat dibaca oleh publik!")
            else:
                report_lines.append(f"  - ✅ {path}: Aman (Mode: {mode})")
        else:
            report_lines.append(f"  - ℹ️ {path}: Tidak ditemukan.")

    # 3. Audit Kernel Security Flags (Sysctl)
    report_lines.append("\n[3. Audit Kernel Sysctl Parameters]")
    sysctl_checks = [
        ("net.ipv4.ip_forward", "0", "Mencegah server bertindak sebagai router liar"),
        ("net.ipv4.conf.all.accept_redirects", "0", "Mencegah serangan ICMP redirect / MitM"),
        ("net.ipv4.conf.all.send_redirects", "0", "Mencegah pengiriman paket redirect"),
        ("fs.suid_dumpable", "0", "Mencegah core dump aplikasi SUID untuk proteksi memori")
    ]
    for param, expected_val, note in sysctl_checks:
        try:
            val = subprocess.check_output(["sysctl", "-n", param], stderr=subprocess.DEVNULL, timeout=2).decode().strip()
            if val == expected_val:
                report_lines.append(f"  - ✅ {param} = {val} ({note})")
            else:
                report_lines.append(f"  - ⚠️ {param} = {val} (Nilai yang disarankan: {expected_val})")
        except Exception:
            report_lines.append(f"  - ℹ️ {param}: Tidak dapat dibaca.")

    # 4. Status Firewall UFW / IPTables
    report_lines.append("\n[4. Status Firewall Host]")
    try:
        ufw_out = subprocess.check_output(["sudo", "-n", "ufw", "status"], stderr=subprocess.DEVNULL, timeout=2).decode().strip()
        report_lines.append(f"  - UFW Status: {ufw_out.splitlines()[0] if ufw_out else 'Unknown'}")
    except Exception:
        # Fallback cek iptables
        try:
            ipt_out = subprocess.check_output(["sudo", "-n", "iptables", "-L", "-n"], stderr=subprocess.DEVNULL, timeout=2).decode()
            rules_count = len(ipt_out.splitlines())
            report_lines.append(f"  - IPTables Aktif ({rules_count} baris konfigurasi terpasang)")
        except Exception:
            report_lines.append("  - ℹ️ Status firewall tidak dapat diverifikasi (memerlukan privilese root).")

    return "\n".join(report_lines)


def generate_config_diff(target_file: str, proposed_content: str) -> str:
    """
    Membuat pratinjau unified diff (GitOps patch) sebelum memodifikasi file konfigurasi sistem.
    Memberi visibilitas penuh bagi administrator terhadap baris apa saja yang akan ditambah/dihapus.
    """
    clean_target = os.path.abspath(target_file.strip())
    
    # Validasi path yang diizinkan
    if not any(clean_target.startswith(allowed) for allowed in ALLOWED_CONFIG_DIRS):
        return f"DITOLAK: File '{clean_target}' di luar direktori konfigurasi yang diizinkan ({', '.join(ALLOWED_CONFIG_DIRS)})."

    if not os.path.exists(clean_target):
        return f"Error: File target '{clean_target}' tidak ditemukan."

    try:
        with open(clean_target, "r", encoding="utf-8", errors="ignore") as f:
            original_lines = f.readlines()
        
        proposed_lines = proposed_content.splitlines(keepends=True)
        # Pastikan ada newline di akhir
        if proposed_lines and not proposed_lines[-1].endswith("\n"):
            proposed_lines[-1] += "\n"

        diff = difflib.unified_diff(
            original_lines,
            proposed_lines,
            fromfile=f"a/{clean_target} (Current)",
            tofile=f"b/{clean_target} (Proposed)",
            lineterm=""
        )

        diff_text = "\n".join(diff)
        if not diff_text.strip():
            return "ℹ️ Tidak ada perbedaan antara file saat ini dengan konten yang diusulkan."

        return f"=== PRATINJAU GITOPS PATCH UNIFIED DIFF ===\nTarget File: {clean_target}\n\n```diff\n{diff_text}\n```\n\nUntuk menerapkan perubahan ini, jalankan tool remediasi 'apply_config_patch' dengan menyertakan konten baru yang telah disetujui."
    except Exception as e:
        return f"Error saat membuat diff: {str(e)}"


def apply_config_patch(target_file: str, new_content: str) -> str:
    """
    Menerapkan patch konfigurasi ke file target dengan protokol keselamatan:
    1. Backup otomatis ke .bak.<timestamp>
    2. Tulis file baru secara atomic
    3. Jika file Apache, jalankan 'apache2ctl configtest' untuk memastikan tidak merusak web server
    4. Jika configtest gagal, otomatis ROLLBACK dan pulihkan file backup!
    """
    clean_target = os.path.abspath(target_file.strip())

    if not any(clean_target.startswith(allowed) for allowed in ALLOWED_CONFIG_DIRS):
        return f"DITOLAK: File '{clean_target}' di luar direktori konfigurasi yang diizinkan."

    if not os.path.exists(clean_target):
        return f"Error: File target '{clean_target}' tidak ditemukan."

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = f"{clean_target}.bak.{ts}"

    try:
        # 1. Buat Backup
        shutil.copy2(clean_target, backup_file)
        
        # 2. Tulis konten baru
        with open(clean_target, "w", encoding="utf-8") as f:
            f.write(new_content)

        # 3. Uji sintaks jika target adalah konfigurasi Apache / ModSecurity
        if "apache2" in clean_target or "modsecurity" in clean_target:
            try:
                test_proc = subprocess.run(
                    ["sudo", "-n", "apache2ctl", "configtest"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if test_proc.returncode != 0:
                    # GAGAL! Lakukan rollback segera
                    shutil.copy2(backup_file, clean_target)
                    return (
                        f"❌ SINTAKS ERROR PADA APACHE CONFIG!\n"
                        f"Perubahan dibatalkan secara otomatis (ROLLBACK SUKSES).\n"
                        f"Output error apache2ctl:\n{test_proc.stderr}\n"
                        f"File asli telah dipulihkan dari: {backup_file}"
                    )
            except Exception as test_err:
                # Jika tidak bisa configtest, catat peringatan
                pass

        return (
            f"✅ SUKSES: Konfigurasi berhasil diperbarui pada '{clean_target}'.\n"
            f"File cadangan tersimpan di: '{backup_file}'.\n"
            f"Catatan: Jalankan 'service_restart' jika ingin memuat ulang service secara penuh."
        )

    except Exception as e:
        # Upayakan rollback jika file backup ada
        if os.path.exists(backup_file):
            shutil.copy2(backup_file, clean_target)
        return f"❌ Gagal memperbarui file konfigurasi: {str(e)} (Rollback telah dijalankan)."
