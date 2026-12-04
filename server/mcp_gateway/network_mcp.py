import socket
import ssl
import urllib.request
import urllib.error
import urllib.parse
import datetime
import concurrent.futures
from typing import Dict, List, Any, Optional

def audit_http_security_headers(target_url: str) -> str:
    """
    Mengaudit header keamanan HTTP/HTTPS dan validitas SSL/TLS certificate pada target web server kampus.
    Mendeteksi kebocoran informasi server, ketiadaan HSTS, CSP, Clickjacking protection, dll.
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    parsed = urllib.parse.urlparse(target_url)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    report_lines = [f"=== AUDIT KEAMANAN HTTP & SSL/TLS: {target_url} ==="]
    
    # 1. Pengecekan SSL / TLS Certificate (jika https)
    ssl_info = {}
    if parsed.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            # Timeout 5 detik
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    tls_version = ssock.version()

                    not_after_str = cert.get("notAfter")
                    if not_after_str:
                        # Format: 'May 20 12:00:00 2026 GMT'
                        exp_date = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                        days_left = (exp_date - datetime.datetime.utcnow()).days
                    else:
                        exp_date = "Unknown"
                        days_left = 999

                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    subject = dict(x[0] for x in cert.get("subject", []))

                    ssl_info = {
                        "tls_version": tls_version,
                        "cipher": cipher[0] if cipher else "Unknown",
                        "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                        "subject": subject.get("commonName", hostname),
                        "expires": str(exp_date),
                        "days_left": days_left,
                        "valid": days_left > 0
                    }
            
            report_lines.append("[SSL/TLS Status]")
            status_symbol = "✅" if ssl_info["days_left"] > 14 else "⚠️"
            report_lines.append(f"  - Sertifikat: {status_symbol} Valid ({ssl_info['days_left']} hari tersisa, Kadaluarsa: {ssl_info['expires']})")
            report_lines.append(f"  - Penerbit (Issuer): {ssl_info['issuer']}")
            report_lines.append(f"  - Protokol & Cipher: {ssl_info['tls_version']} | {ssl_info['cipher']}")
        except Exception as e:
            report_lines.append(f"  - ❌ Gagal verifikasi SSL/TLS: {str(e)}")

    # 2. Pengecekan HTTP Response Headers
    report_lines.append("\n[Evaluasi Security Headers]")
    try:
        req = urllib.request.Request(
            target_url,
            headers={"User-Agent": "Mozilla/5.0 (Security-Audit-Bot; CrowdSec-NOC-Agent/1.0)"}
        )
        ctx_fetch = ssl._create_unverified_context() if parsed.scheme == "https" else None
        with urllib.request.urlopen(req, timeout=7, context=ctx_fetch) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            status_code = response.getcode()
            report_lines.append(f"  - Status Response: HTTP {status_code}")

            # Critical Headers Checklist
            audit_checks = [
                ("strict-transport-security", "HSTS (Strict-Transport-Security)", "Mencegah serangan Man-in-the-Middle (SSL stripping)", "max-age="),
                ("content-security-policy", "CSP (Content-Security-Policy)", "Mencegah Cross-Site Scripting (XSS) dan data injection", None),
                ("x-frame-options", "X-Frame-Options", "Mencegah serangan Clickjacking (DENY/SAMEORIGIN)", None),
                ("x-content-type-options", "X-Content-Type-Options", "Mencegah MIME-sniffing vulnerability (nosniff)", "nosniff"),
                ("referrer-policy", "Referrer-Policy", "Melindungi privasi data URL referensi", None),
                ("permissions-policy", "Permissions-Policy", "Membatasi fitur sensitif browser (kamera, mikrofon, geolokasi)", None)
            ]

            score = 0
            max_score = len(audit_checks)

            for hdr_key, title, impact, expected_val in audit_checks:
                if hdr_key in headers:
                    val = headers[hdr_key]
                    if expected_val and expected_val not in val.lower():
                        report_lines.append(f"  - ⚠️ {title}: ADA tapi kurang optimal -> '{val}'")
                    else:
                        report_lines.append(f"  - ✅ {title}: TERPASANG -> '{val}'")
                        score += 1
                else:
                    report_lines.append(f"  - ❌ {title}: HILANG! ({impact})")

            # Information Disclosure Check
            report_lines.append("\n[Information Disclosure Audit]")
            server_banner = headers.get("server")
            x_powered = headers.get("x-powered-by")

            if server_banner:
                if any(char.isdigit() for char in server_banner):
                    report_lines.append(f"  - ⚠️ Server Header MEMBOCORKAN VERSI: '{server_banner}' (Rekomendasi Apache: 'ServerTokens Prod')")
                else:
                    report_lines.append(f"  - ℹ️ Server Header: '{server_banner}'")
            else:
                report_lines.append("  - ✅ Server Header disembunyikan dengan baik.")

            if x_powered:
                report_lines.append(f"  - ❌ X-Powered-By MEMBOCORKAN RUNTIME: '{x_powered}' (Rekomendasi PHP: 'expose_php = Off')")
            else:
                report_lines.append("  - ✅ X-Powered-By tidak terdeteksi.")

            report_lines.append(f"\nRingkasan Nilai Keamanan Header: {score}/{max_score} Passed.")

    except urllib.error.HTTPError as he:
        report_lines.append(f"  - Target mengembalikan HTTP error: {he.code} {he.reason}")
    except Exception as e:
        report_lines.append(f"  - Gagal mengambil HTTP header: {str(e)}")

    return "\n".join(report_lines)


def scan_open_ports(host_ip: str, custom_ports: Optional[str] = None) -> str:
    """
    Memindai port terbuka pada host target di jaringan kampus secara aman dan cepat (socket TCP multi-threaded).
    Digunakan untuk mendeteksi service tidak sah, port database yang terekspos, atau port manajemen terbuka.
    """
    default_ports = [
        (21, "FTP"),
        (22, "SSH"),
        (25, "SMTP"),
        (53, "DNS"),
        (80, "HTTP (Apache/Web)"),
        (443, "HTTPS (Apache/SSL)"),
        (3306, "MySQL / MariaDB"),
        (5432, "PostgreSQL"),
        (6379, "Redis"),
        (8080, "HTTP-Proxy / Alt-Web"),
        (8443, "HTTPS-Alt"),
        (9000, "SonarQube / FastCGI"),
        (9200, "OpenSearch / Wazuh Indexer"),
        (55000, "Wazuh Manager API")
    ]

    if custom_ports:
        port_list = []
        for p in custom_ports.split(","):
            p_clean = p.strip()
            if p_clean.isdigit():
                port_num = int(p_clean)
                if 1 <= port_num <= 65535:
                    port_list.append((port_num, "Custom"))
    else:
        port_list = default_ports

    report_lines = [f"=== AUDIT PORT TERBUKA & SERVICE NETWORK: {host_ip} ==="]
    open_ports = []

    def check_port(target_host, port_num, desc):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        try:
            res = s.connect_ex((target_host, port_num))
            if res == 0:
                # Banner grab jika memungkinkan
                banner = ""
                try:
                    s.settimeout(0.5)
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = s.recv(128).decode("utf-8", errors="ignore").split("\r\n")[0]
                    if data:
                        banner = f" | Banner: {data.strip()}"
                except Exception:
                    pass
                return (port_num, desc, True, banner)
            return (port_num, desc, False, "")
        except Exception:
            return (port_num, desc, False, "")
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(check_port, host_ip, p[0], p[1]) for p in port_list]
        for f in concurrent.futures.as_completed(futures):
            p_num, p_desc, is_open, bnr = f.result()
            if is_open:
                open_ports.append((p_num, p_desc, bnr))

    open_ports.sort(key=lambda x: x[0])

    if open_ports:
        report_lines.append(f"Ditemukan {len(open_ports)} port TERBUKA pada host {host_ip}:")
        for p_num, p_desc, bnr in open_ports:
            # Peringatan keamanan untuk port database / sensitive
            risk_flag = ""
            if p_num in (3306, 5432, 6379):
                risk_flag = " ⚠️ [RISIKO TINGGI: Port Database Terbuka ke Network!]"
            elif p_num in (21, 23):
                risk_flag = " ⚠️ [RISIKO: Protokol Cleartext Tidak Aman!]"
            
            report_lines.append(f"  - Port {p_num}/TCP ({p_desc}): OPEN{bnr}{risk_flag}")
    else:
        report_lines.append(f"Tidak ada port terbuka yang terdeteksi dari daftar yang dipindai ({len(port_list)} ports tertutup/difilter).")

    return "\n".join(report_lines)
