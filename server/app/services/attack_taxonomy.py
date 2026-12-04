"""
Attack Taxonomy & Classification Service
Enriches raw CrowdSec scenarios with human-readable categories, severity, descriptions, and mitigation tips.
"""

from typing import Dict, Any

ATTACK_CATALOG = {
    "waf_modsecurity": {
        "category_id": "waf_modsecurity",
        "name": "WAF / ModSecurity Triggered",
        "label": "Web Application Firewall (ModSecurity)",
        "severity": "HIGH",
        "badge_color": "rose",
        "icon": "fa-shield-halved",
        "description": "Permintaan HTTP melanggar aturan OWASP ModSecurity Core Rule Set (CRS) di Apache2 (contoh: injeksi kode, header manipulatif, payload berbahaya).",
        "remediation": "Periksa URI dan rule ID di log ModSecurity. Pastikan CMS/OJS telah diperbarui ke versi stabil.",
        "keywords": ["modsecurity", "crs", "coreruleset"]
    },
    "sql_injection": {
        "category_id": "sql_injection",
        "name": "SQL Injection (SQLi)",
        "label": "Injeksi Database (SQLi)",
        "severity": "CRITICAL",
        "badge_color": "rose",
        "icon": "fa-database",
        "description": "Penyerang mencoba memanipulasi query SQL melalui parameter input URL atau form login untuk mengakses/merusak basis data.",
        "remediation": "Terapkan prepared statements (PDO), validasi input ketat, dan aktifkan WAF.",
        "keywords": ["sqli", "sql-injection", "sql_injection"]
    },
    "brute_force_web": {
        "category_id": "brute_force_web",
        "name": "Web Login Brute Force",
        "label": "Brute Force Login Web (CMS/OJS)",
        "severity": "HIGH",
        "badge_color": "amber",
        "icon": "fa-key",
        "description": "Upaya menebak username dan password secara berulang pada formulir login web (WordPress wp-login.php, xmlrpc, OJS, SIAKAD).",
        "remediation": "Pasang CAPTCHA/Turnstile pada halaman login, batasi percobaan login (rate limit), dan aktifkan 2FA.",
        "keywords": ["wp-bf", "wordpress", "http-generic-bf", "web-bf", "login-bf", "xmlrpc"]
    },
    "brute_force_ssh": {
        "category_id": "brute_force_ssh",
        "name": "SSH Brute Force",
        "label": "Brute Force Remote SSH",
        "severity": "HIGH",
        "badge_color": "amber",
        "icon": "fa-terminal",
        "description": "Upaya login SSH berulang kali pada port 22 menggunakan wordlist username/password umum (root, admin, user).",
        "remediation": "Nonaktifkan login password SSH (gunakan Public Key ed25519), ubah default port SSH, dan batasi akses via VPN/Firewall.",
        "keywords": ["ssh-bf", "ssh-slow-bf", "ssh_bf", "ssh"]
    },
    "path_traversal": {
        "category_id": "path_traversal",
        "name": "Path Traversal & LFI",
        "label": "Directory Traversal / File Inclusion",
        "severity": "HIGH",
        "badge_color": "orange",
        "icon": "fa-folder-tree",
        "description": "Penyerang mencoba membaca file sensitif sistem Linux (/etc/passwd, .env, wp-config.php) menggunakan pola '../..'.",
        "remediation": "Sanitasi nama file/parameter input pada skrip PHP dan pastikan open_basedir aktif di konfigurasi PHP.",
        "keywords": ["path-traversal", "lfi", "rfi", "traversal"]
    },
    "sensitive_files": {
        "category_id": "sensitive_files",
        "name": "Sensitive File Probing",
        "label": "Pencarian File Rahasia (.env, .git)",
        "severity": "MEDIUM",
        "badge_color": "cyan",
        "icon": "fa-file-shield",
        "description": "Pemindaian otomatis untuk mencari file konfigurasi cadangan, file .git, file .env, atau backup database (.sql) yang terekspos.",
        "remediation": "Blokir akses ke file tersembunyi (hidden files) di konfigurasi Apache2 (.htaccess / <FilesMatch '^\\.'> Require all denied </FilesMatch>).",
        "keywords": ["sensitive-files", "dot-files", "env", "git-expose", "backup-files"]
    },
    "bad_bots_scrapers": {
        "category_id": "bad_bots_scrapers",
        "name": "Bad Bots & Scrapers",
        "label": "Bot Jahat & Scraper Liar",
        "severity": "LOW",
        "badge_color": "blue",
        "icon": "fa-robot",
        "description": "Kunjungan otomatis dari crawler non-standar, scrapers konten tanpa izin, atau user-agent alat peretas (sqlmap, nikto, dirbuster).",
        "remediation": "Blokir bad user agent di level web server atau gunakan Cloudflare / CrowdSec HTTP bouncer.",
        "keywords": ["bad-user-agent", "bad-ua", "crawl-non_statics", "crawler", "scanner", "scraper", "probing"]
    },
    "dos_rate_limit": {
        "category_id": "dos_rate_limit",
        "name": "DoS / Rate Limit Exceeded",
        "label": "Flooding & Rate Limit Abuse",
        "severity": "HIGH",
        "badge_color": "rose",
        "icon": "fa-wave-square",
        "description": "Pengiriman request HTTP dalam volume sangat tinggi yang melebihi batas wajar server, berpotensi membebani CPU/RAM.",
        "remediation": "Aktifkan rate-limiting pada web server, gunakan bouncer iptables, dan pasang caching CDN.",
        "keywords": ["req-limit-exceeded", "dos", "ddos", "slowloris", "flood"]
    },
    "php_vulnerability": {
        "category_id": "php_vulnerability",
        "name": "PHP Remote Exploitation",
        "label": "Eksploitasi Celah PHP",
        "severity": "CRITICAL",
        "badge_color": "rose",
        "icon": "fa-bug",
        "description": "Eksploitasi celah keamanan framework PHP (seperti ThinkPHP, Laravel, atau plugin usang) untuk menjalankan perintah remote shell.",
        "remediation": "Perbarui versi PHP dan library dependensi (composer audit), gunakan disable_functions pada php.ini.",
        "keywords": ["php-bad-vuln", "php", "rce", "exploit"]
    }
}

DEFAULT_CATEGORY = {
    "category_id": "other_threat",
    "name": "Security Policy Violation",
    "label": "Pelanggaran Keamanan Sistem",
    "severity": "MEDIUM",
    "badge_color": "purple",
    "icon": "fa-triangle-exclamation",
    "description": "Aktivitas mencurigakan terdeteksi oleh skenario CrowdSec engine.",
    "remediation": "Analisis log detail IP penyerang di host terkait.",
    "keywords": []
}

def classify_scenario(scenario: str) -> Dict[str, Any]:
    """
    Mengklasifikasikan nama skenario CrowdSec menjadi kategori yang mudah dipahami.
    """
    if not scenario:
        return DEFAULT_CATEGORY

    sc_lower = scenario.lower()

    for cat_id, info in ATTACK_CATALOG.items():
        for kw in info["keywords"]:
            if kw in sc_lower:
                return info

    return {
        **DEFAULT_CATEGORY,
        "name": scenario.replace("crowdsecurity/", "").replace("-", " ").title()
    }

def get_all_attack_categories() -> Dict[str, Any]:
    """
    Mengembalikan katalog lengkap jenis serangan untuk panduan NOC.
    """
    return ATTACK_CATALOG
