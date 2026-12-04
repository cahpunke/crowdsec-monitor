"""
CrowdSec Hub Collections Catalog
Curated list of official and recommended collections for campus infrastructure
(Linux, Apache, ModSecurity, WordPress, PHP, MySQL, SIAKAD, OJS, etc.)
"""

from typing import Dict, List, Optional

COLLECTIONS_CATALOG: List[Dict] = [
    {
        "name": "crowdsecurity/linux",
        "author": "crowdsecurity",
        "category": "OS & System",
        "title": "Linux Base Protection",
        "icon": "fa-brands fa-linux",
        "color": "amber",
        "description": "Proteksi dasar sistem operasi Linux: parsing syslog, auth.log, deteksi brute-force SSH, su/sudo privilege escalation, dan iptables scan.",
        "contained_items": [
            "crowdsecurity/syslog-logs",
            "crowdsecurity/sshd-logs",
            "crowdsecurity/ssh-bf",
            "crowdsecurity/ssh-slow-bf",
            "crowdsecurity/su-bf"
        ],
        "target_recommendation": "Wajib di semua server Linux",
        "tags": ["Linux", "Syslog", "SSH", "OS Security"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/linux"
    },
    {
        "name": "crowdsecurity/sshd",
        "author": "crowdsecurity",
        "category": "OS & System",
        "title": "SSH Service Protection",
        "icon": "fa-solid fa-terminal",
        "color": "blue",
        "description": "Mendeteksi serangan brute-force SSH baik intensitas tinggi (fast burst) maupun lambat (low-and-slow) untuk mencegah credential stuffing.",
        "contained_items": [
            "crowdsecurity/sshd-logs",
            "crowdsecurity/ssh-bf",
            "crowdsecurity/ssh-slow-bf"
        ],
        "target_recommendation": "Semua server dengan akses remote SSH",
        "tags": ["SSH", "Brute-Force", "Authentication"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/sshd"
    },
    {
        "name": "crowdsecurity/apache2",
        "author": "crowdsecurity",
        "category": "Web Server",
        "title": "Apache2 Web Server",
        "icon": "fa-solid fa-server",
        "color": "rose",
        "description": "Parser resmi log akses dan error Apache2. Mendeteksi HTTP auth brute force, 404 probing agresif, dan error flood.",
        "contained_items": [
            "crowdsecurity/apache2-logs",
            "crowdsecurity/apache2-auth-bf",
            "crowdsecurity/base-http-scenarios"
        ],
        "target_recommendation": "Server upgripnk.ac.id, Portal Web, SIAKAD, OJS",
        "tags": ["Apache", "HTTP", "Access Log"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/apache2"
    },
    {
        "name": "crowdsecurity/modsecurity",
        "author": "crowdsecurity",
        "category": "WAF & Security",
        "title": "ModSecurity WAF Integration",
        "icon": "fa-solid fa-shield-halved",
        "color": "purple",
        "description": "Integrasi langsung dengan ModSecurity (OWASP Core Rule Set). Membaca log audit WAF dan mengeksekusi blokir otomatis di level firewall OS jika serangan berulang.",
        "contained_items": [
            "crowdsecurity/modsecurity-logs",
            "crowdsecurity/modsecurity"
        ],
        "target_recommendation": "Sangat direkomendasikan untuk server dengan ModSecurity terpasang",
        "tags": ["WAF", "ModSecurity", "OWASP CRS", "Firewall Ban"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/modsecurity"
    },
    {
        "name": "crowdsecurity/base-http-scenarios",
        "author": "crowdsecurity",
        "category": "Web Attacks",
        "title": "Base HTTP Attack Scenarios",
        "icon": "fa-solid fa-spider",
        "color": "red",
        "description": "Koleksi skenario serangan web paling umum: bot scanner (Nikto, sqlmap), perburuan file sensitif (.env, .git, config.php), path traversal (../../etc/passwd), dan backdoor hunting.",
        "contained_items": [
            "crowdsecurity/http-bad-user-agent",
            "crowdsecurity/http-crawl-non_statics",
            "crowdsecurity/http-probing",
            "crowdsecurity/http-sensitive-files",
            "crowdsecurity/http-path-traversal",
            "crowdsecurity/http-backdoors-attempts"
        ],
        "target_recommendation": "Semua Web Server publik (kampus, portal, aplikasi)",
        "tags": ["HTTP Scan", "Path Traversal", "Sensitive Files", "Web Shell"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/base-http-scenarios"
    },
    {
        "name": "crowdsecurity/http-cve",
        "author": "crowdsecurity",
        "category": "CVE & Exploit",
        "title": "Common Web CVE Exploits",
        "icon": "fa-solid fa-bug",
        "color": "orange",
        "description": "Deteksi dan pemblokiran otomatis terhadap percobaan eksploitasi Common Vulnerabilities and Exposures (CVE) terkenal pada aplikasi web dan server.",
        "contained_items": [
            "crowdsecurity/cve-2021-44228",
            "crowdsecurity/cve-2022-22965",
            "crowdsecurity/spring4shell",
            "crowdsecurity/log4j"
        ],
        "target_recommendation": "Server web yang terekspos ke publik",
        "tags": ["CVE", "RCE", "Exploitation", "Log4j"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/http-cve"
    },
    {
        "name": "crowdsecurity/wordpress",
        "author": "crowdsecurity",
        "category": "CMS & Apps",
        "title": "WordPress Full Protection",
        "icon": "fa-brands fa-wordpress",
        "color": "sky",
        "description": "Proteksi komprehensif situs WordPress: menahan brute force wp-login.php, serangan flooding xmlrpc.php, dan enumerasi username pengguna.",
        "contained_items": [
            "crowdsecurity/wordpress-logs",
            "crowdsecurity/wp-login-bf",
            "crowdsecurity/wp-xmlrpc-bf",
            "crowdsecurity/wp-user-enum"
        ],
        "target_recommendation": "Portal berita & web kampus berbasis WordPress",
        "tags": ["WordPress", "wp-login", "XML-RPC", "CMS"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/wordpress"
    },
    {
        "name": "crowdsecurity/http-dos",
        "author": "crowdsecurity",
        "category": "Web Attacks",
        "title": "HTTP DoS / Flood Mitigation",
        "icon": "fa-solid fa-bolt",
        "color": "indigo",
        "description": "Mendeteksi dan menahan serangan HTTP Denial of Service (DoS): cache bypass abuse, random URI attack, switching user-agents flood, dan request HTTP abnormal.",
        "contained_items": [
            "crowdsecurity/http-dos-bypass-cache",
            "crowdsecurity/http-dos-random-uri",
            "crowdsecurity/http-dos-switching-ua",
            "crowdsecurity/http-dos-invalid-http-versions"
        ],
        "target_recommendation": "Web server publik yang sering menerima traffic tinggi atau serangan flood",
        "tags": ["DoS", "DDoS", "HTTP Flood", "Anti-Abuse"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/http-dos"
    },
    {
        "name": "crowdsecurity/mysql",
        "author": "crowdsecurity",
        "category": "Database",
        "title": "MySQL / MariaDB Protection",
        "icon": "fa-solid fa-database",
        "color": "emerald",
        "description": "Memonitor log autentikasi database MySQL/MariaDB dan langsung memblokir IP yang melakukan brute force ke port 3306.",
        "contained_items": [
            "crowdsecurity/mysql-logs",
            "crowdsecurity/mysql-bf"
        ],
        "target_recommendation": "Database server SIAKAD dan Portal",
        "tags": ["MySQL", "MariaDB", "Database", "Brute-Force"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/mysql"
    },
    {
        "name": "crowdsecurity/nginx",
        "author": "crowdsecurity",
        "category": "Web Server",
        "title": "Nginx Web Server",
        "icon": "fa-solid fa-network-wired",
        "color": "teal",
        "description": "Parser log akses dan error Nginx untuk mendeteksi penyerang, crawling bot ilegal, dan serangan HTTP request berlebih.",
        "contained_items": [
            "crowdsecurity/nginx-logs",
            "crowdsecurity/base-http-scenarios"
        ],
        "target_recommendation": "Server proxy atau aplikasi berbasis Nginx",
        "tags": ["Nginx", "Reverse Proxy", "HTTP"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/nginx"
    },
    {
        "name": "crowdsecurity/iptables",
        "author": "crowdsecurity",
        "category": "OS & System",
        "title": "Iptables Port Scan Detection",
        "icon": "fa-solid fa-shield",
        "color": "cyan",
        "description": "Mendeteksi pemindaian port (SYN flood / port scan) yang diblokir oleh log Iptables dan memblokir penyerang sebelum menemukan layanan terbuka.",
        "contained_items": [
            "crowdsecurity/iptables-logs",
            "crowdsecurity/iptables-scan-multi_ports"
        ],
        "target_recommendation": "Server gateway & host publik",
        "tags": ["Iptables", "Port Scan", "Network Security"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/iptables"
    },
    {
        "name": "crowdsecurity/appsec-generic-rules",
        "author": "crowdsecurity",
        "category": "WAF & Security",
        "title": "AppSec WAF Generic Rules",
        "icon": "fa-solid fa-lock",
        "color": "violet",
        "description": "Koleksi aturan WAF native CrowdSec (v1.5+) untuk mencegah SQL Injection, Cross-Site Scripting (XSS), Local/Remote File Inclusion, dan Shellshock.",
        "contained_items": [
            "crowdsecurity/appsec-crs"
        ],
        "target_recommendation": "Host yang mengaktifkan fitur CrowdSec AppSec WAF",
        "tags": ["AppSec", "WAF", "SQLi", "XSS", "CRS"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/appsec-generic-rules"
    },
    {
        "name": "crowdsecurity/appsec-virtual-patching",
        "author": "crowdsecurity",
        "category": "WAF & Security",
        "title": "AppSec WAF Virtual Patching (PHP-RCE & 0-Day)",
        "icon": "fa-solid fa-shield-virus",
        "color": "pink",
        "description": "Virtual patching otomatis untuk ratusan kerentanan 0-Day & CVE aplikasi web terkini. Melindungi dari PHP-RCE (CVE-2024-4577 PHP CGI Argument Injection), Laravel Ignition RCE (CVE-2021-3129), Roundcube RCE (CVE-2025-49113), PHP Memory Exhaustion & Upload Session RCE (CVE-2026-109618/19), Spring4Shell, Adobe Commerce XXE/RCE, dan exploit RCE framework web.",
        "contained_items": [
            "crowdsecurity/vpatch-CVE-2024-4577",
            "crowdsecurity/vpatch-CVE-2026-109618",
            "crowdsecurity/vpatch-CVE-2026-109619",
            "crowdsecurity/vpatch-CVE-2021-3129",
            "crowdsecurity/vpatch-CVE-2025-49113",
            "crowdsecurity/vpatch-CVE-2023-6553",
            "crowdsecurity/vpatch-CVE-2022-22965",
            "crowdsecurity/vpatch-CVE-2024-34102",
            "crowdsecurity/vpatch-CVE-2024-27198",
            "crowdsecurity/vpatch-env-access",
            "crowdsecurity/vpatch-laravel-debug-mode"
        ],
        "target_recommendation": "Sangat direkomendasikan di semua Web Server publik (PHP, SIAKAD, OJS, WordPress)",
        "tags": ["AppSec", "WAF", "PHP-RCE", "Virtual Patching", "Zero-Day", "CVE", "CVE-2024-4577"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/appsec-virtual-patching"
    },
    {
        "name": "crowdsecurity/appsec-wordpress",
        "author": "crowdsecurity",
        "category": "WAF & Security",
        "title": "AppSec WordPress & PHP Upload Protection",
        "icon": "fa-brands fa-wordpress",
        "color": "indigo",
        "description": "Virtual patching spesifik CMS WordPress & web PHP: memblokir unggahan file PHP berbahaya di folder uploads (generic-wordpress-uploads-php), directory traversal, SQLi, dan eksploitasi plugin WordPress populer.",
        "contained_items": [
            "crowdsecurity/generic-wordpress-uploads-php",
            "crowdsecurity/generic-wordpress-uploads-listing",
            "crowdsecurity/vpatch-CVE-2024-6205",
            "crowdsecurity/vpatch-CVE-2023-4634",
            "crowdsecurity/vpatch-CVE-2024-1061",
            "crowdsecurity/vpatch-CVE-2022-3254"
        ],
        "target_recommendation": "Portal WordPress dan server aplikasi dengan fitur unggah file web",
        "tags": ["AppSec", "WAF", "WordPress", "PHP-Upload", "PHP-RCE", "Virtual Patching"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/appsec-wordpress"
    },
    {
        "name": "crowdsecurity/whitelist-good-actors",
        "author": "crowdsecurity",
        "category": "OS & System",
        "title": "Whitelist Good Actors",
        "icon": "fa-solid fa-user-check",
        "color": "emerald",
        "description": "Whitelist resmi CrowdSec untuk crawler ramah dan infrastruktur tepercaya: Googlebot, Bingbot, crawler SEO resmi, CDN, dan DNS publik.",
        "contained_items": [
            "crowdsecurity/public-dns-allowlist",
            "crowdsecurity/seo-bots-whitelist",
            "crowdsecurity/cdn-whitelist",
            "crowdsecurity/google-special-crawlers-whitelist"
        ],
        "target_recommendation": "Semua server web untuk mencegah salah blokir crawler search engine resmi",
        "tags": ["Whitelist", "Googlebot", "SEO", "Search Engine", "Allowlist"],
        "hub_url": "https://app.crowdsec.net/hub/author/crowdsecurity/collections/whitelist-good-actors"
    }
]

def get_all_catalog_collections() -> List[Dict]:
    return COLLECTIONS_CATALOG

def get_catalog_collection(name: str) -> Optional[Dict]:
    for col in COLLECTIONS_CATALOG:
        if col["name"] == name:
            return col
    return None
