# Blue Print & Rencana Arsitektur: Central Proxy Gateway & Ingress WAF Firewall
**Host Target:** CrowdSec Monitor (`172.1.5.253`) | **Lingkungan:** Jaringan Kampus UPGRIPNK  
**Status Dokumen:** Tersimpan & Siap Diimplementasikan di Masa Mendatang  
**Tanggal:** 7 November 2026  

---

## 1. Ringkasan Eksekutif & Studi Kelayakan

Berdasarkan analisis menyeluruh terhadap topologi jaringan kampus UPGRIPNK saat ini, dievaluasi apakah host **CrowdSec Monitor (`172.1.5.253`)** dapat difungsikan sebagai Proxy Gateway Firewall sentral di mana seluruh akses masuk ke server kampus harus melewati host ini terlebih dahulu.

### Hasil Kelayakan:
* 🟢 **Skenario Layer 7 Reverse Proxy & Ingress WAF: SANGAT BISA & SANGAT DIREKOMENDASIKAN**
  * Seluruh trafik web (HTTP port 80 & HTTPS port 443) dari internet publik maupun dari klien kampus disaring terlebih dahulu oleh CrowdSec Monitor (`172.1.5.253`) sebelum diteruskan ke 18 backend server.
* 🔴 **Skenario Layer 3/4 Physical Default Gateway: TIDAK DIREKOMENDASIKAN**
  * Menjadikan host Linux ini sebagai default gateway fisik seluruh kampus (menggantikan peran routing MikroTik Core untuk browsing 140+ user WiFi, LAN kantor, BGP WAN failover) berisiko tinggi karena:
    1. **Single Physical NIC (`enp42s0`)**: Menimbulkan *hairpin routing* (bottleneck satu kabel 1 Gbps untuk paket masuk dan keluar bersamaan).
    2. **Single Point of Failure (SPOF)**: Jika host Linux me-reboot untuk update kernel, seluruh koneksi internet kampus padam.
    3. **Duplikasi**: MikroTik Core (`172.1.5.1`) dan RB4011 (`172.1.5.100`) sudah bekerja optimal dengan hardware routing & BGP multi-homing.

---

## 2. Diagram Alur Topologi

### A. Topologi Eksisting (Sebelum Migrasi)
Trafik dari internet melewati MikroTik Core (`172.1.5.1`) dan langsung di-DST-NAT ke masing-masing IP server internal. Port aplikasi dan database (3306) terekspos langsung ke publik.

```mermaid
flowchart TD
    WAN["🌐 Internet / Datek BGP (103.136.79.64/27)"] --> R1["MikroTik Core (172.1.5.1)"]
    R1 -- "Direct DST-NAT (Port 80/443/3306)" --> SW["Core Switch CRS328 (172.1.5.2)"]
    SW --> S1["upgripnk.ac.id (172.1.5.32)"]
    SW --> S2["server-siakad (172.1.5.56)"]
    SW --> S3["elearning (172.1.5.78)"]
    SW --> S4["jurnal & OJS (172.1.5.95)"]
    SW --> S5["14 Backend Server Lainnya..."]
    SW -. "Hanya Membaca Log" .-> MON["CrowdSec Monitor (172.1.5.253)"]
```

---

### B. Topologi Target (Hybrid Defense-in-Depth)
Trafik web HTTP/HTTPS disaring terpusat di `172.1.5.253` (WAF + CrowdSec + SSL Offloading), sementara routing L3/L4 tetap dipegang MikroTik. Port database publik ditutup total.

```mermaid
flowchart TD
    WAN["🌐 Internet / Klien Kampus"] --> R1["MikroTik Core (172.1.5.1)"]
    
    subgraph TIER1 ["Tier 1: Hardware Perimeter"]
        R1 -- "Drop IP Blacklist (CrowdSec Address-List)" --> DROP["🚫 DROP di Router (L4)"]
        R1 -- "DST-NAT Port 80, 443 Terpusat" --> SW["Core Switch CRS328 (172.1.5.2)"]
    end

    subgraph TIER2 ["Tier 2: Ingress WAF & Reverse Proxy Gateway"]
        SW --> PROXY["🛡️ Host CrowdSec Monitor (172.1.5.253)<br/>• Nginx Reverse Proxy Engine<br/>• CrowdSec AppSec & Nginx Remediation Bouncer<br/>• ModSecurity v3 + OWASP Core Rule Set<br/>• Central SSL/TLS Offloading (*.upgripnk.ac.id)"]
    end

    subgraph TIER3 ["Tier 3: Protected Backend Farm (Zero-Trust Local Subnet)"]
        PROXY -- "Trafik Bersih (Internal)" --> B1["upgripnk.ac.id (172.1.5.32)"]
        PROXY -- "Trafik Bersih (Internal)" --> B2["server-siakad (172.1.5.56)"]
        PROXY -- "Trafik Bersih (Internal)" --> B3["elearning (172.1.5.78)"]
        PROXY -- "Trafik Bersih (Internal)" --> B4["jurnal & OJS (172.1.5.51/95)"]
        PROXY -- "Trafik Bersih (Internal)" --> B5["Backend Server Lainnya..."]
    end
```

---

## 3. Inventaris Pemetaan Server Kampus (18 Host)

| Host ID | Hostname | IP Internal | Status Saat Ini | Rencana Upstream di Proxy |
| :---: | :--- | :---: | :---: | :--- |
| **2** | `upgripnk.ac.id` | `172.1.5.32` | Online | `proxy_pass http://172.1.5.32:80;` |
| **3** | `server-siakad` | `172.1.5.56` | Online | `proxy_pass http://172.1.5.56:80;` |
| **4** | `OJS` | `172.1.5.95` | Online | `proxy_pass http://172.1.5.95:80;` |
| **5** | `spmb` | `172.1.5.4` | Online | `proxy_pass http://172.1.5.4:80;` |
| **6** | `tracer` | `172.1.5.9` | Online | `proxy_pass http://172.1.5.9:80;` |
| **7** | `FPOK-JSA` | `172.1.5.16` | Online | `proxy_pass http://172.1.5.16:80;` |
| **8** | `simagskpi` | `172.1.5.6` | Online | `proxy_pass http://172.1.5.6:80;` |
| **9** | `siseksi` | `172.1.5.58` | Online | `proxy_pass http://172.1.5.58:80;` |
| **10** | `jurnal` | `172.1.5.51` | Online | `proxy_pass http://172.1.5.51:80;` |
| **11** | `lemlit` | `172.1.5.59` | Online | `proxy_pass http://172.1.5.59:80;` |
| **12** | `mipatek` | `172.1.5.52` | Online | `proxy_pass http://172.1.5.52:80;` |
| **13** | `digilib-numpang-lama` | `172.1.5.94` | Online | `proxy_pass http://172.1.5.94:80;` |
| **14** | `Fppis` | `172.1.5.53` | Online | `proxy_pass http://172.1.5.53:80;` |
| **15** | `elearning` | `172.1.5.78` | Online | `proxy_pass http://172.1.5.78:80;` |
| **16** | `simkeu` | `172.1.5.76` | Online | `proxy_pass http://172.1.5.76:80;` |
| **17** | `sidalang` | `172.1.5.26` | Online | `proxy_pass http://172.1.5.26:80;` |
| **18** | `teap` | `172.1.5.43` | Online | `proxy_pass http://172.1.5.43:80;` |
| **19** | `database` (Host Monitor) | `172.1.5.253` | Online | Host Gateway / Ingress WAF |

---

## 4. Evaluasi Kapasitas Hardware (`172.1.5.253`)

| Parameter | Spesifikasi Riil | Beban Proxy WAF yang Diharapkan | Status |
| :--- | :--- | :--- | :---: |
| **CPU** | AMD Ryzen 9 5900X (12C / 24T) | ~15–25% saat inspeksi WAF beban tinggi | 🟢 Sangat Memadai |
| **RAM** | 16 GB DDR4 (4.5 GB available) | ~500 MB – 1.5 GB untuk Nginx workers & cache | 🟢 Mencukupi |
| **Disk** | 1 TB NVMe SSD (Sisa 631 GB) | ~10 GB buffer file upload & log WAF | 🟢 Sangat Luas |
| **NIC** | 1 Gbps Gigabit (`enp42s0`) | Trafik agregat web kampus rata-rata 30–70 Mbps | 🟢 Aman |

---

## 5. Implementasi Teknis & Template Konfigurasi

### A. Template Nginx Reverse Proxy (`/etc/nginx/sites-available/campus-gateway.conf`)
```nginx
# Upstream Definitions untuk 18 Backend
upstream backend_web_utama   { server 172.1.5.32:80; keepalive 32; }
upstream backend_siakad      { server 172.1.5.56:80; keepalive 32; }
upstream backend_elearning   { server 172.1.5.78:80; keepalive 32; }
upstream backend_spmb        { server 172.1.5.4:80;  keepalive 32; }
upstream backend_jurnal      { server 172.1.5.51:80; keepalive 32; }
upstream backend_ojs         { server 172.1.5.95:80; keepalive 32; }
upstream backend_simkeu      { server 172.1.5.76:80; keepalive 32; }

# HTTP Global Redirect ke HTTPS
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}

# Contoh Virtual Host: SIAKAD UPGRIPNK
server {
    listen 443 ssl http2;
    server_name siakad.upgripnk.ac.id;

    ssl_certificate /etc/letsencrypt/live/upgripnk.ac.id/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/upgripnk.ac.id/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    # CrowdSec AppSec / WAF Inspection Hook
    # crowdsec_appsec on;

    client_max_body_size 100M;
    proxy_read_timeout 300s;
    proxy_connect_timeout 60s;

    location / {
        proxy_pass http://backend_siakad;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### B. Integrasi CrowdSec Remediation Bouncer & AppSec WAF
```bash
# 1. Instalasi komponen Nginx Bouncer resmi
sudo apt-get update
sudo apt-get install -y crowdsec-nginx-bouncer

# 2. Registrasi bouncer ke CrowdSec LAPI
sudo cscli bouncers add nginx-gateway-bouncer

# 3. Verifikasi koleksi AppSec WAF
sudo cscli collections list | grep appsec
# (generic-rules, virtual-patching, wordpress sudah terpasang)
```

---

## 6. Prosedur Switchover MikroTik & Skrip Rollback Darurat

### A. Pengalihan DST-NAT di MikroTik Core (`172.1.5.1`)
```routeros
# Nonaktifkan NAT lama yang langsung ke backend (misal port 80/443 ke 172.1.5.56)
/ip firewall nat set [find to-addresses=172.1.5.56 and dst-port=443] disabled=yes

# Tambahkan aturan DST-NAT terpusat ke CrowdSec Monitor (172.1.5.253)
/ip firewall nat add chain=dstnat protocol=tcp dst-port=80,443 \
    dst-address=103.136.79.70 action=dst-nat to-addresses=172.1.5.253 comment="CENTRAL-WAF-GATEWAY"
```

### B. Skrip Rollback Darurat 5-Detik (Jika Terjadi Kendala)
Jika host `172.1.5.253` membutuhkan pemeliharaan tak terduga, jalankan skrip berikut di MikroTik:
```routeros
/system script add name="EMERGENCY_BYPASS_WAF" source={
    /ip firewall nat disable [find comment="CENTRAL-WAF-GATEWAY"]
    /ip firewall nat enable [find comment="LEGACY-DIRECT-NAT"]
    :log warning "EMERGENCY: Central WAF bypassed! Direct backend NAT restored."
}
```

---

## 7. Penguncian Firewall Internal Backend (Zero-Trust Hardening)

Setelah proxy aktif, masing-masing backend server dikunci agar menolak koneksi web langsung:
```bash
# Di 18 server backend: hanya terima port 80/443 dari IP Gateway (172.1.5.253) & IP NOC
iptables -I INPUT 1 -p tcp -m multiport --dports 80,443 -s 172.1.5.253 -j ACCEPT
iptables -I INPUT 2 -p tcp -m multiport --dports 80,443 -s 172.1.0.0/16 -j ACCEPT
iptables -A INPUT -p tcp -m multiport --dports 80,443 -j DROP
```

---

## 8. Panduan Eksekusi Saat Siap Diuji Coba

Saat tim NOC siap mengeksekusi rencana ini di kemudian hari, ikuti urutan berikut:
1. **Langkah 1**: Uji coba pilot pada 1 domain non-kritis (misal `tracer.upgripnk.ac.id` di `172.1.5.9`).
2. **Langkah 2**: Jalankan mode *DetectionOnly* pada WAF selama 24 jam untuk memastikan tidak ada *false positive*.
3. **Langkah 3**: Migrasikan domain utama (`upgripnk.ac.id`, `siakad`, `spmb`, `elearning`) secara bertahap di luar jam sibuk (malam hari).
4. **Langkah 4**: Tutup port database MySQL publik (3306) di MikroTik untuk mengamankan data sensitif kampus.

