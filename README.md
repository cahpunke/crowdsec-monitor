# 🛡️ CrowdSec Central NOC - Multi-Host Web Monitoring & Execution Dashboard

Aplikasi web monitoring dan manajemen terpusat untuk **CrowdSec** yang memantau beberapa server Linux (OJS, WordPress, SIAKAD, Database, Mail) menggunakan arsitektur **Edge Agent (Push & Remote Task Execution)**.

---

## 🚀 Fitur Unggulan

1. **Edge Client Agent (Push Architecture)**:
   - **Zero Inbound Port**: Host target tidak perlu membuka port SSH atau port LAPI. Cukup koneksi keluar (*outbound HTTPS*) ke dashboard.
   - **1-Line Auto Enrollment**: Cukup copy-paste 1 perintah curl di host target, otomatis terpasang dan aktif di dashboard dalam < 15 detik.
   - **Zero External Dependencies**: Agent client ditulis dalam pure Python 3 standard library, berjalan di Ubuntu, Debian, CentOS, RHEL, AlmaLinux tanpa perlu `pip install`.
2. **Universal IP Troubleshooter & Safe Unban Wizard (1-Klik)**:
   - Diagnosa menyeluruh satu IP di 18 host CrowdSec, Wazuh SIEM, dan router MikroTik.
   - Deteksi otomatis **Campus Safe Subnet Guardrail** (`172.1.5.0/24`, `172.16.0.0/12`, dll.) untuk mencegah *self-lockout* perkuliahan.
   - 1-Klik **"Unban di Semua Host & MikroTik"** atau **"Global Ban (18 Host + MikroTik)"**.
3. **MikroTik Perimeter Edge Defense**:
   - Integrasi langsung dengan router publik (`router-upgripnk`) dan router internal via RouterOS SSH.
   - Sinkronisasi otomatis IP penyerang CrowdSec ke firewall hardware MikroTik (`BLOCKED_ATTACKERS`) dengan auto-timeout (FastPath drop).
4. **ModSecurity Web WAF & CRS Tuning Manager**:
   - Whitelist Rule ID otomatis (`SecRuleRemoveById`) langsung dari web UI dengan validasi sintaks `apache2ctl configtest` sebelum reload.
   - Kontrol mode SecRuleEngine (`On`, `DetectionOnly`, `Off`) per host.
   - Template profil CRS instan untuk **OJS**, **WordPress**, dan **SIAKAD/SPMB**.
5. **Wazuh EDR/SIEM Security Actions**:
   - 1-Klik Karantina File berbahaya (misal web shell PHP `shell.php`) dengan mode izin `0000` ke direktori terisolasi `/var/quarantine/`.
   - Mode Isolasi Darurat Server (*Emergency Network Containment*) dengan iptables firewall.
6. **NOC Cyber SOC Wallboard & Interactive Pulse Topology (24/7 TV Screen)**:
   - Tampilan layar penuh (*Dark Cyber SOC layout*) khusus untuk monitor TV ruang NOC.
   - **Integrasi Penuh Topologi Jaringan Interaktif 60 FPS**: Visualisasi aliran BGP Datek, Broadband Indosat, 3 Router MikroTik (Core, Hotspot, LAN 2), 6 Switch UniFi & CRS328, 18 Server CrowdSec, dan 14 AP UniFi.
   - **View Switcher & Auto-Cycle**: Pilihan tampilan *Topologi Jaringan*, *Matriks 18 Node*, *Layar Terpisah (Split SOC)*, dan mode *Auto-Cycle (rotasi otomatis setiap 30 detik)* untuk layar TV tanpa perlu operator menyentuh keyboard/mouse.
   - **Simulasi Serangan Terintegrasi**: Tombol *Simulasi Serangan* dengan efek animasi pulsa merah, bouncer shield sparks, hitung mundur jeda mitigasi (*ban cooldown*), dan sintesis audio alarm peringatan.
   - Jam digital WIB, matriks CPU node real-time, LanPulse stream, dan ticker serangan real-time di bagian bawah.
7. **Laporan Eksekutif Keamanan (Executive PDF Report)**:
   - Laporan ringkas resmi untuk Pimpinan UPT dan Rektorat dengan visual KPI, uptime 18 host, layanan tersasar, dan rekomendasi strategis siap cetak/PDF (`@media print`).
8. **Interactive Remote Task Execution**:
   - **Unban IP Instan**: Membatalkan pemblokiran IP yang salah terblokir (*false positive*) langsung dari dashboard web.
   - **Global Manual Ban**: Memblokir IP penyerang di satu host atau sekaligus di seluruh host kampus.
   - **Service Health Control**: Restart CrowdSec service atau update scenario hub dari jarak jauh.
9. **Real-time Incident & Ban Explorer**:
   - Pencarian instan IP penyerang, filter skenario (ModSecurity, bad user agent, brute-force), dan hitung mundur kedaluwarsa ban.
10. **Bouncers Health Matrix**:
    - Memantau keaktifan firewall bouncer, Apache ModSecurity bouncer, dan Nginx bouncer di seluruh node.
11. **Smart Telegram Alerting**:
    - Notifikasi Markdown saat ada ban baru atau host yang down, dilengkapi sliding-window deduplication (anti-spam).
12. **Prometheus & Grafana Synergy**:
    - Menyediakan endpoint `/metrics` untuk di-scrape oleh Prometheus institusi Anda.

---

## 📁 Struktur Direktori

```
crowdsec-monitor/
├── server/                      # Central Dashboard Backend & Frontend
│   ├── app/                     # FastAPI core, database, models, routes
│   │   ├── api/                 # agent.py, dashboard.py, settings.py
│   │   ├── services/            # telegram.py, task_manager.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── models.py
│   │   ├── schemas.py
│   │   └── main.py
│   ├── templates/               # Modern Dark UI (index, hosts, decisions, bouncers, tasks, settings)
│   ├── static/                  # CSS & JavaScript
│   ├── public/                  # install-agent.sh (One-Line Installer)
│   ├── data/                    # Database SQLite WAL (crowdsec_monitor.db)
│   ├── requirements.txt
│   └── Dockerfile
│
├── agent/                       # Client Agent untuk dipasang di Host Target
│   ├── crowdsec-agent.py        # Python 3 client daemon
│   ├── crowdsec-agent.service   # Systemd service unit
│   └── README.md
│
├── start.sh                     # Skrip peluncur dashboard lokal
├── docker-compose.yml           # Deployment via Docker Compose
└── README.md
```

---

## 🛠️ Panduan Instalasi & Menjalankan Dashboard

### Cara 1: Jalankan Langsung dengan Script (Rekomendasi untuk Linux)

```bash
cd /home/noc/rektorat/crowdsec-monitor
./start.sh
```
Akses dashboard di browser Anda: **`http://<IP-SERVER-MONITORING>:8000`**

### Cara 2: Jalankan via Docker Compose

```bash
cd /home/noc/rektorat/crowdsec-monitor
docker compose up -d
```

---

## 🖥️ Cara Menambahkan Host yang Dimonitor (1-Line Command)

1. Buka Web Dashboard di browser, klik tombol **"Tambah Host"** di kanan atas.
2. Salin perintah one-line yang dihasilkan, contohnya:
   ```bash
   curl -sSL http://172.16.10.1:8000/install-agent.sh | sudo bash -s -- \
     --server http://172.16.10.1:8000 \
     --token crowdsec-noc-enroll-key-2026
   ```
3. Jalankan perintah tersebut di terminal server Linux target Anda (misalnya di server OJS atau WordPress).
4. Selesai! Host akan otomatis muncul di dashboard secara real-time.

---

## 🧪 Menguji Agent dalam Mode Simulasi (Mock Mode)

Jika Anda ingin mencoba agent di mesin lokal atau server pengujian sebelum diterapkan ke server produksi:

```bash
python3 /home/noc/rektorat/crowdsec-monitor/agent/crowdsec-agent.py \
  --server http://localhost:8000 \
  --token crowdsec-noc-enroll-key-2026 \
  --hostname srv-ojs-kampus \
  --mock
```
Host simulasi `srv-ojs-kampus` akan langsung terdaftar di dashboard dengan data sampel IP yang terblokir (`crowdsecurity/modsecurity`, dll.)!
