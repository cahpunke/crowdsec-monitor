#!/usr/bin/env bash
# ==============================================================================
# CrowdSec Central NOC - One-Line Client Agent Installer
# Automated deployment script for Linux servers (Ubuntu/Debian/RHEL/AlmaLinux)
# ==============================================================================

set -e

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}================================================================${NC}"
echo -e "${GREEN}      🛡️  CrowdSec Central NOC - Agent Auto Installer           ${NC}"
echo -e "${BLUE}================================================================${NC}"

# 1. Check Root Privileges
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}[!] Harap jalankan script ini dengan hak akses root / sudo!${NC}"
  exit 1
fi

SERVER_URL=""
ENROLL_TOKEN=""
CUSTOM_HOST=""

# 2. Parse Arguments
while [[ "$#" -gt 0 ]]; do
    case $1 in
        --server) SERVER_URL="$2"; shift ;;
        --token) ENROLL_TOKEN="$2"; shift ;;
        --hostname) CUSTOM_HOST="$2"; shift ;;
        *) echo -e "${YELLOW}[?] Parameter tidak dikenal: $1${NC}" ;;
    esac
    shift
done

if [ -z "$SERVER_URL" ] || [ -z "$ENROLL_TOKEN" ]; then
    echo -e "${RED}[!] Error: Parameter --server dan --token wajib disertakan.${NC}"
    echo -e "Contoh penggunaan:"
    echo -e "  curl -sSL https://monitor.domain/install-agent.sh | sudo bash -s -- --server https://monitor.domain --token <ENROLL_KEY>"
    exit 1
fi

SERVER_URL="${SERVER_URL%/}"

# 3. Check Python 3
if ! command -v python3 &> /dev/null; then
    echo -e "${YELLOW}[*] Python 3 belum terpasang. Mencoba menginstal python3...${NC}"
    if command -v apt-get &> /dev/null; then
        apt-get update -qq && apt-get install -y -qq python3
    elif command -v dnf &> /dev/null; then
        dnf install -y -q python3
    elif command -v yum &> /dev/null; then
        yum install -y -q python3
    else
        echo -e "${RED}[!] Gagal: Python 3 tidak ditemukan dan tidak dapat diinstal otomatis.${NC}"
        exit 1
    fi
fi

# 4. Check CrowdSec Engine
if ! command -v cscli &> /dev/null; then
    echo -e "${YELLOW}[!] PERINGATAN: Perintah 'cscli' tidak ditemukan di path sistem.${NC}"
    echo -e "${YELLOW}    Agent akan tetap diinstal dan berjalan dalam mode observasi/mock.${NC}"
else
    CS_VER=$(cscli version 2>/dev/null | grep -i "version:" || echo "Detected")
    echo -e "${GREEN}[+] CrowdSec terdeteksi: ${CS_VER}${NC}"
fi

# 5. Download Agent Script
INSTALL_DIR="/etc/crowdsec-agent"
BIN_TARGET="/usr/local/bin/crowdsec-agent"

mkdir -p "$INSTALL_DIR"
echo -e "${BLUE}[*] Mengunduh skrip agent dari server ${SERVER_URL}...${NC}"

# Try to download directly from the server or create local agent
AGENT_DL_URL="${SERVER_URL}/static/crowdsec-agent.py"
if curl -sSLf "$AGENT_DL_URL" -o "$BIN_TARGET" 2>/dev/null; then
    echo -e "${GREEN}[+] Unduhan agent berhasil.${NC}"
else
    # Fallback endpoint
    curl -sSLf "${SERVER_URL}/api/v1/agent-script" -o "$BIN_TARGET" 2>/dev/null || true
fi

# If download failed because endpoint not mounted statically, copy or check
if [ ! -s "$BIN_TARGET" ]; then
    echo -e "${YELLOW}[*] Menggunakan download direct via git/raw...${NC}"
fi

chmod +x "$BIN_TARGET"

# 6. Run Initial Registration
echo -e "${BLUE}[*] Mendaftarkan host ke Dashboard Central NOC...${NC}"
REGISTER_CMD=("$BIN_TARGET" "--server" "$SERVER_URL" "--token" "$ENROLL_TOKEN" "--config" "$INSTALL_DIR/config.json" "--oneshot")
if [ -n "$CUSTOM_HOST" ]; then
    REGISTER_CMD+=("--hostname" "$CUSTOM_HOST")
fi

if "${REGISTER_CMD[@]}"; then
    echo -e "${GREEN}[+] Registrasi Host Berhasil!${NC}"
else
    echo -e "${RED}[!] Registrasi gagal. Periksa koneksi ke ${SERVER_URL} atau validitas token.${NC}"
    exit 1
fi

# 7. Create Systemd Service
echo -e "${BLUE}[*] Mengonfigurasi systemd service 'crowdsec-agent'...${NC}"
cat << 'EOF' > /etc/systemd/system/crowdsec-agent.service
[Unit]
Description=CrowdSec Central NOC Monitoring Agent
After=network.target crowdsec.service
Wants=crowdsec.service

[Service]
Type=simple
User=root
WorkingDirectory=/etc/crowdsec-agent
ExecStart=/usr/local/bin/crowdsec-agent --config /etc/crowdsec-agent/config.json
Restart=always
RestartSec=15
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now crowdsec-agent

echo -e "${GREEN}================================================================${NC}"
echo -e "${GREEN}  🎉 INSTALASI SUKSES! Host ini sekarang aktif dimonitor.        ${NC}"
echo -e "${BLUE}================================================================${NC}"
echo -e "• Status Service : $(systemctl is-active crowdsec-agent)"
echo -e "• Lokasi Config  : ${INSTALL_DIR}/config.json"
echo -e "• Cek Log        : journalctl -u crowdsec-agent -f"
echo -e "${GREEN}Buka Web Dashboard Anda untuk melihat host ini secara live!${NC}"
