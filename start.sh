#!/usr/bin/env bash
# ==============================================================================
# Startup Script for CrowdSec Central NOC Server
# ==============================================================================

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_DIR="$DIR/server"
VENV="$SERVER_DIR/venv"

echo "=== Memulai CrowdSec Central NOC Server ==="

if [ ! -d "$VENV" ]; then
    echo "[*] Virtual environment belum ditemukan. Membuat virtual environment..."
    python3 -m virtualenv "$VENV"
    "$VENV/bin/pip" install -r "$SERVER_DIR/requirements.txt"
fi

export PYTHONPATH="$SERVER_DIR"

echo "[+] Menjalankan Uvicorn di http://0.0.0.0:8888 ..."
exec "$VENV/bin/uvicorn" app.main:app --host 0.0.0.0 --port 8888 --reload
