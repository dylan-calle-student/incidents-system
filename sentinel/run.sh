#!/usr/bin/env bash
# Sentinel VPS — Local Startup Script
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "=========================================="
echo "🛡️  Starting Sentinel VPS Security Agent"
echo "=========================================="

# Check if Python 3 is installed
if ! command -v python3 >/dev/null 2>&1; then
    echo "❌ Error: python3 is not installed."
    echo "On Amazon Linux / Fedora / RHEL, run: sudo dnf install -y python3 python3-pip"
    echo "On Ubuntu / Debian, run: sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip"
    exit 1
fi

# Check if venv exists and is functional on this specific machine
VENV_OK=false
if [ -d "backend/venv" ] && [ -f "backend/venv/bin/python3" ]; then
    if backend/venv/bin/python3 -c "import uvicorn, fastapi, sqlalchemy" >/dev/null 2>&1; then
        VENV_OK=true
    fi
fi

if [ "$VENV_OK" = false ]; then
    echo "⚙️ Virtual environment is missing, broken, or copied from another machine."
    echo "Recreating clean virtual environment for this OS..."
    rm -rf backend/venv
    python3 -m venv backend/venv
    backend/venv/bin/pip install --upgrade pip
    backend/venv/bin/pip install -r backend/requirements.txt
    echo "✅ Dependencies successfully installed."
fi

export PORT=${PORT:-9000}
export HOST=${HOST:-0.0.0.0}
export SENTINEL_DATA_DIR="$DIR/data"
export PYTHONPATH="$DIR/backend"

# Ensure data directory exists
mkdir -p "$SENTINEL_DATA_DIR"

echo "🚀 Listening at http://${HOST}:${PORT}"
exec backend/venv/bin/python3 -m uvicorn app.main:app --host "$HOST" --port "$PORT" --reload
