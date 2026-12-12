#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
VENV_DIR="$BACKEND_DIR/.venv"
SERVER_PORT="${OGK_SERVER_PORT:-8443}"
SERVER_ONLY=false
RENEW_CERT=false
EXTRA_HOSTS="${OGK_TLS_EXTRA_HOSTS:-}"

for arg in "$@"; do
  case "$arg" in
    --server-only) SERVER_ONLY=true ;;
    --renew-cert) RENEW_CERT=true ;;
    --port=*) SERVER_PORT="${arg#*=}" ;;
    --extra-hosts=*) EXTRA_HOSTS="${arg#*=}" ;;
  esac
done

echo "=== Khoi dong nhanh OGK-Server + App Phu huynh ==="

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  echo "[1/4] Tao Python virtualenv tai $VENV_DIR ..."
  python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/python" -m pip install --upgrade pip
  "$VENV_DIR/bin/python" -m pip install -r "$BACKEND_DIR/requirements.txt"
fi

PYTHON_BIN="$VENV_DIR/bin/python"

if [[ ! -f "$BACKEND_DIR/.env" ]]; then
  cp "$BACKEND_DIR/.env.example" "$BACKEND_DIR/.env"
  echo "[2/4] Da tao backend/.env tu .env.example"
fi

cd "$BACKEND_DIR"
echo "[3/4] Kiem tra IP hien tai & cap nhat cert.pem neu IP thay doi..."
if [[ -n "$EXTRA_HOSTS" ]]; then
  export OGK_TLS_EXTRA_HOSTS="$EXTRA_HOSTS"
fi
if [[ "$RENEW_CERT" == "true" ]]; then
  "$PYTHON_BIN" -m ogk_server.dev_cert --force
else
  "$PYTHON_BIN" -m ogk_server.dev_cert
fi

LAN_IP="$("$PYTHON_BIN" -c "from ogk_server.dev_cert import detect_lan_ip; print(detect_lan_ip() or '127.0.0.1')")"

echo ""
echo "------------------------------------------------------------"
echo " OGK-Server HTTPS : https://127.0.0.1:${SERVER_PORT}"
echo " OGK-Server LAN   : https://${LAN_IP}:${SERVER_PORT}"
if [[ "$SERVER_ONLY" == "false" ]]; then
  echo " React Frontend   : http://localhost:3000"
fi
echo " Tai khoan mau    : phuhuynh@ogk.local / ogk-demo-parent-change-me"
echo " Device ID mau    : pc-phong-hoc"
echo " LUU Y: Mo https://127.0.0.1:${SERVER_PORT}/health tren trinh duyet"
echo "        va chap nhan chung chi local trong lan dau ket noi."
SERVER_PIN="$(cd "$BACKEND_DIR" && "$PYTHON_BIN" -m ogk_server.dev_cert --print-pin 2>/dev/null || true)"
if [[ -n "$SERVER_PIN" ]]; then
  echo " Ma ghim TLS (SPKI SHA-256) cho may tre - dung voi -ServerPin:"
  echo "   $SERVER_PIN"
fi
echo "------------------------------------------------------------"
echo ""

SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

if [[ "$SERVER_ONLY" == "true" ]]; then
  exec "$PYTHON_BIN" -m uvicorn ogk_server.main:app \
    --host 0.0.0.0 --port "$SERVER_PORT" \
    --ssl-keyfile "$BACKEND_DIR/certs/key.pem" \
    --ssl-certfile "$BACKEND_DIR/certs/cert.pem"
fi

"$PYTHON_BIN" -m uvicorn ogk_server.main:app \
  --host 0.0.0.0 --port "$SERVER_PORT" \
  --ssl-keyfile "$BACKEND_DIR/certs/key.pem" \
  --ssl-certfile "$BACKEND_DIR/certs/cert.pem" &
SERVER_PID=$!

cd "$ROOT_DIR"
if [[ ! -d "$ROOT_DIR/node_modules" ]]; then
  npm install
fi
npm run dev
