#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
VENV_DIR="$BACKEND_DIR/.venv"

SERVER_URL="${OGK_AGENT_SERVER_URL:-https://127.0.0.1:8443}"
AGENT_PORT="${OGK_AGENT_PORT:-17890}"
LOCAL_TOKEN="${OGK_LOCAL_TOKEN:-ogk-local-dev-token}"
PAIR_CODE=""
DEVICE_NAME="$(hostname)"
WITH_UI=false
VERIFY_SSL="${OGK_VERIFY_SSL:-false}"
ADMIN_TOKEN="${OGK_ADMIN_TOKEN:-}"
DEMO_MODE=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url=*) SERVER_URL="${1#*=}" ;;
    --port=*) AGENT_PORT="${1#*=}" ;;
    --local-token=*) LOCAL_TOKEN="${1#*=}" ;;
    --pair-code=*) PAIR_CODE="${1#*=}" ;;
    --device-name=*) DEVICE_NAME="${1#*=}" ;;
    --with-ui) WITH_UI=true ;;
    --strict-ssl) VERIFY_SSL=true ;;
    --admin-token=*) ADMIN_TOKEN="${1#*=}" ;;
    --demo-mode) DEMO_MODE=true ;;
  esac
  shift
done

echo "=== Khoi dong nhanh May cua Tre (OGK-Agent 127.0.0.1:${AGENT_PORT}) ==="

if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  echo "[1/3] Tao Python virtualenv tai $VENV_DIR ..."
  python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/python" -m pip install --upgrade pip
  "$VENV_DIR/bin/python" -m pip install -r "$BACKEND_DIR/requirements.txt"
fi

PYTHON_BIN="$VENV_DIR/bin/python"

if [[ ! -f "$BACKEND_DIR/.env" ]]; then
  cp "$BACKEND_DIR/.env.example" "$BACKEND_DIR/.env"
fi

export OGK_AGENT_HOST="127.0.0.1"
export OGK_AGENT_PORT="$AGENT_PORT"
export OGK_LOCAL_TOKEN="$LOCAL_TOKEN"
export OGK_AGENT_SERVER_URL="$SERVER_URL"
export OGK_VERIFY_SSL="$VERIFY_SSL"
export OGK_ADMIN_TOKEN="$ADMIN_TOKEN"
export OGK_DEMO_MODE="$DEMO_MODE"

echo ""
echo "------------------------------------------------------------"
echo " OGK-Agent Local HTTP : http://127.0.0.1:${AGENT_PORT}"
echo " X-OGK-Local-Token    : ${LOCAL_TOKEN}"
echo " Ket noi OGK-Server   : ${SERVER_URL}"
if [[ -n "$ADMIN_TOKEN" ]]; then echo " Token quan tri       : DA DAT (khong in ra)"; else echo " Token quan tri       : TRONG -> khoa tat loc/xoa du lieu/ghep lai"; fi
echo " Che do demo (lab)    : ${DEMO_MODE}"
echo "------------------------------------------------------------"
echo ""

UI_PID=""
cleanup() {
  if [[ -n "$UI_PID" ]] && kill -0 "$UI_PID" 2>/dev/null; then
    kill "$UI_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

if [[ "$WITH_UI" == "true" ]]; then
  cd "$ROOT_DIR"
  if [[ ! -d "$ROOT_DIR/node_modules" ]]; then
    npm install
  fi
  npm run dev &
  UI_PID=$!
  echo "Frontend UI dang chay tai http://localhost:3000 -> chon tab 'May cua Tre (Agent)'"
fi

if [[ -n "$PAIR_CODE" ]]; then
  (
    for _ in $(seq 1 30); do
      sleep 0.5
      if curl -sf "http://127.0.0.1:${AGENT_PORT}/health" >/dev/null 2>&1; then
        RES="$(curl -sf -X POST "http://127.0.0.1:${AGENT_PORT}/api/v1/agent/enroll" \
          -H "X-OGK-Local-Token: ${LOCAL_TOKEN}" \
          -H "Content-Type: application/json" \
          -d "{\"code\":\"${PAIR_CODE}\",\"deviceName\":\"${DEVICE_NAME}\"}")" || true
        if [[ -n "$RES" ]]; then
          echo ""
          echo "[GHEP DOI THANH CONG] $RES"
          echo "Hay nhap deviceId tren vao App Phu huynh!"
        else
          echo "[CANH BAO] Khong the ghep doi voi ma ${PAIR_CODE}. Kiem tra URL OGK-Server hoac han ma 10 phut."
        fi
        exit 0
      fi
    done
  ) &
fi

cd "$BACKEND_DIR"
exec "$PYTHON_BIN" -m ogk_agent.windows_service run-local
