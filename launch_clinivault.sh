#!/usr/bin/env bash
set -euo pipefail

# Resolve optional custom folder BEFORE changing to script directory so relative paths work
CUSTOM_DIR=""
if [ -n "${1:-}" ]; then
  if [ -d "$1" ]; then
    CUSTOM_DIR="$(cd "$1" && pwd)"
  else
    CUSTOM_DIR="$1"
  fi
fi

cd "$(dirname "$0")"

PORT="${PORT:-8000}"
URL="http://127.0.0.1:${PORT}"
DB_FILE="clinivault.duckdb"
DATA_DIR="data/coherent-clinical-data-csv"

PYTHON="${PYTHON:-python3}"
if [ -x ".venv/bin/python" ]; then
  PYTHON=".venv/bin/python"
fi

if ! "$PYTHON" -c "import duckdb, pyarrow, fastapi, multipart, uvicorn, typer, rich" >/dev/null 2>&1; then
  echo "[INSTALL] Setting up .venv and installing CliniVault..."
  python3 -m venv .venv
  PYTHON=".venv/bin/python"
  "$PYTHON" -m pip install -e ".[dev]"
fi

# If server is already running, hot-swap custom folder via API instead of overwriting DB under lock
if curl -fsS "$URL/api/health" >/dev/null 2>&1; then
  if [ -n "$CUSTOM_DIR" ]; then
    echo "[SWITCH] Server already running; hot-swapping to $CUSTOM_DIR..."
    PAYLOAD="$("$PYTHON" -c 'import json, sys; print(json.dumps({"data_dir": sys.argv[1], "date_shift": True}))' "$CUSTOM_DIR")"
    curl -fsS -X POST "$URL/api/dataset/load-folder" \
      -H "Content-Type: application/json" \
      -d "$PAYLOAD" >/dev/null
  else
    echo "[OK] CliniVault server is already running at $URL"
  fi
  if command -v open >/dev/null 2>&1; then open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL"
  fi
  exit 0
fi

if [ -n "$CUSTOM_DIR" ]; then
  echo "[SETUP] Running CliniVault ETL on custom folder: $CUSTOM_DIR..."
  "$PYTHON" -m clinivault run --data-dir "$CUSTOM_DIR" --db-path "$DB_FILE"
elif [ ! -f "$DB_FILE" ]; then
  if [ -f "$DATA_DIR/patients.csv" ]; then
    echo "[SETUP] Running CliniVault ETL on $DATA_DIR..."
    "$PYTHON" -m clinivault run --data-dir "$DATA_DIR" --db-path "$DB_FILE"
  else
    echo "[INFO] No prebuilt $DB_FILE or default $DATA_DIR found."
    echo "       Opening the Workbench UI so you can choose your own CSV folder in the browser."
  fi
fi

echo "[START] Serving CliniVault at $URL ..."
echo "        Tip: Click \"Change folder\" in the top bar anytime to load another CSV folder."
(
  for _ in $(seq 1 40); do
    if curl -fsS "$URL/api/health" >/dev/null 2>&1; then
      if command -v open >/dev/null 2>&1; then open "$URL"
      elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL"
      fi
      break
    fi
    sleep 0.5
  done
) &

exec "$PYTHON" -m clinivault serve --db-path "$DB_FILE" --host 127.0.0.1 --port "$PORT"
