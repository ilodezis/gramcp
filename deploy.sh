#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

git fetch origin
PREV=$(git rev-parse HEAD)
git reset --hard origin/main
# Create data/outbox on fresh installs or when ./data is writable; skip if ./data is already
# locked down to container UID 65532 (0700) to avoid failing non-root deploys.
if [ ! -e data ] || [ -w data ]; then
  mkdir -p data/outbox
fi
docker compose up -d --build

parse_env_port() {
  local line val
  line=$(grep -E '^[[:space:]]*(export[[:space:]]+)?GRAMCP_PORT=' .env | tail -n 1 || true)
  [ -n "$line" ] || return 0
  val="${line#*=}"
  val="${val//$'\r'/}"
  val="${val#"${val%%[![:space:]]*}"}"
  if [[ "$val" == \"*\"* ]]; then
    val="${val#\"}"
    val="${val%%\"*}"
  elif [[ "$val" == \'*\'* ]]; then
    val="${val#\'}"
    val="${val%%\'*}"
  else
    val="${val%%#*}"
  fi
  val="${val#"${val%%[![:space:]]*}"}"
  val="${val%"${val##*[![:space:]]}"}"
  printf '%s' "$val"
}

PORT="${GRAMCP_PORT:-8020}"
if [ -f .env ]; then
  ENV_PORT=$(parse_env_port)
  if [ -n "$ENV_PORT" ]; then
    PORT="$ENV_PORT"
  fi
fi

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "ERROR: invalid GRAMCP_PORT='$PORT' (expected integer 1..=65535)" >&2
  exit 1
fi

healthy=0
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done

if [ "$healthy" -ne 1 ]; then
  echo "ROLLBACK: gramcp unhealthy after deploy — rolling back to $PREV" >&2
  git reset --hard "$PREV"
  docker compose up -d --build
  echo "ROLLBACK COMPLETE: restored $PREV" >&2
  exit 1
fi

echo "gramcp deployed"
