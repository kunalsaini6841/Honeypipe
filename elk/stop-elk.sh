#!/usr/bin/env bash
# stop-elk.sh — tear down the HoneyPipe ELK containers started by
# start-elk.sh. Preserves named volumes (and therefore your indexed
# data) unless --purge is passed.
#
# Usage:
#   ./elk/stop-elk.sh           # stop + remove containers, keep volumes
#   ./elk/stop-elk.sh --purge   # also delete volumes + network (full reset)

set -euo pipefail

NETWORK="honeypipe-elk"
ES_NAME="honeypipe-es"
LS_NAME="honeypipe-logstash"
KB_NAME="honeypipe-kibana"
ES_VOL="honeypipe-es-data"
LS_VOL="honeypipe-logstash-data"

PURGE=0
case "${1:-}" in
  --purge) PURGE=1 ;;
  -h|--help)
    sed -n '2,9p' "${BASH_SOURCE[0]}"
    exit 0 ;;
  "") ;;
  *)  echo "Unknown flag: $1 (try --help)" >&2; exit 2 ;;
esac

log() { printf '\033[1;36m[elk]\033[0m %s\n' "$*"; }

command -v docker >/dev/null 2>&1 || { echo "docker not on PATH" >&2; exit 1; }
docker ps >/dev/null 2>&1 || { echo "Cannot talk to the Docker daemon" >&2; exit 1; }

for c in "$KB_NAME" "$LS_NAME" "$ES_NAME"; do
  if docker ps -a --format '{{.Names}}' | grep -qx "$c"; then
    log "removing $c"
    docker rm -f "$c" >/dev/null
  fi
done

if [[ $PURGE -eq 1 ]]; then
  for v in "$ES_VOL" "$LS_VOL"; do
    if docker volume inspect "$v" >/dev/null 2>&1; then
      log "removing volume $v"
      docker volume rm "$v" >/dev/null
    fi
  done
  if docker network inspect "$NETWORK" >/dev/null 2>&1; then
    log "removing network $NETWORK"
    docker network rm "$NETWORK" >/dev/null
  fi
fi

log "done"
