#!/usr/bin/env bash
# start-elk.sh — bring up Elasticsearch + Logstash (+ optional Kibana)
# for HoneyPipe's Forensic mode WITHOUT docker-compose.
#
# Why this exists: the bundled docker-compose v1.25 ships an
# InvalidURL bug on Python 3.8+ that breaks `docker-compose up`. This
# script uses plain `docker run` so it works on any host with a
# functional Docker daemon.
#
# Usage:
#   ./elk/start-elk.sh              # ES + templates + Logstash + Kibana
#   ./elk/start-elk.sh --no-kibana  # skip Kibana (saves ~500 MB RAM)
#   ./elk/start-elk.sh --reset      # nuke volumes + start fresh
#
# Re-running this script is safe — each container is stopped and
# removed before being recreated. Named volumes persist across runs
# unless --reset is passed.

set -euo pipefail

# ── Paths ──
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# ── Image versions ──
ES_IMAGE="docker.elastic.co/elasticsearch/elasticsearch:8.13.4"
LS_IMAGE="docker.elastic.co/logstash/logstash:8.13.4"
KB_IMAGE="docker.elastic.co/kibana/kibana:8.13.4"

# ── Container / network / volume names ──
NETWORK="honeypipe-elk"
ES_NAME="honeypipe-es"
LS_NAME="honeypipe-logstash"
KB_NAME="honeypipe-kibana"
ES_VOL="honeypipe-es-data"
LS_VOL="honeypipe-logstash-data"

# ── CLI flags ──
WITH_KIBANA=1
RESET=0
for arg in "$@"; do
  case "$arg" in
    --no-kibana) WITH_KIBANA=0 ;;
    --reset)     RESET=1 ;;
    -h|--help)
      sed -n '2,18p' "${BASH_SOURCE[0]}"
      exit 0 ;;
    *)
      echo "Unknown flag: $arg (try --help)" >&2
      exit 2 ;;
  esac
done

# ── Pretty status helpers ──
log()   { printf '\033[1;36m[elk]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[elk]\033[0m %s\n' "$*" >&2; }
fatal() { printf '\033[1;31m[elk]\033[0m %s\n' "$*" >&2; exit 1; }

# ── Pre-flight ──
command -v docker >/dev/null 2>&1 || fatal "docker not found on PATH"
if ! docker ps >/dev/null 2>&1; then
  cat >&2 <<EOF
[elk] Cannot talk to the Docker daemon as $USER.
      Quick fix:
        sudo usermod -aG docker \$USER
        newgrp docker         # or log out + back in
        docker ps             # should succeed
      Or run this script with sudo (not recommended).
EOF
  exit 1
fi

# ── Optional volume reset ──
if [[ $RESET -eq 1 ]]; then
  log "--reset: removing volumes ${ES_VOL} ${LS_VOL}"
  docker rm -f "$ES_NAME" "$LS_NAME" "$KB_NAME" 2>/dev/null || true
  docker volume rm "$ES_VOL" "$LS_VOL" 2>/dev/null || true
fi

# ── Network ──
if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  log "creating network $NETWORK"
  docker network create "$NETWORK" >/dev/null
fi

# ── Volumes ──
for v in "$ES_VOL" "$LS_VOL"; do
  docker volume inspect "$v" >/dev/null 2>&1 || {
    log "creating volume $v"
    docker volume create "$v" >/dev/null
  }
done

# ── Elasticsearch ──
log "starting $ES_NAME ($ES_IMAGE)"
docker rm -f "$ES_NAME" >/dev/null 2>&1 || true
docker run -d \
  --name "$ES_NAME" \
  --network "$NETWORK" \
  -p 127.0.0.1:9200:9200 \
  -e "discovery.type=single-node" \
  -e "xpack.security.enabled=false" \
  -e "xpack.security.http.ssl.enabled=false" \
  -e "ES_JAVA_OPTS=-Xms1g -Xmx1g" \
  -e "ingest.geoip.downloader.enabled=false" \
  --ulimit memlock=-1:-1 \
  -v "${ES_VOL}:/usr/share/elasticsearch/data" \
  "$ES_IMAGE" >/dev/null

# ── Wait for ES to be ready ──
log "waiting for Elasticsearch to be healthy (max 120s)…"
for i in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:9200/_cluster/health?wait_for_status=yellow&timeout=2s" >/dev/null 2>&1; then
    log "Elasticsearch ready"
    break
  fi
  if [[ $i -eq 60 ]]; then
    docker logs --tail 30 "$ES_NAME" >&2 || true
    fatal "Elasticsearch did not become healthy in 120s"
  fi
  sleep 2
done

# ── Load index templates ──
log "loading index templates from ${SCRIPT_DIR}/logstash/templates/"
for f in "${SCRIPT_DIR}"/logstash/templates/*.json; do
  [[ -f "$f" ]] || continue
  name=$(basename "$f" .json)
  http_code=$(curl -sS -o /tmp/elk-template-resp -w '%{http_code}' \
    -X PUT "http://127.0.0.1:9200/_index_template/${name}" \
    -H 'Content-Type: application/json' \
    --data-binary "@${f}")
  if [[ "$http_code" =~ ^2 ]]; then
    log "  PUT _index_template/${name}  →  ${http_code}"
  else
    warn "  PUT _index_template/${name}  →  ${http_code}"
    cat /tmp/elk-template-resp >&2; echo >&2
  fi
done

# ── Logstash ──
log "starting $LS_NAME ($LS_IMAGE)"
docker rm -f "$LS_NAME" >/dev/null 2>&1 || true
docker run -d \
  --name "$LS_NAME" \
  --network "$NETWORK" \
  -e "LS_JAVA_OPTS=-Xms1g -Xmx1g" \
  -v "${SCRIPT_DIR}/logstash/config/logstash.yml:/usr/share/logstash/config/logstash.yml:ro" \
  -v "${SCRIPT_DIR}/logstash/config/pipelines.yml:/usr/share/logstash/config/pipelines.yml:ro" \
  -v "${SCRIPT_DIR}/logstash/pipeline:/usr/share/logstash/pipeline:ro" \
  -v "${SCRIPT_DIR}/logstash/templates:/usr/share/logstash/templates:ro" \
  -v "${PROJECT_DIR}/output:/data/honeypipe/output:ro" \
  -v "${LS_VOL}:/usr/share/logstash/data" \
  "$LS_IMAGE" >/dev/null

# ── Kibana ──
if [[ $WITH_KIBANA -eq 1 ]]; then
  log "starting $KB_NAME ($KB_IMAGE)"
  docker rm -f "$KB_NAME" >/dev/null 2>&1 || true
  docker run -d \
    --name "$KB_NAME" \
    --network "$NETWORK" \
    -p 127.0.0.1:5601:5601 \
    -e "ELASTICSEARCH_HOSTS=http://${ES_NAME}:9200" \
    -e "XPACK_SECURITY_ENABLED=false" \
    "$KB_IMAGE" >/dev/null
fi

# ── Summary ──
echo
log "── Stack up ──"
docker ps --filter "name=honeypipe-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
echo
log "Elasticsearch  →  http://localhost:9200"
[[ $WITH_KIBANA -eq 1 ]] && log "Kibana         →  http://localhost:5601  (may take ~30s to be ready)"
log "Logstash       →  no exposed port; tailing ${PROJECT_DIR}/output/"
echo
log "Verify ingestion in ~60s with:"
echo "  curl -s 'http://localhost:9200/_cat/indices/honeypipe-*?v'"
log "Stream Logstash output:"
echo "  docker logs -f $LS_NAME"
log "Tear it all down:"
echo "  ${SCRIPT_DIR}/stop-elk.sh        # keeps data"
echo "  ${SCRIPT_DIR}/stop-elk.sh --purge # wipes volumes too"
