#!/bin/sh
# Idempotent loader for Elasticsearch composable index templates AND
# ILM lifecycle policies. Runs once after ES becomes healthy, then
# exits 0. Re-running is safe.
#
# Files in /templates/ follow two naming conventions:
#   <name>.json      → composable index template, PUT to /_index_template/<name>
#                      Content: { index_patterns: [...], template: {...} }
#   <name>-ilm.json  → ILM policy, PUT to /_ilm/policy/<name>
#                      Content: { policy: { phases: {...} } }
# The -ilm suffix is stripped before PUT so an index template that
# references "honeypipe-ops-30d" finds a policy at that exact name.

set -eu
ES="${ELASTICSEARCH_HOSTS:-http://elasticsearch:9200}"

echo "[templates] waiting for Elasticsearch at $ES …"
until curl -fsS "$ES/_cluster/health" >/dev/null 2>&1; do
  sleep 2
done
echo "[templates] Elasticsearch is up"

# Load ILM policies BEFORE index templates so templates that reference
# `index.lifecycle.name` resolve cleanly. Loading order matters: if a
# template references a policy that doesn't exist yet, the template
# itself is rejected.
for f in /templates/*-ilm.json; do
  [ -f "$f" ] || continue
  policy=$(basename "$f" -ilm.json)
  echo "[templates] PUT _ilm/policy/$policy"
  curl -fsS -X PUT "$ES/_ilm/policy/$policy" \
       -H 'Content-Type: application/json' \
       --data-binary "@$f" \
    && echo
done

# Then load index templates.
for f in /templates/*.json; do
  [ -f "$f" ] || continue
  name=$(basename "$f" .json)
  # Skip ILM files already handled above.
  case "$name" in *-ilm) continue ;; esac
  echo "[templates] PUT _index_template/$name"
  curl -fsS -X PUT "$ES/_index_template/$name" \
       -H 'Content-Type: application/json' \
       --data-binary "@$f" \
    && echo
done

echo "[templates] done"
