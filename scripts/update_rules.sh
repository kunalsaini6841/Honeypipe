#!/usr/bin/env bash
# update_rules.sh
# ────────────────
# Refresh Suricata rules from ET Open + abuse.ch + OISF traffic-id, using
# suricata-update. Everything stays inside the project directory — no
# sudo, no /var/lib mods.
#
# What gets pulled
#   • et/open                  — Emerging Threats Open (the main ruleset)
#   • abuse.ch/feodotracker    — Feodo C2 IPs
#   • abuse.ch/sslbl-blacklist — SSL fingerprint blacklist
#   • abuse.ch/sslbl-c2        — Botnet C2 IPs
#   • abuse.ch/sslbl-ja3       — Malicious JA3 fingerprints
#   • abuse.ch/urlhaus         — Live malware URLs
#   • oisf/trafficid           — Suricata's own traffic-ID rules
#
# Output
#   Atomically replaces suricata/rules/suricata.rules.
#   suricata/rules/local.rules is left untouched (your custom rules).
#   The previous suricata.rules is preserved at suricata.rules.bak so a
#   bad update is one `mv` away from a rollback.
#
# Safety net
#   After writing the new ruleset we run `suricata -T` to dry-test the
#   final config. If validation fails the new rules are rolled back and
#   the script exits non-zero — cron / systemd journal then flags it.
#
# Usage
#   ./scripts/update_rules.sh              # full refresh
#   ./scripts/update_rules.sh --dry-run    # download but don't swap
#   ./scripts/update_rules.sh --quiet      # cron-friendly (only errors)
#
# Schedule (pick one)
#   # ── cron (user crontab -e) ──
#   17 4 * * *  /home/adar/Desktop/project_honeypot-v7/scripts/update_rules.sh --quiet
#
#   # ── systemd (drop two files into ~/.config/systemd/user/) ──
#   # honeypipe-rules.service:
#   #   [Unit] Description=HoneyPipe Suricata rules refresh
#   #   [Service] Type=oneshot
#   #     ExecStart=/home/adar/Desktop/project_honeypot-v7/scripts/update_rules.sh --quiet
#   # honeypipe-rules.timer:
#   #   [Unit] Description=Daily Suricata rules refresh
#   #   [Timer] OnCalendar=*-*-* 04:17:00
#   #           Persistent=true
#   #   [Install] WantedBy=timers.target
#   # Then: systemctl --user daemon-reload &&
#   #       systemctl --user enable --now honeypipe-rules.timer

set -euo pipefail

# ── Locate project root (parent of this script's directory) ──
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RULES_DIR="${PROJ_ROOT}/suricata/rules"
UPDATE_DIR="${PROJ_ROOT}/suricata/update"
STAGE_DIR="${UPDATE_DIR}/staging"
LOG_FILE="${UPDATE_DIR}/update.log"
LOCK_FILE="${UPDATE_DIR}/update.lock"
SURICATA_CONF="${PROJ_ROOT}/suricata.yaml"

DRY_RUN=0
QUIET=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --quiet)   QUIET=1 ;;
        -h|--help)
            sed -n '2,/^set -euo pipefail/{/^set/!p}' "$0"
            exit 0 ;;
        *) echo "Unknown flag: $arg" >&2; exit 2 ;;
    esac
done

mkdir -p "${RULES_DIR}" "${UPDATE_DIR}" "${STAGE_DIR}"

# ── Single-instance lock so cron can't double-fire ──
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
    echo "$(date -Iseconds) [skip] another update is already running" >>"${LOG_FILE}"
    [ "${QUIET}" -eq 0 ] && echo "another update is already running; exiting"
    exit 0
fi

log() {
    local msg="$(date -Iseconds) $*"
    echo "${msg}" >>"${LOG_FILE}"
    [ "${QUIET}" -eq 0 ] && echo "${msg}"
}

log "──── update_rules.sh start (dry_run=${DRY_RUN}) ────"

# ── Sanity checks ──
command -v suricata-update >/dev/null 2>&1 \
    || { log "ERROR: suricata-update not on PATH"; exit 3; }
command -v suricata >/dev/null 2>&1 \
    || { log "ERROR: suricata not on PATH"; exit 3; }
[ -f "${SURICATA_CONF}" ] \
    || { log "ERROR: ${SURICATA_CONF} not found"; exit 3; }

# Sources we want enabled (free; no auth, no Oinkcode required).
# To add Talos community ($SNORT_ORG_OINKCODE), register at
# https://snort.org and re-run with that env var set; the script
# will enable snort.org/registered automatically.
SOURCES=(
    "et/open"
    "abuse.ch/feodotracker"
    "abuse.ch/sslbl-blacklist"
    "abuse.ch/sslbl-c2"
    "abuse.ch/sslbl-ja3"
    "abuse.ch/urlhaus"
    "oisf/trafficid"
)

# All suricata-update invocations share the same paths so nothing
# touches /var/lib/suricata. -D = data dir (also holds the cache),
# -o = output dir for the merged suricata.rules, --suricata-conf so
# it can read HOME_NET etc. when validating.
SU_BASE_ARGS=(
    --data-dir "${UPDATE_DIR}"
    --output "${STAGE_DIR}"
    --suricata-conf "${SURICATA_CONF}"
    --no-test                       # we run `suricata -T` ourselves below
)
SU_SUBCMD_ARGS=()
[ "${QUIET}" -eq 1 ] && SU_SUBCMD_ARGS+=(--quiet)

# Flags that the subcommands actually accept (e.g. update-sources
# doesn't take --output / --suricata-conf — keep its args minimal).
SU_MIN_ARGS=(--data-dir "${UPDATE_DIR}")

# ── Refresh the source index then enable each source ──
log "refreshing suricata-update source index"
suricata-update update-sources "${SU_MIN_ARGS[@]}" "${SU_SUBCMD_ARGS[@]}" \
    >>"${LOG_FILE}" 2>&1 \
    || { log "ERROR: update-sources failed (see ${LOG_FILE})"; exit 4; }

for src in "${SOURCES[@]}"; do
    log "enabling source: ${src}"
    suricata-update enable-source "${SU_MIN_ARGS[@]}" "${SU_SUBCMD_ARGS[@]}" \
        "${src}" >>"${LOG_FILE}" 2>&1 \
        || log "  warning: enable-source ${src} returned non-zero"
done

if [ -n "${SNORT_ORG_OINKCODE:-}" ]; then
    log "enabling snort.org/registered (Talos community via oinkcode)"
    suricata-update enable-source "${SU_MIN_ARGS[@]}" "${SU_SUBCMD_ARGS[@]}" \
        snort.org/registered secret-code="${SNORT_ORG_OINKCODE}" \
        >>"${LOG_FILE}" 2>&1 \
        || log "  warning: failed to enable snort.org/registered"
fi

# ── Download + merge ──
# suricata-update writes the merged ruleset to <output>/suricata.rules.
# We stage in STAGE_DIR so the active RULES_DIR/suricata.rules stays
# untouched until we've validated the new one.
log "pulling rules → ${STAGE_DIR}/suricata.rules"
suricata-update update "${SU_BASE_ARGS[@]}" "${SU_SUBCMD_ARGS[@]}" \
    >>"${LOG_FILE}" 2>&1 \
    || { log "ERROR: suricata-update failed (see ${LOG_FILE})"; exit 5; }

NEW_RULES="${STAGE_DIR}/suricata.rules"
if [ ! -s "${NEW_RULES}" ]; then
    log "ERROR: no rules downloaded (empty output)"
    exit 6
fi

NEW_LINES=$(wc -l < "${NEW_RULES}")
log "downloaded ${NEW_LINES} rule lines"

# ── Validate against the running suricata.yaml before swap ──
log "validating new ruleset with suricata -T"
TEST_LOG="${UPDATE_DIR}/last-test.log"
if ! suricata -T -c "${SURICATA_CONF}" -S "${NEW_RULES}" -l "${UPDATE_DIR}" \
        >"${TEST_LOG}" 2>&1 ; then
    log "ERROR: suricata -T rejected the new ruleset; see ${TEST_LOG}"
    exit 7
fi

if [ "${DRY_RUN}" -eq 1 ]; then
    log "dry-run: validation passed; staged rules at ${NEW_RULES}, not swapping"
    exit 0
fi

# ── Atomic swap with rollback file kept around ──
if [ -f "${RULES_DIR}/suricata.rules" ]; then
    cp "${RULES_DIR}/suricata.rules" "${RULES_DIR}/suricata.rules.bak"
fi
mv "${NEW_RULES}" "${RULES_DIR}/suricata.rules"
log "rules swapped in (${NEW_LINES} lines). previous saved to suricata.rules.bak"

log "──── update_rules.sh done ────"
