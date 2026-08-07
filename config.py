"""
config.py
─────────
Loads and validates the HoneyPipe configuration.

Defaults are written to be **cross-platform** (Windows / Linux / macOS).
Absolute paths are only applied on platforms where the path convention
makes sense; otherwise the code falls back to project-relative paths
so the pipeline stays usable out of the box.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import platform
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger(__name__)

# Project root is this file's directory
_PROJECT_ROOT = Path(__file__).resolve().parent

_IS_WINDOWS = platform.system() == "Windows"

# ── Secrets ──────────────────────────────────────────────────────────
# API keys must NEVER live in config.yaml — that file is tracked in git.
# They come from the environment, optionally seeded from an untracked
# .env file at the project root. See .env.example.
_ENV_VT_API_KEY = "HONEYPIPE_VT_API_KEY"    # single key
_ENV_VT_API_KEYS = "HONEYPIPE_VT_API_KEYS"  # comma-separated, parallel lanes
_ENV_MISP_API_KEY = "HONEYPIPE_MISP_API_KEY"


def _default_suricata_conf() -> str:
    """Pick the most plausible default suricata.yaml for the current host."""
    # Prefer a project-local suricata.yaml when it exists — most consistent
    # across platforms.
    local = _PROJECT_ROOT / "suricata.yaml"
    if local.exists():
        return str(local)
    if _IS_WINDOWS:
        for c in (
            Path(r"C:\Program Files\Suricata\suricata.yaml"),
            Path(r"C:\Suricata\suricata.yaml"),
        ):
            if c.exists():
                return str(c)
        return str(local)  # may not exist — surfaces a clear warning later
    return "/etc/suricata/suricata.yaml"


def _default_suricata_rules() -> str:
    if _IS_WINDOWS:
        for c in (
            Path(r"C:\Program Files\Suricata\rules"),
            Path(r"C:\Suricata\rules"),
        ):
            if c.exists():
                return str(c)
        return ""
    return "/etc/suricata/rules"


def _default_geoip() -> str:
    # Common locations for the MaxMind GeoLite2-City DB.
    candidates = [
        _PROJECT_ROOT / "GeoLite2-City.mmdb",
        Path.home() / "GeoLite2-City.mmdb",
    ]
    if not _IS_WINDOWS:
        candidates.append(Path("/usr/share/GeoIP/GeoLite2-City.mmdb"))
    for c in candidates:
        if c.exists():
            return str(c)
    # Return the project-root candidate so the error message is actionable.
    return str(_PROJECT_ROOT / "GeoLite2-City.mmdb")


DEFAULTS: dict[str, Any] = {
    # PCAPs the watcher picks up live land under output/live/<case>/. The
    # legacy single-bucket "everything in output/" layout still works for
    # pre-existing reports (treated as ``source: legacy``) — only NEW
    # cases are bucketed.
    "watch_dir":   str(_PROJECT_ROOT / "PCAP_data"),
    # PCAPs uploaded via /api/upload are kept separate from the live
    # watch directory so the source can be inferred from the file's
    # location alone. Outputs land under output/manual/<case>/.
    "upload_dir":  str(_PROJECT_ROOT / "PCAP_uploads"),
    "output_dir":  str(_PROJECT_ROOT / "output"),
    "log_dir":     str(_PROJECT_ROOT / "honeypipe_output" / "logs"),
    "process_existing_on_start": True,
    "honeypot_ip": None,
    "suricata": {
        "enabled":       True,
        "binary":        "suricata",
        "rules_dir":     _default_suricata_rules(),
        "suricata_conf": _default_suricata_conf(),
        "timeout":       180,
    },
    "zeek": {
        "enabled":    True,
        "binary":     "zeek",
        "scripts":    [],
        "timeout":    180,
        "workers":    3,
        "use_wsl":    False,
        "wsl_distro": "Ubuntu-22.04",
    },
    "intel": {
        "extract_ips":         True,
        "extract_domains":     True,
        "extract_urls":        True,
        "extract_url_encoded": True,
        "extract_base64":      True,
        "min_base64_len":      40,
        "private_ip_filter":   True,
        # Per-list caps. Pathological PCAPs (DGA floods, base64-heavy
        # traffic) can otherwise produce hundreds of megabytes of intel
        # records. Hitting any cap surfaces a `truncated` flag in
        # report.json so the dashboard can show a "results truncated"
        # badge — the underlying detection still works, callers just
        # don't see every individual record.
        "max_urls":          5000,
        "max_base64_blobs":  2000,
        "max_url_encoded":   2000,
        "max_smtp":          1000,
        "max_user_agents":   2000,
        "max_ja3":           500,
        "max_ips":           50000,
        "max_domains":       20000,
    },
    "ip_profiler": {
        "geoip_db": _default_geoip(),
    },
    "ml": {
        "model_path": str(_PROJECT_ROOT / "models" / "domain_rf.pkl"),
    },
    "report": {
        "formats": ["json", "txt", "csv"],
    },
    # Per-task timeouts (seconds) used by main.py
    "pipeline": {
        "feature_timeout": 5,
        "pcap_timeout":    600,
    },
}


def load_dotenv(path: Path | None = None) -> None:
    """Seed ``os.environ`` from a ``KEY=VALUE`` file, if one exists.

    Defaults to ``<project root>/.env``. Public so standalone scripts
    (ips.py, scripts/*) can pick up the same secrets without importing
    the whole config machinery.

    Stdlib-only so this costs no new dependency. Real environment
    variables always win — the file is only a convenience for local
    development. Malformed lines are skipped rather than raising, so a
    stray blank or comment can't take the pipeline down.
    """
    path = path or (_PROJECT_ROOT / ".env")
    if not path.exists():
        return
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as e:
        log.warning("Config: could not read %s: %s", path, e)
        return

    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        # Never clobber a variable the caller already exported.
        if key and key not in os.environ:
            os.environ[key] = value


def _apply_env_secrets(cfg: dict) -> dict:
    """Inject API keys from the environment into *cfg*.

    config.yaml ships with these fields blank on purpose. Anything found
    in the environment overrides whatever the YAML says, so a developer
    who pastes a key into config.yaml by accident is still overridden by
    the sanctioned source.
    """
    vt = cfg.setdefault("file_intel", {}).setdefault("virustotal", {})

    single = os.environ.get(_ENV_VT_API_KEY, "").strip()
    if single:
        vt["api_key"] = single

    multi = os.environ.get(_ENV_VT_API_KEYS, "").strip()
    if multi:
        vt["api_keys"] = [k.strip() for k in multi.split(",") if k.strip()]

    misp_key = os.environ.get(_ENV_MISP_API_KEY, "").strip()
    if misp_key:
        cfg.setdefault("file_intel", {}).setdefault("misp", {})["api_key"] = misp_key

    return cfg


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into *base* without mutating either."""
    result = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def _coerce_int(value: Any, default: int, name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        log.warning("Config: %s=%r is not an integer — using default %d",
                    name, value, default)
        return default


def _validate(cfg: dict) -> dict:
    """Coerce and bound user-supplied config values to safe ranges."""
    # honeypot_ip: validate only when non-empty
    hp = cfg.get("honeypot_ip")
    if hp:
        try:
            ipaddress.ip_address(str(hp))
        except ValueError:
            log.warning("Config: honeypot_ip=%r is not a valid IP — ignored", hp)
            cfg["honeypot_ip"] = None

    # Suricata / Zeek timeouts
    cfg["suricata"]["timeout"] = max(
        10, _coerce_int(cfg["suricata"].get("timeout", 180), 180, "suricata.timeout")
    )
    cfg["zeek"]["timeout"] = max(
        10, _coerce_int(cfg["zeek"].get("timeout", 180), 180, "zeek.timeout")
    )
    cfg["zeek"]["workers"] = max(
        1, _coerce_int(cfg["zeek"].get("workers", 3), 3, "zeek.workers")
    )
    cfg["zeek"]["use_wsl"] = bool(cfg["zeek"].get("use_wsl", False))
    distro = str(cfg["zeek"].get("wsl_distro", "Ubuntu-22.04") or "").strip()
    cfg["zeek"]["wsl_distro"] = distro or "Ubuntu-22.04"

    # Intel: clamp base64 length to a safe regex-friendly range
    min_b64 = _coerce_int(
        cfg["intel"].get("min_base64_len", 40), 40, "intel.min_base64_len"
    )
    cfg["intel"]["min_base64_len"] = max(20, min(min_b64, 200))

    # Report formats: whitelist
    allowed_formats = {"json", "txt", "csv"}
    formats = cfg["report"].get("formats", ["json", "txt", "csv"])
    if not isinstance(formats, list):
        formats = ["json", "txt", "csv"]
    cfg["report"]["formats"] = [f for f in formats if f in allowed_formats] or [
        "json", "txt", "csv"
    ]

    # Pipeline timeouts
    pipe = cfg.setdefault("pipeline", {})
    pipe["feature_timeout"] = max(
        1, _coerce_int(pipe.get("feature_timeout", 5), 5, "pipeline.feature_timeout")
    )
    pipe["pcap_timeout"] = max(
        30, _coerce_int(pipe.get("pcap_timeout", 600), 600, "pipeline.pcap_timeout")
    )

    return cfg


def load_config(path: str | Path = "config.yaml") -> dict:
    """Load *path* (YAML) on top of :data:`DEFAULTS` and validate the result."""
    load_dotenv(_PROJECT_ROOT / ".env")

    cfg = _deep_merge({}, DEFAULTS)  # deep copy
    p = Path(path)
    if p.exists():
        try:
            with open(p, encoding="utf-8") as f:
                user_cfg = yaml.safe_load(f) or {}
            if not isinstance(user_cfg, dict):
                log.warning("Config: %s is not a YAML mapping — ignored", p)
                user_cfg = {}
        except yaml.YAMLError as e:
            log.error("Config: failed to parse %s: %s — using defaults", p, e)
            user_cfg = {}
        cfg = _deep_merge(cfg, user_cfg)
    else:
        log.info("Config: %s not found — using defaults", p)

    return _validate(_apply_env_secrets(cfg))
