"""
suricata_runner.py – Run Suricata against a PCAP and parse its EVE JSON output.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from pathlib import Path


class SuricataRunner:
    """
    Runs Suricata in offline (pcap) mode and returns parsed alert records.

    Suricata must be installed and accessible via PATH (or configured binary
    path).  On Windows ensure ``C:\\Program Files\\Suricata`` is in the PATH.
    """

    def __init__(self, config: dict, logger: logging.Logger):
        self.cfg = config.get("suricata", {})
        self.log = logger.getChild("Suricata")
        self.enabled = self.cfg.get("enabled", True)

    def run(self, pcap: Path, out_dir: Path) -> list[dict]:
        if not self.enabled:
            self.log.debug("Suricata disabled — skipping")
            return []

        binary = self.cfg.get("binary", "suricata")
        resolved = self._resolve_binary(binary)
        if resolved is None:
            self.log.warning(
                "Suricata binary not found: '%s' — skipping. "
                "Install from https://suricata.io/ or set suricata.binary "
                "in config.yaml to an absolute path.",
                binary,
            )
            return []

        if not pcap.exists():
            self.log.error("PCAP not found: %s", pcap)
            return []

        out_dir.mkdir(parents=True, exist_ok=True)

        conf = self.cfg.get("suricata_conf", "")
        if conf and not Path(conf).exists():
            self.log.warning(
                "Suricata config %s not found — running without -c", conf
            )
            conf = ""

        cmd: list[str] = [resolved, "-r", str(pcap.resolve()),
                          "-l", str(out_dir.resolve())]
        if conf:
            cmd += ["-c", conf]
        # ``single`` = ONE packet-processing thread per invocation. The
        # pipeline already runs many PCAPs in parallel (one Suricata each),
        # so the old ``autofp`` mode — which spins up ~1 worker thread PER
        # CORE (e.g. 16) inside EVERY invocation — meant 14 workers × 16
        # threads ≈ 224 Suricata threads fighting over 16 cores. For the
        # tiny per-PCAP honeypot captures that oversubscription cost far
        # more than it bought. single-thread keeps total threads ≈ the
        # worker count and lets the outer Pool own the parallelism.
        cmd += ["--runmode", "single"]

        rules_dir = self.cfg.get("rules_dir", "")
        if rules_dir and self._path_exists_safe(rules_dir):
            cmd += ["--set", f"default-rule-path={rules_dir}"]

        self.log.info("  ├─ [Suricata] Running on %s …", pcap.name)
        self.log.debug("  │   CMD: %s", " ".join(cmd))

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.cfg.get("timeout", 120),
            )
            if result.returncode != 0:
                self.log.warning(
                    "  │   Suricata exited %d: %s",
                    result.returncode, (result.stderr or "")[:300]
                )
        except subprocess.TimeoutExpired:
            self.log.error("  │   Suricata timed out")
            return []
        except (FileNotFoundError, PermissionError, OSError) as e:
            self.log.error("  │   Could not execute Suricata: %s", e)
            return []

        alerts = self._parse_eve(out_dir / "eve.json")
        self._summarise(alerts)
        return alerts

    # ─── EVE JSON parsing ─────────────────────────────────────────────────

    def _parse_eve(self, eve_path: Path) -> list[dict]:
        events: list[dict] = []
        if not eve_path.exists():
            self.log.warning("  │   eve.json not found (no traffic matched rules?)")
            return events

        try:
            with open(eve_path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        except OSError as e:
            self.log.error("  │   Could not read %s: %s", eve_path, e)

        return events

    def _summarise(self, events: list[dict]) -> None:
        alerts = [e for e in events if e.get("event_type") == "alert"]
        self.log.info(
            "  │   Suricata: %d events, %d alerts", len(events), len(alerts)
        )
        seen_sigs: set[str] = set()
        for a in alerts:
            sig = a.get("alert", {}).get("signature", "unknown")
            sev = a.get("alert", {}).get("severity", "?")
            if sig not in seen_sigs:
                self.log.info("  │     ⚠ [%s] %s", sev, sig)
                seen_sigs.add(sig)

    # ─── Binary resolution ────────────────────────────────────────────────

    @staticmethod
    def _resolve_binary(binary: str) -> str | None:
        """Return an absolute path to *binary* or None."""
        # If absolute path was passed, check directly.
        p = Path(binary)
        if p.is_absolute() and p.exists():
            return str(p)
        which = shutil.which(binary)
        if which:
            return which
        return None

    @staticmethod
    def _path_exists_safe(path: str) -> bool:
        try:
            return Path(path).exists()
        except (PermissionError, OSError):
            return True  # let Suricata fail with a clearer error
