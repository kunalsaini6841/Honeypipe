"""
zeek_runner.py – Run Zeek against a PCAP and parse its TSV logs.

Supports two spawn modes:

1. **Native**  (default)   — ``zeek`` is on PATH or the configured binary
   is an absolute path. ``subprocess.run`` is invoked directly.
2. **WSL2**    (opt-in)    — set ``zeek.use_wsl: true`` in config.yaml when
   running on Windows. Zeek is executed inside the configured WSL distro;
   Windows paths are translated to ``/mnt/<drive>/...`` form via
   ``wslpath`` (with a manual fallback).
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Keep only the important log types
ZEEK_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "smtp.log",
             "files.log", "ssh.log")

# base/files/hash                            → registers MD5/SHA1/SHA256
#                                               *analyzer types*. Does NOT
#                                               auto-attach them to files —
#                                               that's hash-all-files.zeek.
# policy/frameworks/files/extract-all-files  → dumps every extracted file to
#                                               <cwd>/extract_files/ so the
#                                               dashboard's "download"
#                                               endpoint can serve them.
# zeek_scripts/hash-all-files.zeek           → attaches the three hash
#                                               analyzers to every fa_file,
#                                               populating md5/sha1/sha256.
_ZEEK_SCRIPTS = (
    "base/protocols/conn",
    "base/protocols/dns",
    "base/protocols/http",
    "base/protocols/ssl",
    "base/files/hash",
    "policy/frameworks/files/extract-all-files",
)

# Resolved at import time so we don't rebuild the path per PCAP.
_HASH_ALL_FILES_SCRIPT = (Path(__file__).parent / "zeek_scripts"
                          / "hash-all-files.zeek").resolve()
# HASSH — SSH client/server fingerprinting. Adds `hassh` and
# `hassh_server` columns to ssh.log. Catches mass scanners and
# tool-specific brute-forcers across source-IP changes.
_HASSH_SCRIPT = (Path(__file__).parent / "zeek_scripts"
                 / "hassh.zeek").resolve()


class ZeekRunner:

    def __init__(self, config: dict, logger: logging.Logger):
        self.cfg = config.get("zeek", {})
        self.log = logger.getChild("Zeek")
        self.enabled = self.cfg.get("enabled", True)
        self.max_workers = int(self.cfg.get("workers", 3))
        self.use_wsl = bool(self.cfg.get("use_wsl", False))
        self.wsl_distro = str(self.cfg.get("wsl_distro", "Ubuntu-22.04"))
        # Tracks whether we've successfully spoken to the WSL distro this
        # process. The pipeline pre-warm in main.py runs before us, but if
        # it timed out we want to retry once (with a longer budget) the
        # first time Zeek actually needs WSL.
        self._wsl_warm = False

    # ─── Public entry ─────────────────────────────────────────────────────

    def run(self, pcap: Path, out_dir: Path) -> dict:
        if not self.enabled:
            return {}

        if not pcap.exists():
            self.log.error("PCAP not found: %s", pcap)
            return {}

        out_dir.mkdir(parents=True, exist_ok=True)
        timeout = int(self.cfg.get("timeout", 180))

        self.log.info("  ├─ [Zeek] Running on %s …", pcap.name)

        if self.use_wsl:
            spawn = self._spawn_wsl
        else:
            spawn = self._spawn_native

        try:
            result = spawn(pcap, out_dir, timeout)
        except subprocess.TimeoutExpired:
            self.log.error("  │   Zeek timed out after %ds", timeout)
            return {}
        except (FileNotFoundError, PermissionError, OSError) as e:
            self.log.error("  │   Could not execute Zeek: %s", e)
            return {}

        if result is None:
            return {}
        if result.returncode != 0:
            self.log.warning(
                "  │   Zeek exited %d: %s",
                result.returncode,
                self._clean_stderr(result.stderr)[:200],
            )

        logs = self._parse_all_logs_parallel(out_dir)
        self._summarise(logs)
        return logs

    # ─── Native spawn ─────────────────────────────────────────────────────

    def _spawn_native(self, pcap: Path, out_dir: Path,
                      timeout: int) -> subprocess.CompletedProcess | None:
        binary = self.cfg.get("binary", "zeek")
        resolved = self._resolve_binary(binary)
        if resolved is None:
            self.log.warning(
                "Zeek binary not found: '%s' — skipping. "
                "Install Zeek, set zeek.binary to an absolute path, or "
                "enable zeek.use_wsl in config.yaml.", binary,
            )
            return None

        cmd = [
            resolved,
            "-r", str(pcap.resolve()),
            *_ZEEK_SCRIPTS,
            str(_HASH_ALL_FILES_SCRIPT),
            str(_HASSH_SCRIPT),
            "--no-checksums",
        ]
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(out_dir),
        )

    # ─── WSL spawn ────────────────────────────────────────────────────────

    def _spawn_wsl(self, pcap: Path, out_dir: Path,
                   timeout: int) -> subprocess.CompletedProcess | None:
        wsl = shutil.which("wsl") or shutil.which("wsl.exe")
        if wsl is None:
            self.log.warning(
                "zeek.use_wsl=true but 'wsl' is not available on PATH. "
                "Run `wsl --install -d %s` from an elevated PowerShell.",
                self.wsl_distro,
            )
            return None

        # Wake the distro once per process. A stopped Ubuntu can take
        # ~60 s to reach a usable shell on Windows 11 — without this,
        # every Zeek invocation exits with -1 / 4294967295 and an empty
        # stderr because wsl.exe failed to launch bash.
        if not self._wsl_warm and not self._wake_wsl(wsl):
            return None

        wsl_pcap = self._to_wsl_path(pcap.resolve())
        wsl_out = self._to_wsl_path(out_dir.resolve())
        wsl_hash_script = self._to_wsl_path(_HASH_ALL_FILES_SCRIPT)
        wsl_hassh_script = self._to_wsl_path(_HASSH_SCRIPT)
        if (wsl_pcap is None or wsl_out is None or
                wsl_hash_script is None or wsl_hassh_script is None):
            self.log.error(
                "Could not translate Windows paths to WSL paths "
                "(pcap=%s out_dir=%s)", pcap, out_dir,
            )
            return None

        # Single-shell invocation: cd into the Linux-form output dir and run
        # zeek there so its logs land in the shared Windows folder.
        shell = (
            f'cd "{wsl_out}" && '
            f'zeek -r "{wsl_pcap}" {" ".join(_ZEEK_SCRIPTS)} '
            f'"{wsl_hash_script}" "{wsl_hassh_script}" --no-checksums'
        )
        cmd = [wsl, "-d", self.wsl_distro, "--", "bash", "-lc", shell]
        self.log.debug("  │   WSL CMD: %s", shell)
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        # Rc -1 / 4294967295 + empty stderr is the signature of a wsl.exe
        # that couldn't reach the distro (it died/hung between calls).
        # Surface a useful message instead of the raw error code.
        if result.returncode in (-1, 0xFFFFFFFF) and not (result.stderr or "").strip():
            self.log.error(
                "  │   WSL failed to launch the Zeek shell (rc=%s). The "
                "%s distro may have stopped between PCAPs. Try "
                "`wsl --shutdown && wsl -d %s -- echo ok` from PowerShell, "
                "then re-run.",
                result.returncode, self.wsl_distro, self.wsl_distro,
            )
            self._wsl_warm = False  # force a re-wake on next PCAP
        return result

    # ─── WSL warm-up (used on first Zeek call) ──────────────────────────
    def _wake_wsl(self, wsl: str) -> bool:
        """Block until the distro produces stdout, or give up after 120 s.

        Returns True if the distro responded. On failure the runner
        skips this PCAP — better than spawning Zeek into a stopped
        distro and getting silent rc=-1 errors.
        """
        try:
            res = subprocess.run(
                [wsl, "-d", self.wsl_distro, "--", "echo", "ready"],
                capture_output=True, text=True, timeout=120,
            )
            if res.returncode == 0 and "ready" in (res.stdout or ""):
                self._wsl_warm = True
                return True
            self.log.warning(
                "  │   WSL distro %s did not respond cleanly "
                "(rc=%s, stderr=%r). Skipping Zeek for this PCAP.",
                self.wsl_distro, res.returncode,
                (res.stderr or "")[:200],
            )
            return False
        except subprocess.TimeoutExpired:
            self.log.error(
                "  │   WSL distro %s timed out warming up after 120 s. "
                "Try `wsl --shutdown` from PowerShell, then re-run "
                "the pipeline.", self.wsl_distro,
            )
            return False
        except (FileNotFoundError, OSError) as e:
            self.log.error("  │   Could not invoke wsl: %s", e)
            return False

    # ─── Path translation (Windows → WSL) ────────────────────────────────

    _DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/](.*)$")

    def _to_wsl_path(self, p: Path) -> str | None:
        """Return the `/mnt/<drive>/...` form of a Windows path."""
        # Prefer wslpath — it handles UNC paths and unusual drive letters.
        try:
            res = subprocess.run(
                ["wsl", "-d", self.wsl_distro, "--", "wslpath", "-a", str(p)],
                capture_output=True, text=True, timeout=10,
            )
            if res.returncode == 0:
                translated = res.stdout.strip()
                if translated:
                    return translated
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass

        # Manual fallback: C:\foo\bar → /mnt/c/foo/bar
        s = str(p)
        m = self._DRIVE_RE.match(s)
        if not m:
            return None
        drive, rest = m.group(1).lower(), m.group(2).replace("\\", "/")
        return f"/mnt/{drive}/{rest}"

    # ─── Parallel log parsing ─────────────────────────────────────────────

    def _parse_all_logs_parallel(self, log_dir: Path) -> dict:
        result: dict = {}

        def parse_one(log_name: str):
            path = log_dir / log_name
            if not path.exists():
                return None
            rows = self._parse_tsv_limited(path)
            if rows:
                return log_name, rows
            return None

        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = [ex.submit(parse_one, name) for name in ZEEK_LOGS]
            for f in futures:
                try:
                    res = f.result(timeout=60)
                except Exception as e:
                    self.log.warning("  │   Zeek log parse failed: %s", e)
                    continue
                if res:
                    result[res[0]] = res[1]
        return result

    @staticmethod
    def _parse_tsv_limited(path: Path, limit: int = 50_000) -> list[dict]:
        rows: list[dict] = []
        fields: list[str] = []

        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f):
                    if i >= limit:
                        break
                    line = line.rstrip("\n")
                    if line.startswith("#fields"):
                        fields = line.split("\t")[1:]
                        continue
                    if line.startswith("#") or not line or not fields:
                        continue
                    parts = line.split("\t")
                    row = {}
                    for i, fname in enumerate(fields):
                        raw = parts[i] if i < len(parts) else ""
                        # Zeek TSV sentinels:
                        #   "-"        → field unset
                        #   "(empty)"  → set/vector field is empty
                        # Both should normalize to None (or [] for set fields,
                        # but the consumer projects sets — None is fine here).
                        if raw == "-" or raw == "(empty)":
                            row[fname] = None
                        else:
                            row[fname] = raw
                    rows.append(row)
        except OSError:
            return []
        return rows

    def _summarise(self, logs: dict) -> None:
        for name, rows in logs.items():
            self.log.info("  │   Zeek: %s → %d records", name, len(rows))
        for row in logs.get("http.log", [])[:3]:
            self.log.info(
                "  │     HTTP %s %s%s",
                row.get("method", "-"),
                row.get("host", "-"),
                row.get("uri", "-"),
            )
        queried = {r.get("query") for r in logs.get("dns.log", []) if r.get("query")}
        if queried:
            self.log.info("  │   DNS queries: %d unique", len(queried))

    # ─── Misc helpers ─────────────────────────────────────────────────────

    @staticmethod
    def _clean_stderr(s: str) -> str:
        """Strip interleaved NULs (WSL emits UTF-16) and collapse whitespace."""
        if not s:
            return ""
        s = s.replace("\x00", "")
        return " ".join(s.split())

    # ─── Binary resolution ────────────────────────────────────────────────

    @staticmethod
    def _resolve_binary(binary: str) -> str | None:
        p = Path(binary)
        if p.is_absolute() and p.exists():
            return str(p)
        return shutil.which(binary)
