"""
ml_feedback.py
──────────────
SQLite-backed store for analyst corrections to the domain classifier
(:mod:`analyzer.domain_classifier`). Drives the active-learning loop
described in roadmap item 3.2: the dashboard sends one POST per 👍/👎
click; the nightly retraining script reads this DB, weights every
feedback row 5× when fitting the new XGBoost model.

Schema
──────
One row per (domain, analyst). A second click by the same analyst
overwrites the previous label (so they can correct themselves without
inflating the count). Different analysts disagreeing produces multiple
rows — the retraining script can average / vote / weight per analyst as
its policy evolves.

    CREATE TABLE ml_feedback (
        domain          TEXT NOT NULL,
        label           TEXT NOT NULL,         -- TRUSTED / SUSPICIOUS / MALICIOUS
        analyst         TEXT NOT NULL,         -- free-form ID; "anon" if absent
        original_label  TEXT,                  -- what the model predicted
        original_score  REAL,                  -- model risk_score at the time
        confirmed       INTEGER NOT NULL,      -- 1 = 👍 (label matched), 0 = 👎
        submitted_at    TEXT NOT NULL,
        PRIMARY KEY (domain, analyst)
    )

The ``confirmed`` flag is convenient for stats: model accuracy ≈
``SUM(confirmed) / COUNT(*)`` over recent rows. As the model retrains
on feedback, that ratio should climb — convergence in one number.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


VALID_LABELS = ("TRUSTED", "SUSPICIOUS", "MALICIOUS")


class MLFeedbackStore:
    """Thread-safe wrapper. Cheap to construct — keep one per process
    or rebuild on every request; the sqlite open is sub-millisecond."""

    def __init__(self, config: dict, logger: Optional[logging.Logger] = None,
                 output_dir: Optional[Path] = None):
        self.log = (logger or logging.getLogger(__name__)).getChild("MLFeedback")
        cfg = (config or {}).get("ml_feedback", {}) or {}
        default_db = (output_dir or Path("output")) / "ml_feedback.sqlite"
        path = Path(cfg.get("cache_path") or default_db)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False,
                                   isolation_level=None)
        self._lock = threading.Lock()
        self._init_schema()
        self.path = path

    def _init_schema(self):
        with self._lock:
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS ml_feedback (
                    domain         TEXT NOT NULL,
                    label          TEXT NOT NULL,
                    analyst        TEXT NOT NULL,
                    original_label TEXT,
                    original_score REAL,
                    confirmed      INTEGER NOT NULL DEFAULT 0,
                    submitted_at   TEXT NOT NULL,
                    PRIMARY KEY (domain, analyst)
                )
            """)
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS ml_feedback_domain "
                "ON ml_feedback(domain)"
            )
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS ml_feedback_submitted "
                "ON ml_feedback(submitted_at)"
            )

    # ── writes ─────────────────────────────────────────────────

    def submit(self, *,
               domain: str,
               label: str,
               analyst: str = "anon",
               original_label: Optional[str] = None,
               original_score: Optional[float] = None) -> dict:
        """Upsert one feedback row. ``confirmed`` is derived: 1 when the
        analyst's label matches what the model predicted, 0 otherwise.
        Returns the stored row as a dict (for the API response)."""
        d = (domain or "").strip().lower()
        if not d:
            raise ValueError("domain is required")
        L = (label or "").strip().upper()
        if L not in VALID_LABELS:
            raise ValueError(f"label must be one of {VALID_LABELS}, got {L!r}")
        a = (analyst or "anon").strip() or "anon"
        OL = (original_label or "").strip().upper() or None
        confirmed = 1 if (OL is not None and OL == L) else 0
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._db.execute("""
                INSERT INTO ml_feedback
                  (domain, label, analyst, original_label, original_score,
                   confirmed, submitted_at)
                VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(domain, analyst) DO UPDATE SET
                  label          = excluded.label,
                  original_label = excluded.original_label,
                  original_score = excluded.original_score,
                  confirmed      = excluded.confirmed,
                  submitted_at   = excluded.submitted_at
            """, (d, L, a, OL, original_score, confirmed, now))
        return {
            "domain": d, "label": L, "analyst": a,
            "original_label": OL, "original_score": original_score,
            "confirmed": bool(confirmed), "submitted_at": now,
        }

    # ── reads ──────────────────────────────────────────────────

    def get_for_domain(self, domain: str) -> list[dict]:
        d = (domain or "").strip().lower()
        if not d:
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT domain, label, analyst, original_label, "
                "       original_score, confirmed, submitted_at "
                "FROM ml_feedback WHERE domain=? ORDER BY submitted_at DESC",
                (d,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def list_recent(self, limit: int = 200) -> list[dict]:
        """Recent feedback rows, newest first. Used by the dashboard's
        feedback panel."""
        with self._lock:
            rows = self._db.execute(
                "SELECT domain, label, analyst, original_label, "
                "       original_score, confirmed, submitted_at "
                "FROM ml_feedback ORDER BY submitted_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def export_training_rows(self) -> list[dict]:
        """All current feedback rows, used by the retraining script.
        Schema is intentionally minimal: domain + label + weight hint."""
        with self._lock:
            rows = self._db.execute(
                "SELECT domain, label FROM ml_feedback"
            ).fetchall()
        return [{"domain": d, "label": L} for d, L in rows]

    def stats(self) -> dict:
        """Single-number convergence summary: how often the model's
        prediction matched the analyst's correction. Higher = better."""
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*), SUM(confirmed) FROM ml_feedback"
            ).fetchone()
            by_label = self._db.execute(
                "SELECT label, COUNT(*) FROM ml_feedback GROUP BY label"
            ).fetchall()
        total = int(row[0] or 0)
        confirmed = int(row[1] or 0)
        return {
            "total":             total,
            "confirmed":         confirmed,
            "corrected":         max(0, total - confirmed),
            "model_accuracy":    (confirmed / total) if total else None,
            "label_distribution": {L: int(n) for L, n in by_label},
        }

    @staticmethod
    def _row_to_dict(r) -> dict:
        return {
            "domain":         r[0],
            "label":          r[1],
            "analyst":        r[2],
            "original_label": r[3],
            "original_score": r[4],
            "confirmed":      bool(r[5]),
            "submitted_at":   r[6],
        }
