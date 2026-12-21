"""
Anomaly scoring engine for CyberThreatX.

Produces a 0.0 - 1.0 anomaly score for every detection using lightweight, explainable statistics:

  * Novelty   - a (host, rule) pair that has never fired before is unusual; the score decays
                logarithmically as the pair becomes routine.
  * Timing    - activity in the small hours or on weekends is weighted higher.
  * Severity  - high / critical rules nudge the score up so triage ordering stays sensible.

Counts come from the alerts table (cached in memory and refreshed periodically), so scoring is
cheap even when ingesting very large log files.  No heavy ML dependency is required.
"""

import logging
import math
import threading
import time
from datetime import datetime
from typing import Dict, Any, Optional, Tuple

import db
import config

logger = logging.getLogger(__name__)

_CACHE_TTL_SECONDS = 300
_lock = threading.Lock()
_counts: Dict[Tuple[str, str], int] = {}
_loaded_at = 0.0
_loaded_db: Optional[str] = None


def _load_counts(db_path: str) -> None:
    global _counts, _loaded_at, _loaded_db
    with db.get_connection(db_path) as conn:
        rows = conn.execute("SELECT computer, rule_name, COUNT(*) AS n FROM alerts GROUP BY computer, rule_name").fetchall()
    _counts = {(r["computer"], r["rule_name"]): r["n"] for r in rows}
    _loaded_at = time.time()
    _loaded_db = db_path


class MLEngine:
    """Explainable anomaly scorer with a statistical baseline."""

    SEVERITY_BONUS = {"critical": 0.15, "high": 0.1, "medium": 0.0, "low": -0.05}

    def __init__(self, db_path: str = config.DB_PATH):
        self.db_path = db_path

    def baseline_activity(self) -> int:
        """Rebuilds the per-host/per-rule baseline table used for reporting. Returns rows written."""
        with db.get_connection(self.db_path) as conn:
            rows = conn.execute("SELECT computer, rule_name, COUNT(*) AS cnt FROM alerts GROUP BY computer, rule_name").fetchall()
            for r in rows:
                conn.execute(
                    "INSERT OR REPLACE INTO event_baseline (computer, event_type, average_count, peak_count) VALUES (?, ?, ?, ?)",
                    (r["computer"], r["rule_name"], r["cnt"] / 7.0, r["cnt"]),
                )
        _load_counts(self.db_path)
        return len(rows)

    def score_anomaly(self, event: Dict[str, Any], rule_name: str = None, computer: str = None,
                      severity: str = None, when: Optional[datetime] = None) -> float:
        """Calculates an anomaly score (0.0 normal .. 1.0 highly anomalous)."""
        try:
            computer = computer or event.get("computer") or event.get("Computer") or "Unknown"
            rule_name = rule_name or event.get("rule_name") or "Unknown"
            with _lock:
                if _loaded_db != self.db_path or time.time() - _loaded_at > _CACHE_TTL_SECONDS:
                    _load_counts(self.db_path)
                seen = _counts.get((computer, rule_name), 0)
                _counts[(computer, rule_name)] = seen + 1

            novelty = 0.7 / (1.0 + math.log1p(seen))
            score = novelty + self.SEVERITY_BONUS.get((severity or "").lower(), 0.0)

            when = when or datetime.now()
            if when.hour < 6 or when.weekday() >= 5:
                score += 0.15
            return round(max(0.0, min(1.0, score)), 2)
        except Exception as e:  # scoring must never break ingestion
            logger.error(f"Anomaly scoring error: {e}")
            return 0.1
