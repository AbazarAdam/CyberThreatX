"""
Alert Correlation Module for CyberThreatX
Groups related low-level alerts into incidents to cut noise and surface multi-stage attacks.

Detections (all evaluated on *event time*, so batch-ingested log files correlate correctly):
  * Brute force      - repeated failed-logon / T1110 detections on one host
  * Attack chain     - several ATT&CK tactics observed on one host within a time window
  * Detection burst  - the same rule firing many times on one host

The engine is idempotent: re-running it updates existing incidents instead of duplicating them.
"""

import json
import logging
from datetime import datetime
from typing import Dict, List, Any, Optional

import config
import db
import mitre

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def parse_ts(value: Any) -> Optional[datetime]:
    """Parses the many timestamp shapes found in alerts into a naive datetime."""
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    for candidate in (text, text.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt.replace(tzinfo=None)
        except ValueError:
            continue
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            return datetime.strptime(text[:26], fmt)
        except ValueError:
            continue
    return None


def _int_setting(key: str, default: int, db_path: str) -> int:
    try:
        return max(1, int(db.get_setting(key, default, db_path)))
    except (TypeError, ValueError):
        return default


class CorrelationEngine:
    """Handles alert correlation and deduplication."""

    def __init__(self, db_path: str = config.DB_PATH):
        self.db_path = db_path
        self.window = _int_setting("correlation_window", getattr(config, "DEFAULT_TIME_WINDOW", 300), db_path)
        self.threshold = _int_setting("correlation_threshold", 5, db_path)
        self.chain_window = _int_setting("chain_window", 1800, db_path)
        self.burst_threshold = _int_setting("burst_threshold", 10, db_path)
        self.touched = {"created": 0, "updated": 0}

    # ------------------------------------------------------------------ helpers
    def _load_alerts(self) -> List[Dict[str, Any]]:
        with db.get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, timestamp, created_at, rule_name, severity, computer, mitre_technique, mitre_tactic "
                "FROM alerts WHERE status != 'false_positive'"
            ).fetchall()
        alerts = []
        for r in rows:
            a = dict(r)
            a["_t"] = parse_ts(a["timestamp"]) or parse_ts(a["created_at"]) or datetime.now()
            alerts.append(a)
        return alerts

    @staticmethod
    def _clusters(alerts: List[Dict[str, Any]], gap_seconds: int) -> List[List[Dict[str, Any]]]:
        """Session clustering: a new cluster starts when the gap to the previous alert exceeds the window."""
        clusters: List[List[Dict[str, Any]]] = []
        for a in sorted(alerts, key=lambda x: (x["_t"], x["id"])):
            if clusters and (a["_t"] - clusters[-1][-1]["_t"]).total_seconds() <= gap_seconds:
                clusters[-1].append(a)
            else:
                clusters.append([a])
        return clusters

    @staticmethod
    def _worst(alerts: List[Dict[str, Any]]) -> str:
        return max((a["severity"] for a in alerts), key=lambda s: SEVERITY_RANK.get(s, 0), default="medium")

    def _upsert(self, kind: str, name: str, description: str, severity: str, cluster: List[Dict[str, Any]]) -> None:
        ids = [a["id"] for a in cluster]
        host = cluster[0]["computer"]
        group_key = f"{kind}:{host}:{ids[0]}"
        payload = {
            "correlation_name": name,
            "description": description,
            "severity": severity,
            "start_time": cluster[0]["_t"].isoformat(),
            "end_time": cluster[-1]["_t"].isoformat(),
            "group_key": group_key,
            "contributing_alert_ids": json.dumps(ids),
        }
        if db.correlation_exists(group_key, self.db_path):
            db.update_correlation_content(group_key, payload, self.db_path)
            self.touched["updated"] += 1
        else:
            payload["status"] = "new"
            db.insert_correlation_alert(payload, self.db_path)
            self.touched["created"] += 1
            logger.info(f"[!] Created Correlation: {name} ({len(ids)} alerts)")

    # --------------------------------------------------------------- detections
    def run_correlations(self) -> Dict[str, int]:
        """Executes all correlation passes and returns counts of created/updated incidents."""
        by_host: Dict[str, List[Dict[str, Any]]] = {}
        for a in self._load_alerts():
            by_host.setdefault(a["computer"], []).append(a)

        for host, host_alerts in by_host.items():
            self.detect_brute_force(host, host_alerts)
            self.detect_attack_chain(host, host_alerts)
            self.detect_burst(host, host_alerts)
        return dict(self.touched)

    def detect_brute_force(self, host: str, alerts: List[Dict[str, Any]]) -> None:
        def looks_like_bf(a):
            name = (a["rule_name"] or "").lower()
            return (a["mitre_technique"] or "").upper().startswith("T1110") or any(
                w in name for w in ("brute", "failed logon", "failed login", "failure", "password spray")
            )

        for cluster in self._clusters([a for a in alerts if looks_like_bf(a)], self.window):
            if len(cluster) >= self.threshold:
                span = int((cluster[-1]["_t"] - cluster[0]["_t"]).total_seconds()) or 1
                self._upsert(
                    "bf", "Potential Brute Force Attack",
                    f"{len(cluster)} authentication-failure detections on {host} within {span}s.",
                    "high", cluster,
                )

    def detect_attack_chain(self, host: str, alerts: List[Dict[str, Any]]) -> None:
        for cluster in self._clusters(alerts, self.chain_window):
            tactics: List[str] = []
            for a in cluster:
                t = a["mitre_tactic"] or mitre.tactic_for(a["mitre_technique"])
                if t and t not in tactics:
                    tactics.append(t)
            tactics.sort(key=lambda t: mitre.TACTIC_ORDER.get(t, 99))
            if len(tactics) >= 2 and len(cluster) >= 3:
                worst = self._worst(cluster)
                severity = "critical" if len(tactics) >= 4 or worst == "critical" else "high"
                chain = " → ".join(mitre.tactic_label(t) for t in tactics)
                self._upsert(
                    "chain", "Multi-Stage Attack Chain",
                    f"{len(cluster)} detections on {host} span {len(tactics)} ATT&CK tactics: {chain}.",
                    severity, cluster,
                )

    def detect_burst(self, host: str, alerts: List[Dict[str, Any]]) -> None:
        by_rule: Dict[str, List[Dict[str, Any]]] = {}
        for a in alerts:
            by_rule.setdefault(a["rule_name"], []).append(a)
        for rule, group in by_rule.items():
            for cluster in self._clusters(group, self.window):
                if len(cluster) >= self.burst_threshold:
                    self._upsert(
                        "burst", f"Detection Burst: {rule}",
                        f"Rule '{rule}' fired {len(cluster)} times on {host} in quick succession.",
                        self._worst(cluster), cluster,
                    )


def run_correlation_cycle(db_path: str = config.DB_PATH) -> Dict[str, int]:
    """Entry point used by the watcher, scanner and dashboard."""
    engine = CorrelationEngine(db_path)
    try:
        return engine.run_correlations()
    except Exception as e:  # never let correlation break ingestion
        logger.error(f"Correlation error: {e}")
        return {"created": 0, "updated": 0}
