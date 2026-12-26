"""
Background scan manager for CyberThreatX.

Lets the web UI (and the file watcher) run detection over log files without blocking requests:

  * scan_directory() - process every new/changed .evtx/.json/.csv in the monitored folder
  * scan_file()      - process one specific file (used by the upload page)

Files that were already processed (same path, size and modification time) are skipped unless
``force`` is set, and identical alerts are never inserted twice, so re-scanning is always safe.
"""

import logging
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
import db

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS = ('.evtx', '.json', '.csv')

_jobs: Dict[str, Dict[str, Any]] = {}
_jobs_lock = threading.Lock()
_run_lock = threading.Lock()  # one scan at a time keeps SQLite writes calm


def list_log_files(directory: str) -> List[Path]:
    root = Path(directory)
    if not root.exists():
        return []
    return sorted(p for p in root.rglob('*') if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS)


def process_one_file(path: str, db_path: str, rules_folder: str, force: bool = False) -> Dict[str, Any]:
    """Runs detection over a single file. Returns stats (and skipped=True if already processed)."""
    p = Path(path)
    st = p.stat()
    key = (str(p.resolve()), st.st_size, st.st_mtime)
    if not force and db.is_file_processed(*key, db_path=db_path):
        return {'file': p.name, 'skipped': True, 'total_events': 0, 'alerts_generated': 0, 'duplicates': 0}

    from detect import process_evtx_file, process_generic_log_file
    ext = p.suffix.lower()
    if ext == '.evtx':
        stats = process_evtx_file(str(p), db_path=db_path, rules_folder=rules_folder, show_progress=False)
    else:
        stats = process_generic_log_file(str(p), db_path=db_path, rules_folder=rules_folder, file_type=ext[1:])
    db.mark_file_processed(*key, events=stats['total_events'], alerts=stats['alerts_generated'], db_path=db_path)
    return {'file': p.name, 'skipped': False, 'duplicates': 0, **stats}


def finalize(db_path: str, rules_folder: str) -> Dict[str, int]:
    """Post-processing after ingestion: tactic backfill, anomaly baseline and correlation."""
    import correlation
    import sigma_loader
    try:
        rules = [sigma_loader.get_rule_metadata(r) for r in sigma_loader.load_sigma_rules(rules_folder)]
        tactic_by_title = {r['title']: r['mitre_tactics'][0] for r in rules if r.get('mitre_tactics')}
        db.backfill_alert_tactics(tactic_by_title, db_path)
    except Exception as e:
        logger.warning(f"Tactic backfill skipped: {e}")
    return correlation.run_correlation_cycle(db_path)


def _run(job_id: str, files: List[Path], db_path: str, rules_folder: str, force: bool, user_id: Optional[int]) -> None:
    job = _jobs[job_id]
    with _run_lock:
        job['status'] = 'running'
        for f in files:
            job['current'] = f.name
            try:
                res = process_one_file(str(f), db_path, rules_folder, force)
            except Exception as e:
                logger.error(f"Scan error in {f}: {e}")
                res = {'file': f.name, 'error': str(e), 'skipped': False, 'total_events': 0, 'alerts_generated': 0}
            job['results'].append(res)
            job['done'] += 1
            job['events'] += res.get('total_events', 0)
            job['alerts'] += res.get('alerts_generated', 0)
        job['current'] = 'Correlating alerts'
        corr = finalize(db_path, rules_folder)
        job['incidents'] = corr.get('created', 0)
        job['finished'] = time.time()
        failed = [r for r in job['results'] if r.get('error')]
        job['status'] = 'failed' if failed and len(failed) == len(job['results']) else 'completed'
        job['current'] = ''
        skipped = sum(1 for r in job['results'] if r.get('skipped'))
        msg = (f"Scan finished: {job['alerts']} new alert(s) from {job['events']} events "
               f"in {job['total'] - skipped} file(s)" + (f", {skipped} unchanged file(s) skipped" if skipped else ""))
        if job['incidents']:
            msg += f", {job['incidents']} new incident(s)"
        job['message'] = msg
    try:
        if job['status'] == 'failed' or notify_enabled('notify_scan', db_path):
            db.add_notification(user_id, msg, 'success' if job['status'] == 'completed' else 'danger', db_path)
        if job['incidents'] and notify_enabled('notify_incident', db_path):
            db.add_notification(None, f"{job['incidents']} new correlated incident(s) need review", 'warning', db_path)
    except Exception as e:
        logger.debug(f"Could not store scan notification: {e}")


def _start(files: List[Path], db_path: str, rules_folder: str, force: bool, user_id: Optional[int], label: str) -> Dict[str, Any]:
    with _jobs_lock:
        for existing in _jobs.values():
            if existing['status'] in ('queued', 'running'):
                return existing
        job_id = uuid.uuid4().hex[:8]
        job = {
            'id': job_id, 'label': label, 'status': 'queued', 'started': time.time(), 'finished': None,
            'total': len(files), 'done': 0, 'events': 0, 'alerts': 0, 'incidents': 0,
            'current': '', 'results': [], 'message': '',
        }
        _jobs[job_id] = job
        for old in sorted(_jobs, key=lambda k: _jobs[k]['started'])[:-10]:
            _jobs.pop(old, None)
    threading.Thread(target=_run, args=(job_id, files, db_path, rules_folder, force, user_id), daemon=True).start()
    return job


def get_watch_dir(db_path: str = config.DB_PATH) -> str:
    """Folder to monitor: the value saved in Settings, else config.MONITORED_LOGS_DIR."""
    saved = (db.get_setting('watch_dir', '', db_path) or '').strip()
    return saved or str(config.MONITORED_LOGS_DIR)


def notify_enabled(key: str, db_path: str = config.DB_PATH) -> bool:
    return str(db.get_setting(key, '1', db_path)) != '0'


def scan_directory(db_path: str = config.DB_PATH, directory: str = '',
                   rules_folder: str = config.SIGMA_RULES_DIR, force: bool = False,
                   user_id: Optional[int] = None) -> Dict[str, Any]:
    directory = directory or get_watch_dir(db_path)
    files = list_log_files(directory)
    folder_name = os.path.basename(directory.rstrip('/\\')) or directory
    return _start(files, db_path, rules_folder, force, user_id, f"Scan {folder_name}")


def scan_file(path: str, db_path: str = config.DB_PATH, rules_folder: str = config.SIGMA_RULES_DIR,
              user_id: Optional[int] = None) -> Dict[str, Any]:
    return _start([Path(path)], db_path, rules_folder, True, user_id, f"Analyze {os.path.basename(path)}")


def get_job(job_id: str) -> Optional[Dict[str, Any]]:
    return _jobs.get(job_id)


def latest_job() -> Optional[Dict[str, Any]]:
    if not _jobs:
        return None
    return max(_jobs.values(), key=lambda j: j['started'])


def revalidate_alerts(db_path: str = config.DB_PATH, rules_folder: str = config.SIGMA_RULES_DIR,
                      user_id: Optional[int] = None, apply: bool = False) -> Dict[str, Any]:
    """Re-evaluates stored alerts against the *current* Sigma rules.

    Alerts whose raw event no longer matches the rule that raised them (for example, alerts created by
    an older, over-broad version of a rule) are reported and, when ``apply`` is set, marked
    ``false_positive`` with an explanatory note. Nothing is ever deleted.
    """
    import json
    import sigma_backend
    paths = [str(p) for p in list(Path(rules_folder).rglob('*.yml')) + list(Path(rules_folder).rglob('*.yaml'))]
    compiled = sigma_backend.compile_sigma_rules_from_files(paths)
    matchers: Dict[str, list] = {}
    for rule_dict, matcher in compiled:
        matchers.setdefault(rule_dict.get('title', ''), []).append(matcher)

    stale: List[Dict[str, Any]] = []
    checked = 0
    with db.get_connection(db_path) as conn:
        rows = conn.execute("SELECT id, rule_name, raw_event, status FROM alerts WHERE status != 'false_positive'").fetchall()
    for r in rows:
        checked += 1
        ms = matchers.get(r['rule_name'])
        try:
            event = json.loads(r['raw_event'])
        except (TypeError, ValueError):
            continue
        if ms is None:
            reason = 'rule no longer exists'
        elif not any(m(event) for m in ms):
            reason = 'event no longer matches rule logic'
        else:
            continue
        stale.append({'id': r['id'], 'rule_name': r['rule_name'], 'reason': reason})

    changed = 0
    if apply and stale:
        with db.get_connection(db_path) as conn:
            for s in stale:
                conn.execute("UPDATE alerts SET status = 'false_positive' WHERE id = ?", (s['id'],))
                conn.execute("INSERT INTO alert_comments (alert_id, user_id, comment) VALUES (?, ?, ?)",
                             (s['id'], user_id, f"Auto-flagged by re-validation: {s['reason']}."))
                changed += 1
            db.log_action(user_id, 'revalidate', 'alert', None, f"{changed} alerts flagged false_positive", db_path, conn=conn)
    by_rule: Dict[str, int] = {}
    for s in stale:
        by_rule[s['rule_name']] = by_rule.get(s['rule_name'], 0) + 1
    return {'checked': checked, 'stale': len(stale), 'changed': changed, 'by_rule': by_rule}
