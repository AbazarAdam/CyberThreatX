"""
Flask Web Dashboard for CyberThreatX
Web interface for alert triage, incidents, ATT&CK coverage, log ingestion and administration.
"""

import csv
import hmac
import io
import json
import logging
import math
import os
import platform
import secrets
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests
from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from flask_login import current_user, login_required, login_user, logout_user
from werkzeug.utils import secure_filename

import auth
import config
import correlation
import db
import mitre
import scanner
import sigma_loader

# Configure logging
logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL, logging.INFO),
    format=config.LOG_FORMAT,
    datefmt=config.LOG_DATEFMT
)
logger = logging.getLogger(__name__)

STARTED_AT = time.time()
DB_PATH = config.DB_PATH
ALLOWED_ROLES = ('admin', 'analyst')
STATUS_LABELS = {'new': 'New', 'in_progress': 'Investigating', 'closed': 'Closed', 'false_positive': 'False positive'}


def _secret_key() -> str:
    """Uses the configured secret, or generates and persists a random one when left at the placeholder."""
    key = config.SECRET_KEY
    if key and key != 'your-secret-key-here':
        return key
    key_file = Path(config.BASE_DIR) / '.secret_key'
    try:
        if key_file.exists():
            return key_file.read_text().strip()
        key = secrets.token_hex(32)
        key_file.write_text(key)
        return key
    except OSError:
        return secrets.token_hex(32)


app = Flask(__name__)
app.config['SECRET_KEY'] = _secret_key()
app.config['MAX_CONTENT_LENGTH'] = 256 * 1024 * 1024  # 256 MB uploads
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.json.sort_keys = False

# Global variable for rules (in a real app, this might be in a cache or DB)
ACTIVE_RULES = []


# ----------------------------------------------------------------------------
# Helpers, filters and security
# ----------------------------------------------------------------------------

def csrf_token() -> str:
    if '_csrf' not in session:
        session['_csrf'] = secrets.token_hex(24)
    return session['_csrf']


@app.before_request
def csrf_protect():
    """Rejects state-changing requests that do not carry the session's CSRF token."""
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        expected = session.get('_csrf', '')
        sent = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token') or ''
        if not expected or not hmac.compare_digest(expected, sent):
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': 'Session expired - reload the page and try again.'}), 400
            return render_template('404.html', code=400, title='Session expired',
                                   message='Your form session expired. Go back, reload the page and try again.'), 400


@app.context_processor
def inject_globals():
    """Expose app metadata and helpers to every template."""
    return {
        'app_title': config.APP_TITLE,
        'app_version': config.APP_VERSION,
        'csrf_token': csrf_token,
        'status_labels': STATUS_LABELS,
        'tactic_label': mitre.tactic_label,
        'tactic_names': mitre.TACTIC_NAMES,
        'attack_url': mitre.attack_url,
        'technique_info': mitre.technique_info,
        'refresh_seconds': _int_setting('refresh_interval', 30, 0, 3600),
        'default_password_warning': bool(session.get('default_pw')) and current_user.is_authenticated,
        'nav_new_incidents': _nav_new_incidents(),
    }


def _nav_new_incidents():
    """Badge count for the sidebar (new incidents); never breaks page rendering."""
    try:
        return db.count_correlations(DB_PATH, 'new') if current_user.is_authenticated else 0
    except Exception:
        return 0


@app.template_filter('ts')
def fmt_ts(value, length=19):
    """Formats ISO-ish timestamps as 'YYYY-MM-DD HH:MM:SS'."""
    if not value:
        return '-'
    return str(value).replace('T', ' ')[:length]


@app.template_filter('ago')
def fmt_ago(value):
    dt = correlation.parse_ts(value)
    if not dt:
        return '-'
    secs = (datetime.utcnow() - dt).total_seconds()
    if secs < 0:
        return 'just now'
    for unit, size in (('d', 86400), ('h', 3600), ('m', 60)):
        if secs >= size:
            return f"{int(secs // size)}{unit} ago"
    return 'just now'


def _int_setting(key, default, lo, hi):
    try:
        return min(hi, max(lo, int(db.get_setting(key, default, DB_PATH))))
    except (TypeError, ValueError):
        return default


def _safe_next(target):
    """Only allow same-site relative redirects."""
    if target and target.startswith('/') and not target.startswith('//') and not urlparse(target).netloc:
        return target
    return None


def _admin_required():
    if not current_user.is_authenticated or current_user.role != 'admin':
        return False
    return True


def _json_admin_guard():
    if not _admin_required():
        return jsonify({'status': 'error', 'message': 'Admin access required'}), 403
    return None


def _to_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


FILTER_KEYS = ('severity', 'status', 'rule_name', 'computer', 'technique', 'tactic', 'assigned_to',
               'start_date', 'end_date', 'q')


def _filters_from_request():
    return {k: request.args.get(k, '').strip() for k in FILTER_KEYS if request.args.get(k, '').strip()}


OBSERVABLE_KEYS = [
    ('Image', 'Process'), ('processPath', 'Process path'), ('CommandLine', 'Command line'),
    ('ParentImage', 'Parent process'), ('ParentCommandLine', 'Parent command line'),
    ('User', 'User'), ('SubjectUserName', 'Subject user'), ('TargetUserName', 'Target user'),
    ('jobOwner', 'Job owner'), ('jobTitle', 'BITS job'), ('LogonType', 'Logon type'),
    ('TargetFilename', 'Target file'), ('TargetObject', 'Registry key'), ('Details', 'Registry value'),
    ('SourceIp', 'Source IP'), ('IpAddress', 'Source IP'), ('DestinationIp', 'Destination IP'),
    ('DestinationPort', 'Destination port'), ('DestinationHostname', 'Destination host'),
    ('ServiceName', 'Service'), ('Hashes', 'Hashes'), ('ProcessId', 'PID'),
    ('ScriptBlockText', 'Script block'), ('Provider', 'Provider'), ('Channel', 'Channel'),
]


def _find_key(obj, key):
    """Case-insensitive search for a key anywhere in a nested event."""
    key = key.lower()
    stack = [obj]
    while stack:
        cur = stack.pop(0)
        if isinstance(cur, dict):
            for k, v in cur.items():
                if str(k).lower() == key and v not in (None, '', {}):
                    return v
            stack.extend(v for v in cur.values() if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend(v for v in cur if isinstance(v, (dict, list)))
    return None


def extract_observables(raw_event):
    seen, out = set(), []
    for key, label in OBSERVABLE_KEYS:
        if label in seen:
            continue
        val = _find_key(raw_event, key)
        if val is None:
            continue
        text = val if isinstance(val, str) else json.dumps(val)
        seen.add(label)
        out.append({'label': label, 'value': text[:900] + ('…' if len(text) > 900 else ''),
                    'long': len(text) > 90 or '\n' in text})
    return out


def load_app_rules():
    """Loads Sigma rules into the dashboard memory cache and adds hit counts."""
    global ACTIVE_RULES
    try:
        raw_rules = sigma_loader.load_sigma_rules(config.SIGMA_RULES_DIR)
        ACTIVE_RULES = [sigma_loader.get_rule_metadata(r) for r in raw_rules]
        logger.info(f"[*] Loaded {len(ACTIVE_RULES)} rules for dashboard")
    except Exception as e:
        logger.error(f"[!] Error loading rules for dashboard: {e}")
        ACTIVE_RULES = []


def _rule_hits():
    with db.get_connection(DB_PATH) as conn:
        return {r['rule_name']: r['n'] for r in conn.execute("SELECT rule_name, COUNT(*) AS n FROM alerts GROUP BY rule_name")}


# ----------------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------------

_failed_logins = {}


def _login_blocked(ip):
    now = time.time()
    attempts = [t for t in _failed_logins.get(ip, []) if now - t < 300]
    _failed_logins[ip] = attempts
    return len(attempts) >= 8


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page."""
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        ip = request.remote_addr or 'unknown'
        if _login_blocked(ip):
            flash('Too many failed attempts. Please wait a few minutes and try again.', 'danger')
            return render_template('login.html'), 429
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        user = db.verify_user(username, password, DB_PATH)

        if user:
            _failed_logins.pop(ip, None)
            login_user(auth.User(user), remember=bool(request.form.get('remember')))
            session['default_pw'] = (user['role'] == 'admin' and password == config.ADMIN_DEFAULT_PASS)
            db.log_action(user['id'], 'login', 'user', user['id'], f"Signed in from {ip}", DB_PATH)
            flash(f"Welcome back, {user['username']}!", 'success')
            return redirect(_safe_next(request.args.get('next')) or url_for('index'))
        _failed_logins.setdefault(ip, []).append(time.time())
        flash('Invalid username or password.', 'danger')

    return render_template('login.html')


@app.route('/logout', methods=['GET', 'POST'])
@login_required
def logout():
    """Logout action."""
    db.log_action(current_user.id, 'logout', 'user', current_user.id, None, DB_PATH)
    logout_user()
    session.pop('default_pw', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# ----------------------------------------------------------------------------
# Dashboard
# ----------------------------------------------------------------------------

@app.route('/')
@login_required
def index():
    """Dashboard home page with KPIs, charts and recent alerts."""
    data = db.get_dashboard_data(DB_PATH)
    recent_alerts = db.get_alerts(limit=8, db_path=DB_PATH)
    incidents = db.get_correlations(DB_PATH, limit=4)
    rule_health = {
        'count': len(ACTIVE_RULES),
        'status': 'Healthy' if len(ACTIVE_RULES) > 0 else 'No Rules Loaded'
    }
    return render_template('index.html', stats=data, recent_alerts=recent_alerts,
                           incidents=incidents, rule_health=rule_health,
                           last_job=scanner.latest_job())


@app.route('/api/dashboard')
@login_required
def api_dashboard():
    """JSON feed behind the dashboard auto-refresh."""
    return jsonify(db.get_dashboard_data(DB_PATH))


@app.route('/api/stats')
@login_required
def api_stats():
    """API endpoint for statistics (for auto-refresh)."""
    return jsonify(db.get_stats(DB_PATH))


@app.route('/health')
def health():
    """Unauthenticated liveness probe (no sensitive data)."""
    try:
        total = db.get_stats(DB_PATH)['total_alerts']
        ok = True
    except Exception:
        total, ok = None, False
    return jsonify({'status': 'ok' if ok else 'degraded', 'version': config.APP_VERSION,
                    'rules_loaded': len(ACTIVE_RULES), 'alerts': total,
                    'uptime_seconds': int(time.time() - STARTED_AT)}), (200 if ok else 503)


# ----------------------------------------------------------------------------
# Alerts
# ----------------------------------------------------------------------------

@app.route('/alerts')
@login_required
def alerts():
    """Alerts list page with filtering, sorting and pagination."""
    filters = _filters_from_request()
    sort = request.args.get('sort', 'newest')
    per_page = _to_int(request.args.get('per_page'), 25)
    per_page = per_page if per_page in (10, 25, 50, 100) else 25
    page = max(1, _to_int(request.args.get('page'), 1))

    total_count = db.get_alert_count(filters=filters, db_path=DB_PATH)
    total_pages = max(1, math.ceil(total_count / per_page))
    page = min(page, total_pages)
    alerts_list = db.get_alerts(filters=filters, limit=per_page, offset=(page - 1) * per_page,
                                db_path=DB_PATH, sort=sort)

    with db.get_connection(DB_PATH) as conn:
        computers = [r['computer'] for r in conn.execute("SELECT DISTINCT computer FROM alerts ORDER BY computer")]
    users = {u['id']: u['username'] for u in db.list_users(DB_PATH)}

    # Querystring without page, for pagination / sort links
    base_args = {k: v for k, v in request.args.items() if k != 'page' and v}

    return render_template(
        'alerts.html', alerts=alerts_list, filters=filters, sort=sort, per_page=per_page,
        available_rules=db.get_unique_rules(DB_PATH), computers=computers, users=users,
        tactics=mitre.TACTICS, page=page, total_pages=total_pages, total_count=total_count,
        base_args=base_args, rank_start=(page - 1) * per_page + 1
    )


@app.route('/alerts/bulk', methods=['POST'])
@login_required
def alerts_bulk():
    """Bulk status change from the alerts table."""
    ids = [i for i in (_to_int(x) for x in request.form.getlist('alert_ids')) if i]
    status = request.form.get('bulk_status', '')
    if not ids:
        flash('Select at least one alert first.', 'warning')
    elif status not in db.VALID_STATUSES:
        flash('Choose a valid status.', 'warning')
    else:
        changed = db.bulk_update_status(ids, status, current_user.id, DB_PATH)
        flash(f"{changed} alert(s) marked as {STATUS_LABELS[status].lower()}.", 'success')
    return redirect(_safe_next(request.form.get('return_to')) or url_for('alerts'))


@app.route('/alert/<int:alert_id>')
@login_required
def alert_detail(alert_id):
    """Alert detail page."""
    alert = db.get_alert_by_id(alert_id, DB_PATH)
    if not alert:
        return render_template('404.html', code=404, title='Alert not found',
                               message=f'There is no alert with ID #{alert_id}.'), 404

    ti_data = []
    if alert.get('threat_intel'):
        try:
            ti_data = json.loads(alert['threat_intel'])
        except ValueError:
            pass

    technique = mitre.technique_info(alert.get('mitre_technique'))
    tactic = alert.get('mitre_tactic') or technique['tactic']
    users = db.list_users(DB_PATH)

    incidents = db.get_incidents_for_alert(alert_id, DB_PATH)

    return render_template(
        'alert_detail.html', alert=alert, raw_event_json=json.dumps(alert['raw_event'], indent=2, default=str),
        comments=db.get_alert_comments(alert_id, DB_PATH), threat_intel=ti_data,
        observables=extract_observables(alert['raw_event']), related=db.get_related_alerts(alert, 8, DB_PATH),
        history=db.get_alert_history(alert_id, 20, DB_PATH), users=users, tech_info=technique,
        tactic=tactic, incidents=incidents,
        assignee=next((u['username'] for u in users if u['id'] == alert.get('assigned_to')), None)
    )


@app.route('/alert/<int:alert_id>/triage', methods=['POST'])
@login_required
def alert_triage(alert_id):
    """Update alert status, assignment or add a note."""
    if not db.get_alert_by_id(alert_id, DB_PATH):
        abort(404)
    status = request.form.get('status')
    assigned_to = request.form.get('assigned_to')
    comment = (request.form.get('comment') or '').strip()
    done = []

    if status:
        if status not in db.VALID_STATUSES:
            flash('Invalid status.', 'danger')
            return redirect(url_for('alert_detail', alert_id=alert_id))
        db.update_alert_status(alert_id, status, current_user.id, DB_PATH)
        done.append('status')

    if assigned_to is not None and 'assigned_to' in request.form:
        if assigned_to == '':
            db.unassign_alert(alert_id, current_user.id, DB_PATH)
        elif db.get_user_by_id(_to_int(assigned_to, -1), DB_PATH):
            db.assign_alert(alert_id, int(assigned_to), current_user.id, DB_PATH)
        done.append('assignment')

    if comment:
        db.add_alert_comment(alert_id, current_user.id, comment[:4000], DB_PATH)
        done.append('note')

    flash('Alert updated.' if done else 'Nothing to update.', 'success' if done else 'info')
    return redirect(url_for('alert_detail', alert_id=alert_id))


def _send_webhook(payload):
    url = (db.get_setting('webhook_url', '', DB_PATH) or '').strip()
    if not url.lower().startswith(('http://', 'https://')):
        return None
    try:
        r = requests.post(url, json=payload, timeout=6)
        return r.status_code < 400
    except requests.RequestException as e:
        logger.warning(f"Webhook failed: {e}")
        return False


@app.route('/alert/<int:alert_id>/respond', methods=['POST'])
@login_required
def alert_respond(alert_id):
    """Response actions: escalate to incident, request containment, mark false positive."""
    alert = db.get_alert_by_id(alert_id, DB_PATH)
    if not alert:
        abort(404)
    action = request.form.get('action')
    uid = current_user.id

    if action == 'false_positive':
        db.update_alert_status(alert_id, 'false_positive', uid, DB_PATH)
        db.add_alert_comment(alert_id, uid, 'Marked as false positive.', DB_PATH)
        flash('Alert marked as false positive.', 'success')
    elif action == 'escalate':
        key = f"manual:{alert_id}"
        if db.correlation_exists(key, DB_PATH):
            flash('This alert has already been escalated to an incident.', 'info')
        else:
            when = (correlation.parse_ts(alert['timestamp']) or datetime.now()).isoformat()
            db.insert_correlation_alert({
                'correlation_name': f"Escalated: {alert['rule_name']}",
                'description': f"Manually escalated by {current_user.username} from alert #{alert_id} on {alert['computer']}.",
                'severity': alert['severity'], 'start_time': when, 'end_time': when, 'group_key': key,
                'contributing_alert_ids': json.dumps([alert_id]), 'status': 'new'
            }, DB_PATH)
            db.update_alert_status(alert_id, 'in_progress', uid, DB_PATH)
            db.add_alert_comment(alert_id, uid, 'Escalated to incident.', DB_PATH)
            flash('Escalated - a new incident was created.', 'success')
    elif action in ('isolate_host', 'kill_process'):
        what = (f"isolate host {alert['computer']}" if action == 'isolate_host'
                else f"terminate the suspicious process on {alert['computer']}")
        sent = _send_webhook({'event': 'containment_request', 'action': action, 'alert_id': alert_id,
                              'host': alert['computer'], 'rule': alert['rule_name'], 'severity': alert['severity'],
                              'requested_by': current_user.username})
        suffix = {True: ' Webhook delivered.', False: ' Webhook delivery failed.', None: ' (No webhook configured - recorded only.)'}[sent]
        db.add_alert_comment(alert_id, uid, f"Containment requested: {what}.{suffix}", DB_PATH)
        db.log_action(uid, f'request_{action}', 'alert', alert_id, what, DB_PATH)
        if alert['status'] == 'new':
            db.update_alert_status(alert_id, 'in_progress', uid, DB_PATH)
        flash(f"Containment request recorded: {what}.{suffix}", 'warning' if sent is not True else 'success')
    else:
        flash('Unknown action.', 'danger')
    return redirect(url_for('alert_detail', alert_id=alert_id))


# ----------------------------------------------------------------------------
# Incidents (correlations)
# ----------------------------------------------------------------------------

@app.route('/correlations')
@login_required
def correlations():
    """List all correlated incidents."""
    status = request.args.get('status', '')
    corrs = db.get_correlations(DB_PATH, limit=500, status=status or None)
    for c in corrs:
        try:
            c['alert_count'] = len(json.loads(c.get('contributing_alert_ids') or '[]'))
        except ValueError:
            c['alert_count'] = 0
        host = (c.get('group_key') or '').split(':')
        c['host'] = host[1] if len(host) > 2 else ''
    return render_template('correlations.html', correlations=corrs, status_filter=status,
                           counts={s: db.count_correlations(DB_PATH, s) for s in ('new', 'investigating', 'resolved')},
                           settings=db.get_settings(DB_PATH))


@app.route('/correlations/run', methods=['POST'])
@login_required
def correlations_run():
    res = correlation.run_correlation_cycle(DB_PATH)
    db.log_action(current_user.id, 'run_correlation', 'system', None, json.dumps(res), DB_PATH)
    flash(f"Correlation complete: {res['created']} new, {res['updated']} refreshed incident(s).", 'success')
    return redirect(url_for('correlations'))


@app.route('/correlation/<int:corr_id>')
@login_required
def correlation_detail(corr_id):
    """Correlation detail page."""
    corr = db.get_correlation_by_id(corr_id, DB_PATH)
    if not corr:
        return render_template('404.html', code=404, title='Incident not found',
                               message=f'There is no incident with ID #{corr_id}.'), 404
    alert_ids = json.loads(corr['contributing_alert_ids'] or '[]')
    contributing = [a for a in (db.get_alert_by_id(i, DB_PATH) for i in alert_ids) if a]
    contributing.sort(key=lambda a: str(a['timestamp']))
    tactics = []
    for a in contributing:
        t = a.get('mitre_tactic') or mitre.tactic_for(a.get('mitre_technique'))
        if t and t not in tactics:
            tactics.append(t)
    tactics.sort(key=lambda t: mitre.TACTIC_ORDER.get(t, 99))
    hosts = sorted({a['computer'] for a in contributing})
    return render_template('correlation_detail.html', correlation=corr, alerts=contributing,
                           tactics=tactics, hosts=hosts)


@app.route('/correlation/<int:corr_id>/status', methods=['POST'])
@login_required
def correlation_status(corr_id):
    status = request.form.get('status')
    if status not in ('new', 'investigating', 'resolved'):
        flash('Invalid status.', 'danger')
    elif not db.get_correlation_by_id(corr_id, DB_PATH):
        abort(404)
    else:
        db.update_correlation_status(corr_id, status, DB_PATH)
        db.log_action(current_user.id, 'incident_status', 'incident', corr_id, f"Status -> {status}", DB_PATH)
        flash(f"Incident marked as {status}.", 'success')
    return redirect(url_for('correlation_detail', corr_id=corr_id))


# ----------------------------------------------------------------------------
# MITRE ATT&CK and Sigma rules
# ----------------------------------------------------------------------------

@app.route('/mitre')
@login_required
def mitre_matrix():
    """ATT&CK matrix: detection coverage (rules) and observed activity (alerts)."""
    observed = db.get_mitre_counts(DB_PATH)
    rule_coverage = {}
    for r in ACTIVE_RULES:
        for t in r['mitre_techniques']:
            rule_coverage.setdefault(t, []).append(r['title'])

    columns = {slug: {} for slug, _ in mitre.TACTICS}
    for tid in set(observed) | set(rule_coverage):
        info = mitre.technique_info(tid)
        slug = info['tactic']
        if slug is None:
            continue
        columns[slug][tid] = {
            'id': tid, 'name': info['name'] or tid, 'alerts': observed.get(tid, {}).get('count', 0),
            'max_sev': observed.get(tid, {}).get('max_sev'), 'rules': rule_coverage.get(tid, [])
        }

    with db.get_connection(DB_PATH) as conn:
        tactic_counts = {r['t']: r['n'] for r in conn.execute(
            "SELECT mitre_tactic AS t, COUNT(*) AS n FROM alerts GROUP BY mitre_tactic")}
    rules_by_tactic = {}
    for r in ACTIVE_RULES:
        for t in r['mitre_tactics'][:1]:
            rules_by_tactic[t] = rules_by_tactic.get(t, 0) + 1

    matrix = []
    for slug, name in mitre.TACTICS:
        cells = sorted(columns[slug].values(), key=lambda c: (-c['alerts'], c['id']))
        matrix.append({'slug': slug, 'name': name, 'cells': cells, 'alerts': tactic_counts.get(slug, 0),
                       'rules': rules_by_tactic.get(slug, 0)})
    total_tech = sum(len(c['cells']) for c in matrix)
    hit_tech = sum(1 for c in matrix for x in c['cells'] if x['alerts'])
    return render_template('mitre.html', matrix=matrix, total_tech=total_tech, hit_tech=hit_tech,
                           unclassified=tactic_counts.get('', 0) + tactic_counts.get(None, 0))


@app.route('/rules')
@login_required
def rules():
    """Page displaying all active Sigma rules."""
    hits = _rule_hits()
    rules_view = [{**r, 'hits': hits.get(r['title'], 0)} for r in ACTIVE_RULES]
    return render_template('rules.html', rules=rules_view, tactics=mitre.TACTICS)


@app.route('/api/rules/yaml/<string:rule_id>')
@login_required
def get_rule_yaml(rule_id):
    """Fetch the YAML content of a specific Sigma rule."""
    for rule in ACTIVE_RULES:
        if rule['id'] == rule_id:
            return jsonify({'status': 'success', 'yaml': rule.get('yaml', '# YAML content not available.')})
    return jsonify({'status': 'error', 'message': 'Rule not found'}), 404


@app.route('/api/rules/reload', methods=['POST'])
@login_required
def api_rules_reload():
    guard = _json_admin_guard()
    if guard:
        return guard
    load_app_rules()
    try:
        import detect
        detect._COMPILED_RULES_CACHE = None
    except Exception:
        pass
    return jsonify({'status': 'success', 'message': f'Reloaded {len(ACTIVE_RULES)} Sigma rules', 'count': len(ACTIVE_RULES)})


# ----------------------------------------------------------------------------
# Ingestion / scanning
# ----------------------------------------------------------------------------

def _job_json(job):
    if not job:
        return None
    return {k: job[k] for k in ('id', 'label', 'status', 'total', 'done', 'events', 'alerts', 'incidents',
                                'current', 'message')} | {
        'elapsed': round((job['finished'] or time.time()) - job['started'], 1),
        'results': job['results'][-12:]
    }


@app.route('/ingest')
@login_required
def ingest():
    """Log ingestion page: upload files, scan the monitored folder, see recent results."""
    watch = Path(scanner.get_watch_dir(DB_PATH))
    files = []
    for p in scanner.list_log_files(str(watch)):
        st = p.stat()
        files.append({'name': str(p.relative_to(watch)), 'size': st.st_size,
                      'mtime': datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M'),
                      'processed': db.is_file_processed(str(p.resolve()), st.st_size, st.st_mtime, DB_PATH)})
    return render_template('ingest.html', files=files, watch_dir=str(watch), job=_job_json(scanner.latest_job()),
                           history=db.list_processed_files(10, DB_PATH))


@app.route('/api/scan', methods=['POST'])
@login_required
def api_scan():
    """Starts a background scan of the monitored folder."""
    force = request.form.get('force') == '1' or (request.is_json and (request.get_json(silent=True) or {}).get('force'))
    job = scanner.scan_directory(DB_PATH, scanner.get_watch_dir(DB_PATH), config.SIGMA_RULES_DIR,
                                 force=bool(force), user_id=current_user.id)
    db.log_action(current_user.id, 'scan', 'system', None, f"Scan started ({job['total']} files)", DB_PATH)
    return jsonify({'status': 'success', 'message': f"Scan started for {job['total']} file(s)", 'job': _job_json(job)})


@app.route('/api/scan/<job_id>')
@login_required
def api_scan_status(job_id):
    job = scanner.get_job(job_id)
    if not job:
        return jsonify({'status': 'error', 'message': 'Unknown job'}), 404
    return jsonify({'status': 'success', 'job': _job_json(job)})


@app.route('/api/scan/latest')
@login_required
def api_scan_latest():
    return jsonify({'status': 'success', 'job': _job_json(scanner.latest_job())})


@app.route('/api/ingest/upload', methods=['POST'])
@login_required
def api_ingest_upload():
    """Accepts an .evtx/.json/.csv upload and analyses it in the background."""
    f = request.files.get('logfile')
    if not f or not f.filename:
        return jsonify({'status': 'error', 'message': 'Choose a log file first.'}), 400
    name = secure_filename(f.filename)
    ext = os.path.splitext(name)[1].lower()
    if ext not in scanner.SUPPORTED_EXTENSIONS:
        return jsonify({'status': 'error', 'message': 'Unsupported file type. Use .evtx, .json (JSON lines) or .csv.'}), 400
    upload_dir = Path(scanner.get_watch_dir(DB_PATH)) / 'uploads'
    upload_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    dest = upload_dir / f"{stamp}_{name}"
    f.save(dest)
    job = scanner.scan_file(str(dest), DB_PATH, config.SIGMA_RULES_DIR, current_user.id)
    if job['label'] != f"Analyze {dest.name}":
        return jsonify({'status': 'error', 'message': 'A scan is already running. The file was saved and will be included in the next scan.'}), 409
    db.log_action(current_user.id, 'upload', 'system', None, f"Uploaded {name}", DB_PATH)
    return jsonify({'status': 'success', 'message': f"Analyzing {name}…", 'job': _job_json(job)})


@app.route('/api/maintenance/revalidate', methods=['POST'])
@login_required
def api_revalidate():
    """Re-checks stored alerts against current rules (admin). apply=1 flags stale ones as false positives."""
    guard = _json_admin_guard()
    if guard:
        return guard
    apply = request.form.get('apply') == '1'
    res = scanner.revalidate_alerts(DB_PATH, config.SIGMA_RULES_DIR, current_user.id, apply=apply)
    if apply:
        correlation.run_correlation_cycle(DB_PATH)
    return jsonify({'status': 'success', **res})


# ----------------------------------------------------------------------------
# Notifications
# ----------------------------------------------------------------------------

@app.route('/api/notifications')
@login_required
def api_notifications():
    """Fetch user notifications."""
    return jsonify(db.get_notifications(current_user.id, 15, DB_PATH))


@app.route('/api/notifications/read', methods=['POST'])
@login_required
def api_notifications_read():
    db.mark_notifications_as_read(current_user.id, DB_PATH)
    return jsonify({'status': 'success'})


@app.route('/api/notifications/clear', methods=['POST'])
@login_required
def api_notifications_clear():
    db.clear_notifications(current_user.id, DB_PATH)
    return jsonify({'status': 'success'})


# ----------------------------------------------------------------------------
# Profile, settings, users, audit
# ----------------------------------------------------------------------------

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    """User profile: change username and/or password (current password required)."""
    user_data = db.get_user_by_id(current_user.id, DB_PATH)
    if request.method == 'POST':
        current_pw = request.form.get('current_password') or ''
        new_username = (request.form.get('username') or '').strip()
        new_pw = request.form.get('new_password') or ''
        confirm = request.form.get('confirm_password') or ''

        if not db.verify_user(user_data['username'], current_pw, DB_PATH):
            flash('Current password is incorrect.', 'danger')
        elif new_pw and len(new_pw) < 8:
            flash('New password must be at least 8 characters.', 'danger')
        elif new_pw and new_pw != confirm:
            flash('New passwords do not match.', 'danger')
        elif new_username and not (3 <= len(new_username) <= 32):
            flash('Username must be 3-32 characters.', 'danger')
        else:
            try:
                db.update_user(current_user.id, new_username if new_username != user_data['username'] else None,
                               new_pw or None, None, DB_PATH)
                db.log_action(current_user.id, 'profile_update', 'user', current_user.id, None, DB_PATH)
                if new_pw:
                    session.pop('default_pw', None)
                flash('Profile updated.', 'success')
                return redirect(url_for('profile'))
            except Exception as e:
                flash('That username is already taken.' if 'UNIQUE' in str(e) else f'Update failed: {e}', 'danger')
        user_data = db.get_user_by_id(current_user.id, DB_PATH)

    with db.get_connection(DB_PATH) as conn:
        mine = conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE assigned_to = ?", (current_user.id,)).fetchone()['n']
        notes = conn.execute("SELECT COUNT(*) AS n FROM alert_comments WHERE user_id = ?", (current_user.id,)).fetchone()['n']
    activity = [a for a in db.get_audit_log(8, 0, '', DB_PATH) if a['user_id'] == current_user.id][:8]
    return render_template('profile.html', user_data=user_data, assigned=mine, notes=notes, activity=activity)


SETTING_SPECS = {
    'correlation_window': (300, 30, 86400),
    'correlation_threshold': (5, 2, 1000),
    'chain_window': (1800, 60, 86400),
    'burst_threshold': (10, 3, 10000),
    'refresh_interval': (30, 0, 3600),
}


@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    """System settings page (admin only)."""
    if not _admin_required():
        flash('Permission denied. Admin access required.', 'danger')
        return redirect(url_for('index'))

    if request.method == 'POST':
        values, errors = {}, []
        for key, (default, lo, hi) in SETTING_SPECS.items():
            raw = (request.form.get(key) or '').strip()
            if raw == '':
                continue
            n = _to_int(raw)
            if n is None or not lo <= n <= hi:
                errors.append(f"{key.replace('_', ' ').title()} must be between {lo} and {hi}.")
            else:
                values[key] = n
        watch_raw = (request.form.get('watch_dir') or '').strip().strip('"')
        if watch_raw:
            try:
                wp = Path(os.path.expanduser(watch_raw))
                if not wp.is_absolute():
                    wp = Path(config.BASE_DIR) / wp
                wp.mkdir(parents=True, exist_ok=True)
                if not wp.is_dir() or not os.access(wp, os.R_OK):
                    raise OSError('not readable')
                values['watch_dir'] = str(wp.resolve())
            except (OSError, ValueError) as e:
                errors.append(f'Monitored folder is not usable ({e}).')
        else:
            values['watch_dir'] = ''
        for flag in ('notify_scan', 'notify_incident'):
            values[flag] = '1' if request.form.get(flag) else '0'
        webhook = (request.form.get('webhook_url') or '').strip()
        if webhook and not webhook.lower().startswith(('http://', 'https://')):
            errors.append('Webhook URL must start with http:// or https://')
        else:
            values['webhook_url'] = webhook
        key_in = (request.form.get('otx_api_key') or '').strip()
        if request.form.get('clear_otx') == '1':
            values['otx_api_key'] = ''
        elif key_in:
            values['otx_api_key'] = key_in
        if errors:
            for e in errors:
                flash(e, 'danger')
        else:
            db.set_settings(values, DB_PATH)
            db.log_action(current_user.id, 'settings_update', 'system', None,
                          ', '.join(k for k in values if k != 'otx_api_key'), DB_PATH)
            flash('Settings saved. New correlation values apply on the next correlation run.', 'success')
            return redirect(url_for('settings'))

    stored = db.get_settings(DB_PATH)
    current = {k: stored.get(k, str(v[0])) for k, v in SETTING_SPECS.items()}
    otx = stored.get('otx_api_key') or config.OTX_API_KEY
    sysinfo = {
        'Version': config.APP_TITLE, 'Python': platform.python_version(), 'Platform': platform.system(),
        'Database': DB_PATH, 'Database size': f"{os.path.getsize(DB_PATH) / 1024:.0f} KB" if os.path.exists(DB_PATH) else '-',
        'Monitored folder': scanner.get_watch_dir(DB_PATH), 'Sigma rules': f"{len(ACTIVE_RULES)} loaded",
        'Syslog listener': 'Enabled' if config.SYSLOG_ENABLED else 'Disabled',
        'Uptime': f"{int((time.time() - STARTED_AT) // 60)} min",
    }
    return render_template('settings.html', current=current, specs=SETTING_SPECS, sysinfo=sysinfo,
                           webhook=stored.get('webhook_url', ''), watch_dir=scanner.get_watch_dir(DB_PATH),
                           default_watch_dir=str(config.MONITORED_LOGS_DIR),
                           notify={k: stored.get(k, '1') != '0' for k in ('notify_scan', 'notify_incident')}, otx_set=bool(otx),
                           otx_hint=('••••' + otx[-4:]) if otx and len(otx) > 8 else ('set' if otx else ''))


@app.route('/users')
@login_required
def users():
    """User management page."""
    if not _admin_required():
        flash('Permission denied. Admin access required.', 'danger')
        return redirect(url_for('index'))
    with db.get_connection(DB_PATH) as conn:
        counts = {r['assigned_to']: r['n'] for r in conn.execute(
            "SELECT assigned_to, COUNT(*) AS n FROM alerts WHERE assigned_to IS NOT NULL GROUP BY assigned_to")}
    user_list = db.list_users(DB_PATH)
    for u in user_list:
        u['assigned'] = counts.get(u['id'], 0)
    return render_template('users.html', users=user_list)


def _admin_count():
    return sum(1 for u in db.list_users(DB_PATH) if u['role'] == 'admin')


@app.route('/api/users/add', methods=['POST'])
@login_required
def api_user_add():
    """Add a new user."""
    guard = _json_admin_guard()
    if guard:
        return guard
    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''
    role = request.form.get('role', 'analyst')
    if not 3 <= len(username) <= 32:
        return jsonify({'status': 'error', 'message': 'Username must be 3-32 characters'}), 400
    if len(password) < 8:
        return jsonify({'status': 'error', 'message': 'Password must be at least 8 characters'}), 400
    if role not in ALLOWED_ROLES:
        return jsonify({'status': 'error', 'message': 'Invalid role'}), 400
    try:
        uid = db.create_user(username, password, role, DB_PATH)
        db.log_action(current_user.id, 'user_create', 'user', uid, f"{username} ({role})", DB_PATH)
        return jsonify({'status': 'success', 'message': f'User {username} created successfully'})
    except Exception as e:
        msg = 'That username already exists' if 'UNIQUE' in str(e) else str(e)
        return jsonify({'status': 'error', 'message': msg}), 409


@app.route('/api/users/update/<int:user_id>', methods=['POST'])
@login_required
def api_user_update(user_id):
    """Update an existing user."""
    guard = _json_admin_guard()
    if guard:
        return guard
    target = db.get_user_by_id(user_id, DB_PATH)
    if not target:
        return jsonify({'status': 'error', 'message': 'User not found'}), 404
    username = (request.form.get('username') or '').strip() or None
    password = request.form.get('password') or None
    role = request.form.get('role') or None
    if username and not 3 <= len(username) <= 32:
        return jsonify({'status': 'error', 'message': 'Username must be 3-32 characters'}), 400
    if password and len(password) < 8:
        return jsonify({'status': 'error', 'message': 'Password must be at least 8 characters'}), 400
    if role and role not in ALLOWED_ROLES:
        return jsonify({'status': 'error', 'message': 'Invalid role'}), 400
    if role and role != 'admin' and target['role'] == 'admin' and _admin_count() <= 1:
        return jsonify({'status': 'error', 'message': 'Cannot demote the last administrator'}), 400
    try:
        db.update_user(user_id, username, password, role, DB_PATH)
        db.log_action(current_user.id, 'user_update', 'user', user_id, target['username'], DB_PATH)
        return jsonify({'status': 'success', 'message': 'User updated successfully'})
    except Exception as e:
        msg = 'That username already exists' if 'UNIQUE' in str(e) else str(e)
        return jsonify({'status': 'error', 'message': msg}), 409


@app.route('/api/users/delete/<int:user_id>', methods=['POST'])
@login_required
def api_user_delete(user_id):
    """Delete a user."""
    guard = _json_admin_guard()
    if guard:
        return guard
    if current_user.id == user_id:
        return jsonify({'status': 'error', 'message': 'You cannot delete your own account'}), 400
    target = db.get_user_by_id(user_id, DB_PATH)
    if not target:
        return jsonify({'status': 'error', 'message': 'User not found'}), 404
    if target['role'] == 'admin' and _admin_count() <= 1:
        return jsonify({'status': 'error', 'message': 'Cannot delete the last administrator'}), 400
    db.delete_user(user_id, DB_PATH)
    with db.get_connection(DB_PATH) as conn:
        conn.execute("UPDATE alerts SET assigned_to = NULL WHERE assigned_to = ?", (user_id,))
    db.log_action(current_user.id, 'user_delete', 'user', user_id, target['username'], DB_PATH)
    return jsonify({'status': 'success', 'message': 'User deleted successfully'})


@app.route('/audit')
@login_required
def audit():
    """Audit trail (admin only)."""
    if not _admin_required():
        flash('Permission denied. Admin access required.', 'danger')
        return redirect(url_for('index'))
    action = request.args.get('action', '')
    page = max(1, _to_int(request.args.get('page'), 1))
    per_page = 50
    total = db.get_audit_count(action, DB_PATH)
    return render_template('audit.html', entries=db.get_audit_log(per_page, (page - 1) * per_page, action, DB_PATH),
                           actions=db.get_audit_actions(DB_PATH), action=action, page=page,
                           total_pages=max(1, math.ceil(total / per_page)), total=total)


# ----------------------------------------------------------------------------
# Exports
# ----------------------------------------------------------------------------

def _stamp():
    return datetime.now().strftime('%Y%m%d_%H%M%S')


@app.route('/export/alerts')
@login_required
def export_alerts():
    """Export alerts as JSON based on current filters."""
    data = db.get_alerts(filters=_filters_from_request(), limit=50000, db_path=DB_PATH)
    return Response(json.dumps(data, indent=2, default=str), mimetype='application/json',
                    headers={'Content-Disposition': f'attachment; filename=cyberthreatx_alerts_{_stamp()}.json'})


@app.route('/export/alert/<int:alert_id>')
@login_required
def export_alert(alert_id):
    """Export a single alert as JSON."""
    alert = db.get_alert_by_id(alert_id, DB_PATH)
    if not alert:
        return jsonify({'error': 'Alert not found'}), 404
    return Response(json.dumps(alert, indent=2, default=str), mimetype='application/json',
                    headers={'Content-Disposition': f'attachment; filename=alert_{alert_id}.json'})


CSV_COLUMNS = ['id', 'timestamp', 'rule_name', 'severity', 'score', 'anomaly_score', 'status', 'assigned_to',
               'computer', 'event_id', 'mitre_tactic', 'mitre_technique', 'description', 'source_file', 'created_at']


@app.route('/export/alerts/csv')
@login_required
def export_alerts_csv():
    """Export alerts as CSV, honouring the same filters as the alerts page."""
    alerts_list = db.get_alerts(filters=_filters_from_request(), limit=50000, db_path=DB_PATH)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_COLUMNS)
    for a in alerts_list:
        # Neutralise spreadsheet formula injection in text fields
        writer.writerow([("'" + v if isinstance(v, str) and v[:1] in ('=', '+', '-', '@') else v)
                         for v in (a.get(c, '') for c in CSV_COLUMNS)])
    return Response('\ufeff' + out.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=cyberthreatx_alerts_{_stamp()}.csv'})


# ----------------------------------------------------------------------------
# Errors
# ----------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(error):
    if request.path.startswith('/api/'):
        return jsonify({'status': 'error', 'message': 'Not found'}), 404
    return render_template('404.html', code=404, title='Page not found',
                           message="The page you're looking for doesn't exist or was moved."), 404


@app.errorhandler(413)
def too_large(error):
    return jsonify({'status': 'error', 'message': 'File too large (limit 256 MB).'}), 413


@app.errorhandler(500)
def server_error(error):
    logger.exception("Unhandled error")
    if request.path.startswith('/api/'):
        return jsonify({'status': 'error', 'message': 'Internal server error'}), 500
    return render_template('404.html', code=500, title='Something went wrong',
                           message='An unexpected error occurred. Check the server log for details.'), 500


# ----------------------------------------------------------------------------
# Startup
# ----------------------------------------------------------------------------

_bootstrapped = False


def bootstrap():
    """Initialises DB, auth and rules once; schedules background tactic backfill + correlation."""
    global _bootstrapped
    if _bootstrapped:
        return
    _bootstrapped = True
    db.init_db(DB_PATH)
    auth.init_auth(app)
    load_app_rules()
    threading.Thread(target=scanner.finalize, args=(DB_PATH, config.SIGMA_RULES_DIR), daemon=True).start()


bootstrap()


def main():
    """Runs the Flask development server after initializing the environment."""
    logger.info("=" * 40)
    logger.info(f"🚀 {config.APP_TITLE} Web Dashboard")
    logger.info("=" * 40)
    logger.info(f"📊 Dashboard URL: http://localhost:{config.DASHBOARD_PORT}")
    logger.info(f"💾 Database: {DB_PATH}")
    logger.info("=" * 40)
    app.run(debug=config.DEBUG, host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT,
            use_reloader=config.DEBUG, threaded=True)


if __name__ == '__main__':
    main()
