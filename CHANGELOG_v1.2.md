# Changelog - CyberThreatX v1.2

## [v1.2.0] - 2026-12-21

### Fixed
- `/api/notifications` returned HTTP 500 (database path passed as the `limit` argument).
- Dashboard **Scan Now** button had no handler and `/api/scan` was a mock; it now runs real background scans with progress.
- "Last 24 Hours" KPI showed the medium-severity count; it now counts alerts from the last 24 hours.
- Correlation only looked at the last 10 minutes of insertion time and never produced incidents; incident detail pages returned 404.
- Profile and Settings were mocks ("Saved (Mock)"); they now persist real changes.
- Alerts were always assigned to user id 1; assignment now uses the selected analyst.
- CSV export ignored active filters (now honoured, with a spreadsheet formula-injection guard); `/api/stats` required no login.
- `critical` severity had no styling; ATT&CK links used the wrong URL form (`T1059.001` vs `T1059/001`).
- Quick-response buttons only showed `alert()`; dead footer/notification links removed.
- CSS forced all text white, a global `* {margin:0;padding:0}` reset broke Bootstrap, the SOC tip card was unreadable, an unclosed `</pre` broke the rules YAML modal, duplicate CSS blocks removed.
- 45 of 88 Sigma rules and 91 stored alerts had no ATT&CK technique; all rules now map to a tactic.
- ML anomaly score was a constant; threat intel treated `powershell.exe` as a domain and spawned a thread per alert even without an API key.
- `run_all.py` could raise `NameError` on shutdown.
- Low-contrast text (Timestamp column, table headers, muted text) raised to comfortable contrast.
- Settings section links (General / API / Detection / Notifications) did nothing; they are now working tabs.

### Added
- **MITRE ATT&CK matrix** page and tactic/technique filters (`mitre.py`).
- **Ingest** page: upload, folder scan, progress, history; duplicate-safe re-scans (`scanner.py`).
- **Configurable monitored folder** from Settings; the watcher follows it live. Recursive watching and rename handling.
- **Correlation engine rewrite**: brute force, multi-stage attack chain, detection burst; idempotent, tunable.
- **Explainable anomaly scoring** (novelty, severity, off-hours).
- Alert **filters, search, sorting, pagination, bulk triage**, comments, history, related alerts, working response actions with optional webhook.
- **Settings** (tabbed), **Profile**, **Users**, **Audit log** pages; notification preferences.
- Stale-alert **re-validation** tool (non-destructive).
- CSRF protection, login rate limiting, safe `next` redirects, persisted secret key, default-password warning.
- Redesigned dark UI with local vendored Bootstrap, Chart.js, icons and fonts (offline-capable).
- `start_cyberthreatx.bat` Windows launcher.

### Changed
- Database auto-migrates on start (new columns, `settings` and `processed_files` tables, indexes). No manual step required; no new dependencies.
- `tqdm` is optional in `detect.py`.

## Detection fixes (26 December 2026)

Checked against 2,167 events from the public [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) set. Rule matches fell from 1,174 to 361 because false alerts were removed; no genuine match was lost in that sample.

### Fixed
- Conditions mixing `and` with `all of` never matched, so "Disabling Windows Firewall" and "Taskkill Execution to Disable Security Software" could not fire. `not a and b` was also read as `not (a and b)`. Conditions now go through a real parser (`sigma_condition.py`).
- "Clipboard Change Detected" fired on every process start (Sysmon event 1). It now uses event 24.
- Rules now respect their log source, so the BITS rule no longer fires on Sysmon network events.
- Nine PowerShell rules fired on any use of `powershell.exe`. They now also need the suspicious keyword.
- Six registry rules contained doubled backslashes and could not match real paths.
- The DNS, rare port and named pipe rules looked at the wrong event or field.
- Three rules shared an ID with another rule, so the Rules page showed the wrong YAML.
- `scanner.py` used syntax that needs Python 3.12, so the Docker image (Python 3.11) could not start.
- When rules of equal severity match, the alert now uses one that names an ATT&CK technique.

### Added
- Automated tests, run by GitHub Actions on every push.

### After updating
Older false alerts stay in your database. Use **Settings → Detection Engine → Maintenance** to preview and flag them.
