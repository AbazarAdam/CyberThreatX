# Release Notes - CyberThreatX v1.2

## Upgrading from v1.1
1. Pull or copy the new code. Keep your `config.py`, databases and `.venv`.
2. Start with `python run_all.py` (or `start_cyberthreatx.bat` on Windows). The database migrates itself on first start.
3. Sign in (`admin` / `changeme` on a fresh database) and change the default password under **Profile**.
4. No new Python dependencies are required.

## Verification checklist
- [ ] Login page loads and sign-in works; the default-password warning appears until changed.
- [ ] Dashboard KPIs, charts and **Scan Now** work; the notification bell opens without errors.
- [ ] **Settings** tabs switch (General, API Integrations, Detection Engine, Notification Prefs) and `/settings#api` opens the right tab.
- [ ] Set a monitored folder in Settings → General; `run_all.py` logs `Now watching: <folder>` within a few seconds.
- [ ] Drop an `.evtx` file into that folder (or use **Ingest → Upload**): alerts appear and a re-scan creates no duplicates.
- [ ] **Correlations** lists incidents and their detail pages open.
- [ ] **ATT&CK** matrix highlights techniques seen in alerts; tactic/technique filters work on Alerts.
- [ ] Alert triage: status change, assignment, comment, bulk action, filtered CSV export.
- [ ] Profile password change, Users add/edit/delete (last admin protected), Audit log entries recorded.

## Data note
Alerts created by older, over-broad rule versions may remain in an existing database. Use **Settings → Detection Engine → Maintenance** to preview and (optionally) flag them as false positives. Nothing is deleted.

## Known limitations
- SQLite is the only supported database.
- Containment actions (isolate host, kill process) only send a webhook request; a receiver must be configured.
- OTX is the only live threat-intel provider (VirusTotal is scaffolded in config).
