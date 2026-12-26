"""End-to-end checks of ingestion and the web app."""

import json
import re

import pytest

import config
import dashboard
import db
import detect


@pytest.fixture(scope='module')
def alerts(tmp_path_factory):
    log = tmp_path_factory.mktemp('logs') / 'events.json'
    log.write_text('\n'.join(json.dumps(event) for event in [
        {'EventID': 1, 'Computer': 'PC-1', 'TimeCreated': '2026-01-05T10:00:00Z',
         'Image': r'C:\Windows\System32\netsh.exe', 'CommandLine': 'netsh advfirewall set allprofiles state off'},
        {'EventID': 1, 'Computer': 'PC-1', 'TimeCreated': '2026-01-05T10:01:00Z',
         'Image': r'C:\Windows\notepad.exe', 'CommandLine': 'notepad.exe'},
    ]), encoding='utf-8')
    run = lambda: detect.process_generic_log_file(str(log), config.DB_PATH, config.SIGMA_RULES_DIR, 'json')
    return run(), run()


@pytest.fixture()
def client(alerts):
    db.init_db(config.DB_PATH)
    if not db.get_user_by_username('tester', config.DB_PATH):
        db.create_user('tester', 'Test-Only-Pass-1', 'admin', config.DB_PATH)
    dashboard.app.config['TESTING'] = True
    return dashboard.app.test_client()


def login(client):
    page = client.get('/login').get_data(as_text=True)
    token = re.search(r'name="[^"]*csrf[^"]*"[^>]*value="([^"]+)"', page)
    field = re.search(r'name="([^"]*csrf[^"]*)"', page)
    data = {'username': 'tester', 'password': 'Test-Only-Pass-1'}
    if token and field:
        data[field.group(1)] = token.group(1)
    return client.post('/login', data=data)


def test_detection_creates_one_alert_and_skips_duplicates(alerts):
    first, second = alerts
    assert (first['total_events'], first['alerts_generated']) == (2, 1)
    assert (second['alerts_generated'], second['duplicates']) == (0, 1)


def test_alert_prefers_the_rule_that_names_a_technique():
    rule = {'level': 'medium', 'description': '', 'mitre_tactics': ['persistence']}
    results = [{**rule, 'title': 'Generic', 'mitre_techniques': []},
               {**rule, 'title': 'Specific', 'mitre_techniques': ['T1547.001']}]
    alert = detect.create_alert({'EventID': 13}, results)
    assert (alert['rule_name'], alert['mitre_technique']) == ('Specific', 'T1547.001')


@pytest.mark.parametrize('path', ['/', '/alerts', '/rules', '/settings', '/export/alerts'])
def test_pages_require_login(client, path):
    response = client.get(path)
    assert response.status_code == 302 and '/login' in response.headers['Location']


def test_login_without_csrf_token_is_rejected(client):
    response = client.post('/login', data={'username': 'tester', 'password': 'Test-Only-Pass-1'})
    assert response.status_code in (400, 403)


def test_each_rule_shows_its_own_yaml(client):
    login(client)
    dashboard.ACTIVE_RULES or client.get('/rules')
    for rule in dashboard.ACTIVE_RULES:
        body = client.get(f"/api/rules/yaml/{rule['id']}").get_json()
        assert rule['title'] in body['yaml'], rule['title']


def test_every_page_renders_after_login(client):
    assert login(client).status_code == 302
    for path in ['/', '/alerts', '/correlations', '/mitre', '/rules', '/ingest', '/settings', '/users', '/audit', '/profile']:
        assert client.get(path).status_code == 200, path
    assert 'Disabling Windows Firewall' in client.get('/alerts').get_data(as_text=True)
