"""Checks every bundled Sigma rule, so a rule that can never fire fails the build."""

from pathlib import Path

import pytest
import yaml

from sigma_backend import SimpleSigmaBackend

RULES = sorted((Path(__file__).resolve().parent.parent / 'sigma_rules').rglob('*.yml'))


def matching_event(detection):
    """Builds an event that satisfies every selection of a rule."""
    event = {}
    for name, selection in detection.items():
        if name == 'condition':
            continue
        fields = selection[0] if isinstance(selection, list) else selection
        for key, expected in fields.items():
            field = key.partition('|')[0]
            value = str(expected[0] if isinstance(expected, list) else expected).replace('*', 'x')
            event[field] = f'{event[field]} {value}' if field in event else value
    return event


def load(path):
    text = path.read_text(encoding='utf-8')
    return yaml.safe_load(text), SimpleSigmaBackend().compile_rule_from_yaml(text)


def test_bundled_rule_count():
    assert len(RULES) == 88


def test_rule_ids_are_unique():
    ids = [yaml.safe_load(path.read_text(encoding='utf-8'))['id'] for path in RULES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize('path', RULES, ids=lambda path: path.stem)
def test_rule_fires_on_matching_event_only(path):
    rule, matches = load(path)
    assert matches(matching_event(rule['detection']))
    assert not matches({'EventID': 0, 'Image': 'C:\\Windows\\notepad.exe', 'CommandLine': 'notepad.exe notes.txt'})


@pytest.mark.parametrize('name, image, command', [
    ('proc_creation_disable_firewall', r'C:\Windows\System32\netsh.exe',
     'netsh advfirewall set allprofiles state off'),
    ('proc_creation_taskkill_disable_security', r'C:\Windows\System32\taskkill.exe',
     'taskkill /f /im msmpeng.exe'),
])
def test_rules_that_used_to_be_dead(name, image, command):
    _, matches = load(next(path for path in RULES if path.stem == name))
    assert matches({'EventID': 1, 'Image': image, 'CommandLine': command})
    assert not matches({'EventID': 1, 'Image': image, 'CommandLine': 'help'})


def sysmon(event_id, **data):
    """An event shaped like the ones the EVTX parser produces."""
    return {'EventID': event_id, 'Channel': 'Microsoft-Windows-Sysmon/Operational', 'EventData': data}


POWERSHELL = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'


@pytest.mark.parametrize('name, event', [
    ('gen_registry_registry___disable_uac',
     sysmon(13, TargetObject=r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA')),
    ('gen_registry_registry___new_service_creation',
     sysmon(13, TargetObject=r'HKLM\System\CurrentControlSet\Services\evil\ImagePath')),
    ('gen_registry_registry_persistence___run_key',
     sysmon(13, TargetObject=r'HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run\evil')),
    ('gen_sysmon_sysmon___clipboard_change_detected', sysmon(24, Image=r'C:\Windows\explorer.exe')),
    ('gen_sysmon_sysmon___dns_query_to_suspect_domain', sysmon(22, QueryName='login.example.xyz')),
    ('gen_sysmon_sysmon___named_pipe_creation', sysmon(17, PipeName=r'\psexecsvc')),
    ('gen_sysmon_sysmon___network_connection_to_rare_port', sysmon(3, DestinationPort='4444')),
    ('gen_powershell_powershell_iex_usage', sysmon(1, Image=POWERSHELL, CommandLine='powershell.exe iex $payload')),
    # PowerShell hidden behind another program, taken from a real attack sample
    ('gen_powershell_powershell_iex_usage',
     sysmon(1, Image=r'C:\Windows\System32\wscript.exe', CommandLine='wscript.exe icon.ico "powershell -c IEX ($x)"')),
    ('log_cleared', {'EventID': 1102, 'Channel': 'Security', 'EventData': {}}),
    ('bits_client_activity', {'EventID': 3, 'Channel': 'Microsoft-Windows-Bits-Client/Operational', 'EventData': {}}),
])
def test_rules_match_real_event_shapes(name, event):
    _, matches = load(next(path for path in RULES if path.stem == name))
    assert matches(event)


@pytest.mark.parametrize('event', [
    sysmon(1, Image=r'C:\Windows\System32\notepad.exe', CommandLine='notepad.exe notes.txt'),
    sysmon(1, Image=POWERSHELL, CommandLine='powershell.exe Get-Date'),
    sysmon(3, Image=r'C:\Windows\System32\svchost.exe', DestinationPort='443'),
    {'EventID': 1, 'Image': r'C:\Windows\System32\notepad.exe', 'CommandLine': 'notepad.exe'},
])
def test_ordinary_activity_raises_no_alert(event):
    assert [path.stem for path in RULES if load(path)[1](event)] == []


def test_registry_rules_use_single_backslashes():
    """Registry paths in events never contain a doubled backslash, so such a rule could not match."""
    registry = [path for path in RULES if path.parent.name == 'registry']
    assert registry
    for path in registry:
        for selection in load(path)[0]['detection'].values():
            if isinstance(selection, dict):
                targets = selection['TargetObject|contains']
                for target in targets if isinstance(targets, list) else [targets]:
                    assert '\\\\' not in target, path.stem


def test_broken_condition_never_matches():
    rule = 'title: Broken\ndetection:\n  selection:\n    EventID: 1\n  condition: selection and\n'
    assert not SimpleSigmaBackend().compile_rule_from_yaml(rule)({'EventID': 1})
