# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args

from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_firewall_filter_rule as module

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)

INTERFACES = ['lan', 'wan', 'opt1']

DEFAULTS = {
    'enabled': '1', 'action': 'pass', 'quick': '1', 'interfacenot': '0', 'interface': '', 'direction': 'in',
    'ipprotocol': 'inet', 'protocol': 'any', 'source_net': 'any', 'source_not': '0', 'source_port': '',
    'destination_net': 'any', 'destination_not': '0', 'destination_port': '', 'gateway': '', 'log': '0',
    'categories': '', 'description': '', 'statetype': 'keep',
}


class FakeResponse:
    def __init__(self, payload):
        # Same encoding as OPNsense: htmlspecialchars($json, ENT_NOQUOTES).
        text = json.dumps(payload).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        self._body = text.encode('utf-8')
        self.status = 200

    def read(self):
        return self._body


def _options(all_keys, selected):
    out = dict((k, dict(value=k, selected=0)) for k in all_keys)
    out.update((k, dict(value=k, selected=1)) for k in selected)
    return out


def _split(text):
    return [v for v in text.split(',') if v]


class FakeFilterController:
    """In-memory imitation of the OPNsense firewall/filter API (opnsense/core 26.7 behaviour)."""

    def __init__(self):
        self.rules = {}
        self.legacy = []
        self.calls = []
        self.bodies = {}

    def add(self, **fields):
        rule = dict(DEFAULTS, sequence=str(self._next_sequence()))
        rule.update(fields)
        uuid = str(uuidlib.uuid4())
        self.rules[uuid] = rule
        return uuid

    def _next_sequence(self):
        return max([int(r['sequence']) for r in self.rules.values()] + [0]) + 1

    def _get(self, uuid):
        rule = self.rules.get(uuid)
        if not rule:
            return []
        categories = _split(rule['categories'])
        return dict(rule=dict(
            enabled=rule['enabled'], sequence=rule['sequence'], quick=rule['quick'],
            interfacenot=rule['interfacenot'], description=rule['description'],
            action=_options(['pass', 'block', 'reject'], [rule['action']]),
            interface=_options(INTERFACES, _split(rule['interface'])),
            direction=_options(['in', 'out', 'any'], [rule['direction']]),
            ipprotocol=_options(['inet', 'inet6', 'inet46'], [rule['ipprotocol']]),
            protocol=_options(['any', 'TCP', 'UDP'], [rule['protocol']]),
            source_net=rule['source_net'], source_not=rule['source_not'], source_port=rule['source_port'],
            destination_net=rule['destination_net'], destination_not=rule['destination_not'],
            destination_port=rule['destination_port'],
            gateway=_options(['', 'WAN_GW'], [rule['gateway']]),
            log=rule['log'],
            # An empty option list is encoded as [].
            categories=_options([], categories) if categories else [],
            statetype=_options(['keep', 'none'], [rule['statetype']]),
        ))

    def _save(self, uuid, body):
        rule = dict(self.rules.get(uuid) or dict(DEFAULTS, sequence=str(self._next_sequence())))
        rule.update(body['rule'])
        if any(i not in INTERFACES for i in _split(rule['interface'])):
            return dict(result='failed', validations={'rule.interface': 'Option not in list.'})
        self.rules[uuid] = rule
        return dict(result='saved', uuid=uuid)

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/firewall/filter/', 1)[1]
        action, dummy, arg = path.partition('/')
        body = json.loads(data) if data else None
        self.calls.append((method, action))
        self.bodies[action] = body

        if action == 'searchRule':
            rows = [dict(uuid=u, description=r['description'], legacy=False) for u, r in self.rules.items()]
            return FakeResponse(dict(rows=rows + self.legacy, total=len(rows) + len(self.legacy)))
        if action == 'getRule':
            return FakeResponse(self._get(arg))
        if action == 'addRule':
            return FakeResponse(self._save(str(uuidlib.uuid4()), body))
        if action == 'setRule':
            return FakeResponse(self._save(arg, body))
        if action == 'delRule':
            return FakeResponse(dict(result='deleted' if self.rules.pop(arg, None) else 'not found'))
        if action == 'apply':
            return FakeResponse(dict(status='OK\n\n'))
        raise AssertionError('unexpected call %s %s' % (method, path))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST' and c[1] != 'searchRule']


@pytest.fixture
def fake(monkeypatch):
    controller = FakeFilterController()
    monkeypatch.setattr(opnsense, 'open_url', controller)
    return controller


def run(capsys, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.main()
    return json.loads(capsys.readouterr().out)


def test_create_with_defaults(fake, capsys):
    fake.add(description='other', sequence='7')
    result = run(capsys, description='Web & <in>', interface=['wan', 'lan'], protocol='TCP', destination_port='443')
    assert result['changed'] is True
    rule = result['rule']
    assert rule['sequence'] == 8
    assert rule['interface'] == ['lan', 'wan']
    assert rule['source_net'] == ['any']
    assert rule['action'] == 'pass'
    assert rule['gateway'] == ''
    assert rule['categories'] == []
    assert rule['description'] == 'Web & <in>'
    stored = fake.rules[rule['uuid']]
    assert stored['interface'] == 'lan,wan'
    assert 'sequence' not in fake.bodies['addRule']['rule']  # Chosen by the firewall.
    assert ('POST', 'apply') in fake.calls


def test_idempotent(fake, capsys):
    fake.add(description='web', interface='lan', source_net='10.0.0.1,10.0.0.0/24', protocol='TCP')
    result = run(capsys, description='web', interface=['lan'], source_net=['10.0.0.0/24', '10.0.0.1', '10.0.0.1'],
                 protocol='TCP')
    assert result['changed'] is False
    assert not fake.writes()


def test_update_keeps_unset_and_unmanaged_fields(fake, capsys):
    uuid = fake.add(description='web', log='1', gateway='WAN_GW', statetype='none', sequence='40')
    result = run(capsys, _ansible_diff=True, description='web', action='block')
    assert result['changed'] is True
    assert result['diff']['before']['action'] == 'pass'
    assert result['diff']['after']['action'] == 'block'
    assert result['rule']['log'] is True
    assert result['rule']['gateway'] == 'WAN_GW'
    assert result['rule']['sequence'] == 40
    assert fake.rules[uuid]['statetype'] == 'none'
    assert ('POST', 'setRule') in fake.calls


def test_update_by_uuid_renames(fake, capsys):
    uuid = fake.add(description='old')
    result = run(capsys, uuid=uuid, description='new', sequence=10)
    assert result['changed'] is True
    assert fake.rules[uuid]['description'] == 'new'
    assert fake.rules[uuid]['sequence'] == '10'


def test_unknown_uuid(fake, capsys):
    result = run(capsys, uuid=str(uuidlib.uuid4()), description='x')
    assert result['failed'] is True
    assert 'no filter rule has the UUID' in result['msg']
    assert not fake.writes()


def test_duplicate_description(fake, capsys):
    fake.add(description='dup')
    fake.add(description='dup')
    result = run(capsys, description='dup', log=True)
    assert result['failed'] is True
    assert len(result['uuids']) == 2
    assert not fake.writes()


def test_legacy_rules_ignored(fake, capsys):
    fake.legacy.append(dict(uuid='legacy-1', description='web', legacy=True))
    result = run(capsys, description='web')
    assert result['changed'] is True
    assert ('POST', 'addRule') in fake.calls


def test_check_mode(fake, capsys):
    fake.add(description='web')
    result = run(capsys, _ansible_check_mode=True, description='web', enabled=False)
    assert result['changed'] is True
    assert result['rule']['enabled'] is False
    assert not fake.writes()


def test_no_reconfigure(fake, capsys):
    result = run(capsys, description='web', reconfigure=False)
    assert result['changed'] is True
    assert ('POST', 'apply') not in fake.calls


def test_delete(fake, capsys):
    fake.add(description='web')
    result = run(capsys, description='web', state='absent')
    assert result['changed'] is True
    assert result['rule'] == {}
    assert not fake.rules

    result = run(capsys, description='web', state='absent')
    assert result['changed'] is False


def test_validation_error(fake, capsys):
    result = run(capsys, description='web', interface=['nope'])
    assert result['failed'] is True
    assert result['validations'] == {'rule.interface': 'Option not in list.'}


def test_requires_uuid_or_description(fake, capsys):
    result = run(capsys, action='block')
    assert result['failed'] is True
    assert 'uuid, description' in result['msg']


def test_sequence_range(fake, capsys):
    result = run(capsys, description='web', sequence=0)
    assert result['failed'] is True
    assert 'between 1 and 999999' in result['msg']
