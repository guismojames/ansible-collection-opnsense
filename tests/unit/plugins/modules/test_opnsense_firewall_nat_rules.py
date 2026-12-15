# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args

from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_firewall_destination_nat_rule as dnat
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_firewall_one_to_one_nat_rule as one_to_one
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_firewall_source_nat_rule as snat

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)

INTERFACES = ['lan', 'wan', 'opt1']

# Per controller: model defaults (flat, dotted keys for nested fields), option fields and their keys,
# multi-valued option fields, fields lower-cased on save, the description field.
SPECS = {
    'source_nat': dict(
        defaults={
            'enabled': '1', 'nonat': '0', 'ipprotocol': 'inet', 'protocol': 'any', 'source_net': 'any',
            'source_not': '0', 'source_port': '', 'destination_net': 'any', 'destination_not': '0',
            'destination_port': '', 'target': '', 'target_port': '', 'log': '0', 'categories': '',
            'description': '', 'interface': '', 'staticnatport': '0',
        },
        options={'interface': INTERFACES, 'ipprotocol': ['inet', 'inet6'], 'protocol': ['any', 'TCP', 'UDP'],
                 'categories': []},
        multi=('categories',), lower=(), descr='description',
    ),
    'one_to_one': dict(
        defaults={
            'enabled': '1', 'log': '0', 'interface': 'wan', 'type': 'binat', 'source_net': '', 'source_not': '0',
            'destination_net': 'any', 'destination_not': '0', 'external': '', 'natreflection': '', 'categories': '',
            'description': '',
        },
        options={'interface': INTERFACES + ['enc0'], 'type': ['binat', 'nat'], 'natreflection': ['', 'enable', 'disable'],
                 'categories': []},
        multi=('categories',), lower=(), descr='description',
    ),
    'd_nat': dict(
        defaults={
            'disabled': '0', 'nordr': '0', 'interface': '', 'ipprotocol': '', 'protocol': '',
            'source.network': 'any', 'source.port': '', 'source.not': '0', 'destination.network': 'any',
            'destination.port': '', 'destination.not': '0', 'target': '', 'local-port': '', 'log': '0',
            'natreflection': '', 'pass': '', 'descr': '', 'poolopts': '',
        },
        options={'interface': INTERFACES, 'ipprotocol': ['', 'inet', 'inet6', 'inet46'],
                 'protocol': ['', 'tcp', 'udp', 'tcp/udp'], 'natreflection': ['', 'purenat', 'disable'],
                 'pass': ['', 'pass', 'rule'], 'poolopts': ['', 'round-robin']},
        multi=('interface',), lower=('protocol',), descr='descr',
    ),
}


class FakeResponse:
    def __init__(self, payload):
        # Same encoding as OPNsense: htmlspecialchars($json, ENT_NOQUOTES).
        text = json.dumps(payload).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        self._body = text.encode('utf-8')
        self.status = 200

    def read(self):
        return self._body


def _flatten(prefix, data, out):
    for key, value in data.items():
        if isinstance(value, dict):
            _flatten(prefix + key + '.', value, out)
        else:
            out[prefix + key] = value


def _split(text):
    return [v for v in text.split(',') if v]


class FakeRuleController:
    """In-memory imitation of an OPNsense NAT rule controller (opnsense/core 26.7 behaviour)."""

    def __init__(self, name):
        self.name = name
        self.spec = SPECS[name]
        self.rules = {}
        self.calls = []
        self.bodies = {}
        self.categories = {}  # Name -> UUID, served by firewall/category/searchItem.

    def add(self, **fields):
        rule = dict(self.spec['defaults'], sequence=str(100 * (len(self.rules) + 1)))
        rule.update((k.replace('__', '.'), v) for k, v in fields.items())
        uuid = str(uuidlib.uuid4())
        self.rules[uuid] = rule
        return uuid

    def _render(self, rule):
        out = {}
        for key, value in rule.items():
            if key in self.spec['options']:
                selected = _split(value) if key in self.spec['multi'] else [value]
                keys = self.spec['options'][key]
                if not keys and not selected:
                    value = []  # An empty option list is encoded as [].
                else:
                    value = dict((k, dict(value=k, selected=0)) for k in keys)
                    value.update((k, dict(value=k, selected=1)) for k in selected)
            node = out
            parts = key.split('.')
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value
        return dict(rule=out)

    def _save(self, uuid, body):
        rule = dict(self.rules.get(uuid) or dict(self.spec['defaults'], sequence=str(100 * (len(self.rules) + 1))))
        _flatten('', body['rule'], rule)
        for field in self.spec['lower']:
            rule[field] = rule[field].lower()
        for field, keys in self.spec['options'].items():
            if keys and any(v not in keys for v in (_split(rule[field]) or [''])):
                return dict(result='failed', validations={'rule.' + field: 'Option not in list.'})
        self.rules[uuid] = rule
        return dict(result='saved', uuid=uuid)

    def __call__(self, url, method='GET', data=None, **kwargs):
        if '/api/firewall/category/searchItem' in url:
            rows = [dict(uuid=u, name=n) for n, u in self.categories.items()]
            return FakeResponse(dict(rows=rows, total=len(rows)))
        path = url.split('/api/firewall/%s/' % self.name, 1)[1]
        action, dummy, arg = path.partition('/')
        body = json.loads(data) if data else None
        self.calls.append((method, action))
        self.bodies[action] = body

        if action == 'searchRule':
            rows = [dict(uuid=u, **{self.spec['descr']: r[self.spec['descr']]}) for u, r in self.rules.items()]
            return FakeResponse(dict(rows=rows, total=len(rows)))
        if action == 'getRule':
            return FakeResponse(self._render(self.rules[arg]) if arg in self.rules else [])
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
def snat_api(monkeypatch):
    controller = FakeRuleController('source_nat')
    monkeypatch.setattr(opnsense, 'open_url', controller)
    return controller


@pytest.fixture
def dnat_api(monkeypatch):
    controller = FakeRuleController('d_nat')
    monkeypatch.setattr(opnsense, 'open_url', controller)
    return controller


def run(capsys, module, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.main()
    return json.loads(capsys.readouterr().out)


# Source NAT.

def test_snat_create(snat_api, capsys):
    result = run(capsys, snat, description='Out & <in>', interface='wan', source_net='lan', target='wanip')
    assert result['changed'] is True
    rule = result['rule']
    assert rule['interface'] == 'wan'
    assert rule['source_net'] == 'lan'
    assert rule['destination_net'] == 'any'
    assert rule['target'] == 'wanip'
    assert rule['categories'] == []
    assert rule['description'] == 'Out & <in>'
    assert 'sequence' not in snat_api.bodies['addRule']['rule']
    assert ('POST', 'apply') in snat_api.calls


def test_snat_create_requires_interface(snat_api, capsys):
    result = run(capsys, snat, description='out')
    assert result['failed'] is True
    assert 'set: interface' in result['msg']
    assert not snat_api.writes()


def test_snat_update_keeps_interface_and_is_idempotent(snat_api, capsys):
    uuid = snat_api.add(description='out', interface='wan', target='wanip', staticnatport='1')
    result = run(capsys, snat, description='out', no_nat=True)
    assert result['changed'] is True
    assert result['rule']['interface'] == 'wan'
    assert result['rule']['no_nat'] is True
    assert snat_api.rules[uuid]['staticnatport'] == '1'

    snat_api.calls.clear()
    result = run(capsys, snat, description='out', interface='wan', no_nat=True, target='wanip')
    assert result['changed'] is False
    assert not snat_api.writes()


# Destination NAT.

def test_dnat_create(dnat_api, capsys):
    result = run(capsys, dnat, description='ssh', interface=['wan'], protocol='TCP', destination_net='wanip',
                 destination_port='2222', target='192.0.2.10', local_port='22', filter_rule_association='pass')
    assert result['changed'] is True
    rule = result['rule']
    assert rule['enabled'] is True
    assert rule['interface'] == ['wan']
    assert rule['ip_protocol'] == 'any'
    assert rule['protocol'] == 'tcp'
    assert rule['destination_port'] == '2222'
    assert rule['filter_rule_association'] == 'pass'
    sent = dnat_api.bodies['addRule']['rule']
    assert sent['disabled'] == '0'
    assert sent['ipprotocol'] == ''
    assert sent['destination'] == {'network': 'wanip', 'port': '2222', 'not': '0'}


def test_dnat_idempotent_with_protocol_case(dnat_api, capsys):
    dnat_api.add(descr='ssh', interface='wan', protocol='tcp', destination__network='wanip', destination__port='2222',
                 target='192.0.2.10', **{'local-port': '22'})
    result = run(capsys, dnat, description='ssh', interface=['wan'], protocol='TCP', destination_net='wanip',
                 destination_port='2222', target='192.0.2.10', local_port='22')
    assert result['changed'] is False
    assert not dnat_api.writes()


def test_dnat_disable_by_uuid(dnat_api, capsys):
    uuid = dnat_api.add(descr='ssh', interface='wan', poolopts='round-robin')
    result = run(capsys, dnat, _ansible_diff=True, uuid=uuid, enabled=False)
    assert result['changed'] is True
    assert result['diff']['before']['enabled'] is True
    assert result['rule']['enabled'] is False
    assert dnat_api.rules[uuid]['disabled'] == '1'
    assert dnat_api.rules[uuid]['poolopts'] == 'round-robin'


def test_dnat_check_mode_and_delete(dnat_api, capsys):
    dnat_api.add(descr='ssh', interface='wan')
    result = run(capsys, dnat, _ansible_check_mode=True, description='ssh', state='absent')
    assert result['changed'] is True
    assert dnat_api.rules
    assert not dnat_api.writes()

    result = run(capsys, dnat, description='ssh', state='absent')
    assert result['changed'] is True
    assert not dnat_api.rules
    assert ('POST', 'apply') in dnat_api.calls


def test_dnat_duplicate_description(dnat_api, capsys):
    dnat_api.add(descr='dup', interface='wan')
    dnat_api.add(descr='dup', interface='wan')
    result = run(capsys, dnat, description='dup', log=True)
    assert result['failed'] is True
    assert len(result['uuids']) == 2
    assert 'destination NAT rules are described' in result['msg']


# One-to-one NAT.

@pytest.fixture
def one_to_one_api(monkeypatch):
    controller = FakeRuleController('one_to_one')
    monkeypatch.setattr(opnsense, 'open_url', controller)
    return controller


def test_one_to_one_create_with_category_name(one_to_one_api, capsys):
    one_to_one_api.categories['TMP-NAV'] = nav = str(uuidlib.uuid4())
    result = run(capsys, one_to_one, description='NAV & <IPsec>', interface='enc0', source_net='10.20.0.0/24',
                 external='192.0.2.0', categories=['TMP-NAV'])
    assert result['changed'] is True
    rule = result['rule']
    assert rule['interface'] == 'enc0'
    assert rule['type'] == 'binat'
    assert rule['destination_net'] == 'any'
    assert rule['categories'] == [nav]
    assert rule['description'] == 'NAV & <IPsec>'

    one_to_one_api.calls.clear()
    result = run(capsys, one_to_one, description='NAV & <IPsec>', categories=[nav], external='192.0.2.0')
    assert result['changed'] is False
    assert not one_to_one_api.writes()


def test_one_to_one_create_requires_fields(one_to_one_api, capsys):
    result = run(capsys, one_to_one, description='x', interface='wan')
    assert result['failed'] is True
    assert 'set: source_net, external' in result['msg']
    assert not one_to_one_api.writes()


def test_one_to_one_unknown_category(one_to_one_api, capsys):
    result = run(capsys, one_to_one, description='x', interface='wan', source_net='10.0.0.1', external='192.0.2.1',
                 categories=['nope'])
    assert result['failed'] is True
    assert 'unknown firewall categories: nope' in result['msg']
    assert not one_to_one_api.writes()


def test_one_to_one_update_type(one_to_one_api, capsys):
    uuid = one_to_one_api.add(description='site', source_net='10.0.0.1', external='192.0.2.1')
    result = run(capsys, one_to_one, _ansible_diff=True, uuid=uuid, type='nat', nat_reflection='disable')
    assert result['changed'] is True
    assert result['diff']['before']['type'] == 'binat'
    assert one_to_one_api.rules[uuid]['type'] == 'nat'
    assert one_to_one_api.rules[uuid]['natreflection'] == 'disable'
    assert ('POST', 'apply') in one_to_one_api.calls
