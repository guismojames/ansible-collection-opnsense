# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args
from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_routing_gateway as gateway

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)
DEFAULTS = {
    'disabled': '0', 'name': '', 'descr': '', 'interface': 'wan', 'ipprotocol': 'inet', 'gateway': '',
    'defaultgw': '0', 'fargw': '0', 'monitor_disable': '1', 'monitor_noroute': '0', 'monitor_killstates': '0',
    'monitor': '', 'force_down': '0', 'priority': '255', 'weight': '1', 'latencylow': '', 'latencyhigh': '',
    'losslow': '', 'losshigh': '', 'interval': '', 'time_period': '', 'loss_interval': '', 'data_length': '',
}
OPTIONS = {'interface': ['wan', 'lan', 'opt1'], 'ipprotocol': ['inet', 'inet6']}
MIGRATED = 'd2d2e0b9-2d1f-5ab1-a8dc-8fcdfe6da557'  # Version 5 UUID of a gateway from an older configuration.


class FakeResponse:
    def __init__(self, body, status=200):
        self._body = json.dumps(body).encode('utf-8')
        self.status = status

    def read(self):
        return self._body


class FakeGateways:
    """In-memory imitation of routing/settings (opnsense/core 26.7, Gateways.xml and SettingsController.php)."""

    def __init__(self):
        self.gateways = {}
        self.calls = []
        self.bodies = {}

    def add(self, **fields):
        item = dict(DEFAULTS)
        item.update(fields)
        uuid = str(uuidlib.uuid4())
        self.gateways[uuid] = item
        return uuid

    def _render(self, item):
        out = dict(item)
        for key, keys in OPTIONS.items():
            out[key] = dict((k, dict(value=k.upper(), selected=int(k == item[key]))) for k in keys)
        return dict(gateway_item=out)

    def _save(self, uuid, body):
        old = self.gateways.get(uuid)
        item = dict(old or DEFAULTS)
        item.update(body['gateway_item'])
        validations = {}
        if old and old['name'] != item['name']:
            validations['gateway_item.name'] = 'Changing name on a gateway is not allowed.'
        if any(o['name'] == item['name'] for k, o in self.gateways.items() if k != uuid):
            validations['gateway_item.name'] = 'Gateway with this name already exists.'
        if not 0 <= int(item['priority']) <= 255:
            validations['gateway_item.priority'] = 'Priority must be a value between 1 and 255.'
        if validations:
            return dict(result='failed', validations=validations)
        self.gateways[uuid] = item
        return dict(result='saved', uuid=uuid)

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/routing/settings/', 1)[1]
        body = json.loads(data) if data else None
        action, dummy, arg = path.partition('/')
        self.calls.append((method, action))
        self.bodies[action] = body
        if action == 'reconfigure':
            return FakeResponse(dict(status='ok'))
        if action == 'searchGateway':
            rows = [dict(uuid='WAN_DHCP', name='WAN_DHCP'), dict(uuid=MIGRATED, name='VPC_OUT')]
            rows += [dict(uuid=k, name=v['name']) for k, v in self.gateways.items()]
            return FakeResponse(dict(rows=rows, total=len(rows)))
        if action == 'getGateway':
            item = self.gateways.get(arg)
            return FakeResponse(self._render(item) if item else [])
        if action == 'addGateway':
            return FakeResponse(self._save(str(uuidlib.uuid4()), body))
        if action == 'setGateway':
            return FakeResponse(self._save(arg, body))
        if action == 'delGateway':
            return FakeResponse(dict(result='deleted' if self.gateways.pop(arg, None) else 'not found'))
        raise AssertionError('unexpected call %s %s' % (method, url))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST' and c[1] != 'searchGateway']


@pytest.fixture
def api(monkeypatch):
    fake = FakeGateways()
    monkeypatch.setattr(opnsense, 'open_url', fake)
    return fake


def run(capsys, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            gateway.main()
    return json.loads(capsys.readouterr().out)


def test_create_and_idempotent(api, capsys):
    params = dict(name='SITE_B_GW', interface='lan', gateway='192.0.2.10', enabled=False, description='site B')
    result = run(capsys, **params)
    assert result['changed'] is True
    gw = result['gateway']
    assert gw['enabled'] is False
    assert gw['priority'] == 255
    assert gw['monitor_disable'] is True
    assert gw['latency_low'] is None
    sent = api.bodies['addGateway']['gateway_item']
    assert sent['disabled'] == '1'
    assert sent['defaultgw'] == '0'
    assert sent['latencylow'] == ''
    assert ('POST', 'reconfigure') in api.calls

    api.calls.clear()
    result = run(capsys, **params)
    assert result['changed'] is False
    assert not api.writes()


def test_update_keeps_unset_options(api, capsys):
    uuid = api.add(name='SITE_B_GW', interface='lan', gateway='192.0.2.10', descr='site B')
    result = run(capsys, name='SITE_B_GW', weight=3, latency_high=400, _ansible_diff=True)
    assert result['changed'] is True
    assert result['diff']['before']['weight'] == 1
    stored = api.gateways[uuid]
    assert (stored['weight'], stored['latencyhigh'], stored['interface'], stored['descr']) == ('3', '400', 'lan', 'site B')


def test_rename_refused(api, capsys):
    uuid = api.add(name='SITE_B_GW', interface='lan')
    result = run(capsys, uuid=uuid, name='OTHER_GW')
    assert result['failed'] is True
    assert 'Changing name on a gateway is not allowed' in json.dumps(result)


@pytest.mark.parametrize('params', [dict(name='WAN_DHCP', weight=2), dict(name='VPC_OUT', weight=2),
                                    dict(uuid=MIGRATED, weight=2)])
def test_unmanageable_gateways(api, capsys, params):
    result = run(capsys, **params)
    assert result['failed'] is True
    assert 'not a version 4 UUID' in result['msg']
    assert not api.writes()


def test_create_requires_interface(api, capsys):
    result = run(capsys, name='SITE_B_GW')
    assert result['failed'] is True
    assert 'interface' in result['msg']
    assert not api.writes()


def test_delete(api, capsys):
    api.add(name='SITE_B_GW', interface='lan')
    result = run(capsys, name='SITE_B_GW', state='absent')
    assert result['changed'] is True
    assert not api.gateways
    result = run(capsys, name='SITE_B_GW', state='absent')
    assert result['changed'] is False
