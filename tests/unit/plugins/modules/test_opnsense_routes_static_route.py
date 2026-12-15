# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import ipaddress
import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args
from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_routes_static_route as route

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)
GATEWAYS = {'Null4': '127.0.0.1', 'Null6': '::1', 'VPC_OUT': '169.254.169.254', 'WAN_GW6': '2001:db8::1'}


class FakeResponse:
    def __init__(self, body, status=200):
        self._body = json.dumps(body).encode('utf-8')
        self.status = status

    def read(self):
        return self._body


class FakeRoutes:
    """In-memory imitation of routes/routes (opnsense/core 26.7, Route.xml and Route.php)."""

    def __init__(self):
        self.routes = {}
        self.calls = []
        self.bodies = {}

    def add(self, **fields):
        item = dict(network='', gateway='', descr='', enabled='1')
        item.update(fields)
        uuid = str(uuidlib.uuid4())
        self.routes[uuid] = item
        return uuid

    def _save(self, uuid, body):
        item = dict(self.routes.get(uuid) or dict(network='', gateway='', descr='', enabled='1'))
        item.update(body['route'])
        validations = {}
        try:
            network = ipaddress.ip_network(item['network'], strict=False)
        except ValueError:
            network = None
            validations['route.network'] = 'Specify a valid network matching the gateways ip protocol.'
        address = GATEWAYS.get(item['gateway'])
        if address is None or (network and network.version == 6 and ':' not in address):
            validations['route.gateway'] = 'Specify a valid gateway from the list matching the networks ip protocol.'
        if validations:
            return dict(result='failed', validations=validations)
        self.routes[uuid] = item
        return dict(result='saved', uuid=uuid)

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/routes/routes/', 1)[1]
        body = json.loads(data) if data else None
        action, dummy, arg = path.partition('/')
        self.calls.append((method, action))
        self.bodies[action] = body
        if action == 'reconfigure':
            return FakeResponse(dict(status='ok'))
        if action == 'searchroute':
            rows = [dict(uuid=k, **v) for k, v in self.routes.items()]
            return FakeResponse(dict(rows=rows, total=len(rows)))
        if action == 'getroute':
            item = self.routes.get(arg)
            if not item:
                return FakeResponse([])
            out = dict(item)
            out['gateway'] = dict((k, dict(value='%s - %s' % (k, v), selected=int(k == item['gateway'])))
                                  for k, v in GATEWAYS.items())
            return FakeResponse(dict(route=out))
        if action == 'addroute':
            return FakeResponse(self._save(str(uuidlib.uuid4()), body))
        if action == 'setroute':
            return FakeResponse(self._save(arg, body))
        if action == 'delroute':
            return FakeResponse(dict(result='deleted' if self.routes.pop(arg, None) else 'not found'))
        raise AssertionError('unexpected call %s %s' % (method, url))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST' and c[1] != 'searchroute']


@pytest.fixture
def api(monkeypatch):
    fake = FakeRoutes()
    monkeypatch.setattr(opnsense, 'open_url', fake)
    return fake


def run(capsys, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            route.main()
    return json.loads(capsys.readouterr().out)


def test_create_and_idempotent(api, capsys):
    params = dict(network='198.51.100.0/24', gateway='Null4', description='blackhole & <test>')
    result = run(capsys, **params)
    assert result['changed'] is True
    assert result['route']['gateway'] == 'Null4'
    assert result['route']['enabled'] is True
    assert api.bodies['addroute']['route'] == dict(network='198.51.100.0/24', gateway='Null4',
                                                   descr='blackhole & <test>', enabled='1')
    assert ('POST', 'reconfigure') in api.calls

    api.calls.clear()
    result = run(capsys, **params)
    assert result['changed'] is False
    assert not api.writes()


def test_update_keeps_unset_options(api, capsys):
    uuid = api.add(network='10.20.0.0/16', gateway='VPC_OUT', descr='site B')
    result = run(capsys, network='10.20.0.0/16', enabled=False, _ansible_diff=True)
    assert result['changed'] is True
    assert result['diff']['before']['enabled'] is True
    assert api.routes[uuid] == dict(network='10.20.0.0/16', gateway='VPC_OUT', descr='site B', enabled='0')


def test_change_network_by_uuid(api, capsys):
    uuid = api.add(network='10.20.0.0/16', gateway='VPC_OUT')
    result = run(capsys, uuid=uuid, network='10.30.0.0/16')
    assert result['changed'] is True
    assert api.routes[uuid]['network'] == '10.30.0.0/16'


def test_rfc5549_and_protocol_mismatch(api, capsys):
    result = run(capsys, network='203.0.113.0/24', gateway='WAN_GW6')
    assert result['changed'] is True
    result = run(capsys, network='2001:db8:10::/48', gateway='VPC_OUT')
    assert result['failed'] is True
    assert 'route.gateway' in json.dumps(result)


def test_create_requires_gateway(api, capsys):
    result = run(capsys, network='198.51.100.0/24')
    assert result['failed'] is True
    assert 'gateway' in result['msg']
    assert not api.writes()


def test_duplicate_network(api, capsys):
    api.add(network='10.20.0.0/16', gateway='VPC_OUT')
    api.add(network='10.20.0.0/16', gateway='Null4')
    result = run(capsys, network='10.20.0.0/16', description='x')
    assert result['failed'] is True
    assert "2 static routes are for the network '10.20.0.0/16'" in result['msg']


def test_delete_and_check_mode(api, capsys):
    api.add(network='10.20.0.0/16', gateway='VPC_OUT')
    result = run(capsys, network='10.20.0.0/16', state='absent', _ansible_check_mode=True)
    assert result['changed'] is True
    assert api.routes
    result = run(capsys, network='10.20.0.0/16', state='absent')
    assert result['changed'] is True
    assert not api.routes
    result = run(capsys, network='10.20.0.0/16', state='absent')
    assert result['changed'] is False
