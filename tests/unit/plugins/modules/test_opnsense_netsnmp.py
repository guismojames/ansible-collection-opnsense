# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args
from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_netsnmp_general as general
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_netsnmp_user as user

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)


class FakeResponse:
    def __init__(self, body, status=200):
        self._body = json.dumps(body).encode('utf-8')
        self.status = status

    def read(self):
        return self._body


class FakeNetsnmp:
    """In-memory imitation of the os-net-snmp API (netsnmp/general, netsnmp/user, netsnmp/service)."""

    def __init__(self):
        self.general = dict(enabled='1', community='Publ1cC0mm', syslocation='room 1', syscontact='ops',
                            l3visibility='0', versionoid='0', enableagentx='0', enableobservium='0',
                            listen='10.180.0.253')
        self.users = {}
        self.calls = []
        self.bodies = {}

    def add_user(self, **fields):
        item = dict(enabled='1', username='', password='', enckey='', readwrite='0')
        item.update(fields)
        uuid = str(uuidlib.uuid4())
        self.users[uuid] = item
        return uuid

    def _save_user(self, uuid, body):
        item = dict(self.users.get(uuid) or dict(enabled='1', readwrite='0'))
        item.update(body['user'])
        if len(item.get('password', '')) < 8:
            return dict(result='failed', validations={'user.password': 'Should be a string between 8 and 64 characters.'})
        self.users[uuid] = item
        return dict(result='saved', uuid=uuid)

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/netsnmp/', 1)[1]
        body = json.loads(data) if data else None
        self.calls.append((method, path))
        self.bodies[path.split('/')[1] if '/' in path else path] = body
        if path == 'general/get':
            out = dict(self.general)
            out['listen'] = dict((a, dict(value=a, selected=1)) for a in self.general['listen'].split(',') if a)
            return FakeResponse(dict(general=out))
        if path == 'general/set':
            self.general.update(body['general'])
            return FakeResponse(dict(result='saved'))
        if path == 'service/reconfigure':
            if self.general['enabled'] != '1':
                return FakeResponse(dict(status='failed', status_msg='Service "netsnmp" failed to stop.'))
            return FakeResponse(dict(status='ok'))
        if path == 'service/status':
            return FakeResponse(dict(status='running' if self.general['enabled'] == '1' else 'disabled'))
        action, dummy, arg = path.split('/', 1)[1].partition('/')
        if action == 'searchUser':
            rows = [dict(uuid=k, **v) for k, v in self.users.items()]
            return FakeResponse(dict(rows=rows, total=len(rows)))
        if action == 'getUser':
            item = self.users.get(arg)
            return FakeResponse(dict(user=item) if item else [])
        if action == 'addUser':
            return FakeResponse(self._save_user(str(uuidlib.uuid4()), body))
        if action == 'setUser':
            return FakeResponse(self._save_user(arg, body))
        if action == 'delUser':
            return FakeResponse(dict(result='deleted' if self.users.pop(arg, None) else 'not found'))
        raise AssertionError('unexpected call %s %s' % (method, url))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST' and 'search' not in c[1]]


@pytest.fixture
def api(monkeypatch):
    fake = FakeNetsnmp()
    monkeypatch.setattr(opnsense, 'open_url', fake)
    return fake


def run(capsys, module, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.main()
    result = json.loads(capsys.readouterr().out)
    # _ansible_new_secrets tells the controller which values to mask; it is never displayed.
    visible = json.dumps(dict((k, v) for k, v in result.items() if k != '_ansible_new_secrets'))
    return result, visible


# Settings.

def test_general_only_set_options_change(api, capsys):
    result, visible = run(capsys, general, location='room 2', _ansible_diff=True)
    assert result['changed'] is True
    assert api.bodies['set'] == {'general': {'syslocation': 'room 2'}}
    assert result['settings']['location'] == 'room 2'
    assert result['settings']['listen'] == ['10.180.0.253']
    assert result['diff']['before']['location'] == 'room 1'
    assert 'Publ1cC0mm' not in visible
    assert result['settings']['community'] == '********'
    assert ('POST', 'service/reconfigure') in api.calls


def test_general_idempotent_and_read_only(api, capsys):
    result, dummy = run(capsys, general, location='room 1', listen=['10.180.0.253'], enabled=True)
    assert result['changed'] is False
    assert not api.writes()
    result, dummy = run(capsys, general)
    assert result['changed'] is False
    assert result['settings']['contact'] == 'ops'


def test_general_check_mode(api, capsys):
    result, dummy = run(capsys, general, listen=['10.180.0.253', '127.0.0.1'], _ansible_check_mode=True)
    assert result['changed'] is True
    assert result['settings']['listen'] == ['10.180.0.253', '127.0.0.1']
    assert not api.writes()


def test_general_disable_service(api, capsys):
    # reconfigure answers "failed" once the service is disabled: not an error.
    result, dummy = run(capsys, general, enabled=False)
    assert result['changed'] is True
    assert api.general['enabled'] == '0'


# Users.

def test_user_create_masked_and_idempotent(api, capsys):
    params = dict(username='monitoring', password='Passw0rd-1', encryption_key='Encr-Key-1', enabled=False)
    result, visible = run(capsys, user, _ansible_diff=True, **params)
    assert result['changed'] is True
    assert 'Passw0rd-1' not in visible and 'Encr-Key-1' not in visible
    assert result['user']['password'] == '********'
    assert api.bodies['addUser']['user']['enckey'] == 'Encr-Key-1'

    api.calls.clear()
    result, dummy = run(capsys, user, **params)
    assert result['changed'] is False
    assert not api.writes()


def test_user_keeps_secrets_when_not_set(api, capsys):
    uuid = api.add_user(username='monitoring', password='Passw0rd-1', enckey='Encr-Key-1')
    result, dummy = run(capsys, user, username='monitoring', read_write=True)
    assert result['changed'] is True
    assert api.users[uuid]['password'] == 'Passw0rd-1'
    assert api.users[uuid]['readwrite'] == '1'


def test_user_create_requires_secrets(api, capsys):
    result, dummy = run(capsys, user, username='monitoring', password='Passw0rd-1')
    assert result['failed'] is True
    assert 'encryption_key' in result['msg']
    assert not api.writes()


def test_user_validation_and_delete(api, capsys):
    result, dummy = run(capsys, user, username='monitoring', password='short', encryption_key='Encr-Key-1')
    assert result['failed'] is True
    assert 'user.password' in json.dumps(result)
    api.add_user(username='monitoring', password='Passw0rd-1', enckey='Encr-Key-1')
    result, dummy = run(capsys, user, username='monitoring', state='absent')
    assert result['changed'] is True
    assert not api.users
