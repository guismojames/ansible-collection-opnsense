# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

from urllib.parse import unquote

import pytest

from ansible.module_utils.testing import patch_module_args

from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_firewall_alias as module

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)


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


class FakeAliasController:
    """In-memory imitation of the OPNsense firewall alias API (opnsense/core behaviour)."""

    def __init__(self):
        self.aliases = {}
        self.calls = []

    def add(self, **fields):
        alias = dict(enabled='1', type='host', content='', description='', counters='0', proto='', categories='')
        alias.update(fields)
        uuid = str(uuidlib.uuid4())
        self.aliases[uuid] = alias
        return uuid

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/firewall/alias/', 1)[1]
        action, dummy, arg = path.partition('/')
        arg = unquote(arg)
        body = json.loads(data) if data else None
        self.calls.append((method, action))

        if action == 'getAliasUUID':
            for uuid, alias in self.aliases.items():
                if alias['name'] == arg:
                    return FakeResponse(dict(uuid=uuid))
            return FakeResponse([])
        if action == 'getItem':
            item = {}
            alias = self.aliases.get(arg)
            if alias:
                item = dict(
                    enabled=alias['enabled'], name=alias['name'], description=alias['description'],
                    counters=alias['counters'],
                    type=_options(module.ALIAS_TYPES, [alias['type']]),
                    content=_options([], alias['content'].split('\n')),
                    proto=_options(['IPv4', 'IPv6'], [p for p in alias['proto'].split(',') if p]),
                    categories=_options([], [c for c in alias['categories'].split(',') if c]),
                )
            # The controller always lists the other aliases as unselected content.
            content = item.setdefault('content', {})
            for uuid, other in self.aliases.items():
                if uuid != arg:
                    content[other['name']] = dict(value=other['name'], selected=0)
            return FakeResponse(dict(alias=item))
        if action == 'addItem':
            uuid = str(uuidlib.uuid4())
            self.aliases[uuid] = body['alias']
            return FakeResponse(dict(result='saved', uuid=uuid))
        if action == 'setItem':
            self.aliases[arg] = body['alias']
            return FakeResponse(dict(result='saved'))
        if action == 'delItem':
            return FakeResponse(dict(result='deleted' if self.aliases.pop(arg, None) else 'not found'))
        if action == 'reconfigure':
            return FakeResponse(dict(status='ok'))
        raise AssertionError('unexpected call %s %s' % (method, path))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST']


@pytest.fixture
def fake(monkeypatch):
    controller = FakeAliasController()
    monkeypatch.setattr(opnsense, 'open_url', controller)
    return controller


def run(capsys, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.main()
    return json.loads(capsys.readouterr().out)


def test_create(fake, capsys):
    result = run(capsys, name='web', type='host', content=['10.0.0.2', '10.0.0.1'], description='Web & <app>')
    assert result['changed'] is True
    assert result['alias']['content'] == ['10.0.0.1', '10.0.0.2']
    assert result['alias']['description'] == 'Web & <app>'
    assert result['alias']['enabled'] is True
    stored = next(iter(fake.aliases.values()))
    assert stored['content'] == '10.0.0.1\n10.0.0.2'
    assert stored['enabled'] == '1'
    assert ('POST', 'reconfigure') in fake.calls


def test_create_requires_type(fake, capsys):
    result = run(capsys, name='web')
    assert result['failed'] is True
    assert 'type is required' in result['msg']
    assert not fake.writes()


def test_idempotent(fake, capsys):
    fake.add(name='web', content='10.0.0.1\n10.0.0.2', description='Web & co')
    result = run(capsys, name='web', type='host', content=['10.0.0.2', '10.0.0.1', '10.0.0.1'], description='Web & co')
    assert result['changed'] is False
    assert not fake.writes()


def test_update_keeps_unset_fields(fake, capsys):
    fake.add(name='web', content='10.0.0.1', description='keep me', counters='1')
    result = run(capsys, _ansible_diff=True, name='web', content=['10.0.0.3'])
    assert result['changed'] is True
    assert result['diff']['before']['content'] == ['10.0.0.1']
    assert result['diff']['after']['content'] == ['10.0.0.3']
    assert result['alias']['description'] == 'keep me'
    assert result['alias']['counters'] is True
    assert ('POST', 'setItem') in fake.calls


def test_check_mode(fake, capsys):
    fake.add(name='web', content='10.0.0.1')
    result = run(capsys, _ansible_check_mode=True, name='web', content=['10.0.0.9'], enabled=False)
    assert result['changed'] is True
    assert result['alias']['content'] == ['10.0.0.9']
    assert not fake.writes()


def test_no_reconfigure(fake, capsys):
    result = run(capsys, name='web', type='host', reconfigure=False)
    assert result['changed'] is True
    assert ('POST', 'reconfigure') not in fake.calls


def test_delete(fake, capsys):
    fake.add(name='web')
    result = run(capsys, name='web', state='absent')
    assert result['changed'] is True
    assert result['alias'] == {}
    assert not fake.aliases

    result = run(capsys, name='web', state='absent')
    assert result['changed'] is False


def test_validation_error(fake, capsys, monkeypatch):
    def reject(url, method='GET', data=None, **kwargs):
        if url.endswith('/addItem'):
            return FakeResponse(dict(result='failed', validations={'alias.name': 'The name must start with a letter'}))
        return fake(url, method=method, data=data, **kwargs)

    monkeypatch.setattr(opnsense, 'open_url', reject)
    result = run(capsys, name='1bad', type='host')
    assert result['failed'] is True
    assert result['validations'] == {'alias.name': 'The name must start with a letter'}
