# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args

from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_firewall_category as module

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)


class FakeResponse:
    def __init__(self, payload):
        # Same encoding as OPNsense: htmlspecialchars($json, ENT_NOQUOTES).
        text = json.dumps(payload).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        self._body = text.encode('utf-8')
        self.status = 200

    def read(self):
        return self._body


class FakeCategoryController:
    """In-memory imitation of the OPNsense firewall/category API (opnsense/core 26.7 behaviour)."""

    def __init__(self):
        self.categories = {}
        self.calls = []

    def add(self, name, color=''):
        uuid = str(uuidlib.uuid4())
        self.categories[uuid] = dict(name=name, color=color, auto='0')
        return uuid

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/firewall/category/', 1)[1]
        action, dummy, arg = path.partition('/')
        body = json.loads(data) if data else None
        self.calls.append((method, action))

        if action == 'searchItem':
            rows = [dict(uuid=u, **c) for u, c in self.categories.items()]
            return FakeResponse(dict(rows=rows, total=len(rows)))
        if action == 'getItem':
            return FakeResponse(dict(category=self.categories[arg]) if arg in self.categories else [])
        if action in ('addItem', 'setItem'):
            uuid = arg or str(uuidlib.uuid4())
            for other, c in self.categories.items():
                if other != uuid and c['name'] == body['category']['name']:
                    return FakeResponse(dict(result='failed',
                                             validations={'category.name': 'A category with this name already exists.'}))
            self.categories[uuid] = dict(body['category'], auto='0')
            return FakeResponse(dict(result='saved', uuid=uuid))
        if action == 'delItem':
            return FakeResponse(dict(result='deleted' if self.categories.pop(arg, None) else 'not found'))
        raise AssertionError('unexpected call %s %s' % (method, path))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST' and c[1] != 'searchItem']


@pytest.fixture
def fake(monkeypatch):
    controller = FakeCategoryController()
    monkeypatch.setattr(opnsense, 'open_url', controller)
    return controller


def run(capsys, **params):
    args = dict(CONNECTION)
    args.update(params)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.main()
    return json.loads(capsys.readouterr().out)


def test_create_and_idempotence(fake, capsys):
    result = run(capsys, name='TMP & <NAV>', color='1f77b4')
    assert result['changed'] is True
    assert result['category']['name'] == 'TMP & <NAV>'
    assert result['category']['color'] == '1f77b4'
    assert result['category']['uuid'] in fake.categories

    fake.calls.clear()
    result = run(capsys, name='TMP & <NAV>', color='1f77b4')
    assert result['changed'] is False
    assert not fake.writes()


def test_update_color_keeps_unset(fake, capsys):
    uuid = fake.add('NAV', 'ff0000')
    result = run(capsys, name='NAV')
    assert result['changed'] is False
    result = run(capsys, _ansible_diff=True, name='NAV', color='')
    assert result['changed'] is True
    assert result['diff']['before']['color'] == 'ff0000'
    assert fake.categories[uuid]['color'] == ''


def test_rename_is_idempotent(fake, capsys):
    uuid = fake.add('NAV')
    result = run(capsys, name='NAV', new_name='TMP-NAV')
    assert result['changed'] is True
    assert fake.categories[uuid]['name'] == 'TMP-NAV'
    result = run(capsys, name='NAV', new_name='TMP-NAV')
    assert result['changed'] is False


def test_check_mode_and_delete(fake, capsys):
    result = run(capsys, _ansible_check_mode=True, name='NAV')
    assert result['changed'] is True
    assert not fake.categories

    fake.add('NAV')
    result = run(capsys, name='NAV', state='absent')
    assert result['changed'] is True
    assert not fake.categories
    result = run(capsys, name='NAV', state='absent')
    assert result['changed'] is False


@pytest.mark.parametrize('params, message', [
    (dict(name='a,b'), 'without comma'),
    (dict(name='NAV', color='#123456'), '6 hexadecimal digits'),
])
def test_invalid_parameters(fake, capsys, params, message):
    result = run(capsys, **params)
    assert result['failed'] is True
    assert message in result['msg']
    assert not fake.calls


def test_resolve_categories(fake):
    nav = fake.add('TMP-NAV')
    hub = fake.add('TMP-HUB')
    client = opnsense.OPNsenseClient('https://fw.example.com', 'key', 'secret')
    other = str(uuidlib.uuid4())

    assert opnsense.resolve_categories(client, []) == ([], [])
    assert opnsense.resolve_categories(client, ['TMP-NAV', hub, other, 'TMP-NAV']) == (sorted([nav, hub, other]), [])
    assert opnsense.resolve_categories(client, ['TMP-NAV', 'nope']) == ([nav], ['nope'])

    fake.calls.clear()
    opnsense.resolve_categories(client, [nav])
    assert not fake.calls  # UUIDs only: no lookup.
