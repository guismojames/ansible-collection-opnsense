# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import uuid as uuidlib

import pytest

from ansible.module_utils.testing import patch_module_args

from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_ipsec_connection as connection
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_ipsec_connection_child as child
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_ipsec_connection_local as local
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_ipsec_connection_remote as remote
from ansible_collections.guismojames.opnsense.plugins.modules import opnsense_ipsec_pre_shared_key as psk

CONNECTION = dict(uri='https://fw.example.com', api_key='K3yT3st', api_secret='S3cr3tT3st', validate_certs=True)

AUTH = dict(
    defaults={'enabled': '1', 'round': '0', 'auth': 'psk', 'id': '', 'eap_id': '', 'certs': '', 'pubkeys': '',
              'description': '', 'connection': ''},
    options={'auth': ['psk', 'pubkey', 'eap-tls'], 'certs': [], 'pubkeys': [], 'connection': None},
    multi=('certs', 'pubkeys'), as_list=(), rows=('description', 'round', 'auth', 'enabled'),
)

# Per object (command suffix): envelope key, model defaults, option fields and their keys (None: the
# connections), multi-valued option fields, AsList fields, fields of the search rows (None: all).
SPECS = {
    'Connection': dict(
        key='connection',
        defaults={'enabled': '1', 'proposals': 'default', 'unique': 'no', 'aggressive': '0', 'version': '0',
                  'mobike': '1', 'encap': '0', 'local_addrs': '', 'local_port': '', 'remote_addrs': '',
                  'remote_port': '', 'reauth_time': '', 'rekey_time': '', 'over_time': '', 'dpd_delay': '',
                  'dpd_timeout': '', 'keyingtries': '', 'pools': '', 'send_certreq': '1', 'send_cert': '',
                  'description': '', 'local_ts': '', 'remote_ts': ''},
        options={'proposals': ['default', 'aes256gcm16-sha256-modp2048'], 'unique': ['no', 'never', 'keep', 'replace'],
                 'version': ['0', '1', '2'], 'local_port': ['', '4500'], 'remote_port': ['', '4500'], 'pools': [],
                 'send_cert': ['', 'ifasked', 'never', 'always']},
        multi=('proposals', 'pools'), as_list=('local_addrs', 'remote_addrs'),
        rows=('description', 'enabled', 'local_addrs', 'remote_addrs'),
    ),
    'Local': dict(AUTH, key='local'),
    'Remote': dict(
        AUTH, key='remote', defaults=dict(AUTH['defaults'], groups='', cacerts=''),
        options=dict(AUTH['options'], groups=[], cacerts=[]), multi=AUTH['multi'] + ('groups', 'cacerts'),
    ),
    'Child': dict(
        key='child',
        defaults={'enabled': '1', 'connection': '', 'reqid': '', 'esp_proposals': 'default', 'sha256_96': '0',
                  'start_action': 'start', 'close_action': 'none', 'dpd_action': 'clear', 'mode': 'tunnel',
                  'policies': '1', 'local_ts': '', 'remote_ts': '', 'rekey_time': '3600', 'replay_window': '',
                  'description': ''},
        options={'connection': None, 'esp_proposals': ['default', 'aes256gcm16-modp2048'],
                 'start_action': ['none', 'trap|start', 'route', 'start', 'trap'],
                 'close_action': ['none', 'trap', 'start'], 'dpd_action': ['clear', 'trap', 'start'],
                 'mode': ['tunnel', 'transport', 'pass', 'drop']},
        multi=('esp_proposals',), as_list=('local_ts', 'remote_ts'),
        rows=('description', 'enabled', 'local_ts', 'remote_ts'),
    ),
    'Item': dict(
        key='preSharedKey',
        defaults={'ident': '', 'remote_ident': '', 'keyType': 'PSK', 'Key': '', 'description': ''},
        options={'keyType': ['PSK', 'EAP']}, multi=(), as_list=(), rows=None,
    ),
}


class FakeResponse:
    def __init__(self, payload):
        text = json.dumps(payload).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        self._body = text.encode('utf-8')
        self.status = 200

    def read(self):
        return self._body


def _split(text):
    return [v for v in text.split(',') if v]


class FakeIPsec:
    """In-memory imitation of the OPNsense IPsec controllers (opnsense/core 26.7 behaviour)."""

    def __init__(self):
        self.items = dict((obj, {}) for obj in SPECS)
        self.calls = []
        self.bodies = {}
        self.enabled = False  # IPsec service ("Enable IPsec"), disabled by default.

    def add(self, obj, **fields):
        item = dict(SPECS[obj]['defaults'])
        item.update(fields)
        uuid = str(uuidlib.uuid4())
        self.items[obj][uuid] = item
        return uuid

    def _render(self, obj, item):
        spec = SPECS[obj]
        out = {}
        for key, value in item.items():
            if key in spec['as_list']:
                # BaseSetField AsList: explode(',', '') gives one empty entry.
                value = dict((v, dict(value=v, selected=1)) for v in value.split(','))
            elif key in spec['options']:
                keys = spec['options'][key]
                if keys is None:
                    keys = list(self.items['Connection'])
                selected = _split(value) if key in spec['multi'] else [value]
                if not keys and not selected:
                    value = []
                else:
                    value = dict((k, dict(value=k, selected=0)) for k in keys)
                    value.update((k, dict(value=k, selected=1)) for k in selected)
                    # PHP json_encode: keys "0", "1"... "n-1" give a JSON array.
                    if sorted(value) == [str(i) for i in range(len(value))]:
                        value = [value[str(i)] for i in range(len(value))]
            out[key] = value
        return {spec['key']: out}

    def _save(self, obj, uuid, body):
        spec = SPECS[obj]
        item = dict(self.items[obj].get(uuid) or spec['defaults'])
        item.update(body[spec['key']])
        for field, keys in spec['options'].items():
            if keys is None:
                keys = list(self.items['Connection'])
            if keys and any(v not in keys for v in (_split(item[field]) or [''])):
                return dict(result='failed', validations={spec['key'] + '.' + field: 'Option not in list.'})
        self.items[obj][uuid] = item
        return dict(result='saved', uuid=uuid)

    def _search(self, obj, query):
        rows = []
        for uuid, item in self.items[obj].items():
            if query.startswith('connection=') and item.get('connection') != query.split('=', 1)[1]:
                continue
            fields = SPECS[obj]['rows'] or item.keys()
            rows.append(dict(uuid=uuid, **dict((f, item[f]) for f in fields)))
        return dict(rows=rows, total=len(rows))

    def __call__(self, url, method='GET', data=None, **kwargs):
        path = url.split('/api/ipsec/', 1)[1]
        path, dummy, query = path.partition('?')
        body = json.loads(data) if data else None
        self.calls.append((method, path))
        if path == 'service/reconfigure':
            if not self.enabled:
                # The configuration is generated, but stopping the stopped service fails.
                return FakeResponse(dict(status='failed', status_msg='Service "ipsec" failed to stop.'))
            return FakeResponse(dict(status='ok'))
        if path == 'connections/isEnabled':
            return FakeResponse(dict(enabled=self.enabled))
        controller, dummy, rest = path.partition('/')
        action, dummy, arg = rest.partition('/')
        self.bodies[action] = body
        for obj in SPECS:
            if not action.endswith(obj):
                continue
            verb = action[:-len(obj)]
            if verb == 'search':
                return FakeResponse(self._search(obj, query))
            if verb == 'get':
                item = self.items[obj].get(arg)
                return FakeResponse(self._render(obj, item) if item else [])
            if verb == 'add':
                return FakeResponse(self._save(obj, str(uuidlib.uuid4()), body))
            if verb == 'set':
                return FakeResponse(self._save(obj, arg, body))
            if verb == 'del':
                if obj == 'Connection':
                    for other in ('Local', 'Remote', 'Child'):
                        for key in [k for k, v in self.items[other].items() if v['connection'] == arg]:
                            del self.items[other][key]
                return FakeResponse(dict(result='deleted' if self.items[obj].pop(arg, None) else 'not found'))
        raise AssertionError('unexpected call %s %s' % (method, url))

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST' and '/search' not in c[1]]


@pytest.fixture
def api(monkeypatch):
    fake = FakeIPsec()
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


# Connections.

def test_connection_create_and_idempotent(api, capsys):
    params = dict(description='NAV & <site>', ike_version='ikev2', proposals=['aes256gcm16-sha256-modp2048'],
                  remote_addresses=['192.0.2.2', '192.0.2.1'], rekey_time=28800)
    result, dummy = run(capsys, connection, **params)
    assert result['changed'] is True
    conn = result['connection']
    assert conn['ike_version'] == 'ikev2'
    assert conn['remote_addresses'] == ['192.0.2.2', '192.0.2.1']
    assert conn['local_addresses'] == []
    assert conn['rekey_time'] == 28800
    assert conn['reauth_time'] is None
    assert conn['mobike'] is True
    sent = api.bodies['addConnection']['connection']
    assert sent['version'] == '2'
    assert sent['remote_addrs'] == '192.0.2.2,192.0.2.1'
    assert sent['reauth_time'] == ''
    assert ('POST', 'service/reconfigure') in api.calls

    api.calls.clear()
    result, dummy = run(capsys, connection, **params)
    assert result['changed'] is False
    assert not api.writes()


def test_connection_address_order_matters(api, capsys):
    api.add('Connection', description='nav', remote_addrs='192.0.2.1,192.0.2.2')
    result, dummy = run(capsys, connection, description='nav', remote_addresses=['192.0.2.2', '192.0.2.1'])
    assert result['changed'] is True


def test_connection_duplicate_description(api, capsys):
    api.add('Connection', description='nav')
    api.add('Connection', description='nav')
    result, dummy = run(capsys, connection, description='nav', enabled=False)
    assert result['failed'] is True
    assert '2 IPsec connections are described' in result['msg']
    assert not api.writes()


def test_connection_delete_removes_children(api, capsys):
    conn = api.add('Connection', description='nav')
    api.add('Child', connection=conn, description='lan')
    result, dummy = run(capsys, connection, description='nav', state='absent')
    assert result['changed'] is True
    assert not api.items['Connection']
    assert not api.items['Child']


# Authentications.

def test_local_create_by_connection_description(api, capsys):
    conn = api.add('Connection', description='nav')
    result, dummy = run(capsys, local, connection='nav', identity='hub.example.com')
    assert result['changed'] is True
    assert result['local']['connection'] == conn
    assert result['local']['auth'] == 'psk'
    assert result['local']['round'] == 0
    assert api.bodies['addLocal']['local']['id'] == 'hub.example.com'

    api.calls.clear()
    result, dummy = run(capsys, local, connection='nav', identity='hub.example.com')
    assert result['changed'] is False
    assert ('POST', 'connections/searchLocal') in api.calls
    assert not api.writes()


def test_local_lookup_is_scoped_to_the_connection(api, capsys):
    other = api.add('Connection', description='other')
    api.add('Local', connection=other, id='x')
    api.add('Connection', description='nav')
    result, dummy = run(capsys, local, connection='nav', identity='hub.example.com')
    assert result['changed'] is True
    assert len(api.items['Local']) == 2


def test_local_unknown_connection(api, capsys):
    result, dummy = run(capsys, local, connection='missing', identity='x')
    assert result['failed'] is True
    assert "no IPsec connection is described 'missing'" in result['msg']


def test_remote_groups_and_round(api, capsys):
    conn = api.add('Connection', description='nav')
    first = api.add('Remote', connection=conn, round='0')
    result, dummy = run(capsys, remote, connection=conn, round=1, auth='eap-tls', groups=['vpn'])
    assert result['changed'] is True
    assert result['remote']['uuid'] != first
    assert result['remote']['round'] == 1
    assert result['remote']['groups'] == ['vpn']


# Children.

def test_child_create_check_mode_and_update(api, capsys):
    conn = api.add('Connection', description='nav')
    params = dict(connection='nav', description='lan', local_networks=['198.51.100.0/24'],
                  remote_networks=['203.0.113.0/24'], start_action='trap')
    result, dummy = run(capsys, child, _ansible_check_mode=True, **params)
    assert result['changed'] is True
    assert not api.writes()

    result, dummy = run(capsys, child, **params)
    created = result['child']
    assert created['connection'] == conn
    assert created['rekey_time'] == 3600
    assert created['reqid'] is None
    assert created['esp_proposals'] == ['default']

    result, dummy = run(capsys, child, _ansible_diff=True, connection='nav', description='lan', reqid=10)
    assert result['changed'] is True
    assert result['diff']['before']['reqid'] is None
    assert result['child']['reqid'] == 10
    assert result['child']['start_action'] == 'trap'


def test_child_create_requires_connection(api, capsys):
    result, dummy = run(capsys, child, description='lan')
    assert result['failed'] is True
    assert 'set: connection' in result['msg']


# Pre-shared keys.

def test_psk_key_is_masked_and_idempotent(api, capsys):
    params = dict(identity='hub.example.com', remote_identity='nav.example.com', key='s3cr3t-value')
    result, out = run(capsys, psk, _ansible_diff=True, **params)
    assert result['changed'] is True
    assert result['pre_shared_key']['key'] == '********'
    assert result['diff']['after']['key'] == '********'
    assert 's3cr3t-value' not in out
    assert api.bodies['addItem']['preSharedKey']['Key'] == 's3cr3t-value'

    result, out = run(capsys, psk, **params)
    assert result['changed'] is False

    result, out = run(capsys, psk, identity=params['identity'], remote_identity=params['remote_identity'],
                      key='other-value')
    assert result['changed'] is True
    assert 'other-value' not in out


def test_psk_update_keeps_key_and_lookup_by_identities(api, capsys):
    uuid = api.add('Item', ident='hub.example.com', remote_ident='', Key='k1')
    api.add('Item', ident='hub.example.com', remote_ident='nav.example.com', Key='k2')
    result, out = run(capsys, psk, identity='hub.example.com', description='any peer')
    assert result['changed'] is True
    assert result['pre_shared_key']['uuid'] == uuid
    assert api.items['Item'][uuid]['Key'] == 'k1'
    assert 'k1' not in out


def test_psk_create_requires_key(api, capsys):
    result, dummy = run(capsys, psk, identity='hub.example.com')
    assert result['failed'] is True
    assert 'set: key' in result['msg']
