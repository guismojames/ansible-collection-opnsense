# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import io
import json

from urllib.error import HTTPError, URLError

import pytest

from ansible_collections.guismojames.opnsense.plugins.module_utils import opnsense
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    OPNsenseClient,
    OPNsenseError,
    OPNsenseValidationError,
    client_from_module,
    fail_from_error,
    normalize_uri,
    opnsense_argument_spec,
    resolve_validate_certs,
    selected_keys,
)


class FakeResponse:
    def __init__(self, body, status=200):
        self._body = body.encode('utf-8') if isinstance(body, str) else body
        self.status = status

    def read(self):
        return self._body


class FakeAPI:
    """Replaces open_url: records the calls and returns queued answers."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append(dict(kwargs, url=url))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        status, body = answer
        if status >= 400:
            raise HTTPError(url, status, 'error', {}, io.BytesIO(body.encode('utf-8')))
        return FakeResponse(body, status)

    @property
    def last(self):
        return self.calls[-1]


@pytest.fixture
def api(monkeypatch):
    def install(*answers):
        fake = FakeAPI(*answers)
        monkeypatch.setattr(opnsense, 'open_url', fake)
        return fake
    return install


@pytest.fixture
def client():
    return OPNsenseClient('https://fw.example.com/', 'key', 'S3cr3tV4lue')


@pytest.mark.parametrize('uri, expected', [
    ('https://fw.example.com', 'https://fw.example.com'),
    ('https://fw:8443/api/', 'https://fw:8443'),
    ('http://proxy/opnsense/', 'http://proxy/opnsense'),
])
def test_normalize_uri(uri, expected):
    assert normalize_uri(uri) == expected


@pytest.mark.parametrize('uri', ['fw.example.com', 'ftp://fw', 'https://u:p@fw', 'https://fw/?a=1', '', None])
def test_normalize_uri_invalid(uri):
    with pytest.raises(OPNsenseError):
        normalize_uri(uri)


def test_client_requires_credentials():
    with pytest.raises(OPNsenseError):
        OPNsenseClient('https://fw', 'key', '')


def test_requests(api, client):
    fake = api((200, '{"status": "ok"}'), (200, '{}'), (200, ''))

    assert client.get('/core/firmware/status/') == {'status': 'ok'}
    call = fake.last
    assert call['url'] == 'https://fw.example.com/api/core/firmware/status'
    assert call['method'] == 'GET'
    assert call['data'] is None
    assert 'Content-Type' not in call['headers']
    assert call['url_username'] == 'key'
    assert call['url_password'] == 'S3cr3tV4lue'
    assert call['force_basic_auth'] is True
    assert call['validate_certs'] is True
    assert call['timeout'] == 60

    client.post('firewall/alias/addItem', {'a': 1})
    assert fake.last['method'] == 'POST'
    assert json.loads(fake.last['data']) == {'a': 1}
    assert fake.last['headers']['Content-Type'] == 'application/json'

    assert client.post('firewall/alias/reconfigure') is None
    assert fake.last['data'] is None


@pytest.mark.parametrize('status, body, expected', [
    (401, '', ['HTTP 401', 'API key and secret']),
    (403, '{"message": "Forbidden"}', ['HTTP 403', 'privilege', 'Forbidden']),
    (404, '{"errorMessage": "Endpoint not found"}', ['HTTP 404', 'Endpoint not found']),
    (500, 'boom', ['HTTP 500', 'boom']),
])
def test_http_errors(api, client, status, body, expected):
    api((status, body))
    with pytest.raises(OPNsenseError) as exc:
        client.get('core/x/y')
    assert exc.value.status == status
    for text in expected:
        assert text in str(exc.value)
    assert 'S3cr3tV4lue' not in str(exc.value)


def test_connection_error(api, client):
    api(URLError('connection refused'))
    with pytest.raises(OPNsenseError, match='connection refused') as exc:
        client.get('core/x/y')
    assert exc.value.status is None


def test_invalid_json(api, client):
    api((200, '<html>'))
    with pytest.raises(OPNsenseError, match='invalid JSON'):
        client.get('core/x/y')


def test_search_items(api, client):
    fake = api((200, '{"rows": [{"uuid": "a"}, {"uuid": "b"}], "rowCount": 2}'))
    assert client.search_items('firewall/alias/searchItem') == [{'uuid': 'a'}, {'uuid': 'b'}]
    assert json.loads(fake.last['data']) == {'current': 1, 'rowCount': -1}


def test_get_item(api, client):
    fake = api((200, '{"alias": {"name": "web"}}'), (200, '[]'), (200, '{"alias": []}'), (200, '{"a": {}, "b": {}}'))

    assert client.get_item('firewall/alias/getItem', 'a/b') == {'name': 'web'}
    assert fake.last['url'].endswith('/api/firewall/alias/getItem/a%2Fb')
    assert client.get_item('firewall/alias/getItem', 'x') is None
    assert client.get_item('firewall/alias/getItem', 'x') is None
    with pytest.raises(OPNsenseError, match='single-key'):
        client.get_item('firewall/alias/getItem', 'x')


@pytest.mark.parametrize('uuid', ['', '.', '..', None])
def test_invalid_uuid(client, uuid):
    with pytest.raises(OPNsenseError, match='invalid object UUID'):
        client.get_item('firewall/alias/getItem', uuid)


def test_add_and_set_item(api, client):
    fake = api((200, '{"result": "saved", "uuid": "1234"}'), (200, '{"result": "saved"}'))

    assert client.add_item('firewall/alias/addItem', 'alias', {'name': 'web'}) == '1234'
    assert json.loads(fake.last['data']) == {'alias': {'name': 'web'}}

    client.set_item('firewall/alias/setItem', 'alias', '1234', {'name': 'web'})
    assert fake.last['url'].endswith('/api/firewall/alias/setItem/1234')


def test_add_item_validation(api, client):
    api((200, '{"result": "failed", "validations": {"alias.name": "Name exists.", "alias.type": ["Bad", "Type"]}}'))
    with pytest.raises(OPNsenseValidationError) as exc:
        client.add_item('firewall/alias/addItem', 'alias', {})
    assert exc.value.validations == {'alias.name': 'Name exists.', 'alias.type': 'Bad; Type'}
    assert 'alias.name: Name exists.; alias.type: Bad; Type' in str(exc.value)


def test_add_item_without_uuid(api, client):
    api((200, '{"result": "saved"}'))
    with pytest.raises(OPNsenseError, match='no UUID'):
        client.add_item('firewall/alias/addItem', 'alias', {})


def test_del_item(api, client):
    fake = api((200, '{"result": "deleted"}'), (200, '{"result": "not found"}'), (200, '{"result": "failed"}'))
    assert client.del_item('firewall/alias/delItem', '1234') is True
    assert fake.last['method'] == 'POST'
    assert fake.last['url'].endswith('/api/firewall/alias/delItem/1234')
    assert client.del_item('firewall/alias/delItem', '1234') is False
    with pytest.raises(OPNsenseError, match='unexpected delete result'):
        client.del_item('firewall/alias/delItem', '1234')


def test_reconfigure(api, client):
    api((200, '{"status": "ok\\n"}'), (200, '{"status": "failed"}'))
    client.reconfigure('firewall/alias/reconfigure')
    with pytest.raises(OPNsenseError, match='failed'):
        client.reconfigure('firewall/alias/reconfigure')


@pytest.mark.parametrize('status, enabled, fails', [
    ('ok', True, False),
    ('failed', False, False),
    ('failed', True, True),
])
def test_reconfigure_service(api, client, status, enabled, fails):
    """A failed reconfigure of a disabled service (IPsec) is not an error."""
    answers = [(200, json.dumps(dict(status=status, status_msg='Service "ipsec" failed to stop.')))]
    if status != 'ok':
        answers.append((200, json.dumps(dict(enabled=enabled))))
    api(*answers)
    if fails:
        with pytest.raises(OPNsenseError, match='failed to stop'):
            client.reconfigure('ipsec/service/reconfigure', enabled_path='ipsec/connections/isEnabled')
    else:
        client.reconfigure('ipsec/service/reconfigure', enabled_path='ipsec/connections/isEnabled')


@pytest.mark.parametrize('status, fails', [('disabled', False), ('stopped', True), ('running', True)])
def test_reconfigure_service_status(api, client, status, fails):
    """A service controller tells a disabled service by its status."""
    api((200, '{"status": "failed"}'), (200, json.dumps(dict(status=status))))
    if fails:
        with pytest.raises(OPNsenseError, match='failed'):
            client.reconfigure('netsnmp/service/reconfigure', enabled_path='netsnmp/service/status')
    else:
        client.reconfigure('netsnmp/service/reconfigure', enabled_path='netsnmp/service/status')


def test_settings(api, client):
    fake = api((200, '{"general": {"syslocation": "a &amp; b"}}'), (200, '{"result": "saved"}'),
               (200, '{"result": "failed", "validations": {"general.listen": "Invalid"}}'))
    assert client.get_settings('netsnmp/general/get') == {'syslocation': 'a & b'}
    client.set_settings('netsnmp/general/set', 'general', {'syslocation': 'x'})
    assert json.loads(fake.last['data']) == {'general': {'syslocation': 'x'}}
    with pytest.raises(OPNsenseError, match='Invalid'):
        client.set_settings('netsnmp/general/set', 'general', {})


def test_selected_keys():
    options = {
        'host': {'value': 'Host(s)', 'selected': 1},
        'network': {'value': 'Network(s)', 'selected': 0},
        'port': {'value': 'Port(s)', 'selected': '1'},
        'url': {'value': 'URL', 'selected': True},
    }
    assert selected_keys(options) == ['host', 'port', 'url']
    assert selected_keys([]) == []
    # PHP encodes keys "0", "1", "2" as a JSON array.
    assert selected_keys([{'value': 'IKEv1+IKEv2', 'selected': 0}, {'value': 'IKEv1', 'selected': 0},
                          {'value': 'IKEv2', 'selected': 1}]) == ['2']
    with pytest.raises(OPNsenseError):
        selected_keys('x')


@pytest.mark.parametrize('value, env, expected', [
    (True, {'OPNSENSE_INSECURE': 'true'}, True),
    (False, {}, False),
    (None, {}, True),
    (None, {'OPNSENSE_INSECURE': 'true'}, False),
    (None, {'OPNSENSE_INSECURE': 'no'}, True),
])
def test_resolve_validate_certs(value, env, expected):
    assert resolve_validate_certs(value, env) is expected


def test_resolve_validate_certs_invalid():
    with pytest.raises(OPNsenseError, match='OPNSENSE_INSECURE'):
        resolve_validate_certs(None, {'OPNSENSE_INSECURE': 'maybe'})


def test_argument_spec():
    spec = opnsense_argument_spec()
    assert set(spec) == {'uri', 'api_key', 'api_secret', 'validate_certs', 'timeout'}
    assert spec['api_key']['no_log'] is True
    assert spec['api_secret']['no_log'] is True
    assert spec['uri']['fallback'][1] == ['OPNSENSE_URI']
    assert opnsense_argument_spec() is not spec


class FailJson(Exception):
    pass


class FakeModule:
    def __init__(self, **params):
        self.params = params
        self.failed = None

    def fail_json(self, **kwargs):
        self.failed = kwargs
        raise FailJson()


def test_client_from_module(monkeypatch):
    monkeypatch.delenv('OPNSENSE_INSECURE', raising=False)
    module = FakeModule(uri='https://fw', api_key='k', api_secret='s', validate_certs=None, timeout=10)
    c = client_from_module(module)
    assert c.base_url == 'https://fw'
    assert c.validate_certs is True
    assert c.timeout == 10

    module = FakeModule(uri='fw', api_key='k', api_secret='s', validate_certs=None, timeout=10)
    with pytest.raises(FailJson):
        client_from_module(module)
    assert 'Invalid OPNsense URI' in module.failed['msg']


def test_fail_from_error():
    module = FakeModule()
    with pytest.raises(FailJson):
        fail_from_error(module, OPNsenseValidationError('firewall/alias/addItem', {'alias.name': 'Bad'}), changed=False)
    assert module.failed['validations'] == {'alias.name': 'Bad'}
    assert module.failed['status'] == 200
    assert module.failed['changed'] is False


def test_html_entities(api, client):
    api((200, '{"description": "a &amp; b &lt;c&gt; &amp;lt;"}'), (400, '{"errorMessage": "alias a &amp; b in use"}'))
    assert client.get('core/x/y') == {'description': 'a & b <c> &lt;'}
    with pytest.raises(OPNsenseError, match='alias a & b in use'):
        client.get('core/x/y')
