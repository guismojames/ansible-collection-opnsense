# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""OPNsense REST API client shared by the modules of this collection.

API paths are given without the ``/api/`` prefix, as
``<module>/<controller>/<command>``, for example ``firewall/alias/searchItem``.

Typical use in a module::

    from ansible.module_utils.basic import AnsibleModule
    from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
        OPNsenseError, client_from_module, fail_from_error, opnsense_argument_spec,
    )

    argument_spec = opnsense_argument_spec()
    argument_spec.update(name=dict(type='str', required=True))
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    client = client_from_module(module)
    try:
        rows = client.search_items('firewall/alias/searchItem')
    except OPNsenseError as e:
        fail_from_error(module, e)
"""

from __future__ import annotations

import json
import os
import re

from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit

from ansible.module_utils.basic import env_fallback
from ansible.module_utils.common.text.converters import to_text
from ansible.module_utils.parsing.convert_bool import boolean
from ansible.module_utils.urls import open_url

ENV_URI = 'OPNSENSE_URI'
ENV_API_KEY = 'OPNSENSE_API_KEY'
ENV_API_SECRET = 'OPNSENSE_API_SECRET'
ENV_INSECURE = 'OPNSENSE_INSECURE'

DEFAULT_TIMEOUT = 60
USER_AGENT = 'ansible-collection-guismojames.opnsense'

_TRUNCATE = 200

# OPNsense encodes its whole JSON output with htmlspecialchars(ENT_NOQUOTES):
# revert it in a single pass, which keeps it exact ("&amp;lt;" becomes "&lt;").
_HTML_ENTITIES = {'lt': '<', 'gt': '>', 'amp': '&'}
_HTML_ENTITY_RE = re.compile(r'&(lt|gt|amp);')


def html_unescape(text):
    """Revert the htmlspecialchars(ENT_NOQUOTES) encoding of OPNsense responses."""
    return _HTML_ENTITY_RE.sub(lambda m: _HTML_ENTITIES[m.group(1)], text)


class OPNsenseError(Exception):
    """Error returned by the OPNsense API or raised while calling it.

    ``status`` is the HTTP status code, or ``None`` when no response was received.
    """

    def __init__(self, message, status=None, method=None, path=None):
        super().__init__(message)
        self.status = status
        self.method = method
        self.path = path


class OPNsenseNotFoundError(OPNsenseError):
    """The requested object does not exist."""


class OPNsenseValidationError(OPNsenseError):
    """OPNsense rejected an object; ``validations`` maps field paths
    (for example ``alias.name``) to messages."""

    def __init__(self, path, validations):
        self.validations = validations
        if validations:
            details = '; '.join('%s: %s' % (k, validations[k]) for k in sorted(validations))
            message = 'OPNsense API %s: validation failed: %s' % (path, details)
        else:
            message = 'OPNsense API %s: the object was not saved' % path
        super().__init__(message, status=200, method='POST', path=path)


def _truncate(text):
    text = text.strip()
    return text if len(text) <= _TRUNCATE else text[:_TRUNCATE] + '...'


def _is_empty(value):
    return value is None or value == [] or value == {}


def normalize_uri(uri):
    """Validate the OPNsense base URL and return it without a trailing ``/`` or ``/api``."""
    parts = urlsplit((uri or '').strip())
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise OPNsenseError('Invalid OPNsense URI %r: expected http(s)://host[:port]' % uri)
    if parts.username or parts.password or parts.query or parts.fragment:
        raise OPNsenseError('Invalid OPNsense URI %r: credentials, query and fragment are not allowed' % uri)
    path = parts.path.rstrip('/')
    if path.endswith('/api'):
        path = path[:-len('/api')]
    return urlunsplit((parts.scheme, parts.netloc, path, '', ''))


def _with_uuid(path, uuid):
    if uuid in (None, '', '.', '..'):
        raise OPNsenseError('%s: invalid object UUID %r' % (path, uuid))
    return '%s/%s' % (path.rstrip('/'), quote(uuid, safe=''))


def _validation_messages(raw):
    messages = {}
    for key, value in (raw or {}).items():
        if isinstance(value, (list, tuple)):
            value = '; '.join(to_text(v) for v in value)
        messages[key] = to_text(value)
    return messages


def selected_keys(options):
    """Return, in API order, the selected keys of an OPNsense option list
    (``{"key": {"value": "Label", "selected": 1}, ...}``)."""
    if _is_empty(options):
        return []
    if isinstance(options, list):
        # PHP encodes keys "0", "1"... as a JSON array: the keys are the indexes.
        options = dict((str(i), option) for i, option in enumerate(options))
    if not isinstance(options, dict):
        raise OPNsenseError('Option list: expected a JSON object or array, got %r' % (options,))
    keys = []
    for key, option in options.items():
        selected = option.get('selected') if isinstance(option, dict) else None
        if isinstance(selected, str):
            selected = selected not in ('', '0')
        if selected:
            keys.append(key)
    return keys


class OPNsenseClient:
    """Small client for the OPNsense REST API (HTTP Basic authentication)."""

    def __init__(self, uri, api_key, api_secret, validate_certs=True, timeout=DEFAULT_TIMEOUT,
                 user_agent=USER_AGENT):
        if not api_key or not api_secret:
            raise OPNsenseError('The OPNsense API key and secret must not be empty')
        self.base_url = normalize_uri(uri)
        self._api_key = api_key
        self._api_secret = api_secret
        self.validate_certs = validate_certs
        self.timeout = timeout
        self.user_agent = user_agent

    def _url(self, path):
        return '%s/api/%s' % (self.base_url, path.strip('/'))

    def request(self, method, path, payload=None):
        """Send a request and return the decoded JSON response (``None`` when empty).

        ``payload`` is encoded as JSON; no body is sent when it is ``None``.
        """
        headers = {'Accept': 'application/json'}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode('utf-8')
            headers['Content-Type'] = 'application/json'

        try:
            response = open_url(
                self._url(path),
                method=method,
                data=data,
                headers=headers,
                url_username=self._api_key,
                url_password=self._api_secret,
                force_basic_auth=True,
                validate_certs=self.validate_certs,
                timeout=self.timeout,
                http_agent=self.user_agent,
                follow_redirects='none',
            )
            body = response.read()
        except HTTPError as e:
            raise self._http_error(method, path, e.code, e) from None
        except (URLError, OSError) as e:
            reason = getattr(e, 'reason', e)
            raise OPNsenseError(
                'Calling OPNsense API %s %s: %s' % (method, path, to_text(reason)),
                method=method, path=path,
            ) from None

        text = html_unescape(to_text(body or b'', errors='surrogate_or_replace'))
        if not text.strip():
            return None
        try:
            return json.loads(text)
        except ValueError:
            raise OPNsenseError(
                'OPNsense API %s %s: invalid JSON response: %s' % (method, path, _truncate(text)),
                status=getattr(response, 'status', None), method=method, path=path,
            ) from None

    @staticmethod
    def _http_error(method, path, status, error):
        try:
            text = html_unescape(to_text(error.read() or b'', errors='surrogate_or_replace'))
        except Exception:  # pylint: disable=broad-exception-caught
            text = ''

        message = ''
        try:
            payload = json.loads(text)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            for key in ('message', 'errorMessage', 'error'):
                if isinstance(payload.get(key), str) and payload[key]:
                    message = payload[key]
                    break
        if not message:
            message = _truncate(text)

        msg = 'OPNsense API %s %s: HTTP %d' % (method, path, status)
        if status == 401:
            msg += ' (check the API key and secret)'
        elif status == 403:
            msg += " (the API key's user lacks the privilege for this endpoint)"
        if message:
            msg += ': ' + message
        return OPNsenseError(msg, status=status, method=method, path=path)

    def get(self, path):
        return self.request('GET', path)

    def post(self, path, payload=None):
        return self.request('POST', path, payload)

    # Helpers for the CRUD endpoints most OPNsense controllers share
    # (ApiMutableModelControllerBase). They take the full command path, so
    # controllers with other command names work as well.

    def search_items(self, path):
        """Return every row of a search endpoint (no paging)."""
        response = self.post(path, {'current': 1, 'rowCount': -1}) or {}
        return response.get('rows') or []

    def get_item(self, path, uuid):
        """Return the object with this UUID, unwrapped from its single-key
        envelope (for example ``{"alias": {...}}``), or ``None`` when it does not exist."""
        full = _with_uuid(path, uuid)
        response = self.get(full)
        if _is_empty(response):
            return None
        if not isinstance(response, dict) or len(response) != 1:
            raise OPNsenseError(
                'OPNsense API GET %s: expected a single-key object, got: %s'
                % (full, _truncate(json.dumps(response))),
                status=200, method='GET', path=full,
            )
        item = next(iter(response.values()))
        return None if _is_empty(item) else item

    def _save(self, path, key, item):
        response = self.post(path, {key: item}) or {}
        if to_text(response.get('result', '')).lower() != 'saved':
            raise OPNsenseValidationError(path, _validation_messages(response.get('validations')))
        return response

    def add_item(self, path, key, item):
        """Create an object sent as ``{key: item}`` and return its UUID."""
        response = self._save(path, key, item)
        if not response.get('uuid'):
            raise OPNsenseError(
                'OPNsense API POST %s: the object was saved but no UUID was returned' % path,
                status=200, method='POST', path=path,
            )
        return response['uuid']

    def get_settings(self, path):
        """Return the settings object of a controller without items (``netsnmp/general/get``), unwrapped."""
        response = self.get(path)
        if not isinstance(response, dict) or len(response) != 1:
            raise OPNsenseError(
                'OPNsense API GET %s: expected a single-key object, got %s' % (path, _truncate(repr(response))),
                status=200, method='GET', path=path,
            )
        return next(iter(response.values()))

    def set_settings(self, path, key, settings):
        """Save the settings object of a controller, sent as ``{key: settings}``; other fields keep their value."""
        self._save(path, key, settings)

    def set_item(self, path, key, uuid, item):
        """Update the object with this UUID, sent as ``{key: item}``."""
        self._save(_with_uuid(path, uuid), key, item)

    def del_item(self, path, uuid):
        """Delete the object with this UUID. Return ``False`` when it did not exist."""
        full = _with_uuid(path, uuid)
        response = self.post(full) or {}
        result = to_text(response.get('result', '')).strip().lower()
        if result == 'deleted':
            return True
        if result == 'not found':
            return False
        raise OPNsenseError(
            'OPNsense API POST %s: unexpected delete result %r' % (full, response.get('result')),
            status=200, method='POST', path=full,
        )

    def reconfigure(self, path, enabled_path=None):
        """Apply the saved configuration of a service, for example ``firewall/alias/reconfigure``.

        For a service that can be disabled, such as IPsec, ``enabled_path`` tells whether
        it is enabled: it returns ``{"enabled": ...}`` (``ipsec/connections/isEnabled``) or
        the ``{"status": "disabled"|"running"|...}`` of a service controller
        (``netsnmp/service/status``). While the service is disabled, OPNsense generates
        its configuration but reports "failed" (stopping the stopped service fails),
        which is then not an error.
        """
        response = self.post(path) or {}
        status = to_text(response.get('status', ''))
        if status.strip().lower() == 'ok':
            return
        if enabled_path:
            try:
                state = self.get(enabled_path) or {}
            except OPNsenseError:
                state = {}
            if state.get('enabled', True) is False or state.get('status') == 'disabled':
                return
        msg = 'OPNsense API POST %s: reconfigure returned status %r' % (path, status)
        if response.get('status_msg'):
            msg += ' (%s)' % to_text(response['status_msg'])
        raise OPNsenseError(msg, status=200, method='POST', path=path)


UUID_PATTERN = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

CATEGORY_SEARCH = 'firewall/category/searchItem'


def find_categories(client):
    """Return the firewall categories as a ``{name: uuid}`` dict."""
    return dict((row['name'], row['uuid']) for row in client.search_items(CATEGORY_SEARCH)
                if row.get('uuid') and row.get('name'))


def resolve_categories(client, values):
    """Translate category names to UUIDs, keeping UUIDs as they are.

    Return ``(uuids, unknown)``: the sorted, unique UUIDs and the names no category has.
    """
    if not values:
        return [], []
    names = [v for v in values if not UUID_PATTERN.match(v)]
    by_name = find_categories(client) if names else {}
    uuids = set(v for v in values if UUID_PATTERN.match(v))
    uuids.update(by_name[n] for n in names if n in by_name)
    return sorted(uuids), sorted(set(n for n in names if n not in by_name))


def opnsense_argument_spec():
    """Return a new copy of the connection options shared by every module
    (documented by the ``guismojames.opnsense.opnsense`` doc fragment)."""
    return dict(
        uri=dict(type='str', required=True, fallback=(env_fallback, [ENV_URI])),
        api_key=dict(type='str', required=True, no_log=True, fallback=(env_fallback, [ENV_API_KEY])),
        api_secret=dict(type='str', required=True, no_log=True, fallback=(env_fallback, [ENV_API_SECRET])),
        validate_certs=dict(type='bool'),
        timeout=dict(type='int', default=DEFAULT_TIMEOUT),
    )


def resolve_validate_certs(value, environ=None):
    """``validate_certs`` when set, else the opposite of ``OPNSENSE_INSECURE``, else ``True``."""
    if value is not None:
        return value
    raw = (os.environ if environ is None else environ).get(ENV_INSECURE, '')
    if not raw:
        return True
    try:
        return not boolean(raw, strict=True)
    except TypeError:
        raise OPNsenseError('The %s environment variable must be a boolean, got %r' % (ENV_INSECURE, raw)) from None


def client_from_module(module):
    """Build an OPNsenseClient from the module parameters; fail the module on bad settings."""
    params = module.params
    try:
        return OPNsenseClient(
            uri=params['uri'],
            api_key=params['api_key'],
            api_secret=params['api_secret'],
            validate_certs=resolve_validate_certs(params.get('validate_certs')),
            timeout=params.get('timeout') or DEFAULT_TIMEOUT,
        )
    except OPNsenseError as e:
        module.fail_json(msg=to_text(e))
    return None  # Unreachable: fail_json exits.


def fail_from_error(module, error, **kwargs):
    """Fail the module with an OPNsenseError, adding its HTTP status and validation messages."""
    result = dict(kwargs)
    if error.status is not None:
        result['status'] = error.status
    if isinstance(error, OPNsenseValidationError):
        result['validations'] = error.validations
    module.fail_json(msg=to_text(error), **result)
