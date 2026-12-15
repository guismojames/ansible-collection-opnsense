# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared logic of the IPsec modules (VPN > IPsec > Connections, OPNsense 26.7).

Connections and their local authentications, remote authentications and
children live in the ``ipsec/connections`` controller (``getConnection``,
``getLocal``, ``getRemote``, ``getChild``...); pre-shared keys in
``ipsec/pre_shared_keys`` (``getItem``...). Changes are applied by
``ipsec/service/reconfigure``.
"""

from __future__ import annotations

from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    UUID_PATTERN,
    OPNsenseError,
    fail_from_error,
)
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    INT,
    OPTION,
    OPTION_LIST,
    TEXT,
    Endpoints,
    Field,
    rule_argument_spec,
)

CONNECTIONS = 'ipsec/connections'
APPLY = 'ipsec/service/reconfigure'
ENABLED = 'ipsec/connections/isEnabled'


def ipsec_endpoints(obj, key, controller=CONNECTIONS):
    return Endpoints(controller, obj=obj, key=key, apply_path=APPLY, sequence=False, enabled_path=ENABLED)


def ipsec_argument_spec(options):
    """Connection options, uuid, description, state, reconfigure and the given module options."""
    return rule_argument_spec(options, sequence=False)


# Options of the local and remote authentications (Swanctl.xml locals.local, remotes.remote).
AUTH_FIELDS = [
    Field('connection', OPTION, 'connection', None),
    Field('enabled', BOOL, 'enabled', True),
    Field('round', INT, 'round', 0),
    Field('auth', OPTION, 'auth', 'psk'),
    Field('identity', TEXT, 'id', ''),
    Field('eap_identity', TEXT, 'eap_id', ''),
    Field('certificates', OPTION_LIST, 'certs', []),
    Field('public_keys', OPTION_LIST, 'pubkeys', []),
    Field('description', TEXT, 'description', ''),
]

AUTH_METHODS = ['psk', 'pubkey', 'eap-tls', 'eap-mschapv2', 'xauth-pam', 'eap-radius']

AUTH_OPTIONS = dict(
    connection=dict(type='str'),
    enabled=dict(type='bool'),
    round=dict(type='int'),
    auth=dict(type='str', choices=AUTH_METHODS),
    identity=dict(type='str'),
    eap_identity=dict(type='str'),
    certificates=dict(type='list', elements='str'),
    public_keys=dict(type='list', elements='str'),
)


def resolve_connection(module, client):
    """Replace the connection option, a UUID or a connection description, by the connection UUID.

    Fails when no connection, or several, have this description.
    """
    value = module.params.get('connection')
    if not value or UUID_PATTERN.match(value):
        return
    try:
        rows = client.search_items(CONNECTIONS + '/searchConnection')
    except OPNsenseError as e:
        fail_from_error(module, e)
    uuids = sorted(r['uuid'] for r in rows if r.get('description') == value and r.get('uuid'))
    if not uuids:
        module.fail_json(msg='no IPsec connection is described %r' % value)
    if len(uuids) > 1:
        module.fail_json(msg='%d IPsec connections are described %r: set connection to the UUID of one of them'
                         % (len(uuids), value), uuids=uuids)
    module.params['connection'] = uuids[0]


def connection_query(module):
    """The search query restricting a search to the items of the connection option."""
    connection = module.params.get('connection')
    return '?connection=' + connection if connection else ''


def auth_lookup(module):
    """Lookup of a local or remote authentication: its connection, round and, when set, description."""
    params = module.params

    def lookup(api):
        round_ = params['round'] or 0
        description = params['description']

        def match(row):
            return (str(row.get('round', '0') or '0') == str(round_)
                    and (description is None or row.get('description') == description))

        phrase = 'in round %d of the connection %s' % (round_, params['connection'])
        if description is not None:
            phrase += ' and described %r' % description
        return api.find(match, connection_query(module)), phrase

    return lookup
