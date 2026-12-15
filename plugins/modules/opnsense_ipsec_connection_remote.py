#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_ipsec_connection_remote
short_description: Manage the remote authentications of OPNsense IPsec connections
version_added: 0.1.0
description:
  - Create, update or delete a remote authentication of an IPsec connection (B(VPN > IPsec > Connections), API
    C(ipsec/connections) C(Remote)) on an OPNsense firewall. Tested on OPNsense 26.7. It sets how the peer must prove its identity; with
    V(psk), the key is managed by M(guismojames.opnsense.opnsense_ipsec_pre_shared_key).
  - The authentication is identified by its O(uuid) when set, otherwise by its O(connection) and O(round), and
    by its O(description) when set.
author:
  - Jonathan Gentilhomme (@guismojames)
extends_documentation_fragment:
  - guismojames.opnsense.opnsense
  - guismojames.opnsense.opnsense.ipsec
attributes:
  check_mode:
    description: Can run in check mode and return changed status prediction without modifying target.
    support: full
  diff_mode:
    description: Will return details on what has changed (or possibly needs changing in check mode), when in diff mode.
    support: full
options:
  connection:
    description:
      - The connection, by UUID or by description (which must then be unique).
      - Required without O(uuid). When O(uuid) is set and O(connection) is not, the current connection is kept.
    type: str
  description:
    description:
      - Description of the authentication. When set without O(uuid), it also identifies the authentication.
      - When not set, the current description is kept (V("") for a new one).
    type: str
  enabled:
    description:
      - Whether the authentication is enabled. When not set, the current setting is kept (V(true) for a new one).
    type: bool
  round:
    description:
      - Authentication round, from 0 to 10, for multiple authentication rounds.
      - Without O(uuid), identifies the authentication of the connection (V(0) when not set).
    type: int
  auth:
    description:
      - Authentication method. When not set, the current method is kept (V(psk) for a new authentication).
    type: str
    choices: [psk, pubkey, eap-tls, eap-mschapv2, xauth-pam, eap-radius]
  identity:
    description:
      - IKE identity of the remote side (an address, an FQDN, C(user@domain)...); V("") uses the remote address.
      - When not set, the current identity is kept (V("") for a new authentication).
    type: str
  eap_identity:
    description:
      - EAP identity, when it differs from O(identity). When not set, the current value is kept.
    type: str
  certificates:
    description:
      - Reference IDs of the certificates (B(System > Trust > Certificates)) used by V(pubkey) and V(eap-tls).
      - When not set, the current certificates are kept.
    type: list
    elements: str
  public_keys:
    description:
      - UUIDs of the IPsec key pairs used by V(pubkey) authentication. When not set, the current keys are kept.
    type: list
    elements: str
  groups:
    description:
      - Names of the local groups a remote user must belong to (EAP and Xauth authentication).
      - When not set, the current groups are kept.
    type: list
    elements: str
  ca_certificates:
    description:
      - Reference IDs of the certificate authorities the remote certificate must be issued by.
      - When not set, the current authorities are kept.
    type: list
    elements: str
"""

EXAMPLES = r"""
- name: Pre-shared key authentication of the remote side
  guismojames.opnsense.opnsense_ipsec_connection_remote:
    connection: NAV site
    auth: psk
    identity: nav.example.com
  delegate_to: localhost
"""

RETURN = r"""
remote:
  description:
    - The authentication after the change (in check mode, the expected one). Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 2b7c9d1e-4f3a-4b5c-8d6e-7f8a9b0c1d2e
    connection: 5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d
    enabled: true
    round: 0
    auth: psk
    identity: nav.example.com
    eap_identity: ""
    certificates: []
    public_keys: []
    description: ""
    groups: []
    ca_certificates: []
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import client_from_module
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_ipsec import (
    AUTH_FIELDS,
    AUTH_OPTIONS,
    auth_lookup,
    ipsec_argument_spec,
    ipsec_endpoints,
    resolve_connection,
)
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    OPTION_LIST,
    Field,
    run_rule_module,
)

FIELDS = AUTH_FIELDS + [
    Field('groups', OPTION_LIST, 'groups', []),
    Field('ca_certificates', OPTION_LIST, 'cacerts', []),
]


def main():
    options = dict(AUTH_OPTIONS)
    options.update(
        groups=dict(type='list', elements='str'),
        ca_certificates=dict(type='list', elements='str'),
    )
    module = AnsibleModule(
        argument_spec=ipsec_argument_spec(options),
        required_one_of=[('uuid', 'connection')],
        supports_check_mode=True,
    )
    resolve_connection(module, client_from_module(module))
    run_rule_module(module, None, FIELDS, 'IPsec remote authentication', required_to_create=('connection',),
                    endpoints=ipsec_endpoints('Remote', 'remote'), result_key='remote', lookup=auth_lookup(module))


if __name__ == '__main__':
    main()
