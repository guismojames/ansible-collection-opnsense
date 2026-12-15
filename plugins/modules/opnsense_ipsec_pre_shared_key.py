#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_ipsec_pre_shared_key
short_description: Manage OPNsense IPsec pre-shared keys
version_added: 0.1.0
description:
  - Create, update or delete an IPsec pre-shared key (B(VPN > IPsec > Pre-Shared Keys), API
    C(ipsec/pre_shared_keys)) on an OPNsense firewall. Tested on OPNsense 26.7. strongSwan picks the key whose
    identities match the local and remote identities of a connection using V(psk) authentication.
  - The key is identified by its O(uuid) when set, otherwise by its O(identity) and O(remote_identity), unique
    together.
  - The key is never returned; it is shown as C(********) in the result and the diff.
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
  identity:
    description:
      - Local identity (address, FQDN, C(user@domain)...). Without O(uuid), identifies the key.
      - Required to create a key.
    type: str
  remote_identity:
    description:
      - Remote identity; V("") matches any peer. Without O(uuid), identifies the key (V("") when not set).
    type: str
  type:
    description:
      - Key type, V(PSK) (IKE pre-shared key) or V(EAP) (EAP secret).
      - When not set, the current type is kept (V(PSK) for a new key).
    type: str
    choices: [PSK, EAP]
  key:
    description:
      - The pre-shared key. Required to create a key. When not set, the current key is kept.
    type: str
  description:
    description:
      - Description of the key. When not set, the current description is kept (V("") for a new key).
    type: str
"""

EXAMPLES = r"""
- name: Pre-shared key of the NAV site
  guismojames.opnsense.opnsense_ipsec_pre_shared_key:
    identity: hub.example.com
    remote_identity: nav.example.com
    key: "{{ vault_nav_psk }}"
    description: NAV site
  delegate_to: localhost
"""

RETURN = r"""
pre_shared_key:
  description:
    - The key after the change (in check mode, the expected key), with the key masked. Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 2b7c9d1e-4f3a-4b5c-8d6e-7f8a9b0c1d2e
    identity: hub.example.com
    remote_identity: nav.example.com
    type: PSK
    key: "********"
    description: NAV site
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_ipsec import (
    ipsec_argument_spec,
    ipsec_endpoints,
)
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    OPTION,
    TEXT,
    Field,
    run_rule_module,
)

# Managed options, their API field and the default of a new key (IPsec.xml, preSharedKeys.preSharedKey).
FIELDS = [
    Field('identity', TEXT, 'ident', None),
    Field('remote_identity', TEXT, 'remote_ident', ''),
    Field('type', OPTION, 'keyType', 'PSK'),
    Field('key', TEXT, 'Key', None),
    Field('description', TEXT, 'description', ''),
]


def main():
    module = AnsibleModule(
        argument_spec=ipsec_argument_spec(dict(
            identity=dict(type='str'),
            remote_identity=dict(type='str'),
            type=dict(type='str', choices=['PSK', 'EAP']),
            key=dict(type='str', no_log=True),
        )),
        required_one_of=[('uuid', 'identity')],
        supports_check_mode=True,
    )

    def lookup(api):
        identity = module.params['identity']
        remote = module.params['remote_identity'] or ''
        matches = api.find(lambda row: row.get('ident') == identity and (row.get('remote_ident') or '') == remote)
        return matches, 'for the identities %r and %r' % (identity, remote)

    run_rule_module(module, None, FIELDS, 'IPsec pre-shared key', required_to_create=('identity', 'key'),
                    endpoints=ipsec_endpoints('Item', 'preSharedKey', controller='ipsec/pre_shared_keys'),
                    result_key='pre_shared_key', lookup=lookup, secret=('key',))


if __name__ == '__main__':
    main()
