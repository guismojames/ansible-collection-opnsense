#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_netsnmp_user
short_description: Manage OPNsense Net-SNMP SNMPv3 users
version_added: 0.1.0
description:
  - Create, update or delete an SNMPv3 user of the Net-SNMP service (B(Services > Net-SNMP > Users), API
    C(netsnmp/user), plugin C(os-net-snmp)) on an OPNsense firewall. Tested on OPNsense 26.7. The user
    authenticates with SHA and encrypts with AES.
  - The user is identified by its O(uuid) when set, otherwise by its O(username).
  - The password and the encryption key are never returned; they are shown as C(********) in the result and the
    diff.
author:
  - Jonathan Gentilhomme (@guismojames)
extends_documentation_fragment:
  - guismojames.opnsense.opnsense
attributes:
  check_mode:
    description: Can run in check mode and return changed status prediction without modifying target.
    support: full
  diff_mode:
    description: Will return details on what has changed (or possibly needs changing in check mode), when in diff mode.
    support: full
options:
  uuid:
    description:
      - UUID of the user. When set, it identifies the user, whose O(username) can then change.
      - The user must exist; omit O(uuid) to create one.
    type: str
  username:
    description:
      - User name, 1 to 64 letters, digits, V(.), V(_) or V(-). Without O(uuid), identifies the user.
      - Required to create a user.
    type: str
  password:
    description:
      - Authentication password, 8 to 64 characters among letters, digits and C(._-!$%/()+#=).
      - Required to create a user. When not set, the current password is kept.
    type: str
  encryption_key:
    description:
      - Encryption key, 8 to 64 characters among letters, digits and C(._-!$%/()+#=).
      - Required to create a user. When not set, the current key is kept.
    type: str
  read_write:
    description:
      - Allow SNMP writes. When not set, the current value is kept (V(false), read only, for a new user).
    type: bool
  enabled:
    description:
      - Whether the user is enabled. When not set, the current value is kept (V(true) for a new user).
    type: bool
  state:
    description:
      - V(present) creates or updates the user, V(absent) deletes it.
    type: str
    choices: [present, absent]
    default: present
  reconfigure:
    description:
      - Apply the change (C(netsnmp/service/reconfigure)) when something changed. snmpd restarts and does not answer
        for a moment.
      - Set to V(false) when changing many users, and apply once at the end.
    type: bool
    default: true
notes:
  - The plugin C(os-net-snmp) must be installed on the firewall.
  - Only the documented options are managed.
"""

EXAMPLES = r"""
- name: Read-only SNMPv3 user for the monitoring
  guismojames.opnsense.opnsense_netsnmp_user:
    username: monitoring
    password: "{{ vault_snmp_password }}"
    encryption_key: "{{ vault_snmp_encryption_key }}"
  delegate_to: localhost
"""

RETURN = r"""
user:
  description:
    - The user after the change (in check mode, the expected user), with the secrets masked. Empty when
      O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 5d6e7f80-1a2b-4c3d-9e8f-0a1b2c3d4e5f
    username: monitoring
    password: "********"
    encryption_key: "********"
    read_write: false
    enabled: true
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    TEXT,
    Endpoints,
    Field,
    rule_argument_spec,
    run_rule_module,
)

# Managed options, their API field and the default of a new user (User.xml, users.user).
FIELDS = [
    Field('username', TEXT, 'username', None),
    Field('password', TEXT, 'password', None),
    Field('encryption_key', TEXT, 'enckey', None),
    Field('read_write', BOOL, 'readwrite', False),
    Field('enabled', BOOL, 'enabled', True),
]

ENDPOINTS = Endpoints('netsnmp/user', obj='User', key='user', apply_path='netsnmp/service/reconfigure',
                      sequence=False, enabled_path='netsnmp/service/status')


def main():
    spec = rule_argument_spec(dict(
        username=dict(type='str'),
        password=dict(type='str', no_log=True),
        encryption_key=dict(type='str', no_log=True),
        read_write=dict(type='bool'),
        enabled=dict(type='bool'),
    ), sequence=False)
    del spec['description']
    module = AnsibleModule(argument_spec=spec, required_one_of=[('uuid', 'username')], supports_check_mode=True)

    def lookup(api):
        username = module.params['username']
        return api.find(lambda row: row.get('username') == username), 'named %r' % username

    run_rule_module(module, None, FIELDS, 'SNMP user', required_to_create=('username', 'password', 'encryption_key'),
                    endpoints=ENDPOINTS, result_key='user', lookup=lookup, secret=('password', 'encryption_key'))


if __name__ == '__main__':
    main()
