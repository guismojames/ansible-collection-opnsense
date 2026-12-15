#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_ipsec_connection
short_description: Manage OPNsense IPsec connections
version_added: 0.1.0
description:
  - Create, update or delete an IPsec connection (B(VPN > IPsec > Connections), API C(ipsec/connections)) on an
    OPNsense firewall. Tested on OPNsense 26.7. A connection is the IKE (phase 1) part of a tunnel; its
    authentications and children are managed by the M(guismojames.opnsense.opnsense_ipsec_connection_local),
    M(guismojames.opnsense.opnsense_ipsec_connection_remote) and
    M(guismojames.opnsense.opnsense_ipsec_connection_child) modules.
  - The connection is identified by its O(uuid) when set, otherwise by its O(description), which must then be
    unique.
  - Deleting a connection also deletes its authentications and children.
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
  description:
    description:
      - Description of the connection, also its name in the children and authentication dialogs.
      - Without O(uuid), identifies the connection; the module fails if several connections have this description.
    type: str
  enabled:
    description:
      - Whether the connection is enabled. When not set, the current setting is kept (V(true) for a new one).
    type: bool
  ike_version:
    description:
      - IKE version, V(ikev1), V(ikev2) or V(any) (both).
      - When not set, the current version is kept (V(any) for a new connection).
    type: str
    choices: [any, ikev1, ikev2]
  proposals:
    description:
      - IKE proposals, for example V(aes256gcm16-sha256-modp2048), or V(default) for the strongSwan defaults.
      - When not set, the current proposals are kept (V(default) for a new connection).
    type: list
    elements: str
  unique:
    description:
      - Connection uniqueness policy. When not set, the current policy is kept (V(no) for a new connection).
    type: str
    choices: ['no', never, keep, replace]
  aggressive:
    description:
      - Whether to use IKEv1 aggressive mode. When not set, the current setting is kept (V(false) for a new one).
    type: bool
  mobike:
    description:
      - Whether to enable MOBIKE (IKEv2). When not set, the current setting is kept (V(true) for a new one).
    type: bool
  encapsulation:
    description:
      - Whether to force UDP encapsulation of ESP packets.
      - When not set, the current setting is kept (V(false) for a new connection).
    type: bool
  local_addresses:
    description:
      - Local addresses, networks or host names, in order; empty for any.
      - When not set, the current addresses are kept (none for a new connection).
    type: list
    elements: str
  local_port:
    description:
      - Local IKE port, V("") for 500 or V(4500) (NAT-T). When not set, the current port is kept.
    type: str
    choices: ['', '4500']
  remote_addresses:
    description:
      - Remote addresses, networks or host names, in order; empty for any (responder only).
      - When not set, the current addresses are kept (none for a new connection).
    type: list
    elements: str
  remote_port:
    description:
      - Remote IKE port, V("") for 500 or V(4500) (NAT-T). When not set, the current port is kept.
    type: str
    choices: ['', '4500']
  reauth_time:
    description:
      - Seconds between IKE reauthentications. When not set, the current value is kept (strongSwan default for
        a new connection).
    type: int
  rekey_time:
    description:
      - Seconds between IKE rekeyings. When not set, the current value is kept (strongSwan default for a new one).
    type: int
  over_time:
    description:
      - Hard IKE SA lifetime, in seconds after the rekey or reauth time. When not set, the current value is kept.
    type: int
  dpd_delay:
    description:
      - Seconds between dead peer detection checks. When not set, the current value is kept.
    type: int
  dpd_timeout:
    description:
      - Seconds without answer before the peer is declared dead (IKEv1). When not set, the current value is kept.
    type: int
  keying_tries:
    description:
      - Number of attempts to negotiate the connection, V(0) for forever. When not set, the current value is kept.
    type: int
  pools:
    description:
      - UUIDs of the address pools of road-warrior clients, or V(radius). When not set, the current pools are kept.
    type: list
    elements: str
  send_cert_request:
    description:
      - Whether to send certificate requests. When not set, the current setting is kept (V(true) for a new one).
    type: bool
  send_cert:
    description:
      - When to send the certificate, V(ifasked), V(never), V(always), or V("") for the default.
      - When not set, the current setting is kept.
    type: str
    choices: ['', ifasked, never, always]
"""

EXAMPLES = r"""
- name: Connection to the NAV site
  guismojames.opnsense.opnsense_ipsec_connection:
    description: NAV site
    ike_version: ikev2
    proposals: [aes256gcm16-sha256-modp2048]
    remote_addresses: [198.51.100.1]
    rekey_time: 28800
    dpd_delay: 10
  delegate_to: localhost

- name: Remove the connection, its authentications and children
  guismojames.opnsense.opnsense_ipsec_connection:
    description: NAV site
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
connection:
  description:
    - The connection after the change (in check mode, the expected connection). Empty when O(state=absent).
    - Integer options not set on the firewall are V(null).
  returned: always
  type: dict
  sample:
    uuid: 2b7c9d1e-4f3a-4b5c-8d6e-7f8a9b0c1d2e
    description: NAV site
    enabled: true
    ike_version: ikev2
    proposals: [aes256gcm16-sha256-modp2048]
    unique: 'no'
    aggressive: false
    mobike: true
    encapsulation: false
    local_addresses: []
    local_port: ""
    remote_addresses: [198.51.100.1]
    remote_port: ""
    reauth_time: null
    rekey_time: 28800
    over_time: null
    dpd_delay: 10
    dpd_timeout: null
    keying_tries: null
    pools: []
    send_cert_request: true
    send_cert: ""
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_ipsec import (
    ipsec_argument_spec,
    ipsec_endpoints,
)
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    INT,
    OPTION,
    OPTION_LIST,
    ORDERED_LIST,
    TEXT,
    Field,
    run_rule_module,
)

# Managed options, their API field and the default of a new connection (Swanctl.xml, Connection).
FIELDS = [
    Field('description', TEXT, 'description', ''),
    Field('enabled', BOOL, 'enabled', True),
    Field('ike_version', OPTION, 'version', 'any', mapping={'any': '0', 'ikev1': '1', 'ikev2': '2'}),
    Field('proposals', OPTION_LIST, 'proposals', ['default']),
    Field('unique', OPTION, 'unique', 'no'),
    Field('aggressive', BOOL, 'aggressive', False),
    Field('mobike', BOOL, 'mobike', True),
    Field('encapsulation', BOOL, 'encap', False),
    Field('local_addresses', ORDERED_LIST, 'local_addrs', []),
    Field('local_port', OPTION, 'local_port', ''),
    Field('remote_addresses', ORDERED_LIST, 'remote_addrs', []),
    Field('remote_port', OPTION, 'remote_port', ''),
    Field('reauth_time', INT, 'reauth_time', None),
    Field('rekey_time', INT, 'rekey_time', None),
    Field('over_time', INT, 'over_time', None),
    Field('dpd_delay', INT, 'dpd_delay', None),
    Field('dpd_timeout', INT, 'dpd_timeout', None),
    Field('keying_tries', INT, 'keyingtries', None),
    Field('pools', OPTION_LIST, 'pools', []),
    Field('send_cert_request', BOOL, 'send_certreq', True),
    Field('send_cert', OPTION, 'send_cert', ''),
]


def main():
    argument_spec = ipsec_argument_spec(dict(
        enabled=dict(type='bool'),
        ike_version=dict(type='str', choices=['any', 'ikev1', 'ikev2']),
        proposals=dict(type='list', elements='str'),
        unique=dict(type='str', choices=['no', 'never', 'keep', 'replace']),
        aggressive=dict(type='bool'),
        mobike=dict(type='bool'),
        encapsulation=dict(type='bool'),
        local_addresses=dict(type='list', elements='str'),
        local_port=dict(type='str', choices=['', '4500']),
        remote_addresses=dict(type='list', elements='str'),
        remote_port=dict(type='str', choices=['', '4500']),
        reauth_time=dict(type='int'),
        rekey_time=dict(type='int', no_log=False),
        over_time=dict(type='int'),
        dpd_delay=dict(type='int'),
        dpd_timeout=dict(type='int'),
        keying_tries=dict(type='int', no_log=False),
        pools=dict(type='list', elements='str'),
        send_cert_request=dict(type='bool'),
        send_cert=dict(type='str', choices=['', 'ifasked', 'never', 'always']),
    ))
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    run_rule_module(module, None, FIELDS, 'IPsec connection', required_to_create=('description',),
                    endpoints=ipsec_endpoints('Connection', 'connection'), result_key='connection')


if __name__ == '__main__':
    main()
