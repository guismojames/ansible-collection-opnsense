#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_ipsec_connection_child
short_description: Manage the children of OPNsense IPsec connections
version_added: 0.1.0
description:
  - Create, update or delete a child of an IPsec connection (B(VPN > IPsec > Connections), API
    C(ipsec/connections) C(Child)) on an OPNsense firewall. Tested on OPNsense 26.7. A child is the ESP
    (phase 2) security association carrying the traffic between local and remote networks.
  - The child is identified by its O(uuid) when set, otherwise by its O(description), within the O(connection)
    when set; the module fails if several children match.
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
      - Required to create a child. When not set, the current connection is kept.
    type: str
  description:
    description:
      - Description of the child. Without O(uuid), identifies the child.
    type: str
  enabled:
    description:
      - Whether the child is enabled. When not set, the current setting is kept (V(true) for a new child).
    type: bool
  mode:
    description:
      - IPsec mode. When not set, the current mode is kept (V(tunnel) for a new child).
    type: str
    choices: [tunnel, transport, pass, drop]
  local_networks:
    description:
      - Local traffic selectors, networks in CIDR notation or addresses; empty for the local address.
      - When not set, the current networks are kept.
    type: list
    elements: str
  remote_networks:
    description:
      - Remote traffic selectors, networks in CIDR notation or addresses; empty for the remote address.
      - When not set, the current networks are kept.
    type: list
    elements: str
  esp_proposals:
    description:
      - ESP proposals, for example V(aes256gcm16-modp2048), or V(default) for the strongSwan defaults.
      - When not set, the current proposals are kept (V(default) for a new child).
    type: list
    elements: str
  sha256_96:
    description:
      - Whether to use the non-standard 96-bit truncation of HMAC-SHA256, for peers that need it.
      - When not set, the current setting is kept (V(false) for a new child).
    type: bool
  start_action:
    description:
      - Action after loading the configuration. When not set, the current action is kept (V(start) for a new child).
    type: str
    choices: [none, trap|start, route, start, trap]
  close_action:
    description:
      - Action when the peer closes the child. When not set, the current action is kept (V(none) for a new child).
    type: str
    choices: [none, trap, start]
  dpd_action:
    description:
      - Action when dead peer detection times out. When not set, the current action is kept (V(clear) for a new one).
    type: str
    choices: [clear, trap, start]
  policies:
    description:
      - Whether to install IPsec policies; V(false) for route-based (VTI) tunnels.
      - When not set, the current setting is kept (V(true) for a new child).
    type: bool
  reqid:
    description:
      - Request ID, from 1 to 65535, linking the child to a virtual tunnel interface (VTI).
      - When not set, the current value is kept (assigned by strongSwan for a new child).
    type: int
  rekey_time:
    description:
      - Seconds between rekeyings of the child. When not set, the current value is kept (V(3600) for a new child).
    type: int
  replay_window:
    description:
      - IPsec replay window, from 0 to 32 packets. When not set, the current value is kept.
    type: int
"""

EXAMPLES = r"""
- name: Traffic between the hub LAN and the NAV LAN
  guismojames.opnsense.opnsense_ipsec_connection_child:
    connection: NAV site
    description: NAV LAN
    local_networks: [10.10.0.0/16]
    remote_networks: [10.20.0.0/24]
    esp_proposals: [aes256gcm16-modp2048]
    start_action: trap
  delegate_to: localhost
"""

RETURN = r"""
child:
  description:
    - The child after the change (in check mode, the expected child). Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 2b7c9d1e-4f3a-4b5c-8d6e-7f8a9b0c1d2e
    connection: 5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d
    description: NAV LAN
    enabled: true
    mode: tunnel
    local_networks: [10.10.0.0/16]
    remote_networks: [10.20.0.0/24]
    esp_proposals: [aes256gcm16-modp2048]
    sha256_96: false
    start_action: trap
    close_action: none
    dpd_action: clear
    policies: true
    reqid: null
    rekey_time: 3600
    replay_window: null
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import client_from_module
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_ipsec import (
    connection_query,
    ipsec_argument_spec,
    ipsec_endpoints,
    resolve_connection,
)
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    INT,
    OPTION,
    OPTION_LIST,
    TEXT,
    Field,
    run_rule_module,
)

# Managed options, their API field and the default of a new child (Swanctl.xml, children.child).
FIELDS = [
    Field('connection', OPTION, 'connection', None),
    Field('description', TEXT, 'description', ''),
    Field('enabled', BOOL, 'enabled', True),
    Field('mode', OPTION, 'mode', 'tunnel'),
    Field('local_networks', OPTION_LIST, 'local_ts', []),
    Field('remote_networks', OPTION_LIST, 'remote_ts', []),
    Field('esp_proposals', OPTION_LIST, 'esp_proposals', ['default']),
    Field('sha256_96', BOOL, 'sha256_96', False),
    Field('start_action', OPTION, 'start_action', 'start'),
    Field('close_action', OPTION, 'close_action', 'none'),
    Field('dpd_action', OPTION, 'dpd_action', 'clear'),
    Field('policies', BOOL, 'policies', True),
    Field('reqid', INT, 'reqid', None),
    Field('rekey_time', INT, 'rekey_time', 3600),
    Field('replay_window', INT, 'replay_window', None),
]


def main():
    module = AnsibleModule(
        argument_spec=ipsec_argument_spec(dict(
            connection=dict(type='str'),
            enabled=dict(type='bool'),
            mode=dict(type='str', choices=['tunnel', 'transport', 'pass', 'drop']),
            local_networks=dict(type='list', elements='str'),
            remote_networks=dict(type='list', elements='str'),
            esp_proposals=dict(type='list', elements='str'),
            sha256_96=dict(type='bool'),
            start_action=dict(type='str', choices=['none', 'trap|start', 'route', 'start', 'trap']),
            close_action=dict(type='str', choices=['none', 'trap', 'start']),
            dpd_action=dict(type='str', choices=['clear', 'trap', 'start']),
            policies=dict(type='bool'),
            reqid=dict(type='int'),
            rekey_time=dict(type='int', no_log=False),
            replay_window=dict(type='int'),
        )),
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    resolve_connection(module, client_from_module(module))

    def lookup(api):
        description = module.params['description']
        matches = api.find(lambda row: row.get('description') == description, connection_query(module))
        return matches, 'described %r' % description

    run_rule_module(module, None, FIELDS, 'IPsec child', required_to_create=('connection',),
                    endpoints=ipsec_endpoints('Child', 'child'), result_key='child', lookup=lookup)


if __name__ == '__main__':
    main()
