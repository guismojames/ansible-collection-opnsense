#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_routes_static_route
short_description: Manage OPNsense static routes
version_added: 0.1.0
description:
  - Create, update or delete a static route (B(System > Routes > Configuration), API C(routes/routes)) on an
    OPNsense firewall. Tested on OPNsense 26.7.
  - The route is identified by its O(uuid) when set, otherwise by its O(network).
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
      - UUID of the route. When set, it identifies the route, whose O(network) can then change.
      - The route must exist; omit O(uuid) to create one.
    type: str
  network:
    description:
      - Destination network in CIDR notation, for example V(10.20.0.0/16) or V(2001:db8::/32). Without O(uuid),
        identifies the route.
      - Its IP protocol must match the gateway's, except that an IPv4 network may use an IPv6 gateway (RFC 5549).
      - Required to create a route.
    type: str
  gateway:
    description:
      - Name of the gateway (B(System > Gateways > Configuration)), for example V(WAN_GW). V(Null4) and V(Null6)
        discard the traffic (blackhole route).
      - Required to create a route. When not set, the current gateway is kept.
    type: str
  description:
    description:
      - Description of the route. When not set, the current description is kept (V("") for a new route).
    type: str
  enabled:
    description:
      - Whether the route is installed. When not set, the current value is kept (V(true) for a new route).
    type: bool
  state:
    description:
      - V(present) creates or updates the route, V(absent) deletes it.
    type: str
    choices: [present, absent]
    default: present
  reconfigure:
    description:
      - Apply the change (C(routes/routes/reconfigure)) when something changed. The firewall then reloads its
        routing table.
      - Set to V(false) when changing many routes, and apply once at the end.
    type: bool
    default: true
notes:
  - Only the documented options are managed.
"""

EXAMPLES = r"""
- name: Site B through the VPC router
  guismojames.opnsense.opnsense_routes_static_route:
    network: 10.20.0.0/16
    gateway: VPC_OUT
    description: Site B through the VPC router
  delegate_to: localhost

- name: Blackhole route
  guismojames.opnsense.opnsense_routes_static_route:
    network: 198.51.100.0/24
    gateway: Null4
  delegate_to: localhost

- name: Remove the route to site B
  guismojames.opnsense.opnsense_routes_static_route:
    network: 10.20.0.0/16
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
route:
  description:
    - The route after the change (in check mode, the expected route). Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 7c1e4a52-3b9d-4f6e-a8c2-5d0f1b3e9a74
    network: 10.20.0.0/16
    gateway: VPC_OUT
    description: Site B through the VPC router
    enabled: true
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    OPTION,
    TEXT,
    Endpoints,
    Field,
    rule_argument_spec,
    run_rule_module,
)

# Managed options, their API field and the default of a new route (Route.xml, route).
FIELDS = [
    Field('network', TEXT, 'network', None),
    Field('gateway', OPTION, 'gateway', None),
    Field('description', TEXT, 'descr', ''),
    Field('enabled', BOOL, 'enabled', True),
]

ENDPOINTS = Endpoints('routes/routes', obj='route', key='route', apply_path='routes/routes/reconfigure',
                      sequence=False)


def main():
    module = AnsibleModule(
        argument_spec=rule_argument_spec(dict(
            network=dict(type='str'),
            gateway=dict(type='str'),
            enabled=dict(type='bool'),
        ), sequence=False),
        required_one_of=[('uuid', 'network')],
        supports_check_mode=True,
    )

    def lookup(api):
        network = module.params['network']
        return api.find(lambda row: row.get('network') == network), 'for the network %r' % network

    run_rule_module(module, None, FIELDS, 'static route', required_to_create=('network', 'gateway'),
                    endpoints=ENDPOINTS, result_key='route', lookup=lookup)


if __name__ == '__main__':
    main()
