#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_routing_gateway
short_description: Manage OPNsense gateways
version_added: 0.1.0
description:
  - Create, update or delete a gateway (B(System > Gateways > Configuration), API C(routing/settings)) on an
    OPNsense firewall. Tested on OPNsense 26.7.
  - The gateway is identified by its O(uuid) when set, otherwise by its O(name).
  - B(The default route follows the gateways.) For each IP protocol, OPNsense routes the default traffic through
    the first enabled gateway, ordered by O(default_gateway) and then by O(priority) (lowest first). Setting
    O(default_gateway), or a O(priority) lower than the current default gateway's, can move the default route
    and cut the access to the firewall.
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
      - UUID of the gateway. When set, it identifies the gateway. The gateway must exist; omit O(uuid) to create one.
    type: str
  name:
    description:
      - Name of the gateway (letters, digits, V(_) and V(-), at most 32 characters), used by the routes and the
        rules. Without O(uuid), identifies the gateway. OPNsense does not allow renaming a gateway.
      - Required to create a gateway.
    type: str
  description:
    description:
      - Description of the gateway. When not set, the current description is kept (V("") for a new gateway).
    type: str
  interface:
    description:
      - Interface of the gateway, by its identifier (V(wan), V(lan), V(opt1)...).
      - Required to create a gateway. When not set, the current interface is kept.
    type: str
  ip_protocol:
    description:
      - IP protocol. When not set, the current value is kept (V(inet) for a new gateway).
    type: str
    choices: [inet, inet6]
  gateway:
    description:
      - Address of the gateway. V("") or V(dynamic) takes it from the interface, which must then have a dynamic
        address. When not set, the current address is kept (V("") for a new gateway).
    type: str
  enabled:
    description:
      - Whether the gateway is enabled. When not set, the current value is kept (V(true) for a new gateway).
    type: bool
  default_gateway:
    description:
      - Upstream gateway, candidate for the default route before the others.
      - When not set, the current value is kept (V(false) for a new gateway).
    type: bool
  far_gateway:
    description:
      - Far gateway, whose address is outside the subnet of the interface.
      - When not set, the current value is kept (V(false) for a new gateway).
    type: bool
  monitor_disable:
    description:
      - Disable the monitoring of the gateway, which is then always considered up.
      - When not set, the current value is kept (V(true) for a new gateway, as in OPNsense).
    type: bool
  monitor_noroute:
    description:
      - Do not add a host route to the monitor address.
      - When not set, the current value is kept (V(false) for a new gateway).
    type: bool
  monitor_killstates:
    description:
      - Kill the states of the gateway when it goes down.
      - When not set, the current value is kept (V(false) for a new gateway).
    type: bool
  monitor:
    description:
      - Address to monitor; V("") monitors the gateway itself.
      - When not set, the current value is kept (V("") for a new gateway).
    type: str
  force_down:
    description:
      - Mark the gateway down. When not set, the current value is kept (V(false) for a new gateway).
    type: bool
  priority:
    description:
      - Priority, from 0 to 255; the lowest wins the default route.
      - When not set, the current value is kept (V(255) for a new gateway).
    type: int
  weight:
    description:
      - Weight in a gateway group, from 1 to 10. When not set, the current value is kept (V(1) for a new gateway).
    type: int
  latency_low:
    description:
      - Low latency threshold, in milliseconds (dpinger default 200). When not set, the current value is kept.
    type: int
  latency_high:
    description:
      - High latency threshold, in milliseconds (dpinger default 500). When not set, the current value is kept.
    type: int
  loss_low:
    description:
      - Low packet loss threshold, in percent (dpinger default 10). When not set, the current value is kept.
    type: int
  loss_high:
    description:
      - High packet loss threshold, in percent (dpinger default 20). When not set, the current value is kept.
    type: int
  interval:
    description:
      - Probe interval, in seconds (dpinger default 1). When not set, the current value is kept.
    type: int
  time_period:
    description:
      - Time period over which the results are averaged, in seconds (dpinger default 60). When not set, the
        current value is kept.
    type: int
  loss_interval:
    description:
      - Time after which a probe is considered lost, in seconds (dpinger default 4). When not set, the current
        value is kept.
    type: int
  data_length:
    description:
      - Data payload of the probes, in bytes (dpinger default 1). When not set, the current value is kept.
    type: int
  state:
    description:
      - V(present) creates or updates the gateway, V(absent) deletes it.
      - OPNsense refuses to delete a gateway used by an interface, a gateway group or a static route.
    type: str
    choices: [present, absent]
    default: present
  reconfigure:
    description:
      - Apply the change (C(routing/settings/reconfigure)) when something changed. The firewall then reloads its
        routes.
      - Set to V(false) when changing many gateways, and apply once at the end.
    type: bool
    default: true
notes:
  - Only the documented options are managed.
  - The dynamic gateways of DHCP or PPPoE interfaces (such as C(WAN_DHCP)) and the gateways stored with an
    identifier that is not a version 4 UUID (older configurations) cannot be updated through the API; the module
    fails for them.
"""

EXAMPLES = r"""
- name: Router of site B on the LAN, never the default route
  guismojames.opnsense.opnsense_routing_gateway:
    name: SITE_B_GW
    interface: lan
    gateway: 10.0.0.254
    description: Router of site B
  delegate_to: localhost

- name: Monitor it with custom thresholds
  guismojames.opnsense.opnsense_routing_gateway:
    name: SITE_B_GW
    monitor_disable: false
    latency_high: 400
  delegate_to: localhost
"""

RETURN = r"""
gateway:
  description:
    - The gateway after the change (in check mode, the expected gateway). Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 3f5c2a1e-7b4d-4e8f-9a6c-1d2e3f4a5b6c
    name: SITE_B_GW
    description: Router of site B
    interface: lan
    ip_protocol: inet
    gateway: 10.0.0.254
    enabled: true
    default_gateway: false
    priority: 255
    latency_high: null
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    INT,
    OPTION,
    TEXT,
    Endpoints,
    Field,
    rule_argument_spec,
    run_rule_module,
)

# Managed options, their API field and the default of a new gateway (Gateways.xml, gateway_item).
FIELDS = [
    Field('name', TEXT, 'name', None),
    Field('description', TEXT, 'descr', ''),
    Field('interface', OPTION, 'interface', None),
    Field('ip_protocol', OPTION, 'ipprotocol', 'inet'),
    Field('gateway', TEXT, 'gateway', ''),
    Field('enabled', BOOL, 'disabled', True, invert=True),
    Field('default_gateway', BOOL, 'defaultgw', False),
    Field('far_gateway', BOOL, 'fargw', False),
    Field('monitor_disable', BOOL, 'monitor_disable', True),
    Field('monitor_noroute', BOOL, 'monitor_noroute', False),
    Field('monitor_killstates', BOOL, 'monitor_killstates', False),
    Field('monitor', TEXT, 'monitor', ''),
    Field('force_down', BOOL, 'force_down', False),
    Field('priority', INT, 'priority', 255),
    Field('weight', INT, 'weight', 1),
    Field('latency_low', INT, 'latencylow', None),
    Field('latency_high', INT, 'latencyhigh', None),
    Field('loss_low', INT, 'losslow', None),
    Field('loss_high', INT, 'losshigh', None),
    Field('interval', INT, 'interval', None),
    Field('time_period', INT, 'time_period', None),
    Field('loss_interval', INT, 'loss_interval', None),
    Field('data_length', INT, 'data_length', None),
]

ENDPOINTS = Endpoints('routing/settings', obj='Gateway', key='gateway_item',
                      apply_path='routing/settings/reconfigure', sequence=False)

# getGateway and setGateway only take version 4 UUIDs (Type::isUUID); other identifiers are names.
UUID4 = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')


def main():
    module = AnsibleModule(
        argument_spec=rule_argument_spec(dict(
            name=dict(type='str'),
            interface=dict(type='str'),
            ip_protocol=dict(type='str', choices=['inet', 'inet6']),
            gateway=dict(type='str'),
            enabled=dict(type='bool'),
            default_gateway=dict(type='bool'),
            far_gateway=dict(type='bool'),
            monitor_disable=dict(type='bool'),
            monitor_noroute=dict(type='bool'),
            monitor_killstates=dict(type='bool'),
            monitor=dict(type='str'),
            force_down=dict(type='bool'),
            priority=dict(type='int'),
            weight=dict(type='int'),
            latency_low=dict(type='int'),
            latency_high=dict(type='int'),
            loss_low=dict(type='int'),
            loss_high=dict(type='int'),
            interval=dict(type='int'),
            time_period=dict(type='int'),
            loss_interval=dict(type='int'),
            data_length=dict(type='int'),
        ), sequence=False),
        required_one_of=[('uuid', 'name')],
        supports_check_mode=True,
    )

    def unmanageable(name, uuid):
        module.fail_json(
            msg='the gateway %s is a dynamic gateway or is stored with the identifier %r, which is not a version 4 '
                'UUID: OPNsense cannot update it through the API' % (name, uuid),
            changed=False, gateway={},
        )

    uuid = module.params['uuid']
    if uuid and not UUID4.match(uuid):
        unmanageable(module.params['name'] or uuid, uuid)

    def lookup(api):
        name = module.params['name']
        matches = api.find(lambda row: row.get('name') == name)
        for match in matches:
            if not UUID4.match(match):
                unmanageable(name, match)
        return matches, 'named %r' % name

    run_rule_module(module, None, FIELDS, 'gateway', required_to_create=('name', 'interface'),
                    endpoints=ENDPOINTS, result_key='gateway', lookup=lookup)


if __name__ == '__main__':
    main()
