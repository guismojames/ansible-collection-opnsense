#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_firewall_source_nat_rule
short_description: Manage OPNsense outbound (source) NAT rules
version_added: 0.1.0
description:
  - Create, update or delete an outbound (source) NAT rule (B(Firewall > NAT > Source NAT), API
    C(firewall/source_nat)) on an OPNsense firewall. Tested on OPNsense 26.7.
  - Manual rules are only used when the outbound NAT mode is C(Hybrid) or C(Manual); in C(Automatic) mode the
    firewall ignores them.
  - The rule is identified by its O(uuid) when set, otherwise by its O(description), which must then be unique.
  - Other rule options (pool options, static port, tags) keep the value set in the web interface.
  - Changes are applied on the firewall (filter apply) unless O(reconfigure=false).
author:
  - Jonathan Gentilhomme (@guismojames)
extends_documentation_fragment:
  - guismojames.opnsense.opnsense
  - guismojames.opnsense.opnsense.rule
attributes:
  check_mode:
    description: Can run in check mode and return changed status prediction without modifying target.
    support: full
  diff_mode:
    description: Will return details on what has changed (or possibly needs changing in check mode), when in diff mode.
    support: full
options:
  enabled:
    description:
      - Whether the rule is enabled.
    type: bool
    default: true
  no_nat:
    description:
      - Whether matching traffic is excluded from NAT (C(no nat) rule).
      - When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  interface:
    description:
      - Interface the traffic leaves by, by internal name (V(wan), V(opt1)).
      - Required to create a rule. When not set, the current interface is kept.
    type: str
  ip_protocol:
    description:
      - Address family. When not set, the current family is kept (V(inet) for a new rule).
    type: str
    choices: [inet, inet6]
  protocol:
    description:
      - Protocol, as named by OPNsense, for example V(any), V(TCP), V(UDP), V(TCP/UDP), V(ICMP).
      - When not set, the current protocol is kept (V(any) for a new rule).
    type: str
  source_net:
    description:
      - Source, V(any), an address, a CIDR network, an alias name, or an interface network such as V(lan).
      - When not set, the current source is kept (V(any) for a new rule).
    type: str
  source_not:
    description:
      - Whether to invert the source match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  source_port:
    description:
      - Source port, a number, a service name, a range such as V(8000-8080), or a port alias. Only used with TCP
        and UDP. V("") means any port. When not set, the current port is kept (any for a new rule).
    type: str
  destination_net:
    description:
      - Destination, in the same format as O(source_net).
      - When not set, the current destination is kept (V(any) for a new rule).
    type: str
  destination_not:
    description:
      - Whether to invert the destination match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  destination_port:
    description:
      - Destination port, in the same format as O(source_port).
      - When not set, the current port is kept (any for a new rule).
    type: str
  target:
    description:
      - Translation address, an address, a network, an alias name, or an interface address such as V(wanip).
        V("") uses the address of O(interface).
      - When not set, the current target is kept (V("") for a new rule).
    type: str
  target_port:
    description:
      - Translation port or range. V("") keeps the port or lets the firewall randomize it.
      - When not set, the current port is kept (V("") for a new rule).
    type: str
  log:
    description:
      - Whether to log the packets matched by the rule.
      - When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  categories:
    description:
      - Firewall categories of the rule, by name or UUID. When not set, the current categories are kept.
      - The module fails if a named category does not exist.
    type: list
    elements: str
"""

EXAMPLES = r"""
- name: Translate the LAN to the WAN address
  guismojames.opnsense.opnsense_firewall_source_nat_rule:
    description: LAN to Internet
    interface: wan
    source_net: lan
    target: wanip
  delegate_to: localhost

- name: Do not translate the traffic to a site-to-site VPN peer
  guismojames.opnsense.opnsense_firewall_source_nat_rule:
    description: No NAT to the VPN peer network
    sequence: 10
    interface: wan
    source_net: lan
    destination_net: 198.51.100.0/24
    no_nat: true
  delegate_to: localhost

- name: Remove a rule
  guismojames.opnsense.opnsense_firewall_source_nat_rule:
    description: LAN to Internet
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
rule:
  description:
    - The rule after the change (in check mode, the expected rule). Empty when O(state=absent).
    - Only the managed options are returned.
  returned: always
  type: dict
  sample:
    uuid: 5d1e8a2b-3c4f-4a6b-9d7e-8f0a1b2c3d4e
    description: LAN to Internet
    sequence: 100
    enabled: true
    no_nat: false
    interface: wan
    ip_protocol: inet
    protocol: any
    source_net: lan
    source_not: false
    source_port: ""
    destination_net: any
    destination_not: false
    destination_port: ""
    target: wanip
    target_port: ""
    log: false
    categories: []
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    OPTION,
    OPTION_LIST,
    TEXT,
    Field,
    rule_argument_spec,
    run_rule_module,
)

# Managed options, their API field and the default of a new rule (Filter.xml, snatrules).
FIELDS = [
    Field('description', TEXT, 'description', ''),
    Field('enabled', BOOL, 'enabled', True),
    Field('no_nat', BOOL, 'nonat', False),
    Field('interface', OPTION, 'interface', None),
    Field('ip_protocol', OPTION, 'ipprotocol', 'inet'),
    Field('protocol', OPTION, 'protocol', 'any'),
    Field('source_net', TEXT, 'source_net', 'any'),
    Field('source_not', BOOL, 'source_not', False),
    Field('source_port', TEXT, 'source_port', ''),
    Field('destination_net', TEXT, 'destination_net', 'any'),
    Field('destination_not', BOOL, 'destination_not', False),
    Field('destination_port', TEXT, 'destination_port', ''),
    Field('target', TEXT, 'target', ''),
    Field('target_port', TEXT, 'target_port', ''),
    Field('log', BOOL, 'log', False),
    Field('categories', OPTION_LIST, 'categories', []),
]


def main():
    argument_spec = rule_argument_spec(dict(
        enabled=dict(type='bool', default=True),
        no_nat=dict(type='bool'),
        interface=dict(type='str'),
        ip_protocol=dict(type='str', choices=['inet', 'inet6']),
        protocol=dict(type='str'),
        source_net=dict(type='str'),
        source_not=dict(type='bool'),
        source_port=dict(type='str'),
        destination_net=dict(type='str'),
        destination_not=dict(type='bool'),
        destination_port=dict(type='str'),
        target=dict(type='str'),
        target_port=dict(type='str'),
        log=dict(type='bool'),
        categories=dict(type='list', elements='str'),
    ))
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    run_rule_module(module, 'firewall/source_nat', FIELDS, 'source NAT rule', required_to_create=('interface',))


if __name__ == '__main__':
    main()
