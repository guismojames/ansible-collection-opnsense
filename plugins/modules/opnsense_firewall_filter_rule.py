#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_firewall_filter_rule
short_description: Manage OPNsense firewall filter rules
version_added: 0.1.0
description:
  - Create, update or delete a firewall filter rule (B(Firewall > Rules), API C(firewall/filter)) on an OPNsense
    firewall. Tested on OPNsense 26.7. Rules of the legacy rule pages are not managed.
  - The rule is identified by its O(uuid) when set, otherwise by its O(description), which must then be unique.
  - Other rule options (state tracking, traffic shaping, advanced settings) keep the value set in the web
    interface.
  - Changes are applied on the firewall (filter apply) unless O(reconfigure=false).
  - A wrong rule can cut access to the firewall, including the API used by this module. Test new rules with
    O(enabled=false), in check mode, or on a lab first.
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
  action:
    description:
      - Action of the rule. V(match) only exists on OPNsense releases that offer it.
      - When not set, the current action is kept (V(pass) for a new rule).
    type: str
    choices: [pass, block, reject, match]
  quick:
    description:
      - Whether the first matching rule wins (V(true)) or the last one (V(false)).
      - When not set, the current setting is kept (V(true) for a new rule).
    type: bool
  interface:
    description:
      - Interfaces the rule applies to, by internal name (V(lan), V(wan), V(opt1)) or interface group.
      - An empty list (all interfaces) or several interfaces make a floating rule.
      - When not set, the current interfaces are kept (none for a new rule).
    type: list
    elements: str
  interface_not:
    description:
      - Whether to apply the rule to every interface except those of O(interface).
      - When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  direction:
    description:
      - Traffic direction. When not set, the current direction is kept (V(in) for a new rule).
    type: str
    choices: [in, out, any]
  ip_protocol:
    description:
      - Address family, V(inet) (IPv4), V(inet6) (IPv6) or V(inet46) (both).
      - When not set, the current family is kept (V(inet) for a new rule).
    type: str
    choices: [inet, inet6, inet46]
  protocol:
    description:
      - Protocol, as named by OPNsense, for example V(any), V(TCP), V(UDP), V(TCP/UDP), V(ICMP), V(IPV6-ICMP).
      - When not set, the current protocol is kept (V(any) for a new rule).
    type: str
  source_net:
    description:
      - Sources, V(any), addresses, CIDR networks, alias names, or interface networks and addresses such as
        V(lan) and V(wanip). Order does not matter.
      - When not set, the current sources are kept (V(any) for a new rule).
    type: list
    elements: str
  source_not:
    description:
      - Whether to invert the source match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  source_port:
    description:
      - Source port, a number, a service name, a range such as V(8000-8080), or a port alias for several ports.
        Only used with TCP and UDP. V("") means any port.
      - When not set, the current ports are kept (any for a new rule).
    type: str
  destination_net:
    description:
      - Destinations, in the same format as O(source_net).
      - When not set, the current destinations are kept (V(any) for a new rule).
    type: list
    elements: str
  destination_not:
    description:
      - Whether to invert the destination match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  destination_port:
    description:
      - Destination port, in the same format as O(source_port).
      - When not set, the current ports are kept (any for a new rule).
    type: str
  gateway:
    description:
      - Gateway or gateway group for policy-based routing, by name. V("") lets the routing table decide.
      - When not set, the current gateway is kept (none for a new rule).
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
- name: Allow HTTPS from the LAN to the web servers
  guismojames.opnsense.opnsense_firewall_filter_rule:
    uri: https://opnsense.example.com
    api_key: "{{ opnsense_api_key }}"
    api_secret: "{{ opnsense_api_secret }}"
    description: LAN to web servers (HTTPS)
    sequence: 100
    action: pass
    interface: [lan]
    protocol: TCP
    source_net: [lan]
    destination_net: [web_servers]
    destination_port: "443"
    log: true
  delegate_to: localhost

- name: Disable a rule found by UUID, connection from the OPNSENSE_* environment variables
  guismojames.opnsense.opnsense_firewall_filter_rule:
    uuid: 3f2a9c1e-7b4d-4e8a-9c6f-1d2e3f4a5b6c
    enabled: false
  delegate_to: localhost

- name: Remove a rule
  guismojames.opnsense.opnsense_firewall_filter_rule:
    description: LAN to web servers (HTTPS)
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
    uuid: 3f2a9c1e-7b4d-4e8a-9c6f-1d2e3f4a5b6c
    description: LAN to web servers (HTTPS)
    sequence: 100
    enabled: true
    action: pass
    quick: true
    interface: [lan]
    interface_not: false
    direction: in
    ip_protocol: inet
    protocol: TCP
    source_net: [lan]
    source_not: false
    source_port: ""
    destination_net: [web_servers]
    destination_not: false
    destination_port: "443"
    gateway: ""
    log: true
    categories: []
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense_rules import (
    BOOL,
    CSV_LIST,
    OPTION,
    OPTION_LIST,
    TEXT,
    Field,
    rule_argument_spec,
    run_rule_module,
)

# Managed options, their API field and the default of a new rule (Filter.xml).
FIELDS = [
    Field('description', TEXT, 'description', ''),
    Field('enabled', BOOL, 'enabled', True),
    Field('action', OPTION, 'action', 'pass'),
    Field('quick', BOOL, 'quick', True),
    Field('interface', OPTION_LIST, 'interface', []),
    Field('interface_not', BOOL, 'interfacenot', False),
    Field('direction', OPTION, 'direction', 'in'),
    Field('ip_protocol', OPTION, 'ipprotocol', 'inet'),
    Field('protocol', OPTION, 'protocol', 'any'),
    Field('source_net', CSV_LIST, 'source_net', ['any']),
    Field('source_not', BOOL, 'source_not', False),
    Field('source_port', TEXT, 'source_port', ''),
    Field('destination_net', CSV_LIST, 'destination_net', ['any']),
    Field('destination_not', BOOL, 'destination_not', False),
    Field('destination_port', TEXT, 'destination_port', ''),
    Field('gateway', OPTION, 'gateway', ''),
    Field('log', BOOL, 'log', False),
    Field('categories', OPTION_LIST, 'categories', []),
]


def main():
    argument_spec = rule_argument_spec(dict(
        enabled=dict(type='bool', default=True),
        action=dict(type='str', choices=['pass', 'block', 'reject', 'match']),
        quick=dict(type='bool'),
        interface=dict(type='list', elements='str'),
        interface_not=dict(type='bool'),
        direction=dict(type='str', choices=['in', 'out', 'any']),
        ip_protocol=dict(type='str', choices=['inet', 'inet6', 'inet46']),
        protocol=dict(type='str'),
        source_net=dict(type='list', elements='str'),
        source_not=dict(type='bool'),
        source_port=dict(type='str'),
        destination_net=dict(type='list', elements='str'),
        destination_not=dict(type='bool'),
        destination_port=dict(type='str'),
        gateway=dict(type='str'),
        log=dict(type='bool'),
        categories=dict(type='list', elements='str'),
    ))
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    run_rule_module(module, 'firewall/filter', FIELDS, 'filter rule')


if __name__ == '__main__':
    main()
