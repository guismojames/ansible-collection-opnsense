#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_firewall_destination_nat_rule
short_description: Manage OPNsense destination NAT rules (port forwards)
version_added: 0.1.0
description:
  - Create, update or delete a destination NAT rule, also called port forward (B(Firewall > NAT > Destination NAT),
    API C(firewall/d_nat)) on an OPNsense firewall. Tested on OPNsense 26.7.
  - The rule is identified by its O(uuid) when set, otherwise by its O(description), which must then be unique.
  - Other rule options (categories, pool options, tags) keep the value set in the web interface.
  - Changes are applied on the firewall (filter apply) unless O(reconfigure=false).
  - A port forward exposes an internal host. With O(filter_rule_association=""), the traffic also needs a filter
    rule that lets it in.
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
  no_rdr:
    description:
      - Whether matching traffic is excluded from redirection (C(no rdr) rule); O(target) and O(local_port) must
        then be empty.
      - When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  interface:
    description:
      - Interfaces the traffic comes in by, by internal name (V(wan), V(opt1)).
      - Required to create a rule. When not set, the current interfaces are kept.
    type: list
    elements: str
  ip_protocol:
    description:
      - Address family. Addresses in the rule must match it.
      - When not set, the current family is kept (V(any) for a new rule).
    type: str
    choices: [any, inet, inet6, inet46]
  protocol:
    description:
      - Protocol, for example V(any), V(tcp), V(udp), V(tcp/udp), V(icmp). OPNsense stores it in lower case; the
        case does not matter for idempotence. Ports require V(tcp), V(udp) or V(tcp/udp).
      - When not set, the current protocol is kept (V(any) for a new rule).
    type: str
  source_net:
    description:
      - Source, V(any), an address, a CIDR network, an alias name, or an interface network or address such as
        V(lan) and V(wanip).
      - When not set, the current source is kept (V(any) for a new rule).
    type: str
  source_not:
    description:
      - Whether to invert the source match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  source_port:
    description:
      - Source port, a number, a service name, a range such as V(8000-8080), or a port alias. V("") means any port.
      - When not set, the current port is kept (any for a new rule).
    type: str
  destination_net:
    description:
      - Original destination, in the same format as O(source_net), usually V(wanip).
      - When not set, the current destination is kept (V(any) for a new rule).
    type: str
  destination_not:
    description:
      - Whether to invert the destination match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  destination_port:
    description:
      - Original destination port, in the same format as O(source_port).
      - When not set, the current port is kept (any for a new rule).
    type: str
  target:
    description:
      - Internal address or alias the traffic is redirected to.
      - When not set, the current target is kept (V("") for a new rule).
    type: str
  local_port:
    description:
      - Internal port (first port of a range) the traffic is redirected to. V("") keeps the port.
      - When not set, the current port is kept (V("") for a new rule).
    type: str
  log:
    description:
      - Whether to log the packets matched by the rule.
      - When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  nat_reflection:
    description:
      - NAT reflection, V(purenat) (enable), V(disable), or V("") for the system default.
      - When not set, the current setting is kept (V("") for a new rule).
    type: str
    choices: ["", purenat, disable]
  filter_rule_association:
    description:
      - Filter rule for the redirected traffic, V(pass) (an implicit pass rule), V(rule) (a registered filter
        rule), or V("") (none, add a filter rule yourself).
      - When not set, the current setting is kept (V("") for a new rule).
    type: str
    choices: ["", pass, rule]
"""

EXAMPLES = r"""
- name: Forward HTTPS on the WAN address to an internal web server
  guismojames.opnsense.opnsense_firewall_destination_nat_rule:
    description: HTTPS to the web server
    interface: [wan]
    ip_protocol: inet
    protocol: tcp
    destination_net: wanip
    destination_port: "443"
    target: 192.0.2.10
    local_port: "443"
    filter_rule_association: pass
  delegate_to: localhost

- name: Disable a port forward found by UUID
  guismojames.opnsense.opnsense_firewall_destination_nat_rule:
    uuid: 7a3b9c2d-1e4f-4a5b-8c6d-0e1f2a3b4c5d
    enabled: false
  delegate_to: localhost

- name: Remove a port forward
  guismojames.opnsense.opnsense_firewall_destination_nat_rule:
    description: HTTPS to the web server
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
    uuid: 7a3b9c2d-1e4f-4a5b-8c6d-0e1f2a3b4c5d
    description: HTTPS to the web server
    sequence: 100
    enabled: true
    no_rdr: false
    interface: [wan]
    ip_protocol: inet
    protocol: tcp
    source_net: any
    source_not: false
    source_port: ""
    destination_net: wanip
    destination_not: false
    destination_port: "443"
    target: 192.0.2.10
    local_port: "443"
    log: false
    nat_reflection: ""
    filter_rule_association: pass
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

# Managed options, their API field and the default of a new rule (DNat.xml).
FIELDS = [
    Field('description', TEXT, 'descr', ''),
    Field('enabled', BOOL, 'disabled', True, invert=True),
    Field('no_rdr', BOOL, 'nordr', False),
    Field('interface', OPTION_LIST, 'interface', None),
    Field('ip_protocol', OPTION, 'ipprotocol', 'any', empty_any=True),
    Field('protocol', OPTION, 'protocol', 'any', empty_any=True, ignore_case=True),
    Field('source_net', TEXT, 'source.network', 'any'),
    Field('source_not', BOOL, 'source.not', False),
    Field('source_port', TEXT, 'source.port', ''),
    Field('destination_net', TEXT, 'destination.network', 'any'),
    Field('destination_not', BOOL, 'destination.not', False),
    Field('destination_port', TEXT, 'destination.port', ''),
    Field('target', TEXT, 'target', ''),
    Field('local_port', TEXT, 'local-port', ''),
    Field('log', BOOL, 'log', False),
    Field('nat_reflection', OPTION, 'natreflection', ''),
    Field('filter_rule_association', OPTION, 'pass', ''),
]


def main():
    argument_spec = rule_argument_spec(dict(
        enabled=dict(type='bool', default=True),
        no_rdr=dict(type='bool'),
        interface=dict(type='list', elements='str'),
        ip_protocol=dict(type='str', choices=['any', 'inet', 'inet6', 'inet46']),
        protocol=dict(type='str'),
        source_net=dict(type='str'),
        source_not=dict(type='bool'),
        source_port=dict(type='str'),
        destination_net=dict(type='str'),
        destination_not=dict(type='bool'),
        destination_port=dict(type='str'),
        target=dict(type='str'),
        local_port=dict(type='str'),
        log=dict(type='bool'),
        nat_reflection=dict(type='str', choices=['', 'purenat', 'disable']),
        filter_rule_association=dict(type='str', choices=['', 'pass', 'rule']),
    ))
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    run_rule_module(module, 'firewall/d_nat', FIELDS, 'destination NAT rule', description_field='descr',
                    required_to_create=('interface',))


if __name__ == '__main__':
    main()
