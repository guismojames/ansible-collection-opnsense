#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_firewall_one_to_one_nat_rule
short_description: Manage OPNsense one-to-one NAT rules
version_added: 0.1.0
description:
  - Create, update or delete a one-to-one NAT rule (B(Firewall > NAT > One-to-One), API C(firewall/one_to_one)) on
    an OPNsense firewall. Tested on OPNsense 26.7. A rule maps an internal address or network to an external one of
    the same size.
  - The rule is identified by its O(uuid) when set, otherwise by its O(description), which must then be unique.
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
  interface:
    description:
      - Interface the mapping applies to, by internal name (V(wan), V(opt1), V(enc0) for IPsec).
      - Required to create a rule. When not set, the current interface is kept.
    type: str
  type:
    description:
      - V(binat) (bidirectional mapping) or V(nat) (outbound only).
      - When not set, the current type is kept (V(binat) for a new rule).
    type: str
    choices: [binat, nat]
  source_net:
    description:
      - Internal address or CIDR network to map, or an alias name.
      - Required to create a rule. When not set, the current source is kept.
    type: str
  source_not:
    description:
      - Whether to invert the source match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  destination_net:
    description:
      - Destination the mapping is limited to, V(any), an address, a CIDR network or an alias name.
      - When not set, the current destination is kept (V(any) for a new rule).
    type: str
  destination_not:
    description:
      - Whether to invert the destination match. When not set, the current setting is kept (V(false) for a new rule).
    type: bool
  external:
    description:
      - External address, or first address of the external network; a network O(source_net) maps to an external
        network of the same size.
      - Required to create a rule. When not set, the current address is kept.
    type: str
  nat_reflection:
    description:
      - NAT reflection, V(enable), V(disable), or V("") for the system default.
      - When not set, the current setting is kept (V("") for a new rule).
    type: str
    choices: ["", enable, disable]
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
- name: Expose the NAV network as 192.0.2.0/24 through the IPsec tunnels
  guismojames.opnsense.opnsense_firewall_one_to_one_nat_rule:
    description: NAV network over IPsec
    interface: enc0
    source_net: 10.20.0.0/24
    external: 192.0.2.0
    categories: [TMP-NAV]
  delegate_to: localhost

- name: Remove a rule
  guismojames.opnsense.opnsense_firewall_one_to_one_nat_rule:
    description: NAV network over IPsec
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
rule:
  description:
    - The rule after the change (in check mode, the expected rule). Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 2b7c9d1e-4f3a-4b5c-8d6e-7f8a9b0c1d2e
    description: NAV network over IPsec
    sequence: 100
    enabled: true
    interface: enc0
    type: binat
    source_net: 10.20.0.0/24
    source_not: false
    destination_net: any
    destination_not: false
    external: 192.0.2.0
    nat_reflection: ""
    log: false
    categories: [5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d]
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

# Managed options, their API field and the default of a new rule (Filter.xml, onetoone).
FIELDS = [
    Field('description', TEXT, 'description', ''),
    Field('enabled', BOOL, 'enabled', True),
    Field('interface', OPTION, 'interface', None),
    Field('type', OPTION, 'type', 'binat'),
    Field('source_net', TEXT, 'source_net', None),
    Field('source_not', BOOL, 'source_not', False),
    Field('destination_net', TEXT, 'destination_net', 'any'),
    Field('destination_not', BOOL, 'destination_not', False),
    Field('external', TEXT, 'external', None),
    Field('nat_reflection', OPTION, 'natreflection', ''),
    Field('log', BOOL, 'log', False),
    Field('categories', OPTION_LIST, 'categories', []),
]


def main():
    argument_spec = rule_argument_spec(dict(
        enabled=dict(type='bool', default=True),
        interface=dict(type='str'),
        type=dict(type='str', choices=['binat', 'nat']),
        source_net=dict(type='str'),
        source_not=dict(type='bool'),
        destination_net=dict(type='str'),
        destination_not=dict(type='bool'),
        external=dict(type='str'),
        nat_reflection=dict(type='str', choices=['', 'enable', 'disable']),
        log=dict(type='bool'),
        categories=dict(type='list', elements='str'),
    ))
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    run_rule_module(module, 'firewall/one_to_one', FIELDS, 'one-to-one NAT rule',
                    required_to_create=('interface', 'source_net', 'external'))


if __name__ == '__main__':
    main()
