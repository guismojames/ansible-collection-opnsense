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
  - Only the options below are managed. Other rule options (state tracking, traffic shaping, advanced settings)
    keep the value set in the web interface.
  - Changes are applied on the firewall (filter apply) unless O(reconfigure=false).
  - A wrong rule can cut access to the firewall, including the API used by this module. Test new rules with
    O(enabled=false), in check mode, or on a lab first.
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
      - UUID of the rule. When set, it identifies the rule and O(description) can be changed.
      - The rule must exist; omit O(uuid) to create a rule.
    type: str
  description:
    description:
      - Description of the rule.
      - Without O(uuid), identifies the rule; the module fails if several rules have this description.
    type: str
  state:
    description:
      - V(present) creates or updates the rule, V(absent) deletes it.
    type: str
    choices: [present, absent]
    default: present
  sequence:
    description:
      - Evaluation order of the rule, from 1 to 999999, lower first.
      - When not set, the current sequence is kept; a new rule gets the next free number.
    type: int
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
      - UUIDs of the firewall categories of the rule. When not set, the current categories are kept.
    type: list
    elements: str
  reconfigure:
    description:
      - Apply the change on the firewall (filter apply) when something changed.
      - Set to V(false) when changing many rules, and apply once at the end.
    type: bool
    default: true
notes:
  - Identify rules by O(uuid) when their description may change or is not unique.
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
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    OPNsenseError,
    client_from_module,
    fail_from_error,
    opnsense_argument_spec,
    selected_keys,
)

API = 'firewall/filter'
KEY = 'rule'

# Module option -> API field, and the default of a new rule (Filter.xml).
BOOL_FIELDS = dict(
    enabled=('enabled', True), quick=('quick', True), interface_not=('interfacenot', False),
    source_not=('source_not', False), destination_not=('destination_not', False), log=('log', False),
)
OPTION_FIELDS = dict(
    action=('action', 'pass'), direction=('direction', 'in'), ip_protocol=('ipprotocol', 'inet'),
    protocol=('protocol', 'any'), gateway=('gateway', ''),
)
TEXT_FIELDS = dict(
    description=('description', ''), source_port=('source_port', ''), destination_port=('destination_port', ''),
)
LIST_OPTION_FIELDS = dict(interface=('interface', []), categories=('categories', []))
NET_FIELDS = dict(source_net=('source_net', ['any']), destination_net=('destination_net', ['any']))

LIST_FIELDS = tuple(LIST_OPTION_FIELDS) + tuple(NET_FIELDS)
MANAGED = ('sequence',) + tuple(BOOL_FIELDS) + tuple(OPTION_FIELDS) + tuple(TEXT_FIELDS) + LIST_FIELDS


def _keys(options):
    return sorted(k for k in selected_keys(options) if k)


def _split(text):
    return sorted(v for v in (text or '').split(',') if v)


def get_rule(client, uuid):
    """Return the rule with this UUID in module format, or ``None``."""
    item = client.get_item(API + '/getRule', uuid)
    if not item or 'sequence' not in item:
        return None
    rule = dict(uuid=uuid, sequence=int(item['sequence']))
    for option, (field, dummy) in BOOL_FIELDS.items():
        rule[option] = item.get(field) == '1'
    for option, (field, dummy) in OPTION_FIELDS.items():
        rule[option] = ','.join(_keys(item.get(field)))
    for option, (field, dummy) in TEXT_FIELDS.items():
        rule[option] = item.get(field) or ''
    for option, (field, dummy) in LIST_OPTION_FIELDS.items():
        rule[option] = _keys(item.get(field))
    for option, (field, dummy) in NET_FIELDS.items():
        rule[option] = _split(item.get(field))
    return rule


def find_rule(client, module):
    """Return the rule selected by the uuid or description options, or ``None``."""
    uuid = module.params['uuid']
    if uuid:
        return get_rule(client, uuid)

    description = module.params['description']
    # searchRule also lists the legacy and automatic rules, which getRule does not know.
    matches = [
        row['uuid'] for row in client.search_items(API + '/searchRule')
        if row.get('description') == description and row.get('uuid')
        and not row.get('legacy') and not row.get('is_automatic')
    ]
    if len(matches) > 1:
        module.fail_json(
            msg='%d rules are described %r: set uuid to select one of them' % (len(matches), description),
            uuids=sorted(matches),
        )
    return get_rule(client, matches[0]) if matches else None


def to_api(rule):
    body = dict(sequence=str(rule['sequence'])) if rule.get('sequence') else {}
    for option, (field, dummy) in BOOL_FIELDS.items():
        body[field] = '1' if rule[option] else '0'
    for option, (field, dummy) in list(OPTION_FIELDS.items()) + list(TEXT_FIELDS.items()):
        body[field] = rule[option]
    for option, (field, dummy) in list(LIST_OPTION_FIELDS.items()) + list(NET_FIELDS.items()):
        body[field] = ','.join(rule[option])
    return body


def desired_rule(module, current):
    """Merge the module parameters into the current rule (or the defaults of a new one)."""
    params = module.params
    if current:
        desired = dict(current)
    else:
        desired = dict(sequence=None)
        for fields in (BOOL_FIELDS, OPTION_FIELDS, TEXT_FIELDS, LIST_OPTION_FIELDS, NET_FIELDS):
            for option, (dummy, default) in fields.items():
                desired[option] = default
    for option in MANAGED:
        value = params[option]
        if value is not None:
            desired[option] = sorted(set(value)) if option in LIST_FIELDS else value
    return desired


def main():
    argument_spec = opnsense_argument_spec()
    argument_spec.update(
        uuid=dict(type='str'),
        description=dict(type='str'),
        state=dict(type='str', default='present', choices=['present', 'absent']),
        sequence=dict(type='int'),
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
        reconfigure=dict(type='bool', default=True),
    )
    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[('uuid', 'description')],
        supports_check_mode=True,
    )
    sequence = module.params['sequence']
    if sequence is not None and not 1 <= sequence <= 999999:
        module.fail_json(msg='sequence must be between 1 and 999999, got %d' % sequence)

    client = client_from_module(module)
    result = dict(changed=False, rule={})

    try:
        current = find_rule(client, module)

        if module.params['state'] == 'absent':
            if current:
                result['changed'] = True
                result['diff'] = dict(before=current, after={})
                if not module.check_mode:
                    client.del_item(API + '/delRule', current['uuid'])
                    if module.params['reconfigure']:
                        client.reconfigure(API + '/apply')
            module.exit_json(**result)

        if not current and module.params['uuid']:
            module.fail_json(msg='no filter rule has the UUID %s' % module.params['uuid'], **result)

        desired = desired_rule(module, current)
        before = dict(current or {})
        if desired == before:
            result['rule'] = current
            module.exit_json(**result)

        result['changed'] = True
        result['diff'] = dict(before=before, after=desired)

        if module.check_mode:
            result['rule'] = desired
            module.exit_json(**result)

        if current:
            uuid = current['uuid']
            client.set_item(API + '/setRule', KEY, uuid, to_api(desired))
        else:
            uuid = client.add_item(API + '/addRule', KEY, to_api(desired))
        if module.params['reconfigure']:
            client.reconfigure(API + '/apply')
        result['rule'] = get_rule(client, uuid) or {}
    except OPNsenseError as e:
        fail_from_error(module, e, **result)

    module.exit_json(**result)


if __name__ == '__main__':
    main()
