#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_firewall_alias
short_description: Manage OPNsense firewall aliases
version_added: 0.1.0
description:
  - Create, update or delete a firewall alias (B(Firewall > Aliases)) on an OPNsense firewall,
    identified by its O(name).
  - Changes are applied on the firewall (alias reconfigure) unless O(reconfigure=false).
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
  name:
    description:
      - Name of the alias; identifies it on the firewall.
      - Starts with a letter or a single underscore, less than 32 characters, letters, digits and underscores only.
    type: str
    required: true
  state:
    description:
      - V(present) creates or updates the alias, V(absent) deletes it.
      - An alias still used by a rule or another alias cannot be deleted.
    type: str
    choices: [present, absent]
    default: present
  type:
    description:
      - Type of the alias.
      - Required to create an alias.
    type: str
    choices: [host, network, port, url, urltable, urljson, geoip, networkgroup, mac, asn, dynipv6host, authgroup, internal, external]
  content:
    description:
      - Entries of the alias; their format depends on O(type). Order does not matter.
      - For example addresses or host names (V(host)), CIDR networks (V(network)), ports or ranges such as
        V(8000:8080) (V(port)), URLs, country codes (V(geoip)), other alias names (V(networkgroup)).
      - When not set, the current entries are kept (none for a new alias). Set it to V([]) to remove all entries.
    type: list
    elements: str
  description:
    description:
      - Description of the alias. When not set, the current description is kept.
    type: str
  enabled:
    description:
      - Whether the alias is enabled.
    type: bool
    default: true
  counters:
    description:
      - Whether to collect statistics (packet and byte counters) for the alias.
      - When not set, the current setting is kept (V(false) for a new alias).
    type: bool
  proto:
    description:
      - Address families of the alias, used by the V(geoip) and V(asn) types.
      - When not set, the current setting is kept.
    type: list
    elements: str
    choices: [IPv4, IPv6]
  categories:
    description:
      - Firewall categories of the alias, by name or UUID. When not set, the current categories are kept.
      - The module fails if a named category does not exist.
    type: list
    elements: str
  reconfigure:
    description:
      - Apply the change on the firewall (alias reconfigure) when something changed.
      - Set to V(false) when changing many aliases, and apply once at the end.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Web servers
  guismojames.opnsense.opnsense_firewall_alias:
    uri: https://opnsense.example.com
    api_key: "{{ opnsense_api_key }}"
    api_secret: "{{ opnsense_api_secret }}"
    name: web_servers
    type: host
    content:
      - 192.0.2.10
      - 192.0.2.11
      - www.example.com
    description: Web servers
  delegate_to: localhost

- name: Web ports, connection from the OPNSENSE_* environment variables
  guismojames.opnsense.opnsense_firewall_alias:
    name: web_ports
    type: port
    content: ["80", "443", "8000:8080"]
    counters: true
  delegate_to: localhost

- name: Remove an alias
  guismojames.opnsense.opnsense_firewall_alias:
    name: old_servers
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
alias:
  description: The alias after the change; empty when it was deleted or does not exist.
  returned: always
  type: dict
  sample:
    uuid: 9b8c6f3e-2a1d-4c5b-8e7f-0a1b2c3d4e5f
    name: web_servers
    type: host
    content: [192.0.2.10, 192.0.2.11]
    description: Web servers
    enabled: true
    counters: false
    proto: []
    categories: []
"""

from urllib.parse import quote

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    OPNsenseError,
    client_from_module,
    fail_from_error,
    opnsense_argument_spec,
    resolve_categories,
    selected_keys,
)

ALIAS_TYPES = [
    'host', 'network', 'port', 'url', 'urltable', 'urljson', 'geoip', 'networkgroup',
    'mac', 'asn', 'dynipv6host', 'authgroup', 'internal', 'external',
]

API = 'firewall/alias'
KEY = 'alias'
LIST_FIELDS = ('content', 'proto', 'categories')


def _keys(options):
    return sorted(k for k in selected_keys(options) if k)


def find_alias(client, name):
    """Return the alias named ``name`` in module format, or ``None``."""
    found = client.get('%s/getAliasUUID/%s' % (API, quote(name, safe='')))
    uuid = found.get('uuid') if isinstance(found, dict) else None
    if not uuid:
        return None
    item = client.get_item(API + '/getItem', uuid)
    # The alias controller lists the other aliases even for an unknown UUID:
    # an answer without a name means the alias is gone.
    if not item or 'name' not in item:
        return None
    types = _keys(item.get('type'))
    return dict(
        uuid=uuid,
        name=item['name'],
        type=types[0] if types else '',
        content=_keys(item.get('content')),
        description=item.get('description') or '',
        enabled=item.get('enabled') == '1',
        counters=item.get('counters') == '1',
        proto=_keys(item.get('proto')),
        categories=_keys(item.get('categories')),
    )


def to_api(alias):
    return dict(
        enabled='1' if alias['enabled'] else '0',
        name=alias['name'],
        type=alias['type'],
        content='\n'.join(alias['content']),
        description=alias['description'],
        counters='1' if alias['counters'] else '0',
        proto=','.join(alias['proto']),
        categories=','.join(alias['categories']),
    )


def desired_alias(module, current):
    """Merge the module parameters into the current alias (or the defaults of a new one)."""
    params = module.params
    desired = dict(current) if current else dict(
        name=params['name'], type=None, content=[], description='', enabled=True,
        counters=False, proto=[], categories=[],
    )
    for field in ('type', 'description', 'enabled', 'counters') + LIST_FIELDS:
        if params[field] is not None:
            value = params[field]
            if field in LIST_FIELDS:
                value = sorted(set(value))
            desired[field] = value
    return desired


def main():
    argument_spec = opnsense_argument_spec()
    argument_spec.update(
        name=dict(type='str', required=True),
        state=dict(type='str', default='present', choices=['present', 'absent']),
        type=dict(type='str', choices=ALIAS_TYPES),
        content=dict(type='list', elements='str'),
        description=dict(type='str'),
        enabled=dict(type='bool', default=True),
        counters=dict(type='bool'),
        proto=dict(type='list', elements='str', choices=['IPv4', 'IPv6']),
        categories=dict(type='list', elements='str'),
        reconfigure=dict(type='bool', default=True),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    client = client_from_module(module)
    name = module.params['name']
    result = dict(changed=False, alias={})

    try:
        if module.params['categories']:
            module.params['categories'], unknown = resolve_categories(client, module.params['categories'])
            if unknown:
                module.fail_json(msg='unknown firewall categories: %s' % ', '.join(unknown), **result)

        current = find_alias(client, name)

        if module.params['state'] == 'absent':
            if current:
                result['changed'] = True
                result['diff'] = dict(before=current, after={})
                if not module.check_mode:
                    client.del_item(API + '/delItem', current['uuid'])
                    if module.params['reconfigure']:
                        client.reconfigure(API + '/reconfigure')
            module.exit_json(**result)

        desired = desired_alias(module, current)
        if not desired['type']:
            module.fail_json(msg='type is required to create the alias %s' % name, **result)

        compared = dict(desired)
        compared.pop('uuid', None)
        before = dict(current or {})
        before.pop('uuid', None)

        if compared == before:
            result['alias'] = current
            module.exit_json(**result)

        result['changed'] = True
        result['diff'] = dict(before=before, after=compared)

        if module.check_mode:
            result['alias'] = desired
            module.exit_json(**result)

        if current:
            client.set_item(API + '/setItem', KEY, current['uuid'], to_api(desired))
        else:
            client.add_item(API + '/addItem', KEY, to_api(desired))
        if module.params['reconfigure']:
            client.reconfigure(API + '/reconfigure')
        result['alias'] = find_alias(client, name) or {}
    except OPNsenseError as e:
        fail_from_error(module, e, **result)

    module.exit_json(**result)


if __name__ == '__main__':
    main()
