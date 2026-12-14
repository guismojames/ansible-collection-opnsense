#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_firewall_category
short_description: Manage OPNsense firewall categories
version_added: 0.1.0
description:
  - Create, update or delete a firewall category (B(Firewall > Categories)) on an OPNsense firewall, identified by
    its O(name). Categories group rules and aliases in the web interface.
  - The rule and alias modules of this collection accept category names, so a category created here can be used
    by name right away.
  - Categories need no apply on the firewall.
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
      - Name of the category, unique, without comma; identifies it on the firewall.
    type: str
    required: true
  new_name:
    description:
      - Rename the category. OPNsense also renames it in the legacy rules using it.
    type: str
  state:
    description:
      - V(present) creates or updates the category, V(absent) deletes it.
      - A category still used by a legacy rule cannot be deleted.
    type: str
    choices: [present, absent]
    default: present
  color:
    description:
      - Color of the category in the web interface, as 6 hexadecimal digits without C(#), for example V(1f77b4).
        V("") removes the color.
      - When not set, the current color is kept (none for a new category).
    type: str
"""

EXAMPLES = r"""
- name: Category of the NAV rules
  guismojames.opnsense.opnsense_firewall_category:
    name: TMP-NAV
    color: 1f77b4
  delegate_to: localhost

- name: Use it by name in a rule
  guismojames.opnsense.opnsense_firewall_filter_rule:
    description: NAV to web servers (HTTPS)
    interface: [opt3]
    protocol: TCP
    destination_port: "443"
    categories: [TMP-NAV]
  delegate_to: localhost

- name: Rename a category
  guismojames.opnsense.opnsense_firewall_category:
    name: TMP-NAV
    new_name: NAV
  delegate_to: localhost

- name: Remove a category
  guismojames.opnsense.opnsense_firewall_category:
    name: old
    state: absent
  delegate_to: localhost
"""

RETURN = r"""
category:
  description:
    - The category after the change (in check mode, the expected category). Empty when O(state=absent).
  returned: always
  type: dict
  sample:
    uuid: 4c2a8e1f-5b3d-4f6a-9e7c-1d2b3a4c5e6f
    name: TMP-NAV
    color: 1f77b4
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    CATEGORY_SEARCH,
    OPNsenseError,
    client_from_module,
    fail_from_error,
    opnsense_argument_spec,
)

API = 'firewall/category'
KEY = 'category'
COLOR = re.compile(r'^([0-9a-fA-F]{6})?$')


def find_category(client, name):
    """Return the category named ``name`` in module format, or ``None``."""
    for row in client.search_items(CATEGORY_SEARCH):
        if row.get('name') == name and row.get('uuid'):
            item = client.get_item(API + '/getItem', row['uuid'])
            if item and 'name' in item:
                return dict(uuid=row['uuid'], name=item['name'], color=item.get('color') or '')
    return None


def main():
    argument_spec = opnsense_argument_spec()
    argument_spec.update(
        name=dict(type='str', required=True),
        new_name=dict(type='str'),
        state=dict(type='str', default='present', choices=['present', 'absent']),
        color=dict(type='str'),
    )
    module = AnsibleModule(argument_spec=argument_spec, supports_check_mode=True)
    params = module.params
    for option in ('name', 'new_name'):
        if params[option] is not None and (not params[option] or ',' in params[option]):
            module.fail_json(msg='%s must be a non-empty name without comma' % option)
    if params['color'] is not None and not COLOR.match(params['color']):
        module.fail_json(msg='color must be 6 hexadecimal digits without #, got %r' % params['color'])

    client = client_from_module(module)
    result = dict(changed=False, category={})

    try:
        current = find_category(client, params['name'])
        if not current and params['new_name']:
            # Already renamed by a previous run.
            current = find_category(client, params['new_name'])

        if params['state'] == 'absent':
            if current:
                result['changed'] = True
                result['diff'] = dict(before=current, after={})
                if not module.check_mode:
                    client.del_item(API + '/delItem', current['uuid'])
            module.exit_json(**result)

        desired = dict(current) if current else dict(name=params['name'], color='')
        if params['new_name']:
            desired['name'] = params['new_name']
        if params['color'] is not None:
            desired['color'] = params['color']

        if desired == current:
            result['category'] = current
            module.exit_json(**result)

        result['changed'] = True
        result['diff'] = dict(before=current or {}, after=desired)
        if module.check_mode:
            result['category'] = desired
            module.exit_json(**result)

        body = dict(name=desired['name'], color=desired['color'])
        if current:
            client.set_item(API + '/setItem', KEY, current['uuid'], body)
        else:
            client.add_item(API + '/addItem', KEY, body)
        result['category'] = find_category(client, desired['name']) or {}
    except OPNsenseError as e:
        fail_from_error(module, e, **result)

    module.exit_json(**result)


if __name__ == '__main__':
    main()
