#!/usr/bin/python
# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

DOCUMENTATION = r"""
---
module: opnsense_netsnmp_general
short_description: Manage the OPNsense Net-SNMP settings
version_added: 0.1.0
description:
  - Update the settings of the Net-SNMP service (B(Services > Net-SNMP > General), API C(netsnmp/general), plugin
    C(os-net-snmp)) on an OPNsense firewall. Tested on OPNsense 26.7.
  - Only the options that are set are managed; the others keep their value.
  - The community is never returned; it is shown as C(********) in the result and the diff.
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
  enabled:
    description:
      - Whether the SNMP service runs.
    type: bool
  community:
    description:
      - SNMPv1/v2c community; V("") disables v1 and v2c.
    type: str
  location:
    description:
      - System location (C(sysLocation)).
    type: str
  contact:
    description:
      - System contact (C(sysContact)).
    type: str
  layer3_visibility:
    description:
      - Layer 3 visibility, also answer on the addresses of the other interfaces.
    type: bool
  version_oid:
    description:
      - Expose the OPNsense version in a dedicated OID.
    type: bool
  agentx:
    description:
      - Enable the AgentX sub-agent support.
    type: bool
  observium:
    description:
      - Enable the scripts used by Observium and LibreNMS.
    type: bool
  listen:
    description:
      - Addresses snmpd listens on; V([]) for all.
    type: list
    elements: str
  reconfigure:
    description:
      - Apply the change (C(netsnmp/service/reconfigure)) when something changed. snmpd restarts and does not answer
        for a moment.
    type: bool
    default: true
notes:
  - The plugin C(os-net-snmp) must be installed on the firewall.
"""

EXAMPLES = r"""
- name: SNMP service listening on the management address
  guismojames.opnsense.opnsense_netsnmp_general:
    enabled: true
    location: Paris, room 2
    contact: network-team@example.com
    listen: [10.180.0.253]
  delegate_to: localhost
"""

RETURN = r"""
settings:
  description:
    - The SNMP settings after the change (in check mode, the expected settings), with the community masked.
  returned: always
  type: dict
  sample:
    enabled: true
    community: "********"
    location: Paris, room 2
    contact: network-team@example.com
    layer3_visibility: false
    version_oid: false
    agentx: false
    observium: false
    listen: [10.180.0.253]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    OPNsenseError,
    client_from_module,
    fail_from_error,
    opnsense_argument_spec,
    selected_keys,
)

GET = 'netsnmp/general/get'
SET = 'netsnmp/general/set'
APPLY = 'netsnmp/service/reconfigure'
STATUS = 'netsnmp/service/status'

# Module option -> API field.
BOOLS = dict(enabled='enabled', layer3_visibility='l3visibility', version_oid='versionoid',
             agentx='enableagentx', observium='enableobservium')
TEXTS = dict(community='community', location='syslocation', contact='syscontact')
MASK = '********'


def from_api(item):
    settings = dict((option, item.get(field) == '1') for option, field in BOOLS.items())
    settings.update((option, item.get(field) or '') for option, field in TEXTS.items())
    settings['listen'] = sorted(k for k in selected_keys(item.get('listen')) if k)
    return settings


def to_api(settings, options):
    body = {}
    for option in options:
        value = settings[option]
        if option in BOOLS:
            body[BOOLS[option]] = '1' if value else '0'
        elif option in TEXTS:
            body[TEXTS[option]] = value
        else:
            body['listen'] = ','.join(value)
    return body


def masked(settings):
    out = dict(settings)
    if out.get('community'):
        out['community'] = MASK
    return out


def main():
    options = dict((o, dict(type='bool')) for o in BOOLS)
    options.update((o, dict(type='str')) for o in TEXTS)
    options['community']['no_log'] = True
    options['listen'] = dict(type='list', elements='str')
    spec = opnsense_argument_spec()
    spec.update(options)
    spec['reconfigure'] = dict(type='bool', default=True)
    module = AnsibleModule(argument_spec=spec, supports_check_mode=True)

    client = client_from_module(module)
    result = dict(changed=False, settings={})
    try:
        current = from_api(client.get_settings(GET))
        managed = [o for o in options if module.params[o] is not None]
        desired = dict(current)
        for option in managed:
            value = module.params[option]
            desired[option] = sorted(set(value)) if option == 'listen' else value
        changed_options = [o for o in managed if desired[o] != current[o]]

        result['settings'] = masked(desired)
        if changed_options:
            result['changed'] = True
            result['diff'] = dict(before=masked(current), after=masked(desired))
            if not module.check_mode:
                client.set_settings(SET, 'general', to_api(desired, changed_options))
                result['settings'] = masked(from_api(client.get_settings(GET)))
                if module.params['reconfigure']:
                    client.reconfigure(APPLY, enabled_path=STATUS)
    except OPNsenseError as error:
        fail_from_error(module, error, **result)
    module.exit_json(**result)


if __name__ == '__main__':
    main()
