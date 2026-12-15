# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations


class ModuleDocFragment:
    # Connection options shared by every module (see module_utils/opnsense.py).
    DOCUMENTATION = r"""
options:
  uri:
    description:
      - Base URL of the OPNsense instance, for example V(https://opnsense.example.com).
      - If not set, the value of the E(OPNSENSE_URI) environment variable is used.
    type: str
    required: true
  api_key:
    description:
      - OPNsense API key.
      - If not set, the value of the E(OPNSENSE_API_KEY) environment variable is used.
    type: str
    required: true
  api_secret:
    description:
      - OPNsense API secret.
      - If not set, the value of the E(OPNSENSE_API_SECRET) environment variable is used.
    type: str
    required: true
  validate_certs:
    description:
      - Verify the TLS certificate of the OPNsense instance.
      - If not set, certificates are verified unless the E(OPNSENSE_INSECURE)
        environment variable is set to a true value.
    type: bool
  timeout:
    description:
      - HTTP timeout of each API request, in seconds.
    type: int
    default: 60
notes:
  - "The modules call the OPNsense REST API from the Ansible controller. Run them
    with C(connection: local) or C(delegate_to: localhost)."
  - The API key's user needs the privileges of the API endpoints the module uses.
"""

    # Options shared by the firewall rule modules (see module_utils/opnsense_rules.py).
    RULE = r"""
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
  reconfigure:
    description:
      - Apply the change on the firewall (filter reload) when something changed.
      - Set to V(false) when changing many rules, and apply once at the end.
    type: bool
    default: true
notes:
  - Identify rules by O(uuid) when their description may change or is not unique.
  - Only the documented options are managed. Other rule options keep the value set in the web interface.
"""

    # Options shared by the IPsec modules (see module_utils/opnsense_ipsec.py).
    IPSEC = r"""
options:
  uuid:
    description:
      - UUID of the object. When set, it identifies the object, whose other identifying options can then change.
      - The object must exist; omit O(uuid) to create one.
    type: str
  state:
    description:
      - V(present) creates or updates the object, V(absent) deletes it.
    type: str
    choices: [present, absent]
    default: present
  reconfigure:
    description:
      - Apply the change (C(ipsec/service/reconfigure)) when something changed. strongSwan reloads its
        configuration and keeps the established tunnels.
      - Set to V(false) when changing many objects, and apply once at the end.
    type: bool
    default: true
notes:
  - Only the documented options are managed. Other options keep the value set in the web interface.
  - Enabling the IPsec service itself is not managed.
"""
