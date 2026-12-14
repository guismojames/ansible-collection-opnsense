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
