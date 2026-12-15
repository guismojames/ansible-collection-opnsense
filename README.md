# OPNsense Collection for Ansible

[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPLv3+-blue.svg)](LICENSE)

The `guismojames.opnsense` collection provides Ansible modules and plugins to
manage [OPNsense](https://opnsense.org/) firewalls through the OPNsense REST API.

> **Status: early development.** Interfaces may change before `1.0.0`.

## Modules

| Module | Description |
|---|---|
| `guismojames.opnsense.opnsense_firewall_alias` | Manage firewall aliases |
| `guismojames.opnsense.opnsense_firewall_category` | Manage firewall categories |
| `guismojames.opnsense.opnsense_firewall_filter_rule` | Manage firewall filter rules |
| `guismojames.opnsense.opnsense_firewall_source_nat_rule` | Manage outbound (source) NAT rules |
| `guismojames.opnsense.opnsense_firewall_destination_nat_rule` | Manage destination NAT rules (port forwards) |
| `guismojames.opnsense.opnsense_firewall_one_to_one_nat_rule` | Manage one-to-one NAT rules |
| `guismojames.opnsense.opnsense_ipsec_connection` | Manage IPsec connections, IKE phase 1 |
| `guismojames.opnsense.opnsense_ipsec_connection_local` | Manage the local authentications of IPsec connections |
| `guismojames.opnsense.opnsense_ipsec_connection_remote` | Manage the remote authentications of IPsec connections |
| `guismojames.opnsense.opnsense_ipsec_connection_child` | Manage the children of IPsec connections, ESP phase 2 |
| `guismojames.opnsense.opnsense_ipsec_pre_shared_key` | Manage IPsec pre-shared keys |
| `guismojames.opnsense.opnsense_routes_static_route` | Manage static routes |
| `guismojames.opnsense.opnsense_routing_gateway` | Manage gateways |
| `guismojames.opnsense.opnsense_netsnmp_general` | Manage the Net-SNMP settings (plugin `os-net-snmp`) |
| `guismojames.opnsense.opnsense_netsnmp_user` | Manage the Net-SNMP SNMPv3 users (plugin `os-net-snmp`) |

All modules belong to the `guismojames.opnsense.opnsense` action group: set
the connection options once with
`module_defaults: {group/guismojames.opnsense.opnsense: {...}}`.

## Requirements

| Component | Version |
|-----------|---------|
| ansible-core | >= 2.19 (see [meta/runtime.yml](meta/runtime.yml)) |
| Python (controller) | as supported by your ansible-core version |
| OPNsense | a release with the REST API enabled |

Modules run on the Ansible **controller** and call the firewall API over
HTTPS: nothing has to be installed on the firewall.

## Installation

From Ansible Galaxy (once published):

```shell
ansible-galaxy collection install guismojames.opnsense
```

From source:

```shell
ansible-galaxy collection install git+https://bitbucket.org/open/ansible-collection-opnsense.git
```

Or in a `requirements.yml`:

```yaml
---
collections:
  - name: guismojames.opnsense
```

## Authentication

Create an API key in OPNsense (**System > Access > Users > API keys**) for a
dedicated user that only has the privileges the managed objects need.

| Option | Environment variable | Description |
|--------|----------------------|-------------|
| `uri` | `OPNSENSE_URI` | Base URL of the firewall |
| `api_key` | `OPNSENSE_API_KEY` | API key |
| `api_secret` | `OPNSENSE_API_SECRET` | API secret |
| `validate_certs` | `OPNSENSE_INSECURE` (inverted) | TLS certificate verification |

Store credentials in Ansible Vault or a secrets manager, never in clear text.
The same variables are used by the companion
[Terraform / OpenTofu provider](https://bitbucket.org/open/terraform-provider-opnsense).

## Content

| Type | Name | Description |
|------|------|-------------|
| - | - | Nothing yet |

## Development

```shell
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt

make lint            # yamllint + ansible-lint
make changelog-lint  # validate changelog fragments
make sanity          # ansible-test sanity (Docker by default)
make units           # ansible-test units
make build           # build the collection tarball into .tmp/dist
```

`ansible-test` requires an `ansible_collections/<namespace>/<name>/` path:
the Makefile copies the working tree into such a tree under `$TMPDIR` (or
`/tmp`), outside the repository, for you. Without Docker:
`make sanity ANSIBLE_TEST_OPTS="--venv --requirements --python 3.13"`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## Repositories

- Source of truth and contributions: <https://bitbucket.org/open/ansible-collection-opnsense>
- Read-only mirror (CI matrix): `github.com/guismojames/ansible-collection-opnsense`

## Release notes

See [CHANGELOG.md](CHANGELOG.md).

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE) for the full text.

OPNsense is a registered trademark of Deciso B.V. This project is not
affiliated with or endorsed by Deciso B.V.
