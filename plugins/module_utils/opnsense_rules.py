# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared logic of the firewall rule modules (filter, source NAT, destination NAT).

Their controllers derive from FilterBaseController and offer searchRule,
getRule, addRule, setRule, delRule and apply, items wrapped as ``{"rule": {...}}``.
A module describes its managed options with :class:`Field` objects and calls
:func:`run_rule_module`.
"""

from __future__ import annotations

from ansible_collections.guismojames.opnsense.plugins.module_utils.opnsense import (
    OPNsenseError,
    client_from_module,
    fail_from_error,
    opnsense_argument_spec,
    resolve_categories,
    selected_keys,
)

BOOL = 'bool'
OPTION = 'option'
TEXT = 'text'
OPTION_LIST = 'option_list'
CSV_LIST = 'csv_list'
LIST_KINDS = (OPTION_LIST, CSV_LIST)


class Field:
    """A managed rule option.

    ``api`` is the API field, dotted for nested fields (``source.network``).
    ``invert`` stores a boolean inverted (``disabled`` for an ``enabled`` option).
    ``empty_any`` maps the empty API value of an option field to ``any``.
    ``ignore_case`` compares values case-insensitively (protocols the API lower-cases).
    """

    def __init__(self, option, kind, api, default, invert=False, empty_any=False, ignore_case=False):
        self.option = option
        self.kind = kind
        self.api = api
        self.default = default
        self.invert = invert
        self.empty_any = empty_any
        self.ignore_case = ignore_case


def _lookup(item, dotted):
    for part in dotted.split('.'):
        if not isinstance(item, dict):
            return None
        item = item.get(part)
    return item


def _assign(body, dotted, value):
    parts = dotted.split('.')
    for part in parts[:-1]:
        body = body.setdefault(part, {})
    body[parts[-1]] = value


def _keys(options):
    return sorted(k for k in selected_keys(options) if k)


def from_api(fields, uuid, item):
    """Convert a getRule item to module format, or return ``None`` for no rule."""
    if not item or 'sequence' not in item:
        return None
    rule = dict(uuid=uuid, sequence=int(item['sequence']))
    for f in fields:
        raw = _lookup(item, f.api)
        if f.kind == BOOL:
            rule[f.option] = (raw == '1') != f.invert
        elif f.kind == OPTION:
            value = ','.join(_keys(raw))
            rule[f.option] = 'any' if f.empty_any and value == '' else value
        elif f.kind == TEXT:
            rule[f.option] = raw or ''
        elif f.kind == OPTION_LIST:
            rule[f.option] = _keys(raw)
        else:
            rule[f.option] = sorted(v for v in (raw or '').split(',') if v)
    return rule


def to_api(fields, rule):
    """Build the addRule/setRule body. A missing sequence lets the firewall pick one."""
    body = dict(sequence=str(rule['sequence'])) if rule.get('sequence') else {}
    for f in fields:
        value = rule[f.option]
        if f.kind == BOOL:
            value = '1' if bool(value) != f.invert else '0'
        elif f.kind == OPTION and f.empty_any and value == 'any':
            value = ''
        elif f.kind in LIST_KINDS:
            value = ','.join(value)
        _assign(body, f.api, value)
    return body


class RuleAPI:
    """Rule CRUD on one controller, for example ``firewall/source_nat``."""

    def __init__(self, client, controller, fields):
        self.client = client
        self.controller = controller
        self.fields = fields

    def get(self, uuid):
        item = self.client.get_item(self.controller + '/getRule', uuid)
        return from_api(self.fields, uuid, item)

    def find_by_description(self, description, description_field):
        """Return the UUIDs of the rules with this exact description.

        searchRule also lists the legacy and automatic rules, which getRule does not know.
        """
        return sorted(
            row['uuid'] for row in self.client.search_items(self.controller + '/searchRule')
            if row.get(description_field) == description and row.get('uuid')
            and not row.get('legacy') and not row.get('is_automatic')
        )

    def add(self, rule):
        return self.client.add_item(self.controller + '/addRule', 'rule', to_api(self.fields, rule))

    def set(self, uuid, rule):
        self.client.set_item(self.controller + '/setRule', 'rule', uuid, to_api(self.fields, rule))

    def delete(self, uuid):
        return self.client.del_item(self.controller + '/delRule', uuid)

    def apply(self):
        self.client.reconfigure(self.controller + '/apply')


def rule_argument_spec(options):
    """Connection options, the common rule options and the given module options."""
    spec = opnsense_argument_spec()
    spec.update(
        uuid=dict(type='str'),
        description=dict(type='str'),
        state=dict(type='str', default='present', choices=['present', 'absent']),
        sequence=dict(type='int'),
        reconfigure=dict(type='bool', default=True),
    )
    spec.update(options)
    return spec


def desired_rule(module, fields, current):
    """Merge the module parameters into the current rule (or the defaults of a new one)."""
    params = module.params
    if current:
        desired = dict(current)
    else:
        desired = dict(sequence=None)
        desired.update((f.option, f.default) for f in fields)
    if params['sequence'] is not None:
        desired['sequence'] = params['sequence']
    for f in fields:
        value = params[f.option]
        if value is None:
            continue
        if f.kind in LIST_KINDS:
            value = sorted(set(value))
        elif f.ignore_case and isinstance(desired[f.option], str) and value.lower() == desired[f.option].lower():
            value = desired[f.option]
        desired[f.option] = value
    return desired


def run_rule_module(module, controller, fields, label, description_field='description', required_to_create=()):
    """Create, update or delete the rule selected by the uuid or description options.

    ``required_to_create`` lists the options that must be set to create a rule.
    """
    sequence = module.params['sequence']
    if sequence is not None and not 1 <= sequence <= 999999:
        module.fail_json(msg='sequence must be between 1 and 999999, got %d' % sequence)

    api = RuleAPI(client_from_module(module), controller, fields)
    result = dict(changed=False, rule={})
    uuid = module.params['uuid']

    try:
        if uuid:
            current = api.get(uuid)
        else:
            matches = api.find_by_description(module.params['description'], description_field)
            if len(matches) > 1:
                module.fail_json(
                    msg='%d %ss are described %r: set uuid to select one of them'
                    % (len(matches), label, module.params['description']),
                    uuids=matches, **result
                )
            current = api.get(matches[0]) if matches else None

        if module.params.get('categories'):
            module.params['categories'], unknown = resolve_categories(api.client, module.params['categories'])
            if unknown:
                module.fail_json(msg='unknown firewall categories: %s' % ', '.join(unknown), **result)

        if module.params['state'] == 'absent':
            if current:
                result['changed'] = True
                result['diff'] = dict(before=current, after={})
                if not module.check_mode:
                    api.delete(current['uuid'])
                    if module.params['reconfigure']:
                        api.apply()
            module.exit_json(**result)

        if not current and uuid:
            module.fail_json(msg='no %s has the UUID %s' % (label, uuid), **result)

        missing = [o for o in required_to_create if not current and module.params[o] is None]
        if missing:
            module.fail_json(msg='to create the %s, set: %s' % (label, ', '.join(missing)), **result)

        desired = desired_rule(module, fields, current)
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
            api.set(uuid, desired)
        else:
            uuid = api.add(desired)
        if module.params['reconfigure']:
            api.apply()
        result['rule'] = api.get(uuid) or {}
    except OPNsenseError as e:
        fail_from_error(module, e, **result)

    module.exit_json(**result)
