# Copyright (c) 2026 Jonathan Gentilhomme
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared logic of the modules managing UUID-keyed items of a model controller.

The firewall rule controllers derive from FilterBaseController and offer
searchRule, getRule, addRule, setRule, delRule and apply, items wrapped as
``{"rule": {...}}``. The IPsec objects follow the same pattern with other
command suffixes (``getConnection``, ``getItem``...), envelope keys and apply
command, described by :class:`Endpoints`.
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
INT = 'int'
OPTION_LIST = 'option_list'
CSV_LIST = 'csv_list'
ORDERED_LIST = 'ordered_list'
LIST_KINDS = (OPTION_LIST, CSV_LIST, ORDERED_LIST)


class Field:
    """A managed rule option.

    ``api`` is the API field, dotted for nested fields (``source.network``).
    ``invert`` stores a boolean inverted (``disabled`` for an ``enabled`` option).
    ``empty_any`` maps the empty API value of an option field to ``any``.
    ``ignore_case`` compares values case-insensitively (protocols the API lower-cases).
    ``mapping`` translates the module values of an option field to API values.
    An ``ORDERED_LIST`` is an option list whose order matters (IKE addresses).
    """

    def __init__(self, option, kind, api, default, invert=False, empty_any=False, ignore_case=False, mapping=None):
        self.option = option
        self.kind = kind
        self.api = api
        self.default = default
        self.invert = invert
        self.empty_any = empty_any
        self.ignore_case = ignore_case
        self.mapping = mapping or {}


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


class Endpoints:
    """The commands of one kind of item.

    ``obj`` is the command suffix (``getRule``), ``key`` the envelope key of the
    item, ``apply_path`` the apply command (``<controller>/apply`` by default)
    ``sequence`` whether items have a sequence number and ``enabled_path``, for a
    service that can be disabled, the command telling whether it is enabled.
    """

    def __init__(self, controller, obj='Rule', key='rule', apply_path=None, sequence=True, enabled_path=None):
        self.enabled_path = enabled_path
        self.controller = controller
        self.obj = obj
        self.key = key
        self.apply_path = apply_path or controller + '/apply'
        self.sequence = sequence

    def cmd(self, verb):
        return '%s/%s%s' % (self.controller, verb, self.obj)


def from_api(fields, uuid, item, sequence=True):
    """Convert a getRule item to module format, or return ``None`` for no rule."""
    if not item or (sequence and 'sequence' not in item):
        return None
    rule = dict(uuid=uuid)
    if sequence:
        rule['sequence'] = int(item['sequence'])
    for f in fields:
        raw = _lookup(item, f.api)
        if f.kind == BOOL:
            rule[f.option] = (raw == '1') != f.invert
        elif f.kind == OPTION:
            value = ','.join(_keys(raw))
            value = dict((v, k) for k, v in f.mapping.items()).get(value, value)
            rule[f.option] = 'any' if f.empty_any and value == '' else value
        elif f.kind == TEXT:
            rule[f.option] = raw or ''
        elif f.kind == INT:
            rule[f.option] = int(raw) if raw not in (None, '') else None
        elif f.kind == OPTION_LIST:
            rule[f.option] = _keys(raw)
        elif f.kind == ORDERED_LIST:
            rule[f.option] = [k for k in selected_keys(raw) if k]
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
        elif f.kind == OPTION:
            value = f.mapping.get(value, value)
        elif f.kind in LIST_KINDS:
            value = ','.join(value)
        elif f.kind == INT:
            value = '' if value is None else str(value)
        _assign(body, f.api, value)
    return body


class RuleAPI:
    """Item CRUD on one controller, for example ``firewall/source_nat`` rules."""

    def __init__(self, client, endpoints, fields):
        self.client = client
        self.ep = endpoints
        self.fields = fields

    def get(self, uuid):
        item = self.client.get_item(self.ep.cmd('get'), uuid)
        return from_api(self.fields, uuid, item, self.ep.sequence)

    def find(self, match, query=''):
        """Return the UUIDs of the items whose search row satisfies ``match``.

        ``query`` is appended to the search command (``?connection=<uuid>``).
        searchRule also lists the legacy and automatic rules, which getRule does not know.
        """
        return sorted(
            row['uuid'] for row in self.client.search_items(self.ep.cmd('search') + query)
            if match(row) and row.get('uuid') and not row.get('legacy') and not row.get('is_automatic')
        )

    def find_by_description(self, description, description_field):
        """Return the UUIDs of the rules with this exact description."""
        return self.find(lambda row: row.get(description_field) == description)

    def add(self, rule):
        return self.client.add_item(self.ep.cmd('add'), self.ep.key, to_api(self.fields, rule))

    def set(self, uuid, rule):
        self.client.set_item(self.ep.cmd('set'), self.ep.key, uuid, to_api(self.fields, rule))

    def delete(self, uuid):
        return self.client.del_item(self.ep.cmd('del'), uuid)

    def apply(self):
        self.client.reconfigure(self.ep.apply_path, enabled_path=self.ep.enabled_path)


def rule_argument_spec(options, sequence=True):
    """Connection options, the common rule options and the given module options."""
    spec = opnsense_argument_spec()
    spec.update(
        uuid=dict(type='str'),
        description=dict(type='str'),
        state=dict(type='str', default='present', choices=['present', 'absent']),
        reconfigure=dict(type='bool', default=True),
    )
    if sequence:
        spec['sequence'] = dict(type='int')
    spec.update(options)
    return spec


def desired_rule(module, fields, current):
    """Merge the module parameters into the current rule (or the defaults of a new one)."""
    params = module.params
    if current:
        desired = dict(current)
    else:
        desired = dict(sequence=None) if 'sequence' in params else {}
        desired.update((f.option, f.default) for f in fields)
    if params.get('sequence') is not None:
        desired['sequence'] = params['sequence']
    for f in fields:
        value = params[f.option]
        if value is None:
            continue
        if f.kind == ORDERED_LIST:
            value = list(value)
        elif f.kind in LIST_KINDS:
            value = sorted(set(value))
        elif f.ignore_case and isinstance(desired[f.option], str) and value.lower() == desired[f.option].lower():
            value = desired[f.option]
        desired[f.option] = value
    return desired


def _masked(item, secret):
    """Return a copy of ``item`` with the ``secret`` options hidden."""
    if not item:
        return item
    return dict((k, '********' if k in secret and v else v) for k, v in item.items())


def run_rule_module(module, controller, fields, label, description_field='description', required_to_create=(),
                    endpoints=None, result_key='rule', lookup=None, secret=()):
    """Create, update or delete the item selected by the uuid option or by a lookup.

    ``required_to_create`` lists the options that must be set to create an item.
    ``endpoints`` defaults to the rule commands of ``controller``.
    ``lookup(api)`` returns the UUIDs of the items matching the module options and the
    phrase naming them in messages; it defaults to a search by description.
    ``secret`` lists the options shown masked in the result and the diff.
    """
    sequence = module.params.get('sequence')
    if sequence is not None and not 1 <= sequence <= 999999:
        module.fail_json(msg='sequence must be between 1 and 999999, got %d' % sequence)

    if endpoints is None:
        endpoints = Endpoints(controller)
    api = RuleAPI(client_from_module(module), endpoints, fields)
    result = {'changed': False, result_key: {}}
    uuid = module.params['uuid']

    if lookup is None:
        def lookup(api):
            description = module.params['description']
            return api.find_by_description(description, description_field), 'described %r' % description

    try:
        if uuid:
            current = api.get(uuid)
        else:
            matches, phrase = lookup(api)
            if len(matches) > 1:
                module.fail_json(
                    msg='%d %ss are %s: set uuid to select one of them' % (len(matches), label, phrase),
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
                result['diff'] = dict(before=_masked(current, secret), after={})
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
            result[result_key] = _masked(current, secret)
            module.exit_json(**result)

        result['changed'] = True
        result['diff'] = dict(before=_masked(before, secret), after=_masked(desired, secret))

        if module.check_mode:
            result[result_key] = _masked(desired, secret)
            module.exit_json(**result)

        if current:
            uuid = current['uuid']
            api.set(uuid, desired)
        else:
            uuid = api.add(desired)
        if module.params['reconfigure']:
            api.apply()
        result[result_key] = _masked(api.get(uuid), secret) or {}
    except OPNsenseError as e:
        fail_from_error(module, e, **result)

    module.exit_json(**result)
