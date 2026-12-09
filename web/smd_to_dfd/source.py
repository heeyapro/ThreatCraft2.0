from pathlib import Path
from typing import Any
import json
import re
from xml.etree import ElementTree as ET


def iterate(obj: Any):
    if isinstance(obj, dict):
        yield obj
        for val in obj.values():
            if isinstance(val, (dict, list)):
                yield from iterate(val)
    elif isinstance(obj, list):
        for val in obj:
            yield from iterate(val)


def refid(item):
    if isinstance(item, dict):
        return item.get('$ref') or item.get('_id') or item.get('id') or ''
    return str(item) if item is not None else ''


def label(obj: Any, lookup: dict | None=None) -> str:
    if obj is None:
        return ''
    if isinstance(obj, str):
        return obj.strip()
    if isinstance(obj, list):
        return ', '.join(filter(None, (label(x, lookup) for x in obj)))
    if not isinstance(obj, dict):
        return str(obj)
    if '$ref' in obj and lookup:
        actual = lookup.get(obj['$ref'])
        if actual is not None:
            return label(actual, None)
    for key in ('specification', 'body', 'text', 'expression', 'name', 'value', 'signal'):
        if obj.get(key) is not None:
            v = obj[key]
            if isinstance(v, (str, int, float)):
                return str(v).strip()
            t = label(v, lookup)
            if t:
                return t
    return ''


def split_transition(text):
    """UML notation: trigger [guard] / effect; does not assume empty = known."""
    text = (text or '').strip()
    effect = ''
    if '/' in text:
        before, effect = text.split('/', 1)
    else:
        before = text
    m = re.search('\\[([^]]+)\\]', before)
    guard = m.group(1).strip() if m else ''
    event = re.sub('\\[[^]]+\\]', '', before).strip()
    return (event, guard, effect.strip())


def extract_staruml(data: dict, filename='') -> dict:
    records = [x for x in iterate(data) if isinstance(x, dict) and '_type' in x]
    ids = {n['_id']: n for n in records if n.get('_id')}
    machines = [n for n in records if n['_type'] == 'UMLStateMachine']
    if not machines:
        raise ValueError('No UMLStateMachine in StarUML JSON. Use state-diagram.mdj, not the DFD .mdj.')
    machine = machines[0]
    states = []
    state_ids = set()
    for n in records:
        ty = n.get('_type', '')
        if ty not in {'UMLState', 'UMLPseudostate', 'UMLFinalState'}:
            continue
        sid = n.get('_id')
        if not sid or sid in state_ids:
            continue
        state_ids.add(sid)
        kind = 'initial' if ty == 'UMLPseudostate' and n.get('kind', 'initial') == 'initial' else 'pseudostate' if ty == 'UMLPseudostate' else 'final' if ty == 'UMLFinalState' else 'state'
        states.append({'id': sid, 'name': n.get('name') or ('Start' if kind == 'initial' else kind.title()), 'kind': kind, 'entry': label(n.get('entryActivities') or n.get('entryActivity') or n.get('entry'), ids), 'do': label(n.get('doActivities') or n.get('doActivity') or n.get('do'), ids), 'exit': label(n.get('exitActivities') or n.get('exitActivity') or n.get('exit'), ids), 'source': filename + '#' + sid})
    transitions = []
    used_ids = set()
    for n in records:
        if n.get('_type') not in {'UMLTransition'}:
            continue
        tid = n.get('_id')
        if not tid or tid in used_ids:
            continue
        used_ids.add(tid)
        source = refid(n.get('source'))
        target = refid(n.get('target'))
        e, g, a = split_transition(n.get('name', ''))
        evt = label(n.get('triggers') or n.get('trigger'), ids) or e
        guard = label(n.get('guard'), ids) or g
        effect = label(n.get('effects') or n.get('effect'), ids) or a
        transitions.append({'id': tid, 'source': source, 'target': target, 'event': evt, 'guard': guard, 'effect': effect, 'source_ref': filename + '#' + tid})
    view_to_model = {n['_id']: refid(n['model']) for n in records if n.get('_id') and n.get('model') and n.get('_type', '').endswith('View')}
    known_pairs = {(t['source'], t['target']) for t in transitions}
    for n in records:
        if n.get('_type') != 'UMLTransitionView':
            continue
        sid = refid(n.get('model'))
        if sid in used_ids:
            continue
        src = view_to_model.get(refid(n.get('tail')), '')
        dst = view_to_model.get(refid(n.get('head')), '')
        if not src or not dst or src not in state_ids or (dst not in state_ids):
            continue
        if (src, dst) in known_pairs:
            continue
        model_obj = ids.get(sid, {})
        tlabel = label(model_obj.get('name')) or label(n.get('name')) or label(n.get('text'))
        if not tlabel:
            for key in ('nameLabel', 'label', 'transitionLabel'):
                v = n.get(key)
                if isinstance(v, dict):
                    tlabel = label(ids.get(refid(v), v))
                elif v:
                    tlabel = label(v)
                if tlabel:
                    break
        e, g, a = split_transition(tlabel)
        tid = sid or n.get('_id')
        transitions.append({'id': tid, 'source': src, 'target': dst, 'event': e, 'guard': g, 'effect': a, 'source_ref': filename + '#' + tid})
        known_pairs.add((src, dst))
    warnings = []
    if not states:
        warnings.append('State machine exists but no UMLState elements were found.')
    if not transitions:
        warnings.append('No transitions were found; event flows cannot be inferred.')
    if transitions and all((not (t['event'] or t['guard'] or t['effect']) for t in transitions)):
        warnings.append('Transitions contain no event/guard/effect descriptions. DFD links will be candidates only.')
    return {'name': machine.get('name') or Path(filename).stem, 'format': 'staruml-mdj', 'states': states, 'transitions': transitions, 'warnings': warnings, 'source_file': filename}


def normalize_machine(data: dict, filename='') -> dict:
    if isinstance(data, dict) and 'states' in data and ('transitions' in data) and (not data.get('_type')):
        states = [{**s, 'id': str(s['id']), 'source': s.get('source', filename)} for s in data['states']]
        transitions = [{**t, 'id': str(t.get('id', f't{i}')), 'source_ref': t.get('source_ref', filename + '#' + str(t.get('id', f't{i}')))} for i, t in enumerate(data['transitions'], 1)]
        return {'name': data.get('name') or Path(filename).stem, 'format': 'normalized-json', 'states': states, 'transitions': transitions, 'warnings': [], 'source_file': filename}
    return extract_staruml(data, filename)


def _uml_local(tag):
    return tag.rsplit('}', 1)[-1]


def _uml_type(node):
    tag = _uml_local(node.tag)
    fallback = {'transition': 'Transition', 'region': 'Region', 'trigger': 'Trigger', 'ownedRule': 'Constraint', 'ownedAttribute': 'Property', 'ownedParameter': 'Parameter', 'include': 'Include', 'extend': 'Extend', 'generalization': 'Generalization'}.get(tag, tag)
    return next((v.split(':')[-1] for k, v in node.attrib.items() if k.endswith('}type') or k == 'xmi:type'), fallback)


def _uml_id(node):
    return next((v for k, v in node.attrib.items() if k.endswith('}id') or k == 'xmi:id'), node.get('id', ''))


def _uml_ref(node, field):
    value = node.get(field, '')
    if not value:
        child = next((c for c in node if _uml_local(c.tag) == field), None)
        if child is not None:
            value = child.get('href', '') or next((v for k, v in child.attrib.items() if k.endswith('}idref')), '')
    return value[1:] if value.startswith('#') else value


def _uml_body(node):
    if node is None:
        return ''
    texts = []
    for el in node.iter():
        if el.get('body'):
            texts.append(el.get('body'))
        if _uml_local(el.tag) in ('body', 'value', 'specification') and el.text and el.text.strip():
            texts.append(el.text.strip())
        if _uml_local(el.tag) == 'specification' and el.get('value'):
            texts.append(el.get('value'))
    return '; '.join(dict.fromkeys(texts))


def _uml_comments(node):
    return [t for c in node if _uml_local(c.tag) == 'ownedComment' for t in [_uml_body(c)] if t]


def extract_papyrus(root: ET.Element, filename: str) -> dict:
    """Local UML2 semantic-model parser. Retain original IDs, region scope, and unresolved references."""
    local = _uml_local
    typ = _uml_type
    ident = _uml_id
    elements = list(root.iter())
    ids = {ident(x): x for x in elements if ident(x)}
    if len(ids) != sum((bool(ident(x)) for x in elements)):
        raise ValueError('Duplicate XMI IDs in ' + filename)
    machines = [x for x in elements if typ(x) == 'StateMachine']
    if not machines:
        raise ValueError('No UML StateMachine was found in the Papyrus XMI file.')
    parents = {child: parent for parent in root.iter() for child in parent}
    warnings = []
    states = []
    transitions = []

    def ref_element(n, field):
        child = next((c for c in n if local(c.tag) == field), None)
        if child is not None and (ident(child) or not (child.get('href') or any((k.endswith('}idref') for k in child.attrib)))):
            return child
        ref = _uml_ref(n, field)
        if ref and ref not in ids:
            warnings.append(ident(n) + ': unresolved ' + field + ' ' + ref)
        return ids.get(ref)

    def action(n, field):
        el = ref_element(n, field)
        if el is None:
            return ''
        return _uml_body(el) or el.get('name', '')

    def context(n, machine):
        chain = []
        cur = parents.get(n)
        while cur is not None and cur is not machine:
            if ident(cur):
                chain.append({'id': ident(cur), 'name': cur.get('name', ''), 'kind': typ(cur)})
            cur = parents.get(cur)
        return list(reversed(chain))

    def nearest_machine(n):
        cur = parents.get(n)
        while cur is not None:
            if typ(cur) == 'StateMachine':
                return cur
            cur = parents.get(cur)
        return None

    def event_labels(tr):
        labels = []
        records = []
        for trigger in (c for c in tr if local(c.tag) == 'trigger'):
            ref = _uml_ref(trigger, 'event')
            ev = ids.get(ref)
            label = trigger.get('name', '')
            linked = None
            if ev is not None:
                link = _uml_ref(ev, 'signal') or _uml_ref(ev, 'operation')
                linked = ids.get(link)
                if linked is not None:
                    params = [c.get('name') for c in linked if local(c.tag) in ('ownedAttribute', 'ownedParameter') and c.get('name') and (c.get('direction') != 'return')]
                    label = (linked.get('name') or ev.get('name') or label) + ('(' + ', '.join(params) + ')' if params else '')
                else:
                    label = ev.get('name') or _uml_body(ev) or label
                    if link:
                        warnings.append(ident(tr) + ': unresolved event declaration ' + link)
            elif ref:
                warnings.append(ident(tr) + ': unresolved trigger event ' + ref)
            labels.append(label or ref)
            records.append({'id': ident(trigger), 'attributes': dict(trigger.attrib), 'event_ref': ref, 'event_type': typ(ev) if ev is not None else None, 'label': label or ref, 'linked_declaration': ident(linked) if linked is not None else None})
        return (' | '.join((x for x in labels if x)), records)
    for machine in machines:
        mid = ident(machine)
        mname = machine.get('name') or mid or 'StateMachine'
        for n in machine.iter():
            if n is machine or nearest_machine(n) is not machine:
                continue
            tp = typ(n)
            nid = ident(n)
            if not nid:
                continue
            hierarchy = context(n, machine)
            regions = [r for r in hierarchy if r['kind'] == 'Region' or r['kind'] == 'region']
            region = ' / '.join([mname] + [r['name'] or r['id'] for r in regions])
            common = {'hierarchy': hierarchy, 'region': region, 'state_machine_id': mid, 'state_machine_name': mname, 'comments': _uml_comments(n)}
            if tp in ('State', 'Pseudostate', 'FinalState'):
                kind = 'initial' if tp == 'Pseudostate' and n.get('kind', 'initial') == 'initial' else 'final' if tp == 'FinalState' else 'pseudostate' if tp == 'Pseudostate' else 'state'
                states.append({
                    'id': nid,
                    'name': n.get('name') or kind.title(),
                    'kind': kind,
                    'pseudostate_kind': n.get('kind') if tp == 'Pseudostate' else None,
                    'entry': action(n, 'entry'),
                    'do': action(n, 'doActivity'),
                    'exit': action(n, 'exit'),
                    'source': f'{filename}#{nid}',
                    **common,
                })
            elif tp == 'Transition':
                event, records = event_labels(n)
                transitions.append({
                    'id': nid,
                    'source': _uml_ref(n, 'source'),
                    'target': _uml_ref(n, 'target'),
                    'event': event,
                    'guard': action(n, 'guard'),
                    'effect': action(n, 'effect'),
                    'source_ref': f'{filename}#{nid}',
                    'trigger_records': records,
                    'transition_kind': n.get('kind', 'external'),
                    **common,
                })
    known = {r['id'] for r in states}
    for t in transitions:
        if t['source'] not in known or t['target'] not in known:
            warnings.append(t['id'] + ': transition endpoint not resolved inside supplied StateMachines')
    if not transitions:
        warnings.append('No UML transitions found in XMI.')
    if not states:
        warnings.append('No UML states found in XMI.')
    declaration_types = {
        'Signal', 'Operation', 'Property', 'Parameter', 'DataType',
        'PrimitiveType', 'Enumeration', 'Constraint', 'Trigger',
    }
    declarations = [
        {
            'id': ident(element),
            'name': element.get('name'),
            'kind': typ(element),
            'attributes': dict(element.attrib),
            'children': [
                {
                    'kind': typ(child),
                    'attributes': dict(child.attrib),
                    'text': (child.text or '').strip() or None,
                }
                for child in element
            ],
        }
        for element in elements
        if ident(element) and (typ(element) in declaration_types or typ(element).endswith('Event'))
    ]

    common_model = next((item for item in elements if typ(item) == 'Model'), None)
    name = ' / '.join(machine.get('name') or ident(machine) or Path(filename).stem for machine in machines)
    if len(machines) > 1 and common_model is not None and common_model.get('name'):
        name = common_model.get('name')
    return {
        'name': name,
        'format': 'papyrus-xmi',
        'states': states,
        'transitions': transitions,
        'warnings': list(dict.fromkeys(warnings)),
        'source_file': filename,
        'uml_declarations': declarations,
        'model_comments': _uml_comments(common_model) if common_model is not None else [],
    }

def load_machine(source: str, filename: str) -> tuple[dict, dict]:
    """Return the normalized presentation model and the original source records."""
    source = source.removeprefix('\ufeff')
    if Path(filename).suffix.lower() in {'.uml', '.xmi'}:
        if re.search(r'<!\s*(?:DOCTYPE|ENTITY)\b', source, re.IGNORECASE):
            raise ValueError('Select a Papyrus UML or XMI file without a document type declaration.')
        try:
            root = ET.fromstring(source)
        except ET.ParseError as exc:
            raise ValueError(f'Invalid Papyrus XML: {exc}') from exc
        machine = extract_papyrus(root, filename)
        if not machine['states']:
            raise ValueError('The Papyrus state machine has no states.')
        return machine, machine

    try:
        data = json.loads(source)
    except ValueError as exc:
        raise ValueError('Check the State Machine JSON format.') from exc
    if not isinstance(data, dict):
        raise ValueError('The state machine must be a JSON object.')
    return normalize_machine(data, filename), data


def source_records(machine: dict, use_case: str) -> list[dict]:
    """Keep state/transition IDs and link use case text to original line numbers."""
    def record(ident, value):
        text = json.dumps(value, ensure_ascii=False, separators=(',', ':'))
        return {'id': ident, 'text': text}

    metadata = {name: value for name, value in machine.items() if name not in ('states', 'transitions')}
    if machine.get('format') == 'papyrus-xmi' and isinstance(metadata.get('uml_declarations'), list):
        # Trigger attributes are already present on the transition record.
        trigger_ids = {
            trigger['id']
            for transition in machine['transitions']
            for trigger in transition['trigger_records']
        }
        metadata['uml_declarations'] = [
            declaration for declaration in metadata['uml_declarations']
            if declaration['kind'] != 'Trigger' or declaration['id'] not in trigger_ids or declaration['children']
        ]
    records = [record('metadata', metadata)]
    for group in ('states', 'transitions'):
        for index, row in enumerate(machine.get(group, []), 1):
            records.append(record(str(row.get('id') or f'{group}{index}'), row))
    for index, line in enumerate(use_case.removeprefix('\ufeff').splitlines(), 1):
        if line.strip():
            records.append({'id': f'U1:L{index}', 'text': line.strip()})
    if len({item['id'] for item in records}) != len(records):
        raise ValueError('Duplicate source anchor identifiers.')
    return records
