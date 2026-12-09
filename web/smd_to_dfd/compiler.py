import copy
import re


def validate_evidence(row, anchors):
    if not isinstance(row, dict):
        return []
    refs = row.get('evidence_refs')
    reason = row.get('reason')
    if not isinstance(refs, list) or not refs or (not all((isinstance(a, str) and a in anchors for a in refs))) or (not isinstance(reason, str)) or (not reason.strip()):
        return []

    def norm(v):
        return ' '.join(v.split()).casefold()

    def verify(anchor, quote):
        return isinstance(quote, str) and bool(quote.strip()) and (norm(quote) in norm(anchors[anchor]))
    quotes = row.get('quotes')
    if quotes is not None:
        if not isinstance(quotes, list) or not quotes:
            return []
        out = []
        for q in quotes:
            if not isinstance(q, dict):
                return []
            a = q.get('anchor_id')
            v = q.get('quote')
            if not isinstance(a, str) or a not in refs or (not verify(a, v)):
                return []
            out.append({'anchor_id': a, 'quote': v})
        return out
    quote = row.get('source_quote')
    if not isinstance(quote, str) or not quote.strip():
        return []
    for a in refs:
        if verify(a, quote):
            return [{'anchor_id': a, 'quote': quote}]
    pieces = re.split('\\s+/\\s+|\\s+…\\s+|\\s+\\.\\.\\.\\s+', quote)
    if len(pieces) < 2:
        return []
    out = []
    for piece in pieces:
        a = next((a for a in refs if verify(a, piece)), None)
        if a is None:
            return []
        out.append({'anchor_id': a, 'quote': piece})
    return out


def merge_resource_groups(nodes, flows, groups, records):
    """Explicitly source-grounded group merges only; preserve directed payloads and audit all changes."""
    ns = {n['id']: copy.deepcopy(n) for n in nodes}
    fs = copy.deepcopy(flows)
    anchors = {r['id']: r['text'] for r in records}
    log = []
    issues = []
    remap = {}
    if not isinstance(groups, list):
        return (list(ns.values()), fs, log, [{'reason': 'invalid resource_groups'}])
    for group in groups:
        if not isinstance(group, dict):
            issues.append({'reason': 'invalid group', 'record': group})
            continue
        canonical = group.get('canonical_id')
        members = group.get('member_ids')
        name = group.get('canonical_name')
        quotes = validate_evidence(group, anchors)
        if (
            not isinstance(canonical, str) or canonical not in ns
            or not isinstance(members, list)
            or not all(isinstance(member, str) and member in ns for member in members)
            or canonical not in members or len(set(members)) < 2
            or not isinstance(name, str) or not name.strip() or not quotes
        ):
            issues.append({'reason': 'invalid group id/name/members/evidence', 'record': group})
            continue
        ids = set(members)
        if ns[canonical]['type'] not in ('process', 'data_store') or any((ns[m]['type'] != ns[canonical]['type'] for m in ids)):
            issues.append({'reason': 'group mixes distinct types or external actors', 'record': group})
            continue
        explicit = any((re.search('\\b(?:one|single|same|shared|common|unified)\\s+logical\\s+(?:broker|resource|store|component|service|process|collection|repository|workspace|queue|database|topic collection|endpoint|function|asset|identity|boundary)\\b|\\b(?:aliases|alias|represented as one|modeled as one|model as one|treated as one|not separate)\\b', q['quote'], re.I) for q in quotes))
        if not explicit or any((ns[m]['id'] in remap for m in ids)):
            issues.append({'reason': 'no explicit shared logical identity, or overlapping group', 'record': group})
            continue
        if any((n['id'] not in ids and n['type'] == ns[canonical]['type'] and (lexical_key(n['name']) == lexical_key(name)) for n in ns.values())):
            issues.append({'reason': 'canonical name already belongs to separate node', 'record': group})
            continue
        old = [copy.deepcopy(ns[m]) for m in members if m != canonical]
        keep = ns[canonical]
        keep['aliases'] = list(dict.fromkeys([keep['name'], *(keep.get('aliases') or []), *[n['name'] for n in old], *[a for n in old for a in n.get('aliases') or []]]))
        keep['name'] = name.strip()
        keep['resource_group_evidence'] = quotes
        keep['evidence_refs'] = list(dict.fromkeys(keep['evidence_refs'] + group['evidence_refs'] + [r for n in old for r in n.get('evidence_refs', [])]))
        keep['source_ref'] = '; '.join(keep['evidence_refs'])
        for m in ids - {canonical}:
            remap[m] = canonical
            ns.pop(m)
        log.append({'action': 'merge_logical_resource', 'canonical_id': canonical, 'canonical_name': name, 'merged_nodes': old, 'quotes': quotes, 'reason': group['reason']})
    out = []
    seen = {}
    for f in fs:
        before = (f['source'], f['target'])
        f['source'] = remap.get(f['source'], f['source'])
        f['target'] = remap.get(f['target'], f['target'])
        if f['source'] == f['target']:
            log.append({'action': 'remove_internal_alias_edge', 'flow': f, 'before': before})
            continue
        sig = (f['source'], f['target'], lexical_key(f['name']))
        if sig in seen:
            keep = seen[sig]
            keep['evidence_refs'] = list(dict.fromkeys(keep['evidence_refs'] + f['evidence_refs']))
            log.append({'action': 'deduplicate_identical_payload', 'flow': f, 'retained_id': keep['id']})
            continue
        seen[sig] = f
        out.append(f)
        if before != (f['source'], f['target']):
            log.append({'action': 'redirect_grouped_endpoint', 'flow_id': f['id'], 'before': before, 'after': (f['source'], f['target'])})
    return (list(ns.values()), out, log, issues)


def find_declared_alias_groups(nodes, records):
    """Resolve explicit 'X topics are one logical broker' scope declarations.
    No inference from resource count or reference; ambiguous ownership is left alone."""
    scope_rows = [r for r in records if r['id'] == 'metadata' or r['text'].startswith('Scope:')]
    declarations = {}
    pat = '(?:^|[.;:])\\s*(?:Retained\\s+)?([A-Za-z][A-Za-z0-9 _-]{1,70}?\\s+(?:topics|channels))\\s+(?:are|constitute|form|represent)\\s+(?:one|a single)\\s+logical\\s+(?:broker|resource|collection|store)\\b[^.;"]*'
    for row in scope_rows:
        for m in re.finditer(pat, row['text'], re.I):
            name = m.group(1).strip()
            declarations.setdefault(lexical_key(name), (name, m.group(0).strip(' .;:'), row['id']))
    if len(declarations) != 1:
        return []
    name, quote, anchor = next(iter(declarations.values()))
    stem = re.sub('\\s+(?:topics|channels)$', '', name, flags=re.I).strip()
    anchors = {r['id']: r['text'] for r in records}

    def linked(n):
        if n['type'] != 'data_store':
            return False
        if not re.search('\\b(?:topics?|channels?)\\b', n['name'], re.I):
            return False
        return any((re.search('(?<!\\w)' + re.escape(stem) + '(?!\\w)', anchors.get(a, ''), re.I) for a in n.get('evidence_refs', [])))
    candidates = [n for n in nodes if linked(n) or (n['type'] == 'data_store' and lexical_key(n['name']) == lexical_key(name))]
    if len(candidates) < 2:
        return []
    canonical = next((n for n in candidates if lexical_key(n['name']) == lexical_key(name)), candidates[0])
    name = next((m.group(0) for r in records if r['id'] != anchor for m in re.finditer(re.escape(name), r['text'], re.I) if m.group(0) != name), name)
    return [{'canonical_id': canonical['id'], 'canonical_name': name, 'member_ids': [n['id'] for n in candidates], 'evidence_refs': [anchor], 'quotes': [{'anchor_id': anchor, 'quote': quote}], 'reason': 'Explicit scope models the named topic/channel collection as one logical resource; each candidate has an anchor connecting it to the aggregate.'}]


def compile_graph(raw_nodes, raw_flows, records, existing_nodes=(), existing_flows=()):
    """Strict structure and traceability; a valid quote is not proof of semantic truth."""
    anchors = {r['id']: r['text'] for r in records}
    nodes = {r['id']: dict(r) for r in existing_nodes}
    flows = {r['id']: dict(r) for r in existing_flows}
    issues = []

    def evidence(r):
        return bool(validate_evidence(r, anchors))

    def accept(r, kind):
        if not isinstance(r, dict):
            issues.append({'kind': kind, 'reason': 'not an object', 'record': r})
            return
        ident = r.get('id')
        name = r.get('name')
        if not isinstance(ident, str) or not re.fullmatch('[A-Za-z0-9_:.\\-]+', ident) or (not isinstance(name, str)) or (not name.strip()) or (not evidence(r)):
            issues.append({'kind': kind, 'reason': 'invalid id, name or cited quote', 'record': r})
            return
        dest = nodes if kind == 'node' else flows
        if ident in dest:
            issues.append({'kind': kind, 'reason': 'duplicate ID', 'record': r})
            return
        if kind == 'node':
            if r.get('type') not in ('process', 'external_entity', 'data_store') or any((x['type'] == r['type'] and lexical_key(x['name']) == lexical_key(name) for x in nodes.values())):
                issues.append({'kind': kind, 'reason': 'invalid type or duplicate node', 'record': r})
                return
        else:
            a, b = (r.get('source'), r.get('target'))
            if not isinstance(a, str) or not isinstance(b, str) or a == b or (a not in nodes) or (b not in nodes) or (not any((nodes[k]['type'] == 'process' for k in (a, b)))):
                issues.append({'kind': kind, 'reason': 'invalid endpoints or no process on exchange', 'record': r})
                return
            if any(((x['source'], x['target'], lexical_key(x['name'])) == (a, b, lexical_key(name)) for x in flows.values())):
                issues.append({'kind': kind, 'reason': 'duplicate directed payload', 'record': r})
                return
        bound_quotes = validate_evidence(r, anchors)
        references = '; '.join(r['evidence_refs'])
        dest[ident] = {
            **r,
            'quotes': bound_quotes,
            'source_quote': ' / '.join(quote['quote'] for quote in bound_quotes),
            'name': name.strip(),
            'inference': 'inferred',
            'confidence': 'medium',
            'origin': 'workflow_model',
            'source_ref': references,
            'evidence': references,
        }
    for r in raw_nodes:
        accept(r, 'node')
    for r in raw_flows:
        accept(r, 'flow')
    return (list(nodes.values()), list(flows.values()), issues)


def apply_review(nodes, flows, patch, records):
    ns = {r['id']: dict(r) for r in nodes}
    fs = {r['id']: dict(r) for r in flows}
    issues = []
    decisions = []
    anchors = {r['id']: r['text'] for r in records}

    def removal_valid(r):
        return bool(validate_evidence(r, anchors))

    def reject(action, r, reason):
        issues.append({'action': action, 'reason': reason, 'record': r})
    for action, dest, kind in [('add_nodes', ns, 'node'), ('update_nodes', ns, 'node'), ('remove_flows', fs, 'flow'), ('update_flows', fs, 'flow'), ('add_flows', fs, 'flow'), ('remove_nodes', ns, 'node')]:
        for r in patch[action]:
            if not isinstance(r, dict) or not isinstance(r.get('id'), str):
                reject(action, r, 'invalid patch record')
                continue
            i = r['id']
            old = dest.get(i)
            if action.startswith('add') and old or (not action.startswith('add') and (not old)):
                reject(action, r, 'ID collision or unknown existing ID')
                continue
            if action.startswith('remove'):
                if not removal_valid(r) or (kind == 'node' and any((i in (f['source'], f['target']) for f in fs.values()))):
                    reject(action, r, 'missing cited evidence or surviving incident flow')
                    continue
                dest.pop(i)
            else:
                nbase = [v for k, v in ns.items() if not (kind == 'node' and k == i)]
                fbase = [v for k, v in fs.items() if not (kind == 'flow' and k == i)]
                nnew, fnew, err = compile_graph([r] if kind == 'node' else [], [r] if kind == 'flow' else [], records, nbase, fbase)
                if err:
                    reject(action, r, err[0]['reason'])
                    continue
                new = next((v for v in (nnew if kind == 'node' else fnew) if v['id'] == i))
                if kind == 'node':
                    prospective = {**ns, i: new}
                    if any((not any((prospective[k]['type'] == 'process' for k in (f['source'], f['target']))) for f in fs.values())):
                        reject(action, r, 'node type edit would invalidate existing exchange')
                        continue
                dest[i] = new
            decisions.append({'action': action, 'id': i, 'before': old, 'after': dest.get(i), 'reason': r.get('reason')})
    return (list(ns.values()), list(fs.values()), decisions, issues)


def compile_boundaries(rows, nodes, records):
    zones = []
    issues = []
    ids = set()
    groups = set()
    lookup = {n['id']: n for n in nodes}
    anchors = {r['id']: r['text'] for r in records}
    for r in rows:
        if not isinstance(r, dict):
            issues.append({'reason': 'invalid boundary', 'record': r})
            continue
        i = r.get('id')
        name = r.get('name')
        members = r.get('member_ids')
        refs = r.get('evidence_refs')
        bound_quotes = validate_evidence(r, anchors)
        valid = (
            isinstance(i, str) and bool(i.strip()) and i not in ids
            and isinstance(name, str) and bool(name.strip())
            and isinstance(members, list) and bool(members)
            and all(isinstance(member, str) and member in lookup for member in members)
            and bool(bound_quotes)
        )
        if not valid or frozenset(members) in groups:
            issues.append({'reason': 'invalid boundary evidence/membership or duplicate zone', 'record': r})
            continue
        mem = list(dict.fromkeys(members))
        ids.add(i)
        groups.add(frozenset(mem))
        zones.append({
            **r,
            'quotes': bound_quotes,
            'source_quote': ' / '.join(quote['quote'] for quote in bound_quotes),
            'member_ids': mem,
            'outside_ids': [node for node in lookup if node not in mem],
            'inference': 'inferred',
            'confidence': 'medium',
            'source_ref': '; '.join(refs),
        })
    return (zones, issues)


def lexical_key(name):
    return re.sub('[^\\w]+', '', str(name).casefold())


def mark_candidate_crossings(graph):
    for f in graph.get('data_flows', []) + graph.get('candidate_flows', []):
        f['candidate_boundary_crossings'] = []
        for z in graph.get('candidate_trust_boundaries', []):
            ins = set(z.get('member_ids', []))
            outs = set(z.get('outside_ids', []))
            a, b = (f['source'], f['target'])
            if (a in ins) == (b in ins):
                continue
            f['candidate_boundary_crossings'].append({'boundary_id': z['id'], 'boundary_name': z['name'], 'direction': 'out' if a in ins else 'in', 'status': 'proposed' if a in outs or b in outs else 'unknown_other_side'})


def build_graph(nodes, flows, source, review_items):
    provenance = [
        {
            'output_id': node['id'],
            'output_type': node['type'],
            'source_ref': node.get('source_ref', ''),
            'rule': node['inference'],
        }
        for node in nodes
    ]
    provenance.extend({
        'output_id': flow['id'],
        'output_type': 'data_flow',
        'source_ref': flow.get('evidence', ''),
        'rule': flow['inference'],
    } for flow in flows)
    return {
        'schema': 'smd2dfd-v04',
        'name': source.get('name', 'System'),
        'source_file': source.get('source_file', ''),
        'source_format': source.get('format', ''),
        'image_files': [],
        'source_machine': source,
        'nodes': nodes,
        'data_flows': flows,
        'provenance': provenance,
        'review_items': review_items,
        'candidate_control_links': [],
        'stats': {
            'input_states': len(source.get('states', [])),
            'input_transitions': len(source.get('transitions', [])),
            'dfd_process_candidates': sum(node['type'] == 'process' for node in nodes),
            'evidence_based_data_flows': sum(flow['inference'] == 'explicit' for flow in flows),
            'non_dfd_transition_candidates': 0,
        },
    }
