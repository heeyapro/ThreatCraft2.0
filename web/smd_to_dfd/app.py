import copy
import hashlib
import json
from pathlib import Path
import re
import time

from .compiler import (
    apply_review,
    build_graph,
    compile_boundaries,
    compile_graph,
    find_declared_alias_groups,
    mark_candidate_crossings,
    merge_resource_groups,
)
from .openai_client import ask_openai, normalize_api_key, redact_error
from .source import load_machine, source_records

_STAGE_FIELDS = {
    'ANALYSIS': (12, 'Analyzing the source material', ('nodes', 'obligations')),
    'FLOWS': (35, 'Mapping data flows', ('additional_nodes', 'data_flows')),
    'REVIEW': (
        60, 'Reviewing the draft DFD',
        ('add_nodes', 'update_nodes', 'remove_nodes', 'add_flows', 'update_flows', 'remove_flows'),
    ),
    'SECURITY': (82, 'Identifying trust boundaries', ('boundaries',)),
}
_prompt_text = Path(__file__).with_name('prompts.txt').read_text(encoding='utf-8-sig')
_PROMPTS = dict(re.findall(r'(?ms)^@@PROMPT (\w+)\n(.*?)\n@@END[ \t]*$', _prompt_text))
for _name in (*_STAGE_FIELDS, 'DOMAIN'):
    if not _PROMPTS.get(_name, '').strip():
        raise ValueError(f'Missing prompt section: {_name}')
_DOMAIN_GUIDANCE = json.loads(_PROMPTS['DOMAIN'])
_PROMPT_FINGERPRINT = hashlib.sha256(_prompt_text.encode('utf-8')).hexdigest()[:12]


def validate_response(raw, required):
    fields = (*required, 'unresolved')
    if not isinstance(raw, dict) or any(not isinstance(raw.get(name), list) for name in fields):
        raise ValueError('Invalid stage response. Expected arrays: ' + ', '.join(fields))
    graph_fields = {
        'nodes': ('id', 'name', 'type'),
        'additional_nodes': ('id', 'name', 'type'),
        'data_flows': ('id', 'name', 'source', 'target'),
        'additional_data_flows': ('id', 'name', 'source', 'target'),
    }
    for name, keys in graph_fields.items():
        if name not in raw:
            continue
        if not isinstance(raw[name], list) or any(not isinstance(row, dict) for row in raw[name]):
            raise ValueError(f'Invalid object array: {name}')
        for row in raw[name]:
            if any(not isinstance(row.get(field), str) or not row[field].strip() for field in keys):
                raise ValueError(f'Missing or invalid graph item field in {name}')
            if name.endswith('nodes') and row['type'] not in ('process', 'external_entity', 'data_store'):
                raise ValueError('Invalid DFD node type.')
            if 'evidence_refs' in row and (
                not isinstance(row['evidence_refs'], list)
                or any(not isinstance(ref, str) for ref in row['evidence_refs'])
            ):
                raise ValueError(f'Invalid evidence_refs in {name}')
    if 'boundaries' in raw and (
        not isinstance(raw['boundaries'], list) or any(not isinstance(row, dict) for row in raw['boundaries'])
    ):
        raise ValueError('Invalid object array: boundaries')


def generate_dfd(state, state_name, use_case, key, domain, progress, timeout=180):
    """Run the four generation stages and return the editable DFD graph."""
    key = normalize_api_key(key)
    machine, source = load_machine(state, state_name)
    records = source_records(source, use_case)

    unresolved = []
    stage_times = {}

    def stage(name, data):
        percent, message, required = _STAGE_FIELDS[name]
        progress(percent, message)
        instructions = _PROMPTS[name]
        if domain in _DOMAIN_GUIDANCE:
            instructions += '\n\nDomain context (not additional evidence): ' + _DOMAIN_GUIDANCE[domain]
        packet = json.dumps({'source_records': records, **data}, ensure_ascii=False, separators=(',', ':'))
        start = time.perf_counter()
        try:
            response, _ = ask_openai(key, packet, instructions, timeout)
            validate_response(response, required)
        except (RuntimeError, ValueError) as exc:
            raise ValueError(f'{message}: {redact_error(exc, key)}') from None
        stage_times[name] = round(time.perf_counter() - start, 3)
        unresolved.extend(str(item) for item in response['unresolved'])
        return response

    architecture = stage('ANALYSIS', {})
    nodes, _, issues = compile_graph(architecture['nodes'], [], records)
    nodes, _, group_log, group_issues = merge_resource_groups(
        nodes, [], architecture.get('resource_groups', []), records,
    )
    nodes, _, decisions, rejected = merge_resource_groups(
        nodes, [], find_declared_alias_groups(nodes, records), records,
    )
    group_log += decisions
    group_issues += rejected
    if not nodes:
        raise ValueError('No valid evidence-linked nodes from architecture analysis.')

    exchanges = stage('FLOWS', {
        'nodes': nodes,
        'obligations': architecture['obligations'],
        'structural_rejections': issues,
        'resource_group_decisions': group_log,
    })
    remap = {
        removed['id']: entry['canonical_id']
        for entry in group_log if entry.get('action') == 'merge_logical_resource'
        for removed in entry['merged_nodes']
    }
    for flow in exchanges['data_flows']:
        if isinstance(flow, dict):
            for field in ('source', 'target'):
                if isinstance(flow.get(field), str):
                    flow[field] = remap.get(flow[field], flow[field])
    added_nodes = [
        node for node in exchanges['additional_nodes']
        if not isinstance(node, dict) or not isinstance(node.get('id'), str) or node['id'] not in remap
    ]
    nodes, flows, rejected = compile_graph(added_nodes, exchanges['data_flows'], records, nodes)
    issues += rejected

    draft = copy.deepcopy({'nodes': nodes, 'data_flows': flows})
    review = stage('REVIEW', {
        'draft': draft,
        'obligations': architecture['obligations'],
        'structural_rejections': issues,
    })
    nodes, flows, _, patch_issues = apply_review(nodes, flows, review, records)
    nodes, flows, decisions, rejected = merge_resource_groups(
        nodes, flows, review.get('resource_groups', []), records,
    )
    group_log += decisions
    group_issues += rejected
    nodes, flows, decisions, rejected = merge_resource_groups(
        nodes, flows, find_declared_alias_groups(nodes, records), records,
    )
    group_log += decisions
    group_issues += rejected
    if not nodes or not flows:
        raise ValueError('No valid DFD exchanges after review.')

    security_error = None
    try:
        boundary_response = stage('SECURITY', {
            'nodes': nodes,
            'data_flows': [{key: flow[key] for key in ('source', 'target', 'name')} for flow in flows],
        })
        alias_map = {
            removed['id']: entry['canonical_id']
            for entry in group_log if entry.get('action') == 'merge_logical_resource'
            for removed in entry['merged_nodes']
        }
        for boundary in boundary_response['boundaries']:
            members = boundary.get('member_ids')
            if isinstance(members, list) and all(isinstance(item, str) for item in members):
                boundary['member_ids'] = list(dict.fromkeys(alias_map.get(item, item) for item in members))
        zones, zone_issues = compile_boundaries(boundary_response['boundaries'], nodes, records)
    except Exception as exc:
        security_error = redact_error(exc, key)
        zones = []
        zone_issues = [{'reason': security_error}]
        unresolved.append(f'Security inference failed: {security_error}')

    incident = {node for flow in flows for node in (flow['source'], flow['target'])}
    warning = None
    if security_error:
        warning = f'Security inference failed: {security_error}'
    elif not zones and any(node['type'] != 'external_entity' for node in nodes):
        warning = 'No valid inferred trust boundary; partial output retained.'
    coverage = {
        'reasoning_mode': 'compact_four_stage',
        'generation_stages': len(stage_times),
        'stage_seconds': stage_times,
        'initial_counts': {'nodes': len(draft['nodes']), 'flows': len(draft['data_flows'])},
        'after_filter_counts': {'nodes': len(nodes), 'flows': len(flows)},
        'structural_rejections': issues,
        'patch_rejections': patch_issues,
        'resource_group_decisions': group_log,
        'resource_group_rejections': group_issues,
        'boundary_rejections': zone_issues,
        'isolated_supported_node_ids': [node['id'] for node in nodes if node['id'] not in incident],
        'quality_warning': warning,
    }
    result = build_graph(nodes, flows, machine, list(dict.fromkeys(unresolved)))
    result.update(
        trust_boundaries=[],
        candidate_trust_boundaries=zones,
        candidate_nodes=[],
        candidate_flows=[],
        prompt_version=_PROMPT_FINGERPRINT,
        conversion_mode='compact_four_stage',
        inference_method='compact',
        input_condition='SMD + Use Case Text',
        condition_id='TEXT',
        available_levels=['Context', 'Level 0'],
        decompositions=[],
        extraction_summary=coverage,
    )
    mark_candidate_crossings(result)
    progress(100, 'DFD generation complete')
    return result
