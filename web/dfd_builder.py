import json
import math
import shutil
import subprocess
import threading
import uuid
from pathlib import Path
from xml.etree import ElementTree as ET

WEB = Path(__file__).resolve().parent
DOMAINS = {'automotive', 'ics', 'enterprise'}
STENCILS = {
    'external_entity': 'StencilRectangle',
    'process': 'StencilEllipse',
    'data_store': 'StencilParallelLines',
}
MODEL_NS = 'http://schemas.datacontract.org/2004/07/ThreatModeling.Model'
XSI_NS = 'http://www.w3.org/2001/XMLSchema-instance'
JOBS = {}
LOCK = threading.Lock()


def _generate(job_id, state, state_name, use_case, domain, key):
    def update(percent, message):
        with LOCK:
            JOBS[job_id].update(percent=percent, message=message)

    try:
        if __package__:
            from .smd_to_dfd.app import generate_dfd
        else:
            from smd_to_dfd.app import generate_dfd

        graph = generate_dfd(state, state_name, use_case, key, domain, progress=update)
        with LOCK:
            JOBS[job_id].update(status='done', graph=graph, message='DFD generation complete', percent=100)
    except Exception as exc:
        message = str(exc).replace(key, '[REDACTED]')
        with LOCK:
            JOBS[job_id].update(status='failed', message=message)


def _start(cfg):
    domain = cfg.get('domain')
    state = cfg.get('state')
    state_name = cfg.get('state_name', 'state_machine.json')
    use_case = cfg.get('use_case')
    key = cfg.get('key')
    if not isinstance(domain, str) or domain not in DOMAINS:
        raise ValueError('Select a domain.')
    if not isinstance(state, str) or not state.strip() or not isinstance(use_case, str) or not use_case.strip():
        raise ValueError('Select a state machine file and a Use Case TXT file.')
    if not isinstance(state_name, str) or any(ord(char) < 32 for char in state_name):
        raise ValueError('Check the state machine filename.')
    state_name = Path(state_name.replace('\\', '/')).name
    if Path(state_name).suffix.lower() not in ('.uml', '.xmi', '.json'):
        raise ValueError('Select a Papyrus UML/XMI or State Machine JSON file.')
    if not isinstance(key, str) or not key.strip():
        raise ValueError('Enter an OpenAI API key.')
    with LOCK:
        if any(job['status'] == 'running' for job in JOBS.values()):
            raise ValueError('DFD generation is already in progress.')
        while len(JOBS) >= 4:
            del JOBS[next(iter(JOBS))]
        job_id = uuid.uuid4().hex
        JOBS[job_id] = {'status': 'running', 'percent': 0, 'message': 'Checking input files'}
        threading.Thread(
            target=_generate, args=(job_id, state, state_name, use_case, domain, key), daemon=True,
        ).start()
    return {'id': job_id}


def _records(graph, key):
    records = graph.get(key, [])
    if not isinstance(records, list) or any(not isinstance(record, dict) for record in records):
        raise ValueError(f'The {key} field must be a list of objects.')
    return records


def _required_text(record, field, section):
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'Each {section} requires a {field}.')
    clean = value.strip()
    if any(
        ord(char) < 32 and char not in '\t\n\r' or
        0xD800 <= ord(char) <= 0xDFFF or ord(char) in (0xFFFE, 0xFFFF)
        for char in clean
    ):
        raise ValueError(f'The {field} of a {section} contains an invalid XML character.')
    return clean


def prepare_model(graph, selected):
    if not isinstance(graph, dict):
        raise ValueError('Select a generated DFD JSON file.')
    if not isinstance(selected, list) or any(not isinstance(item, str) for item in selected):
        raise ValueError('Check the selected trust boundary IDs.')

    nodes = {}
    flows = []
    boundaries = []
    for record in _records(graph, 'nodes'):
        ident = _required_text(record, 'id', 'node')
        kind = record.get('type')
        if ident in nodes or not isinstance(kind, str) or kind not in STENCILS:
            raise ValueError(f'Check the ID and type of node {ident}.')
        nodes[ident] = {
            'id': ident, 'name': _required_text(record, 'name', 'node'), 'type': kind,
        }
    if not nodes:
        raise ValueError('The DFD needs at least one node.')
    for record in _records(graph, 'data_flows'):
        source = _required_text(record, 'source', 'data flow')
        target = _required_text(record, 'target', 'data flow')
        if source not in nodes or target not in nodes:
            raise ValueError(f'Check the endpoints of data flow {source} → {target}.')
        flows.append({
            'source': source, 'target': target,
            'name': _required_text(record, 'name', 'data flow'),
        })

    candidates = {}
    for record in _records(graph, 'candidate_trust_boundaries'):
        ident = _required_text(record, 'id', 'candidate trust boundary')
        if ident in candidates:
            raise ValueError(f'The candidate trust boundary ID {ident} is duplicated.')
        candidates[ident] = record
    chosen = set(selected)
    if not chosen <= candidates.keys():
        raise ValueError('Select trust boundary candidates present in the DFD.')
    zones = _records(graph, 'trust_boundaries')
    zones = zones + [record for ident, record in candidates.items() if ident in chosen]
    for record in zones:
        name = _required_text(record, 'name', 'trust boundary')
        members = record.get('member_ids')
        if not isinstance(members, list) or not members or any(
            not isinstance(item, str) or item not in nodes for item in members
        ):
            raise ValueError(f'Check the member nodes of trust boundary {name}.')
        boundaries.append({'name': name, 'members': frozenset(members)})

    _layout(nodes, boundaries, flows)
    for boundary in boundaries:
        boundary['members'] = sorted(boundary['members'])
    return {'nodes': list(nodes.values()), 'flows': flows, 'boundaries': boundaries}


def _layout(nodes, boundaries, flows):
    # Arrange nested regions recursively so geometric containment matches membership.
    children = {None: []}
    ordered = sorted(boundaries, key=lambda zone: len(zone['members']))
    for index, zone in enumerate(ordered):
        members = zone['members']
        for other in ordered[index + 1:]:
            if members & other['members'] and not members < other['members']:
                raise ValueError(
                    f'Trust boundaries “{zone["name"]}” and “{other["name"]}” overlap. '
                    'Select one of these boundaries to continue.'
                )
        parent = next((other['members'] for other in ordered[index + 1:]
                       if members < other['members']), None)
        children.setdefault(parent, []).append(zone)
        children.setdefault(members, [])
    by_region = {None: []}
    for ident, node in nodes.items():
        region = next((zone['members'] for zone in ordered if ident in zone['members']), None)
        by_region.setdefault(region, []).append(node)

    # A compound force-directed layout: each child trust region is computed
    # independently and acts as one fixed-size box in its parent's graph.
    # This preserves geometric containment even with nested trust boundaries.
    engine = shutil.which('neato')
    if engine is None:
        raise ValueError('Graphviz layout is unavailable.')

    def arrange(items, edges):
        if not items:
            return [], 0, 0
        if len(items) == 1:
            return [(items[0], 0, 0)], items[0]['width'], items[0]['height']

        # Use generated identifiers only: arbitrary model names and labels never
        # enter the Graphviz source. Flow direction remains in the original model.
        by_node = {ident: i for i, item in enumerate(items) for ident in item['members']}
        links = {}
        for flow in edges:
            u = by_node.get(flow['source'])
            v = by_node.get(flow['target'])
            if u is None or v is None or u == v:
                continue
            key = tuple(sorted((u, v)))
            links[key] = links.get(key, 0) + 1

        def graph_source(seed, spacing, overlap):
            lines = [
                'graph DFD {',
                f'graph [overlap={overlap}, sep="+{spacing}", start={seed}, '
                'mode=major, maxiter=500, pack=24, splines=false];',
                'node [shape=box, fixedsize=true, label=""];',
            ]
            for i, item in enumerate(items):
                lines.append(f'v{i} [width={item["width"]/72:.6f}, '
                             f'height={item["height"]/72:.6f}];')
            for (u, v), count in sorted(links.items()):
                a, b = items[u], items[v]
                distance = 1.25 + min(.65, (max(a['width'], a['height']) + max(b['width'], b['height'])) / 1000)
                lines.append(f'v{u} -- v{v} [len={distance:.4f}, weight={min(count, 4)}];')
            return '\n'.join(lines + ['}'])

        def run(seed, spacing=18, overlap='prism'):
            try:
                proc = subprocess.run(
                    [engine, '-Tplain'], input=graph_source(seed, spacing, overlap),
                    text=True, encoding='utf-8', errors='replace',
                    capture_output=True, check=True, timeout=15,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise ValueError('Graphviz could not arrange the DFD.') from exc
            positions = {}
            for line in proc.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 6 and fields[0] == 'node' and fields[1].startswith('v'):
                    i = int(fields[1][1:])
                    positions[i] = (float(fields[2]) * 72, -float(fields[3]) * 72)
            if len(positions) != len(items) or not all(
                math.isfinite(v) for point in positions.values() for v in point
            ):
                raise ValueError('Graphviz returned an incomplete DFD layout.')
            return [positions[i] for i in range(len(items))]

        def candidate(points):
            boxes = [(x-item['width']/2, y-item['height']/2,
                      x+item['width']/2, y+item['height']/2)
                     for item, (x, y) in zip(items, points)]
            for i, (l, t, r, b) in enumerate(boxes):
                for ll, tt, rr, bb in boxes[i+1:]:
                    if l < rr+5 and ll < r+5 and t < bb+5 and tt < b+5:
                        return None
            left = min(b[0] for b in boxes)
            top = min(b[1] for b in boxes)
            width = max(b[2] for b in boxes) - left
            height = max(b[3] for b in boxes) - top

            def orient(a, b, c):
                return (b[0]-a[0])*(c[1]-a[1]) - (b[1]-a[1])*(c[0]-a[0])

            def cross(a, b, c, d):
                return orient(a,b,c)*orient(a,b,d) < 0 and orient(c,d,a)*orient(c,d,b) < 0

            def hits(a, b, box):
                l,t,r,bt = box
                corners = [(l,t),(r,t),(r,bt),(l,bt)]
                return any(cross(a,b,corners[k],corners[(k+1)%4]) for k in range(4))

            # Evaluate geometry only: prefer readable links, fewer crossings and
            # a compact landscape canvas. No model semantics are changed.
            pairs = list(links)
            crossings = 0
            obstructions = 0
            length = 0.0
            for i,(u,v) in enumerate(pairs):
                a,b = points[u],points[v]
                length += math.hypot(a[0]-b[0], a[1]-b[1])
                obstructions += sum(hits(a,b,box) for j,box in enumerate(boxes) if j not in (u,v))
                if len(pairs) <= 250:
                    crossings += sum(
                        cross(a,b,points[c],points[d]) for c,d in pairs[i+1:]
                        if u not in (c,d) and v not in (c,d)
                    )
            canvas_size = max(width/1.5, height)
            score = canvas_size + 42*obstructions + 18*crossings + .05*length/max(1,len(pairs))
            positions = [(item,b[0]-left,b[1]-top) for item,b in zip(items,boxes)]
            return score, positions, width, height

        def compact(points, axis, factor):
            # Compress excess space along one axis, retaining the Graphviz
            # ordering and a minimum clearance between every neighboring box.
            other = 1 - axis
            sizes = ('width', 'height')
            origin = min(p[axis] for p in points)
            positions = [list(p) for p in points]
            ordered_indices = sorted(range(len(points)), key=lambda i: (points[i][axis], i))
            placed = []
            gap = 32
            for i in ordered_indices:
                value = origin + (points[i][axis] - origin) * factor
                for j in placed:
                    perpendicular = (items[i][sizes[other]] + items[j][sizes[other]]) / 2 + gap
                    if abs(points[i][other] - points[j][other]) < perpendicular:
                        distance = (items[i][sizes[axis]] + items[j][sizes[axis]]) / 2 + gap
                        value = max(value, positions[j][axis] + distance)
                positions[i][axis] = value
                placed.append(i)
            return [tuple(p) for p in positions]

        layouts = []
        seeds = (17, 42, 97, 137) if len(items) <= 60 else (17, 42)
        for seed in seeds:
            points = run(seed)
            for orientation in (points, [(-y,x) for x,y in points]):
                alternatives = [orientation]
                for factor in (.64, .80):
                    alternatives.append(compact(compact(orientation, 0, factor), 1, factor))
                    alternatives.append(compact(compact(orientation, 1, factor), 0, factor))
                for points in alternatives:
                    result = candidate(points)
                    if result is not None:
                        layouts.append(result)
        # A conservative overlap-removal pass handles unusual Graphviz layouts.
        if not layouts:
            points = run(17, spacing=32, overlap='scale')
            result = candidate(points)
            if result is not None:
                layouts.append(result)
        if not layouts:
            raise ValueError('Graphviz could not produce a non-overlapping DFD layout.')
        _, positions, w, h = min(layouts, key=lambda result: result[0])
        return positions, w, h

    def lay(region, zone=None):
        pad = 34 if zone is not None else 0
        header = 36 if zone is not None else 0
        items = [lay(child['members'], child) for child in children[region]]
        for node in by_region.get(region, []):
            # Retain the TM7-style circular and square shapes.
            size = max(100, min(148, 92 + len(node['name']) * 2))
            items.append({'width': size, 'height': size, 'members': {node['id']},
                          'elements': [(node, 0, 0, size, size)]})
        positions, w, h = arrange(items, flows)
        width = max(w + pad * 2, min(320, 30 + len(zone['name']) * 8) if zone else 0)
        height = h + pad * 2 + header
        elements = []
        if zone is not None:
            elements.append((zone, 0, 0, width, height))
        for item, x, y in positions:
            for obj, dx, dy, iw, ih in item['elements']:
                elements.append((obj, x + dx + pad, y + dy + pad + header, iw, ih))
        return {'width': width, 'height': height, 'elements': elements,
                'members': region if zone is not None else set(nodes)}

    for obj, x, y, w, h in lay(None)['elements']:
        # TM7 coordinates are in browser units, with origin at top-left.
        obj.update(left=round(x + 30, 3), top=round(y + 30, 3),
                   width=round(w, 3), height=round(h, 3))


def tm7_xml(model):
    """Write the TM7 drawing elements consumed by ThreatCraft."""
    root = ET.Element('ThreatModel', {'xmlns': MODEL_NS, 'xmlns:i': XSI_NS})
    surface = ET.SubElement(ET.SubElement(root, 'DrawingSurfaceList'), 'DrawingSurfaceModel')
    borders = ET.SubElement(surface, 'Borders')
    lines = ET.SubElement(surface, 'Lines')

    def item(parent, stencil, name, attrs):
        guid = str(uuid.uuid4())
        entry = ET.SubElement(parent, 'KeyValueOfguidanyType')
        ET.SubElement(entry, 'Key').text = guid
        value = ET.SubElement(entry, 'Value', {'i:type': stencil})
        ET.SubElement(value, 'Guid').text = guid
        props = ET.SubElement(value, 'Properties')
        prop = ET.SubElement(props, 'Property')
        ET.SubElement(prop, 'Name').text = 'Name'
        ET.SubElement(prop, 'Value').text = name
        for field, content in attrs.items():
            ET.SubElement(value, field).text = str(content)
        return guid

    def geometry(obj):
        return {name: obj[name.lower()] for name in ('Height', 'Left', 'Top', 'Width')}

    for boundary in model['boundaries']:
        item(borders, 'BorderBoundary', boundary['name'], geometry(boundary))
    guids = {
        node['id']: item(borders, STENCILS[node['type']], node['name'], geometry(node))
        for node in model['nodes']
    }
    for flow in model['flows']:
        item(lines, 'Connector', flow['name'], {
            'SourceGuid': guids[flow['source']], 'TargetGuid': guids[flow['target']],
        })
    return ET.tostring(root, encoding='unicode', xml_declaration=True)


def get(handler, route):
    assets = {
        '/dfd-builder.js': 'dfd_builder.js',
        '/dfd-builder.css': 'dfd_builder.css',
    }
    if route in assets:
        return handler.send_file(WEB / assets[route])
    job_id = route.rsplit('/', 1)[-1]
    with LOCK:
        data = JOBS.get(job_id, {}).copy()
    if not data:
        return handler.send_json({'error': 'DFD generation job expired. Start a new generation.'}, 404)
    return handler.send_json(data)


def post(handler, route, cfg):
    if route == '/api/dfd-builder/generate':
        return handler.send_json(_start(cfg), 202)
    model = prepare_model(cfg.get('graph'), cfg.get('selected', []))
    return handler.send_json({'model': model, 'tm7': tm7_xml(model)})
