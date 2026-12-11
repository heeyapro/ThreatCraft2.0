"""Render the DFD connection graph as a horizontal SVG."""

from bisect import bisect_right
from collections import defaultdict
from html import escape
from math import sqrt
from unicodedata import east_asian_width


PHASE_COLORS = {
    "Entry": ("#e5efff", "#28598f"),
    "In": ("#c9f4e5", "#146951"),
    "Through": ("#ffe4b8", "#995005"),
    "Out": ("#ffd0d5", "#a91d2f"),
}
NEUTRAL = ("#f1f5f9", "#52647b")


def render_graph_svg(data, nodes, edges):
    from report_risk import graph_layout_ranks

    rank, _ = graph_layout_ranks(nodes, edges)
    return _render_overview(data, nodes, flow_groups(nodes, edges, rank), rank)


def _char_width(char, *, label):
    if east_asian_width(char) in {"F", "W"}:
        return 14 if label else 16
    if label:
        if char in " ilI.,'!|":
            return 4
        if char in "ftjr-/[]():":
            return 6
        return 12 if char in "MW@%" else 8
    return 15 if char in "MW@%" else 9


def _name_lines(name, limit=130, *, label=False):
    """Wrap at word boundaries, splitting only words wider than the text area."""
    lines, line, width = [], "", 0

    for word in name.split():
        size = sum(_char_width(char, label=label) for char in word)
        if line and width + 5 + size > limit:
            lines.append(line)
            line, width = "", 0
        if size <= limit:
            separator = " " if line else ""
            line += separator + word
            width += size + (5 if separator else 0)
            continue
        for char in word:
            size = _char_width(char, label=label)
            if width + size > limit:
                lines.append(line)
                line, width = "", 0
            line += char
            width += size
    return lines + [line] if line or not lines else lines


def flow_groups(nodes, edges, rank):
    names = {node["guid"]: node.get("name") or node["guid"] for node in nodes}
    pairs = defaultdict(list)
    for edge in edges:
        src, dst = edge.get("source_guid"), edge.get("target_guid")
        if src in names and dst in names:
            label = str(edge.get("label") or "").strip()
            labels = pairs[src, dst]
            if label and label not in labels:
                labels.append(label)
    return [
        {"id": f"F{i}", "source": src, "target": dst, "source_name": names[src],
         "target_name": names[dst], "labels": labels}
        for i, ((src, dst), labels) in enumerate(sorted(
            pairs.items(), key=lambda pair: (
                rank[pair[0][0]], str(names[pair[0][0]]), rank[pair[0][1]], str(names[pair[0][1]]), pair[0]
            )
        ), 1)
    ]


def _gradient_svg(identifier, colors):
    stops = "".join(
        f'<stop offset="{i / (len(colors) - 1):.4f}" stop-color="{color}"/>'
        for i, color in enumerate(colors)
    )
    return f'<linearGradient id="{identifier}" x1="0%" x2="100%" y1="0%" y2="0%">{stops}</linearGradient>'


def _shortcut_lanes(rank, layers, predecessors, successors):
    """Stack the merge under the last node of an otherwise unbranched detour."""
    merge_from, lanes = {}, {}
    for split in sorted(rank, key=rank.get):
        branches = successors[split]
        if len(branches) != 2:
            continue
        first, merge = sorted(branches, key=rank.get)
        if rank[first] != rank[split] + 1 or rank[merge] <= rank[first] + 1:
            continue
        if any(len(layers[column]) != 1 for column in range(rank[split], rank[merge] + 1)):
            continue
        detour, previous, node = [], split, first
        while node != merge and predecessors[node] == [previous] and len(successors[node]) == 1:
            detour.append(node)
            previous, node = node, successors[node][0]
        if node != merge or not detour or set(predecessors[merge]) != {split, previous}:
            continue
        if any(guid in lanes for guid in (split, *detour, merge)):
            continue
        merge_from[merge] = previous
        lanes.update((guid, -.5) for guid in detour)
        lanes[merge] = .5
    return merge_from, lanes


def _render_overview(data, nodes, flows, rank):
    if not nodes:
        return ""

    layers = defaultdict(list)
    phases = defaultdict(set)
    for node in data.get("nodes") or []:
        phase = node.get("phase")
        if phase in PHASE_COLORS:
            phases[node.get("asset_guid")].add(phase)
    for node in nodes:
        layers[rank[node["guid"]]].append(node)
    lines = {n["guid"]: _name_lines(str(n.get("name") or n["guid"])) for n in nodes}

    predecessors, successors = defaultdict(list), defaultdict(list)
    for flow in flows:
        src, dst = flow["source"], flow["target"]
        predecessors[dst].append(src)
        successors[src].append(dst)
    merge_from, lane_offsets = _shortcut_lanes(rank, layers, predecessors, successors)
    folded_columns = sorted(rank[guid] for guid in merge_from)
    display_rank = {guid: col - bisect_right(folded_columns, col) for guid, col in rank.items()}
    visible_layers = defaultdict(list)
    for node in nodes:
        visible_layers[display_rank[node["guid"]]].append(node)

    # Reserve a track only for edges that may need to leave the main row.
    incoming, outgoing, gap_traffic = defaultdict(list), defaultdict(list), defaultdict(list)
    direct, bypass, down = [], [], []
    for flow in flows:
        src, dst, identifier = flow["source"], flow["target"], flow["id"]
        if merge_from.get(dst) == src:
            down.append(flow)
            continue
        outgoing[src].append(identifier)
        incoming[dst].append(identifier)
        if display_rank[dst] == display_rank[src] + 1:
            direct.append(flow)
        else:
            bypass.append(flow)
            gap_traffic[display_rank[src]].append((identifier, "exit"))
            gap_traffic[display_rank[dst] - 1].append((identifier, "enter"))

    max_ports = max(max(len(outgoing[g]), len(incoming[g])) for g in lines)
    port_spacing = 22
    diameter = max(156, 70 + 18 * max(map(len, lines.values())), 34 + port_spacing * max_ports)
    radius = diameter / 2
    gap, edge_track_start = 120, 74
    stack_gap, outer_lane = 46, 58
    first_row = 18 + outer_lane * len(bypass)
    stack_extent = max(map(len, visible_layers.values())) * (diameter + stack_gap) - stack_gap
    center_row = first_row + (stack_extent - diameter) / 2
    positions, tracks = {}, {}
    remaining = {}
    for guid in sorted(rank, key=rank.get, reverse=True):
        remaining[guid] = max((remaining[dst] + 1 for dst in successors[guid] if rank[dst] > rank[guid]), default=0)
    x = 16 + 16 * len(gap_traffic[-1])
    for track, key in enumerate(gap_traffic[-1]):
        tracks[key] = 8 + 16 * track
    for col, layer in sorted(visible_layers.items()):
        layer.sort(key=lambda node: (remaining[node["guid"]], node.get("top") or 0, str(node.get("name") or node["guid"])))
        row_top = center_row - (len(layer) - 1) * (diameter + stack_gap) / 2
        for row, node in enumerate(layer):
            guid = node["guid"]
            y = row_top + row * (diameter + stack_gap)
            parents = predecessors[guid]
            if guid in lane_offsets:
                y = center_row + lane_offsets[guid] * (diameter + stack_gap)
            elif len(layer) == 1 and len(parents) == 1:
                parent = parents[0]
                if (display_rank[parent] == col - 1 and len(successors[parent]) == 1
                        and len(predecessors[parent]) <= 1 and parent not in merge_from):
                    y = positions[parent][1]
            positions[guid] = x, y
        for track, key in enumerate(gap_traffic[col]):
            tracks[key] = x + diameter + edge_track_start + 16 * track
        x += diameter + gap + 16 * len(gap_traffic[col])

    width = max(x - gap, max(tracks.values(), default=0)) + 16
    height = first_row + stack_extent + 18
    circles = {node["guid"] for node in nodes if node.get("stencil_type") == "StencilEllipse"}

    definitions = [
        '<marker id="agArrow" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="10" '
        'refX="10" refY="5" orient="auto"><path class="ag-arrow" d="M0 0L10 5L0 10Z" fill="#475569"/></marker>'
    ]
    arrows, boxes, flow_labels, segments = [], [], [], []

    # Match the upper/lower ports to the branches and give long edges the upper port on ties.
    adjacent_ids = {flow["id"] for flow in direct}
    by_id = {flow["id"]: flow for flow in flows}
    for ports, peer in ((outgoing, "target"), (incoming, "source")):
        for flow_ids in ports.values():
            flow_ids.sort(key=lambda identifier: (
                positions[by_id[identifier][peer]][1], identifier in adjacent_ids, identifier
            ))
    port_offsets = {
        (guid, identifier, side): (i - (len(ids) - 1) / 2) * port_spacing
        for side, ports in (("out", outgoing), ("in", incoming))
        for guid, ids in ports.items()
        for i, identifier in enumerate(ids)
    }

    def port(guid, identifier, side):
        x, y = positions[guid]
        offset = port_offsets[guid, identifier, side]
        distance = sqrt(radius ** 2 - offset ** 2) if guid in circles else radius
        return x + radius + (distance if side == "out" else -distance), y + radius + offset

    def clears_nodes(flow):
        src, dst, identifier = flow["source"], flow["target"], flow["id"]
        if display_rank[dst] <= display_rank[src]:
            return False
        x1, y1 = port(src, identifier, "out")
        x2, y2 = port(dst, identifier, "in")
        slope = (y2 - y1) / (x2 - x1)
        for guid, (left, top) in positions.items():
            if guid in {src, dst}:
                continue
            lo, hi = max(x1, left - 8), min(x2, left + diameter + 8)
            if lo > hi:
                continue
            a, b = y1 + slope * (lo - x1), y1 + slope * (hi - x1)
            if min(a, b) <= top + diameter + 8 and max(a, b) >= top - 8:
                return False
        return True

    routed = []
    for flow in bypass:
        if clears_nodes(flow):
            direct.append(flow)
        else:
            routed.append(flow)
    unused_lane_height = (len(bypass) - len(routed)) * outer_lane
    if unused_lane_height:
        positions = {guid: (left, top - unused_lane_height) for guid, (left, top) in positions.items()}
        height -= unused_lane_height

    def add_edge(flow, lane=None, *, downward=False):
        src, dst, identifier = flow["source"], flow["target"], flow["id"]
        if downward:
            left, top = positions[src]
            x = left + radius
            y1, y2 = top + diameter, positions[dst][1]
            points = [(x, y1), (x, y2 - 2)]
            label_segment = points
            color = "#475569"
        else:
            x1, y1 = port(src, identifier, "out")
            x2, y2 = port(dst, identifier, "in")
            if lane is None:
                points = [(x1, y1), (x2 - 2, y2)]
                label_segment = points
                color = "#475569"
            else:
                lane_y = 51 + lane * outer_lane
                tx, ux = tracks[identifier, "exit"], tracks[identifier, "enter"]
                points = [(x1, y1), (tx, y1), (tx, lane_y), (ux, lane_y), (ux, y2), (x2 - 2, y2)]
                label_segment = points[2:4]
                color = "#64748b"
        path = "M" + " L".join(f"{x} {y}" for x, y in points)
        title = escape(" / ".join(flow["labels"]) or f'{flow["source_name"]} → {flow["target_name"]}')
        arrows.append(f'<path class="ag-edge" d="{path}" fill="none" stroke="{color}" '
                      f'stroke-width="1.8" marker-end="url(#agArrow)"><title>{title}</title></path>')
        segments.extend(zip(points, points[1:]))
        if flow["labels"]:
            flow_labels.append((" / ".join(flow["labels"]), label_segment))

    for lane, flow in enumerate(routed):
        add_edge(flow, lane)
    for flow in direct:
        add_edge(flow)
    for flow in down:
        add_edge(flow, downward=True)

    labels = []
    used = []
    for text, line in flow_labels:
        text_lines = _name_lines(text, 122, label=True)
        box_w = max(sum(_char_width(char, label=True) for char in value) for value in text_lines)
        box_h = 16 * len(text_lines)
        center = _edge_label_position(line, box_w, box_h, width, height, diameter, positions, circles, segments, used)
        if center is None:
            continue
        x, y = center
        value = "".join(f'<tspan x="{x}" dy="{16 if number else 0}">{escape(word_line)}</tspan>'
                        for number, word_line in enumerate(text_lines))
        labels.append(f'<text class="ag-edge-label" x="{x}" y="{y - box_h/2 + 12}" text-anchor="middle" '
                      f'font-size="14" fill="#334155">{value}</text>')

    for i, node in enumerate(nodes, 1):
        guid = node["guid"]
        name = escape(str(node.get("name") or guid))
        tags = [phase for phase in PHASE_COLORS if phase in phases[guid]]
        colors = [PHASE_COLORS[phase] for phase in tags] or [NEUTRAL]
        fill, stroke = colors[0]
        if len(colors) > 1:
            fill_id, stroke_id = f"ag-fill-{i}", f"ag-stroke-{i}"
            definitions.append(_gradient_svg(fill_id, [color[0] for color in colors]))
            definitions.append(_gradient_svg(stroke_id, [color[1] for color in colors]))
            fill, stroke = f"url(#{fill_id})", f"url(#{stroke_id})"

        left, top = positions[guid]
        cx, cy = left + radius, top + radius
        target = (node.get("name") or guid) == data.get("target_asset_name")
        style = f'class="ag-shape" fill="{fill}" stroke="{stroke}" stroke-width="{3 if target else 1.8}"'
        stencil = node.get("stencil_type")
        if guid in circles:
            shape = f'<circle cx="{cx}" cy="{cy}" r="{radius}" {style}/>'
        elif stencil == "StencilParallelLines":
            shape = (f'<path d="M{left} {top+10} A{radius} 10 0 0 1 {left+diameter} {top+10} '
                     f'V{top+diameter-10} A{radius} 10 0 0 1 {left} {top+diameter-10} Z" {style}/>'
                     f'<ellipse cx="{cx}" cy="{top+10}" rx="{radius}" ry="10" fill="none" stroke="{stroke}"/>')
        else:
            shape = f'<rect x="{left}" y="{top}" width="{diameter}" height="{diameter}" {style}/>'
        tag_groups = [tags] if len(tags) <= 3 else [tags[:2], tags[2:]]
        y = cy + 5 - (len(lines[guid]) - 1) * 9 - (8 * len(tag_groups) if tags else 0)
        title = "".join(f'<tspan x="{cx}" dy="{18 if j else 0}">{escape(line)}</tspan>'
                        for j, line in enumerate(lines[guid]))
        tag_y = y + len(lines[guid]) * 18 + 1
        tags_svg = ""
        for j, group in enumerate(tag_groups):
            if not group:
                continue
            tag_title = ' <tspan fill="#475569">·</tspan> '.join(
                f'<tspan fill="{PHASE_COLORS[phase][1]}">{phase}</tspan>' for phase in group
            )
            tags_svg += (f'<text x="{cx}" y="{tag_y + 16*j}" text-anchor="middle" '
                         f'font-size="13" font-weight="bold">{tag_title}</text>')
        boxes.append(f'<g class="ag-node" data-ag="{escape(str(guid))}" aria-label="{name}">'
                     f'{shape}<text x="{cx}" y="{y}" text-anchor="middle" font-size="16" '
                     f'font-weight="bold" style="fill:#16273a">{title}</text>{tags_svg}<title>{name}</title></g>')

    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" font-family="Arial, sans-serif">'
            f'<defs>{"".join(definitions)}</defs>{"".join(arrows + labels + boxes)}</svg>')



def _segment_hits_box(start, end, box):
    """Check whether a finite line segment enters the label rectangle."""
    x0, y0, x1, y1 = box
    x, y = start
    dx, dy = end[0] - x, end[1] - y
    lo, hi = 0.0, 1.0
    for point, delta, minimum, maximum in ((x, dx, x0, x1), (y, dy, y0, y1)):
        if not delta:
            if not minimum <= point <= maximum:
                return False
            continue
        enter, leave = sorted(((minimum - point) / delta, (maximum - point) / delta))
        lo, hi = max(lo, enter), min(hi, leave)
        if lo > hi:
            return False
    return True


def _edge_label_position(line, text_w, text_h, width, height, size, positions, circles, segments, used):
    (x1, y1), (x2, y2) = line
    half_w, half_h = text_w / 2 + 4, text_h / 2 + 2
    mx, my = (x1 + x2) / 2, (y1 + y2) / 2
    dx, dy = abs(x2 - x1), abs(y2 - y1)
    if dx < 18:
        offsets = [(sign * (half_w + 10 + extra), shift)
                   for extra in (0, 18, 36) for shift in (0, -14, 14, -26, 26) for sign in (1, -1)]
    else:
        clearance = min(28, dy / dx * half_w)
        offsets = [(shift, sign * (half_h + clearance + 5 + extra))
                   for extra in (0, 12, 24, 38) for shift in (0, -16, 16, -32, 32) for sign in (-1, 1)]

    def intersects_node(box, guid, left, top):
        if guid in circles:
            r = size / 2
            cx, cy = left + r, top + r
            near_x, near_y = min(max(cx, box[0]), box[2]), min(max(cy, box[1]), box[3])
            return (cx - near_x) ** 2 + (cy - near_y) ** 2 <= (r + 4) ** 2
        return box[0] <= left + size + 4 and box[2] >= left - 4 and box[1] <= top + size + 4 and box[3] >= top - 4

    for ox, oy in offsets:
        x, y = mx + ox, my + oy
        rect = x - half_w, y - half_h, x + half_w, y + half_h
        if not (4 <= rect[0] < rect[2] <= width - 4 and 4 <= rect[1] < rect[3] <= height - 4):
            continue
        if any(intersects_node(rect, guid, left, top) for guid, (left, top) in positions.items()):
            continue
        if any(rect[0] <= right and rect[2] >= left and rect[1] <= bottom and rect[3] >= top
               for left, top, right, bottom in used):
            continue
        if any(_segment_hits_box(start, end, rect) for start, end in segments):
            continue
        used.append(rect)
        return x, y
    return None
