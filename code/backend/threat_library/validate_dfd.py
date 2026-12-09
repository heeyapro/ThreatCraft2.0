"""Review declared DFD operations, directions, trust boundaries and access scopes."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent
DOMAINS = ("automotive", "ics", "enterprise")
NODE_STENCILS = {"StencilRectangle", "StencilEllipse", "StencilParallelLines"}
OPERATIONS = {
    "read", "write", "publish", "replicate", "configure", "grant", "sign", "control",
    "approve", "delete", "provision", "acknowledge", "rotate", "program", "rollback",
    "restore", "calibrate", "connect", "telemetry", "observe",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def records(value, field):
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError(f"{field} must be an array of objects.")
    return value


def unique_by_id(rows, name):
    by_id = {}
    for row in rows:
        key = row.get("id") or row.get("guid")
        if not isinstance(key, str) or not key.strip() or key in by_id:
            raise ValueError(f"{name} has a missing or duplicate ID: {key!r}.")
        by_id[key] = dict(row)
    return by_id


def local(tag):
    return tag.rsplit("}", 1)[-1]


def read_tm7(path):
    data = path.read_bytes()
    if re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", data.replace(b"\x00", b""), re.I):
        raise ValueError("TM7 document type and entity declarations are unsupported.")
    root = ET.fromstring(data)
    nodes, flows, boundaries = [], [], []
    for element in root.iter():
        stencil = next((v for k, v in element.attrib.items() if local(k) == "type"), "")
        stencil = stencil.rsplit(":", 1)[-1]
        if stencil not in NODE_STENCILS | {"BorderBoundary", "Connector"}:
            continue
        fields = {local(child.tag): child for child in element}
        def field(name):
            return (fields[name].text or "").strip() if name in fields else ""
        props = {}
        for prop in fields.get("Properties", []):
            p = {local(child.tag): child.text for child in prop}
            name = p.get("Name") or p.get("DisplayName")
            if name:
                props[name] = p.get("Value")
        name = props.get("Name") or props.get("Label") or props.get("DisplayName") or ""
        ident = field("Guid")
        if not ident:
            continue
        if stencil == "Connector":
            flows.append({"id": ident, "source": field("SourceGuid"),
                          "target": field("TargetGuid"), "name": name})
        else:
            try:
                x, y, w, h = (float(field(key)) for key in ("Left", "Top", "Width", "Height"))
            except ValueError:
                if stencil != "BorderBoundary":
                    nodes.append({"id": ident, "name": name or ident, "box": None})
                continue
            row = {"id": ident, "name": name or ident, "box": (x, y, x+w, y+h)}
            (boundaries if stencil == "BorderBoundary" else nodes).append(row)
    for node in nodes:
        box = node.pop("box")
        if box is None or not boundaries:
            continue
        x, y, r, b = box
        node["trust_boundaries"] = [
            zone["id"] for zone in boundaries
            if (limits := zone["box"])[0] <= x <= r <= limits[2]
            and limits[1] <= y <= b <= limits[3]
        ]
    return {"nodes": nodes, "data_flows": flows}


def node_membership(graph, nodes):

    zones = records(graph.get("trust_boundaries", []), "trust_boundaries")
    for ident, node in nodes.items():
        if zones and "trust_boundaries" not in node:
            known = all(
                ident in zone.get("member_ids", []) or ident in zone.get("outside_ids", [])
                for zone in zones
            )
            if known:
                node["trust_boundaries"] = [
                    zone["id"] for zone in zones if ident in zone.get("member_ids", [])
                ]


def apply_annotations(nodes, flows, annotations):
    for field, index, allowed in (
        ("nodes", nodes, {"trust_boundaries", "asset_id"}),
        ("flows", flows, {"operation", "authorizations", "boundary_authorized", "one_way"}),
    ):
        overrides = annotations.get(field, {})
        if not isinstance(overrides, dict):
            raise ValueError(f"Annotation {field} must be an object keyed by ID.")
        for ident, entries in overrides.items():
            if ident not in index or not isinstance(entries, dict) or entries.keys() - allowed:
                raise ValueError(f"Invalid annotation for {field} ID {ident!r}.")
            index[ident].update(entries)


def review(domain, graph, annotations=None, *, asset_path=None, dependency_path=None):
    if not isinstance(graph, dict):
        raise ValueError("The DFD must be a JSON object.")
    lib = ROOT / domain
    assets = read_json(asset_path or lib / f"asset_to_threats_{domain}.json")["assets"]
    by_name = {row["asset_name"]: row["asset_id"] for row in assets}
    asset_ids = set(by_name.values())
    dependencies = records(
        read_json(dependency_path or lib / f"dependency_{domain}.json"), "dependencies",
    )
    general = next((rule for rule in dependencies if rule.get("type") == "DFD_REVIEW_POLICY"), None)
    if general is None:
        return {"domain": domain, "status": "not_configured", "findings": []}
    policies = defaultdict(list)
    link_policies = defaultdict(set)
    for rule in dependencies:
        if rule["type"] == "DFD_ACCESS_POLICY":
            for ident in rule["asset_ids"]:
                policies[ident].append(rule)
        elif rule["type"] == "DFD_LINK_POLICY":
            for a in rule["source_asset_ids"]:
                for b in rule["target_asset_ids"]:
                    link_policies[a, b].update(rule["deny_operations"])

    nodes = unique_by_id(records(graph.get("nodes"), "nodes"), "nodes")
    flows = unique_by_id(records(graph.get("data_flows", graph.get("flows")), "flows"), "flows")
    node_membership(graph, nodes)
    if annotations is None:
        annotations = general.get("annotations")
    if annotations is not None:
        if not isinstance(annotations, dict):
            raise ValueError("Annotations must be a JSON object.")
        apply_annotations(nodes, flows, annotations)

    node_assets = {}
    for ident, node in nodes.items():
        aid = node.get("asset_id")
        if aid is not None and (not isinstance(aid, str) or aid not in asset_ids):
            raise ValueError(f"Unknown {domain} asset ID {aid!r} for node {ident!r}.")
        node_assets[ident] = aid if aid is not None else by_name.get(node.get("name"))

    findings, directions = [], defaultdict(list)
    def flag(flow_id, code, **details):
        findings.append({"flow_id": flow_id, "code": code, **details})

    for flow_id, flow in flows.items():
        source, target = (flow.get(k) or flow.get(k + "_guid") for k in ("source", "target"))
        if source not in nodes or target not in nodes:
            flag(flow_id, "unknown_endpoint", source=source, target=target)
            continue
        operation = str(flow.get("operation") or "").strip().casefold()
        label = str(flow.get("name") or flow.get("label") or "").strip().casefold()
        signature = source, target, operation, label
        if operation or label:
            directions[signature].append(flow_id)
        source_asset, target_asset = node_assets[source], node_assets[target]
        inbound = policies[target_asset]
        outbound = policies[source_asset]
        required = {policy["inbound_permissions"][operation]
                    for policy in inbound if operation in policy.get("inbound_permissions", {})}
        if (inbound or outbound) and not operation:
            flag(flow_id, "operation_undocumented")
        if operation and operation not in OPERATIONS:
            flag(flow_id, "operation_unrecognized", operation=operation)
        if operation in link_policies.get((source_asset, target_asset), set()):
            flag(flow_id, "asset_pair_role_conflict", source_asset_id=source_asset,
                 target_asset_id=target_asset, operation=operation)
        if any(operation in rule.get("deny_inbound", []) for rule in inbound):
            flag(flow_id, "target_role_conflict", asset_id=target_asset,
                 operation=operation)
        if any(operation in rule.get("deny_outbound", []) for rule in outbound):
            flag(flow_id, "source_role_conflict", asset_id=source_asset,
                 operation=operation)
        if required:
            grants = records(flow.get("authorizations", []), f"{flow_id} authorizations")
            documented = {str(item.get("permission")) for item in grants if item.get("resource") == target}
            if missing := required - documented:
                flag(flow_id, "destination_authorization_missing",
                     resource=target, permissions=sorted(missing))
        if general["check_boundary_authorization"]:
            a, b = (nodes[ident].get("trust_boundaries") for ident in (source, target))
            if isinstance(a, list) and isinstance(b, list) and set(a) != set(b):
                if flow.get("boundary_authorized") is not True:
                    flag(flow_id, "boundary_authorization_undocumented", source_boundaries=a,
                         target_boundaries=b)

    for key, group in directions.items():
        if general["check_duplicate_flows"]:
            for duplicate in group[1:]:
                flag(duplicate, "parallel_duplicate", first=group[0])
        source, target, operation, label = key
        reverse = directions.get((target, source, operation, label), [])
        if general["check_one_way_conflicts"] and source != target and reverse:
            for ident in group:
                if flows[ident].get("one_way") is True:
                    flag(ident, "one_way_reverse_conflict", reverse_flow_ids=reverse)
    return {"domain": domain, "status": "complete", "node_count": len(nodes), "flow_count": len(flows),
            "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", required=True, choices=DOMAINS)
    parser.add_argument("dfd", type=Path, help="DFD JSON or TM7 file")
    parser.add_argument("--annotations", type=Path,
                        help="JSON objects nodes and flows keyed by DFD IDs")
    args = parser.parse_args()
    try:
        if args.dfd.suffix.lower() not in (".json", ".tm7"):
            raise ValueError("Select a DFD .json or .tm7 file.")
        graph = read_tm7(args.dfd) if args.dfd.suffix.lower() == ".tm7" else read_json(args.dfd)
        result = review(args.domain, graph, read_json(args.annotations) if args.annotations else None)
        print(json.dumps(result, ensure_ascii=True, indent=2))
    except (OSError, ValueError, TypeError, KeyError, ET.ParseError) as exc:
        parser.exit(2, f"Review failed: {exc}\n")


if __name__ == "__main__":
    main()
