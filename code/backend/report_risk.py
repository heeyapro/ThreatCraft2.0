import json
from pathlib import Path

DIMENSIONS = ("safety", "financial", "operational", "privacy")
UNKNOWN = "Not assessed"
MATRIX_PATH = Path(__file__).parent / "threat_library" / "impact_feasability_map.json"
RISK_LABEL = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
SEVERITY_LABEL = {"low": "Very Low", "medium": "Low", "high": "Medium", "very high": "High"}


def norm(value):
    return str(value or "").strip().lower().replace("_", " ")


def canonical_risk_phases(phases):
    values = {str(p).strip().lower() for p in (phases or [])}
    if "out" in values:
        return {"In", "Through", "Out"}
    if "through" in values:
        return {"In", "Through"}
    if "in" in values:
        return {"In"}
    return set()


def matrix_severity(impact_score, phases):
    phases = canonical_risk_phases(phases)
    rules = read_json(MATRIX_PATH) or {}
    for rule in rules.get("impact_severity_map_record", []):
        if set(rule.get("phase", [])) == set(phases or []) and (
            rule.get("impact") == "*" or rule.get("impact") == impact_score
        ):
            return rule.get("severity")
    return None


def calculate_level(impact_score, phases, feasibility):
    severity = matrix_severity(impact_score, phases)
    matrix = read_json(MATRIX_PATH) or {}
    for rule in matrix.get("impact_feasability_map_record", []):
        if rule.get("severity") == severity and rule.get("feasability") == norm(feasibility):
            return RISK_LABEL.get(rule.get("risk"), UNKNOWN)
    return UNKNOWN


def asset_phases(asset_path, threat_path, target):
    """Obtain the existing library's phase set for the selected asset."""
    assets = read_json(asset_path)
    threats = read_json(threat_path)
    if not isinstance(assets, dict) or not isinstance(threats, dict):
        return set()
    matches = [a for a in assets.get("assets", []) if isinstance(a, dict) and a.get("asset_name") == target]
    if len(matches) != 1:
        return set()
    tactics = {t for threat in matches[0].get("threats", []) for t in threat.get("tactics", [])}
    return {phase for phase, entries in threats.get("UnifiedKillChain", {}).items() if any(t in entries for t in tactics)}


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return None


def existing_mode_feasibility(result, feasibility_data):
    allowed = {"very low", "low", "medium", "high"}
    def mode_name(value):
        v = norm(value)
        return "remote" if v == "network" else v
    mode = mode_name(result.get("mode"))
    paths = result.get("paths") or []
    if not mode or not paths:
        return None
    nodes = {n.get("node_id"): n for n in result.get("nodes", [])
             if isinstance(n, dict) and n.get("node_id")}
    records = feasibility_data if isinstance(feasibility_data, list) else (
        feasibility_data.get("threats", []) if isinstance(feasibility_data, dict) else [])
    index = {}
    for record in records:
        if isinstance(record, dict) and (record.get("id") or record.get("threat_id")):
            index.setdefault(record.get("id") or record.get("threat_id"), []).append(record)
    common = set()
    for path in paths:
        ids = path.get("path") if isinstance(path, dict) else path
        if not isinstance(ids, list) or not ids or any(n not in nodes for n in ids):
            return None
        documented = None

        for nid in ids:
            node = nodes[nid]
            if norm(node.get("phase")) == "entry":
                continue
            matches = index.get(node.get("threat_id"), [])
            if not matches:
                continue
            selected = []
            for record in matches:
                vectors = record.get("attack_vector") or []
                if isinstance(vectors, str):
                    vectors = [vectors]
                if mode in {mode_name(v) for v in vectors}:
                    selected.append(norm(record.get("feasibility")))
            if len(set(selected)) != 1 or selected[0] not in allowed:
                return None
            documented = selected[0]
            break
        if documented is None:
            return None
        common.add(documented)
        if len(common) > 1:
            return None
    return next(iter(common)) if len(common) == 1 else None


def _valid_review_ids(bundle):
    return {row.get("path_id") for name, review in bundle.items()
            if name.endswith("_level_review") and isinstance(review, dict)
            for row in (review.get("path_reviews") or [])
            if isinstance(row, dict) and isinstance(row.get("path_id"), str)}


def _system_reference_ids(scenario, review_ids):
  
    refs = [scenario.get(key) for key in ("source_vehicle_path_ids",
                                         "source_ics_path_ids",
                                         "source_enterprise_path_ids")
            if scenario.get(key)]
    if len(refs) != 1 or not isinstance(refs[0], list):
        return []
    return refs[0] if all(isinstance(ref, str) and ref in review_ids
                          for ref in refs[0]) else []


def _has_system_reference(scenario, review_ids):
    return bool(_system_reference_ids(scenario, review_ids))


def apply_report_risk(bundle, impact_path, feasibility_path, result, asset_path, threat_path):

    impact_data = read_json(impact_path)
    feasibility_data = read_json(feasibility_path)
    target = bundle.get("target_asset")
    if isinstance(impact_data, list):
        impact_matches = [x for x in impact_data if isinstance(x, dict) and x.get("asset_name") == target]
    elif isinstance(impact_data, dict):
        direct = impact_data.get(target)
        impact_matches = [direct] if isinstance(direct, dict) else [
            x for x in impact_data.get("assets", []) if isinstance(x, dict) and x.get("asset_name") == target
        ]
    else:
        impact_matches = []
    impacts = [impact_matches[0].get(k) for k in DIMENSIONS] if len(impact_matches) == 1 else [None] * 4
    impact_score = impact_matches[0].get("score") if len(impact_matches) == 1 else None
    phases = asset_phases(asset_path, threat_path, target)
    severity = matrix_severity(impact_score, phases)

    mode_rating = existing_mode_feasibility(result, feasibility_data)
    if target != result.get("target_asset_name"):
        mode_rating = None
    level = calculate_level(impact_score, phases, mode_rating)
    scope = "Selected asset and attack mode; not an individual path score"
    evidence = {
        "rule_based_impact": {k: v for k, v in zip(DIMENSIONS, impacts)},
        "rule_based_feasibility": mode_rating,
        "rule_based_impact_rating": SEVERITY_LABEL.get(severity, UNKNOWN),
        "rule_based_ukc_phases": sorted(phases),
        "rule_based_asset_impact_score": impact_score,
    }
    review_ids = _valid_review_ids(bundle)
    for name, review in bundle.items():
        if not name.endswith("_level_review") or not isinstance(review, dict):
            continue
        review.pop("highest_risk_path_id", None)
        for row in review.get("path_reviews") or []:
            if not isinstance(row, dict):
                continue
            row.update(evidence)
            row["risk_score"] = None  
            row["risk_level"] = level
            row["risk_scope"] = scope
            row["risk_source"] = ("Rule-based: common documented feasibility and original impact matrix"
                                  if level != UNKNOWN else
                                  "Not assessed: missing or differing rule evidence")
    analysis = bundle.get("functional_level_analysis")
    if not isinstance(analysis, dict):
        return
    for scenario in analysis.get("functional_scenarios") or []:
        if not isinstance(scenario, dict):
            continue
        linked = _has_system_reference(scenario, review_ids)
        scenario.update(evidence)
        if not linked:
            scenario["rule_based_feasibility"] = None
        scenario["risk_level"] = level if linked else UNKNOWN
        scenario["risk_scope"] = scope
        scenario["risk_source"] = ("Inherited system-level selected asset/mode risk"
                                   if linked and level != UNKNOWN else
                                   "Not assessed: system-level risk or reference unavailable")



def build_risk_context(result, impact_path, asset_path, threat_path):
    target = result.get("target_asset_name")
    records = read_json(impact_path)
    if isinstance(records, list):
        matches = [r for r in records if isinstance(r, dict) and r.get("asset_name") == target]
    elif isinstance(records, dict):
        direct = records.get(target)
        matches = [direct] if isinstance(direct, dict) else [
            r for r in records.get("assets", []) if isinstance(r, dict) and r.get("asset_name") == target]
    else:
        matches = []
    record = matches[0] if len(matches) == 1 else {}
    phases = asset_phases(asset_path, threat_path, target)
    rating = matrix_severity(record.get("score"), phases)
    nodes = [n for n in result.get("nodes", []) if isinstance(n, dict) and n.get("asset_name") == target]
    return {
        "selected_asset_category": sorted({str(n.get("category")) for n in nodes if n.get("category")}),
        "selected_asset_type": sorted({str(n.get("asset_type")) for n in nodes if n.get("asset_type")}),
        "known_sfop": {k: record.get(k) for k in DIMENSIONS},
        "rule_asset_impact_available": rating is not None,
        "rule_asset_impact_rating": SEVERITY_LABEL.get(rating, UNKNOWN),
        # Review IDs do not prove correspondence with original rule-scored paths.
        "assessment_evidence_incomplete": None,
        "supplemental_asset_estimate_allowed": False,  # ThreatCraft 2.5: validation turn only.
        "estimate_scope": "Selected asset consequences only; no individual path risk.",
    }



def _validate_inline_estimate(value):
    if not isinstance(value, dict):
        return None
    level = {v.lower():v for v in RISK_LABEL.values()}.get(norm(value.get("level")))
    confidence = norm(value.get("confidence"))
    rationale = value.get("rationale")
    if not level or confidence not in {"low", "medium", "high"} or not isinstance(rationale, str) or not rationale.strip():
        return None
    return {"level":level,"confidence":confidence,"rationale":rationale.strip()[:500],
            "source":"LLM estimate — asset-level context, not verified path risk"}



def merge_inline_risk_estimates(bundle):

    review_ids = _valid_review_ids(bundle)
    system_estimates = {}
    for name, section in bundle.items():
        if not name.endswith("_level_review") or not isinstance(section, dict):
            continue
        estimate = _validate_inline_estimate(section.pop("asset_risk_estimate", None))
        for row in section.get("path_reviews", []) or []:
            if not isinstance(row, dict):
                continue
            row.pop("llm_asset_risk_estimate", None)
            if estimate is not None and row.get("risk_level") == UNKNOWN:
                row["llm_asset_risk_estimate"] = estimate.copy()
                row["risk_source"] = estimate["source"]
                if isinstance(row.get("path_id"), str):
                    system_estimates[row["path_id"]] = estimate
    functional = bundle.get("functional_level_analysis")
    if not isinstance(functional, dict):
        return
    functional.pop("asset_risk_estimate", None)
    for row in functional.get("functional_scenarios", []) or []:
        if not isinstance(row, dict):
            continue
        row.pop("llm_asset_risk_estimate", None)
        if row.get("risk_level") != UNKNOWN or not _has_system_reference(row, review_ids):
            continue
        values = [system_estimates.get(ref) for ref in _system_reference_ids(row, review_ids)]
        if values and values[0] is not None and all(v == values[0] for v in values):
            row["llm_asset_risk_estimate"] = values[0].copy()
            row["risk_source"] = "Inherited system-level LLM estimate — unverified asset context"



def needs_inline_estimate(payload, section_name, result, impact_path, feasibility_path, asset_path, threat_path):
    from copy import deepcopy
    if not isinstance(payload, dict):
        return False
    section = payload.get(section_name, payload)
    if not isinstance(section, dict):
        return False

    if section_name == "functional_level_analysis":
        return False

    preview = {"target_asset": result.get("target_asset_name"), section_name: deepcopy(section)}
    apply_report_risk(preview, impact_path, feasibility_path, result, asset_path, threat_path)
    reviewed = preview[section_name]
    if section_name.endswith("_level_review"):

        return any(isinstance(row, dict) and row.get("risk_level") == UNKNOWN
                   for row in reviewed.get("path_reviews", []) or [])
    return False



def clean_component_details(value):

    import re
    if not isinstance(value, dict):
        return value
    missing = re.compile(r"\b(?:not (?:specified|provided|available|identified|stated|known|documented|defined)|unknown|unspecified|no (?:hardware|software|interface|version|asset kind|component) details)\b|명시되지|제공되지|지정되지|확인되지", re.I)
    for key in list(value):
        detail=value[key]
        if isinstance(detail,str):
            parts=re.split(r";\s*|(?<=[.!?])\s+",detail)
            detail="; ".join(x.strip() for x in parts if x.strip() and not missing.search(x))
            if detail.strip().lower() in ("", "-", "—", "...", "n/a", "none", "unknown", "[inferred]"):
                detail=None
            value[key]=detail
        if value[key] is None or value[key]==[] or value[key]=={} or value[key]=="":
            del value[key]
    return value


def prune_report_fields(value):
    removed = {
        "entry_point_assessment", "attack_objective", "cross_scenario_insights",
        "priority_mitigation_plan", "priority_mitigation_ko", "lifecycle_considerations",
        "novel_attack_surfaces_summary",
    }
    if isinstance(value, dict):
        for key in list(value):
            if key in removed or any(key == k + suffix for k in removed for suffix in ("_en", "_ko")):
                del value[key]
            elif key == "component_details_used":
                clean_component_details(value[key])
                if not value[key]:
                    del value[key]
            elif key == "inferences_made" and isinstance(value[key], list):
                value[key] = [v for v in value[key] if not (
                    isinstance(v, str) and v.lstrip().lower().startswith("(no cves in input for these assets)"))]
            else:
                prune_report_fields(value[key])
    elif isinstance(value, list):
        for item in value:
            prune_report_fields(item)
    return value


def enrich_report_tables(html, system, functional):

    import re
    from html import escape, unescape
    system = system or {}
    system = next((v for k, v in system.items() if k.endswith("_level_review") and isinstance(v, dict)), system)
    functional = functional or {}
    functional = functional.get("functional_level_analysis", functional)
    if not isinstance(functional, dict):
        functional = {}
    reviews = [x for x in system.get("path_reviews", []) if isinstance(x, dict)]
    scenarios = [x for x in functional.get("functional_scenarios", []) if isinstance(x, dict)]

    def field(x, k):
        return next((str(x[name]).strip() for name in (k, k+"_en", k+"_ko")
                     if isinstance(x.get(name), str) and x[name].strip()), "")

    def replace_table(match):
        heading, table = match.groups()
        section = heading[0]
        def replace_row(row):
            cells = list(re.finditer(r"<td(?:\s[^>]*)?>([\s\S]*?)</td>", row.group(0)))
            if len(cells) != (6 if section == "7" else 4):
                return row.group(0)
            tid = unescape(cells[0].group(1)).strip()
            linked = [s for s in scenarios if tid in (s.get("source_threat_ids") or [])]
            path = [r for r in reviews if tid in (r.get("key_threat_ids") or [])]
            if section == "4":
                content = next((field(s, "damage_scenario") for s in linked if field(s,"damage_scenario")), "")
            elif section == "5":
                content = next((field(r, "narrative") for r in path if field(r,"narrative")), "")
                if not content:
                    content = next((field(s,"attack_narrative") for s in linked if field(s,"attack_narrative")), "")
            else:
                # Retain the rule-derived treatment; add the already generated defensive recommendation.
                mit = next((m for s in linked for m in (s.get("recommended_mitigations") or [])
                            if isinstance(m,str) and m.strip()), "")
                decision = unescape(cells[-1].group(1)).strip()
                # Fill an absent per-threat rating only from consistent, existing
                # rule-derived mode results linked to this threat (never invent a score).
                current_feas = unescape(cells[2].group(1)).strip()
                current_risk = unescape(cells[3].group(1)).strip()
                known = {(str(r.get("rule_based_feasibility") or "").title(), r.get("risk_level"))
                         for r in path if r.get("rule_based_feasibility")
                         and r.get("risk_level") in RISK_LABEL.values()
                         and not r.get("llm_asset_risk_estimate")}
                if current_feas.lower() == "not assessed" and current_risk.lower() == "not assessed" and len(known) == 1:
                    feasibility, risk = next(iter(known))
                    decisions = {
                        "Critical": "Reduce (mandatory) and define cybersecurity goals immediately",
                        "High": "Reduce and define cybersecurity goals",
                        "Medium": "Reduce if feasible, otherwise retain with explicit rationale",
                        "Low": "Retain with documented rationale and monitoring assumption",
                    }
                    decision = decisions[risk]
                    content = decision + (" " + mit if mit and mit not in decision else "")
                    result = row.group(0)
                    for index, value in [(5, content), (3, risk), (2, feasibility)]:
                        cell = cells[index]
                        result = result[:cell.start(1)] + escape(value) + result[cell.end(1):]
                    return result
                content = decision + (" " + mit if mit and mit not in decision else "")
            if not content:
                return row.group(0)
            cell = cells[-1]
            return row.group(0)[:cell.start(1)] + escape(content) + row.group(0)[cell.end(1):]
        return "<h2>" + heading + "</h2>" + re.sub(r"<tr>[\s\S]*?</tr>", replace_row, table)
    return re.sub(r"<h2>([457]\. [^<]+)</h2>([\s\S]*?<table>[\s\S]*?</table>)", replace_table, html)


def frontend_graph_image(data):

    from html import escape
    import base64
    from collections import defaultdict
    from math import sqrt
    merged = data.get("merged_dfd_subgraph") or {}
    nodes = merged.get("dfd_nodes") or []
    edges = merged.get("dfd_edges") or []
    if not nodes:
        return "<p>No attack graph available.</p>"
    by_id = {n["guid"]: n for n in nodes}
    starts = [g for g in merged.get("start_asset_guids", []) if g in by_id]
    queue = starts or [n["guid"] for n in nodes if not any(e.get("target_guid") == n["guid"] for e in edges)] or [nodes[0]["guid"]]
    rank = dict.fromkeys(queue, 0)
    for g in queue:
        for e in edges:
            t = e.get("target_guid")
            if e.get("source_guid") == g and t in by_id and t not in rank:
                rank[t] = rank[g] + 1
                queue.append(t)
    layers = defaultdict(list)
    for n in nodes:
        layers[rank.get(n["guid"], 0)].append(n)
    h = max(250, max(map(len, layers.values())) * 182 + 56)
    # Tighter bounds than the frontend viewport, preserving node spacing.
    w = max(440, (len(layers)-1)*310 + 146 + 106)
    phases = defaultdict(set)
    for n in data.get("nodes", []):
        if n.get("phase"):
            phases[n.get("asset_guid")].add(n["phase"])
    by = {}
    for i, r in enumerate(sorted(layers)):
        layer = sorted(layers[r], key=lambda n: n.get("top") or 0)
        for j, n in enumerate(layer):
            by[n["guid"]] = (n, 36+i*310, (h-len(layer)*182)/2+j*182+18)
    colors = {"Entry":("#eff6ff","#3f6eb0"),"In":("#ecfdf5","#27816c"),
              "Through":("#fff1df","#c66a12"),"Out":("#fee2e2","#dc2626")}
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="Arial, sans-serif">',
           '<defs><marker id="arrow" markerWidth="9" markerHeight="9" refX="8" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="#778397"/></marker></defs>']
    pairs = defaultdict(list)
    for e in edges:
        if e.get("source_guid") in by and e.get("target_guid") in by:
            pairs[e["source_guid"],e["target_guid"]].append(e)
    def edge_x(n,x,right,off):
        dx = sqrt(max(0,73**2-min(72,abs(off))**2)) if n.get("stencil_type")=="StencilEllipse" else 73
        return x+73+(dx if right else -dx)
    for (src,dst), group in pairs.items():
        a,x,y = by[src]; b,u,v = by[dst]
        sy,ty = y+73,v+73
        for i,e in enumerate(group):
            off=(i-(len(group)-1)/2)*18
            if u>x:
                l=edge_x(a,x,True,off); r=edge_x(b,u,False,off); mid=(l+r)/2
                d=f"M{l} {sy+off} C{mid} {sy+off} {mid} {ty+off} {r-3} {ty+off}"
                lx,ly=mid,(sy+ty)/2+off-8
            elif u<x:
                l=edge_x(a,x,False,off); r=edge_x(b,u,True,off); mid=(l+r)/2
                d=f"M{l} {sy+off} C{mid} {sy+off-28} {mid} {ty+off-28} {r+3} {ty+off}"
                lx,ly=mid,(sy+ty)/2+off-25
            elif src==dst:
                l=x+146
                d=f"M{l} {sy-10} C{l+50} {sy-55-off} {l+50} {sy+55+off} {l+3} {sy+10}"
                lx,ly=l+45,sy-30
            else:
                l=x+146;c=l+30+off
                d=f"M{l} {sy} C{c} {sy} {c} {ty} {u+149} {ty}"
                lx,ly=c,(sy+ty)/2
            svg.append(f'<path d="{d}" fill="none" stroke="#778397" stroke-width="1.6" marker-end="url(#arrow)"/>')
            if e.get("label"):
                svg.append(f'<text x="{lx}" y="{ly}" text-anchor="middle" font-size="14" fill="#354155">{escape(str(e["label"]))}</text>')
    order=["Entry","In","Through","Out"]
    for guid,(n,x,y) in by.items():
        name=str(n.get("name") or guid)
        tags=sorted(phases[guid],key=lambda p: order.index(p) if p in order else -1)
        target=name==data.get("target_asset_name")
        fill,stroke=colors.get("Out" if target or "Out" in tags else (tags[0] if tags else ""),("#fff","#8190a4"))
        cx,cy=x+73,y+73
        style=f'fill="{fill}" stroke="{stroke}" stroke-width="{2.8 if target else 1.8}"'
        if n.get("stencil_type")=="StencilEllipse":
            svg.append(f'<circle cx="{cx}" cy="{cy}" r="73" {style}/>')
        elif n.get("stencil_type")=="StencilParallelLines":
            svg.append(f'<path d="M{x} {y+14} A73 14 0 0 1 {x+146} {y+14} V{y+132} A73 14 0 0 1 {x} {y+132} Z" {style}/><ellipse cx="{cx}" cy="{y+14}" rx="73" ry="14" fill="none" stroke="{stroke}" stroke-width="1.8"/>')
        else:
            svg.append(f'<rect x="{x}" y="{y}" width="146" height="146" {style}/>')
        lines=[]; line=""
        for word in name.split():
            if line and len(line+" "+word)>15:
                lines.append(line); line=word
            else:
                line=(line+" "+word).strip()
        if line:
            lines.append(line)
        text_y=cy-(len(lines)-1)*9-9
        for i,line in enumerate(lines):
            svg.append(f'<text x="{cx}" y="{text_y+i*18}" text-anchor="middle" font-size="15" font-weight="bold" fill="#223247">{escape(line)}</text>')
        svg.append(f'<text x="{cx}" y="{text_y+(len(lines)-1)*18+23}" text-anchor="middle" font-size="13" font-weight="bold" fill="{stroke}">{escape(" · ".join(tags))}</text>')
    svg.append("</svg>")
    encoded=base64.b64encode("".join(svg).encode()).decode()
    return f'<div class="figure-wrap avoid-break"><img alt="Attack Graph" class="graph-image" src="data:image/svg+xml;base64,{encoded}"></div>'
