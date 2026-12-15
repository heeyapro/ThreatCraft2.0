import json
from collections import defaultdict
from pathlib import Path

DIMENSIONS = ("safety", "financial", "operational", "privacy")
UNKNOWN = "Not assessed"
MATRIX_PATH = Path(__file__).parent / "threat_library" / "impact_feasability_map.json"
RISK_LABEL = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
SEVERITY_LABEL = {"low": "Very Low", "medium": "Low", "high": "Medium", "very high": "High"}
FEASIBILITY_LEVELS = frozenset({"very low", "low", "medium", "high"})
SFOP_SCORES = {"negligible": 1, "low": 1, "moderate": 2, "major": 3, "severe": 4}
ASSET_GRADES = {
    "Out": "Critical Asset (UKC Out)",
    "Through": "Non-Critical Asset (UKC Through)",
    "In": "Any Asset (UKC In)",
}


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
        if set(rule.get("phase", [])) == phases and (
            rule.get("impact") == "*" or rule.get("impact") == impact_score
        ):
            return rule.get("severity")
    return None


def _matrix_risk_scores(severity):
    matrix = read_json(MATRIX_PATH) or {}
    return {rule["feasability"]: rule["risk"]
            for rule in matrix.get("impact_feasability_map_record", [])
            if rule.get("severity") == severity and rule.get("risk") in RISK_LABEL
            and rule.get("feasability") in FEASIBILITY_LEVELS}


def calculate_level(impact_score, phases, feasibility):
    severity = matrix_severity(impact_score, phases)
    return RISK_LABEL.get(_matrix_risk_scores(severity).get(norm(feasibility)), UNKNOWN)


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


def _documented_path_ratings(result, feasibility_data):
    def mode_name(value):
        v = norm(value)
        return "remote" if v == "network" else v

    mode = mode_name(result.get("mode"))
    if not mode:
        return []
    records = feasibility_data if isinstance(feasibility_data, list) else (
        feasibility_data.get("threats", []) if isinstance(feasibility_data, dict) else [])
    ratings = defaultdict(set)
    for record in records or []:
        if not isinstance(record, dict) or not (tid := record.get("id") or record.get("threat_id")):
            continue
        vectors = record.get("attack_vector") or []
        if isinstance(vectors, str):
            vectors = [vectors]
        selected = ratings[tid]
        if mode in {mode_name(v) for v in vectors}:
            selected.add(norm(record.get("feasibility")))

    nodes = {n["node_id"]: n for n in result.get("nodes") or []
             if isinstance(n, dict) and n.get("node_id")}
    paths = []
    for path in result.get("paths") or []:
        ids = path.get("path") if isinstance(path, dict) else path
        if not isinstance(ids, list) or not ids or any(n not in nodes for n in ids):
            continue
        steps = [nodes[n] for n in ids]
        # The first documented non-entry threat supplies the path's access feasibility.
        first = next((ratings[n["threat_id"]] for n in steps
                      if norm(n.get("phase")) != "entry" and n.get("threat_id") in ratings), set())
        rating = next(iter(first)) if len(first) == 1 else None
        sequence = tuple(f"{n.get('phase', '')}({n.get('asset_name', '')})" for n in steps)
        paths.append((sequence, {n.get("threat_id") for n in steps},
                      {n.get("asset_name") for n in steps},
                      rating if rating in FEASIBILITY_LEVELS else None))
    return paths


def _review_path_rating(review, paths):
    threats = review.get("key_threat_ids") or []
    assets = review.get("critical_assets") or []
    if any(not isinstance(values, list) or any(not isinstance(v, str) for v in values)
           for values in (threats, assets)):
        return None
    threats, assets = set(threats), set(assets)
    phase_sequence = review.get("phase_sequence")
    sequence = ()
    if isinstance(phase_sequence, str):
        sequence = tuple(part.strip() for part in phase_sequence.replace("→", "->").split("->"))
    exact, matching = set(), set()
    for path_sequence, path_threats, path_assets, rating in paths:
        if threats <= path_threats and assets <= path_assets:
            if sequence == path_sequence:
                exact.add(rating)
            if threats or assets:
                matching.add(rating)
    # A generated review ID can also identify a variation. Match the path evidence.
    ratings = exact or matching
    return next(iter(ratings)) if len(ratings) == 1 else None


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
    scores = _matrix_risk_scores(severity)
    paths = []
    if target and target == result.get("target_asset_name"):
        paths = _documented_path_ratings(result, feasibility_data)

    evidence = {
        "rule_based_impact": {k: v for k, v in zip(DIMENSIONS, impacts)},
        "rule_based_impact_rating": SEVERITY_LABEL.get(severity, UNKNOWN),
        "rule_based_ukc_phases": sorted(phases),
        "rule_based_asset_impact_score": impact_score,
    }
    for name, review in bundle.items():
        if not name.endswith("_level_review") or not isinstance(review, dict):
            continue
        review.pop("highest_risk_path_id", None)
        for row in review.get("path_reviews") or []:
            if not isinstance(row, dict):
                continue
            rating = _review_path_rating(row, paths)
            score = scores.get(rating)
            row.update(evidence)
            row["rule_based_feasibility"] = rating
            row["risk_score"] = score
            row["risk_level"] = RISK_LABEL.get(score, UNKNOWN)
            row["risk_scope"] = "Selected asset and reviewed path access mode"
            row["risk_source"] = ("Documented path feasibility and original risk matrix" if score is not None
                                  else "Path feasibility or asset impact evidence required")
            if score is not None:
                row.pop("llm_asset_risk_estimate", None)
    analysis = bundle.get("functional_level_analysis")
    if not isinstance(analysis, dict):
        return

    risk_phases = canonical_risk_phases(phases)
    asset_grade = next((grade for phase, grade in ASSET_GRADES.items() if phase in risk_phases), None)
    for scenario in analysis.get("functional_scenarios") or []:
        if not isinstance(scenario, dict):
            continue

        sfop_scores = [
            SFOP_SCORES.get(norm(scenario.get(f"{dimension}_impact"))) for dimension in DIMENSIONS
        ]
        scenario_impact_score = max(sfop_scores) if None not in sfop_scores else None
        scenario_severity = (
            matrix_severity(scenario_impact_score, risk_phases) if scenario_impact_score is not None else None
        )
        rating = norm(scenario.get("overall_feasibility_rating"))
        score = _matrix_risk_scores(scenario_severity).get(rating)

        for key in ("rule_based_impact", "rule_based_asset_impact_score", "rule_based_feasibility"):
            scenario.pop(key, None)
        scenario.update(
            asset_grade=asset_grade,
            scenario_impact_score=scenario_impact_score,
            rule_based_ukc_phases=sorted(phases),
            rule_based_impact_rating=SEVERITY_LABEL.get(scenario_severity, UNKNOWN),
            overall_feasibility_rating=rating.title() if rating in FEASIBILITY_LEVELS else UNKNOWN,
            risk_score=score,
            risk_level=RISK_LABEL.get(score, UNKNOWN),
            risk_scope="Functional scenario and selected asset UKC grade",
            risk_source=(
                "Scenario SFOP and overall feasibility with the original risk matrix" if score is not None
                else "Scenario SFOP, asset UKC grade or overall feasibility required"
            ),
        )
        if score is not None:
            scenario.pop("llm_asset_risk_estimate", None)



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
        "assessment_evidence_incomplete": None,
        "supplemental_asset_estimate_allowed": False,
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
        if row.get("risk_level") != UNKNOWN:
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


REPORT_TACTIC_GUIDANCE = (
    ({"affect vehicle function", "impair process control", "inhibit response function", "impact"},
     "The assessment covers disruption of the affected function and the resulting demands on safe recovery.",
     "Exercise the fallback and recovery procedure and alert on unexpected changes to the function."),
    ({"collection", "exfiltration"},
     "The assessment covers exposure of protected data and the resulting loss of confidentiality.",
     "Restrict access to sensitive data, audit access, and review permitted outbound transfers."),
    ({"privilege escalation", "credential access"},
     "The assessment covers the risk of access exceeding the permissions assigned to the original identity.",
     "Review privileged roles, minimize standing permissions, and alert on unexpected privilege or credential changes."),
    ({"lateral movement", "command and control"},
     "The assessment covers whether existing interfaces can extend the exposure to connected assets.",
     "Review allowed connections at the trust boundary and monitor traffic that falls outside the intended communication pattern."),
    ({"initial access", "persistence"},
     "The assessment covers whether access checks and session controls can contain an unauthorized session.",
     "Validate access checks at the interface, restrict enabled services, and audit unexpected sessions."),
    ({"defense evasion", "defense impairment", "stealth"},
     "The assessment covers whether the event would remain visible to the system's monitoring controls.",
     "Protect audit records and alert on changes to logging or monitoring configuration."),
    ({"discovery", "reconnaissance", "resource development"},
     "The assessment covers what system or interface information could be exposed.",
     "Limit the information exposed through accessible interfaces and review unusual discovery activity."),
    ({"execution", "manipulate environment"},
     "The assessment covers whether the affected function can preserve authorized behavior.",
     "Restrict changes to approved roles and alert on unexpected deviations from the approved configuration."),
)


def describe_report_rows(rows, result, impact_record):
    """Build the report's evidence-based text before any analysis is embedded."""
    from collections import defaultdict

    target = result.get("target_asset_name") or "the target asset"
    mode = result.get("mode")
    mode_context = f" under the {mode} access model" if mode and mode != "-" else ""
    assets_by_threat = defaultdict(set)
    for node in result.get("nodes") or []:
        if node.get("threat_id") and node.get("asset_name"):
            assets_by_threat[node["threat_id"]].add(node["asset_name"])

    impacts = ", ".join(
        f"{key} {impact_record[key]}" for key in DIMENSIONS
        if norm(impact_record.get(key)) not in {"", "-", "negligible", norm(UNKNOWN)}
    )
    for row in rows:
        threat = row["threat_name"]
        tactic = row["tactic"]
        tactics = {norm(name) for name in tactic.split(",")}
        effect, control = next(
            ((effect, control) for names, effect, control in REPORT_TACTIC_GUIDANCE if tactics & names),
            (
                "The assessment covers effects on the asset's authorized behavior and continued operation.",
                "Review authorized access and test that the affected function can detect and recover from unexpected changes.",
            ),
        )
        assets = ", ".join(sorted(assets_by_threat[row["threat_id"]], key=str.casefold))
        is_damage = row["scenario_type"] == "Damage Scenario"
        scope = target if is_damage else assets or target
        if is_damage:
            sentences = [f"{threat} is assessed as a direct consequence for {target}{mode_context}.", effect]
            if impacts:
                sentences.append(f"The impact record for {target} identifies {impacts}.")
        else:
            sentences = [f"{threat} is assessed at {scope}{mode_context}.", effect]
            if scope != target:
                sentences.append(f"The selected asset for the risk assessment is {target}.")
        row["scenario_text"] = " ".join(sentences)
        row["default_control"] = f"{control} Verify the control on the interfaces serving {scope}."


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
        section = match["section"]
        is_treatment = section.startswith("Attack Feasibility Rating")

        def replace_row(row):
            cells = list(re.finditer(r"<td(?:\s[^>]*)?>([\s\S]*?)</td>", row.group(0)))
            if len(cells) != (6 if is_treatment else 4):
                return row.group(0)
            tid = unescape(cells[0].group(1)).strip()
            linked = [s for s in scenarios if tid in (s.get("source_threat_ids") or [])]
            path = [r for r in reviews if tid in (r.get("key_threat_ids") or [])]
            if section == "Damage Scenario Identification":
                content = next((field(s, "damage_scenario") for s in linked if field(s,"damage_scenario")), "")
            elif section == "Threat Scenario Identification":
                content = next((field(r, "narrative") for r in path if field(r,"narrative")), "")
                if not content:
                    content = next((field(s,"attack_narrative") for s in linked if field(s,"attack_narrative")), "")
            else:
                # Retain the rule-derived treatment; add the already generated defensive recommendation.
                mit = next((m.strip() for s in linked for m in (s.get("recommended_mitigations") or [])
                            if isinstance(m,str) and m.strip()), "")
                treatment_cell = cells[-1]
                original = treatment_cell.group(1)
                control_marker = ' <span class="report-control">'
                decision, marker, rendered_control = original.partition(control_marker)
                fallback_match = re.search(r'\bdata-default-control="([^"]*)"', treatment_cell.group(0))
                fallback = unescape(fallback_match[1]) if fallback_match else ""
                # Fill an absent per-threat rating only from consistent, existing
                # rule-derived mode results linked to this threat (never invent a score).
                current_feas = unescape(cells[2].group(1)).strip()
                current_risk = unescape(cells[3].group(1)).strip()
                known = {(str(r.get("rule_based_feasibility") or "").title(), r.get("risk_level"))
                         for r in path if r.get("rule_based_feasibility")
                         and r.get("risk_level") in RISK_LABEL.values()
                         and not r.get("llm_asset_risk_estimate")}
                updates = {}
                if current_feas.lower() == "not assessed" and current_risk.lower() == "not assessed" and len(known) == 1:
                    feasibility, risk = next(iter(known))
                    decisions = {
                        "Critical": "Reduce (mandatory) and define cybersecurity goals immediately",
                        "High": "Reduce and define cybersecurity goals",
                        "Medium": "Reduce if feasible, otherwise retain with explicit rationale",
                        "Low": "Retain with documented rationale and monitoring assumption",
                    }
                    decision = escape(decisions[risk])
                    updates.update({3: escape(risk), 2: escape(feasibility)})

                control = mit or (fallback if not marker else "")
                if control and control not in unescape(decision):
                    decision = decision.strip()
                    if decision and not decision.endswith((".", "!", "?")):
                        decision += "."
                    updates[5] = decision + control_marker + escape(control) + "</span>"
                elif updates:
                    updates[5] = decision + marker + rendered_control
                result = row.group(0)
                for index, value in sorted(updates.items(), reverse=True):
                    cell = cells[index]
                    result = result[:cell.start(1)] + value + result[cell.end(1):]
                return result
            if not content:
                return row.group(0)
            cell = cells[-1]
            return row.group(0)[:cell.start(1)] + escape(content) + row.group(0)[cell.end(1):]
        return match["prefix"] + re.sub(r"<tr\b[^>]*>[\s\S]*?</tr>", replace_row, match["table"])

    # The final layout wraps section numbers in a span and renumbers the headings.
    return re.sub(
        r"(?P<prefix><h2\b[^>]*>\s*(?:\d+\.|<span\b[^>]*>\s*\d+\s*</span>)?\s*"
        r"(?P<section>Damage Scenario Identification|Threat Scenario Identification|"
        r"Attack Feasibility Rating(?:\s+–\s+Risk Treatment Decision)?)\s*</h2>"
        r"(?:(?!<h2\b)[\s\S])*?)"
        r"(?P<table><table\b[^>]*>[\s\S]*?</table>)",
        replace_table,
        html,
    )


def graph_layout_ranks(nodes, edges):
    """Return columns and strongly connected components for the display layout."""
    ids = [n["guid"] for n in nodes]
    adj = {g: set() for g in ids}
    rev = {g: set() for g in ids}
    for e in edges:
        a, b = e.get("source_guid"), e.get("target_guid")
        if a in adj and b in adj:
            adj[a].add(b)
            rev[b].add(a)
    seen, finish = set(), []
    for g in ids:
        if g in seen:
            continue
        seen.add(g)
        stack = [(g, iter(adj[g]))]
        while stack:
            a, it = stack[-1]
            b = next(it, None)
            if b is None:
                finish.append(a)
                stack.pop()
            elif b not in seen:
                seen.add(b)
                stack.append((b, iter(adj[b])))
    comp, count = {}, 0
    for g in reversed(finish):
        if g in comp:
            continue
        stack = [g]
        comp[g] = count
        while stack:
            for b in rev[stack.pop()]:
                if b not in comp:
                    comp[b] = count
                    stack.append(b)
        count += 1
    outgoing = [set() for _ in range(count)]
    indegree, rank = [0] * count, [0] * count
    for g, targets in adj.items():
        for t in targets:
            a, b = comp[g], comp[t]
            if a != b and b not in outgoing[a]:
                outgoing[a].add(b)
                indegree[b] += 1
    queue = [i for i, n in enumerate(indegree) if n == 0]
    for a in queue:
        for b in outgoing[a]:
            rank[b] = max(rank[b], rank[a] + 1)
            indegree[b] -= 1
            if indegree[b] == 0:
                queue.append(b)
    return {g: rank[comp[g]] for g in ids}, comp


def three_node_cycle_centers(components, pairs):
    """Find the shared endpoint of two reciprocal links in a three-node component."""
    from collections import defaultdict

    members = defaultdict(set)
    for guid, component in components.items():
        members[component].add(guid)
    centers = set()
    for group in members.values():
        if len(group) != 3:
            continue
        candidates = [guid for guid in group if all(
            (guid, other) in pairs and (other, guid) in pairs for other in group - {guid}
        )]
        if len(candidates) == 1:
            centers.add(candidates[0])
    return centers


def align_graph_branches(positions, layers, rank, components, pairs, centers):
    """Use the upper and lower rows of a three-node link for its adjoining branches."""
    from collections import defaultdict

    members = defaultdict(list)
    for guid, component in components.items():
        members[component].append(guid)
    proposed_rows = defaultdict(set)
    for center in centers:
        group = members[components[center]]
        wings = sorted((guid for guid in group if guid != center), key=lambda guid: positions[guid][2])
        rows = sorted(positions[guid][2] for guid in group)
        for guid, row in zip((wings[0], center, wings[1]), rows):
            node, x, _ = positions[guid]
            positions[guid] = node, x, row
        column = rank[center]
        for before in layers.get(column - 1, []):
            guid = before["guid"]
            proposed_rows[guid].update(positions[wing][2] for wing in wings if (guid, wing) in pairs)
        for after in layers.get(column + 1, []):
            guid = after["guid"]
            proposed_rows[guid].update(positions[wing][2] for wing in wings if (wing, guid) in pairs)
    for guid, rows in proposed_rows.items():
        if len(layers[rank[guid]]) == 1 and len(rows) == 1:
            node, x, _ = positions[guid]
            positions[guid] = node, x, next(iter(rows))


def branch_port_offsets(positions, pairs):
    """Give flows that meet on one side of an asset separate attachment points."""
    from collections import defaultdict

    neighbors = defaultdict(set)
    for src, dst in pairs:
        source_x, target_x = positions[src][1], positions[dst][1]
        if source_x == target_x or (dst, src) in pairs:
            continue
        direction = 1 if source_x < target_x else -1
        neighbors[src, direction].add(dst)
        neighbors[dst, -direction].add(src)
    offsets = {}
    for (guid, _), peers in neighbors.items():
        ordered = sorted(peers, key=lambda peer: (positions[peer][2], positions[peer][1], peer))
        center = (len(ordered) - 1) / 2
        spacing = min(24, 100 / max(1, len(ordered) - 1))
        for index, peer in enumerate(ordered):
            offsets[guid, peer] = (index - center) * spacing
    return offsets


def position_flow_label(lines, x, y, nodes, used):
    """Keep flow labels clear of node outlines and previously placed labels."""
    from unicodedata import east_asian_width

    width = max(sum(14 if east_asian_width(c) in {"F", "W"} else 7 if c.islower() else 8 for c in line)
                for line in lines)
    half_width = width / 2 + 8
    below_baseline = (len(lines) - 1) * 16 + 5

    def overlaps_node(box, node, left, top):
        x0, y0, x1, y1 = box
        if node.get("stencil_type") == "StencilEllipse":
            cx, cy = left + 73, top + 73
            closest_x, closest_y = min(max(cx, x0), x1), min(max(cy, y0), y1)
            return (cx - closest_x)**2 + (cy - closest_y)**2 < 77**2
        return x0 < left + 150 and x1 > left - 4 and y0 < top + 150 and y1 > top - 4

    offsets = sorted(
        ((dx, dy) for dx in (0, 18, -18, 36, -36, 54, -54, 72, -72)
         for dy in (0, -12, 12, -24, 24, -36, 36, -48, 48, -60, 60)),
        key=lambda delta: abs(delta[0]) + abs(delta[1]),
    )
    for dx, dy in offsets:
        label_x, label_y = x + dx, y + dy
        box = label_x - half_width, label_y - 15, label_x + half_width, label_y + below_baseline
        if any(overlaps_node(box, *node) for node in nodes):
            continue
        if any(box[0] < right and box[2] > left and box[1] < bottom and box[3] > top
               for left, top, right, bottom in used):
            continue
        used.append(box)
        return label_x, label_y, box

    box = x - half_width, y - 15, x + half_width, y + below_baseline
    used.append(box)
    return x, y, box


def display_graph(data, dfd=None):
    """Reconcile stored path sequences and original DFD flows for presentation."""
    from collections import defaultdict

    merged = data.get("merged_dfd_subgraph") or {}
    nodes = merged.get("dfd_nodes") or []
    edges = merged.get("dfd_edges") or []
    paths = data.get("paths") or []
    path_nodes = data.get("nodes") or []
    if not (paths and path_nodes and dfd and dfd.get("flows") and dfd.get("nodes")):
        return nodes, edges

    asset_for_node = {node.get("node_id"): node.get("asset_guid") for node in path_nodes}
    path_assets, path_pairs = set(), set()
    for path in paths:
        if not isinstance(path, list):
            return nodes, edges
        assets = [asset_for_node.get(node_id) for node_id in path]
        if not all(assets):
            return nodes, edges
        path_assets.update(assets)
        path_pairs.update((a, b) for a, b in zip(assets, assets[1:]) if a != b)
    if not path_pairs:
        return nodes, edges

    available = {node["guid"]: node for node in [*dfd["nodes"], *nodes]}
    candidates = defaultdict(list)
    for flow in dfd["flows"]:
        pair = flow.get("source_guid"), flow.get("target_guid")
        if pair in path_pairs and all(guid in available for guid in pair):
            candidates[pair].append(flow)

    drawn_edges = [edge for edge in edges if (edge.get("source_guid"), edge.get("target_guid")) in path_pairs]
    drawn_pairs = {(edge["source_guid"], edge["target_guid"]) for edge in drawn_edges}
    # Restore a missing edge only when its original DFD flow is unambiguous.
    drawn_edges.extend(flows[0] for pair, flows in candidates.items() if pair not in drawn_pairs and len(flows) == 1)
    drawn_nodes = {node["guid"]: node for node in nodes if node["guid"] in path_assets}
    for edge in drawn_edges:
        for guid in (edge["source_guid"], edge["target_guid"]):
            if guid in available:
                drawn_nodes.setdefault(guid, available[guid])
    return list(drawn_nodes.values()), drawn_edges


def existing_rule_score_summary(raw, evidence):
    """Summarize stored numeric evidence only; never infer a rating or review ID."""
    from math import isfinite
    if not isinstance(raw, dict) or not isinstance(evidence, dict):
        return None
    if any(raw.get(k) != evidence.get(k) for k in ("mode", "target_asset_name", "boundary_name")):
        return None
    def key(p):
        return tuple(p) if isinstance(p, list) and p and all(isinstance(n, str) for n in p) else None
    raw_paths = {k for p in raw.get("paths", []) if (k := key(p)) is not None}
    recorded = {}
    def numeric(v):
        return type(v) in (int, float) and isfinite(v)
    for item in evidence.get("paths", []):
        if not isinstance(item, dict):
            continue
        k, score, parts = key(item.get("path")), item.get("risk"), item.get("risk_per_asset")
        if k not in raw_paths or not numeric(score) or not isinstance(parts, list) or len(parts) != len(k) or not any(numeric(v) for v in parts):
            continue
        recorded.setdefault(k, set()).add(score)
    values = [next(iter(v)) for v in recorded.values() if len(v) == 1]
    if not values:
        return None
    return {"count": len(values), "total_paths": len(raw_paths), "minimum": min(values), "maximum": max(values),
            "source": "Existing rule-based path scores (separate from AI review IDs)"}


def annotate_report_score_summary(html, summary):
    """Add a separate, idempotent evidence caption to the existing report."""
    from html import escape
    import re
    html = re.sub(r'<p id="rule-score-summary"[^>]*>.*?</p>', '', html, flags=re.S)
    if not summary:
        return html
    message = (f"Existing rule-based path scores: {summary['minimum']}–{summary['maximum']} "
               f"({summary['count']} / {summary['total_paths']} scored; aggregate only). "
               "Not an individual scenario rating.")
    caption = f'<p id="rule-score-summary" style="font-size:12px;color:#475569;margin:8px 0">{escape(message)}</p>'
    marker = re.search(r'<div class="figure-wrap avoid-break">\s*<img alt="Attack Graph"[^>]*>\s*</div>', html)
    if marker:
        return html[:marker.end()] + caption + html[marker.end():]
    return re.sub(r'</body>', lambda m: caption + m.group(0), html, count=1, flags=re.I)


def render_graph_svg(data, nodes, edges):
    from html import escape
    from collections import defaultdict
    from math import ceil, floor, sqrt
    from textwrap import wrap
    if not nodes:
        return ""
    rank, components = graph_layout_ranks(nodes, edges)
    pairs = defaultdict(list)
    for edge in edges:
        src, dst = edge.get("source_guid"), edge.get("target_guid")
        if src in rank and dst in rank:
            pairs[src, dst].append(edge)
    offset_nodes = three_node_cycle_centers(components, pairs)
    layers = defaultdict(list)
    for n in nodes:
        layers[rank.get(n["guid"], 0)].append(n)
    h = max(250, max(map(len, layers.values())) * 182 + 56)
    margin, column_step, forward_offset = 48, 310, 240
    phases = defaultdict(set)
    for n in data.get("nodes", []):
        if n.get("phase"):
            phases[n.get("asset_guid")].add(n["phase"])
    by = {}
    column_x = margin
    for r in sorted(layers):
        layer = sorted(layers[r], key=lambda n: n.get("top") or 0)
        layer_offset = 0
        for j, n in enumerate(layer):
            offset = forward_offset if n["guid"] in offset_nodes else 0
            layer_offset = max(layer_offset, offset)
            by[n["guid"]] = (n, column_x + offset, (h-len(layer)*182)/2+j*182+18)
        column_x += column_step + layer_offset
    align_graph_branches(by, layers, rank, components, pairs, offset_nodes)
    port_offsets = branch_port_offsets(by, pairs)
    left, right = 0, max(x for _, x, _ in by.values()) + 146 + margin
    top, bottom = 0, h
    colors = {"Entry":("#eff6ff","#3f6eb0"),"In":("#ecfdf5","#27816c"),
              "Through":("#fff1df","#c66a12"),"Out":("#fee2e2","#dc2626")}
    svg = ['<defs><marker id="agArrow" markerWidth="9" markerHeight="9" refX="8" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="#778397"/></marker></defs>']
    used_labels, svg_labels = [], []
    def edge_x(n,x,right,off):
        dx = sqrt(max(0,73**2-min(72,abs(off))**2)) if n.get("stencil_type")=="StencilEllipse" else 73
        return x+73+(dx if right else -dx)
    for (src,dst), group in pairs.items():
        a,x,y = by[src]; b,u,v = by[dst]
        sy,ty = y+73,v+73
        reciprocal = (dst, src) in pairs
        internal_link = reciprocal and src != dst and components[src] == components[dst]
        from_offset = port_offsets.get((src, dst), 0)
        to_offset = port_offsets.get((dst, src), 0)
        if internal_link and src in offset_nodes:
            from_offset = -26 if ty < sy else 26
        if internal_link and dst in offset_nodes:
            to_offset = -26 if sy < ty else 26
        for i,e in enumerate(group):
            off=(i-(len(group)-1)/2)*18
            label_columns = None
            if u>x:
                if reciprocal:
                    off -= 13
                y1, y2 = sy + off + from_offset, ty + off + to_offset
                l=edge_x(a,x,True,y1-sy); r=edge_x(b,u,False,y2-ty); mid=(l+r)/2
                d=f"M{l} {y1} C{mid} {y1} {mid} {y2} {r-3} {y2}"
                lx,ly=mid,(y1+y2)/2-8
                if abs(y1 - y2) < 8:
                    label_columns = max(12, int((r - l - 14) / 7))
            elif u<x:
                if reciprocal:
                    off += 13
                bend = 20 if reciprocal else -28
                y1, y2 = sy + off + from_offset, ty + off + to_offset
                l=edge_x(a,x,False,y1-sy); r=edge_x(b,u,True,y2-ty); mid=(l+r)/2
                d=f"M{l} {y1} C{mid} {y1+bend} {mid} {y2+bend} {r+3} {y2}"
                lx,ly=mid,(y1+y2)/2+(12 if reciprocal else -25)
            elif src==dst:
                l=x+146
                d=f"M{l} {sy-10} C{l+50} {sy-55-off} {l+50} {sy+55+off} {l+3} {sy+10}"
                lx,ly=l+45,sy-30
            else:
                # Route reciprocal flows on opposite sides of the column.
                side = -1 if reciprocal and sy > ty else 1
                l = edge_x(a, x, side > 0, off)
                r = edge_x(b, u, side > 0, off) + 3*side
                control = l + side*(48 + off)
                d = f"M{l} {sy+off} C{control} {sy+off} {control} {ty+off} {r} {ty+off}"
                lx, ly = control + 8*side, (sy+ty)/2 + off
            label_text = str(e.get("label") or "").strip()
            label = escape(label_text)
            svg.append(f'<path class="ag-edge" d="{d}" fill="none" stroke="#778397" stroke-width="1.6" marker-end="url(#agArrow)"><title>{label}</title></path>')
            if label_text:
                lines = wrap(label_text, label_columns, break_long_words=False, break_on_hyphens=False) if label_columns else [label_text]
                ly -= (len(lines) - 1) * 16
                lx, ly, (x0, y0, x1, y1) = position_flow_label(lines, lx, ly, by.values(), used_labels)
                left, right = min(left, floor(x0)), max(right, ceil(x1))
                top, bottom = min(top, floor(y0)), max(bottom, ceil(y1))
                words = label if len(lines) == 1 else "".join(
                    f'<tspan x="{lx}" dy="{16 if index else 0}">{escape(line)}</tspan>'
                    for index, line in enumerate(lines)
                )
                svg_labels.append(f'<text class="ag-edge-label" x="{lx}" y="{ly}" text-anchor="middle" font-size="14" fill="#354155" stroke="#fff" stroke-width="3" paint-order="stroke">{words}</text>')
    svg.extend(svg_labels)
    order=["Entry","In","Through","Out"]
    for guid,(n,x,y) in by.items():
        name=str(n.get("name") or guid)
        tags=sorted(phases[guid],key=lambda p: order.index(p) if p in order else -1)
        target=name==data.get("target_asset_name")
        fill,stroke=colors.get("Out" if target or "Out" in tags else ("Through" if "Through" in tags else "In" if "In" in tags else tags[0] if tags else ""),("#fff","#8190a4"))
        cx,cy=x+73,y+73
        svg.append(f'<g class="ag-node" data-ag="{escape(str(guid))}" aria-label="{escape(name)}">')
        style=f'class="ag-shape" fill="{fill}" stroke="{stroke}" stroke-width="{2.8 if target else 1.8}"'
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
        words = "".join(f'<tspan x="{cx}" dy="{18 if i else 0}">{escape(line)}</tspan>' for i, line in enumerate(lines))
        svg.append(f'<text x="{cx}" y="{text_y}" text-anchor="middle" font-size="15" font-weight="650" fill="#223247">{words}</text>')
        tag = escape(" · ".join(tags))
        svg.append(f'<text x="{cx}" y="{text_y+(len(lines)-1)*18+23}" text-anchor="middle" font-size="13" font-weight="600" fill="{stroke}">{tag}</text>')
        svg.append(f'<title>{escape(name)}</title></g>')
    svg.append("</svg>")
    width, height = right - left, bottom - top
    header = f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="{left} {top} {width} {height}" font-family="Arial, sans-serif">'
    return header + "".join(svg)


def graph_image(svg):
    import base64

    if not svg:
        return "<p>No attack graph available.</p>"
    encoded = base64.b64encode(svg.encode()).decode()
    return f'<div class="figure-wrap avoid-break"><img alt="Attack Graph" class="graph-image" src="data:image/svg+xml;base64,{encoded}"></div>'


def frontend_graph_image(data):
    from graph_render import render_graph_svg as render_horizontal_graph

    return graph_image(render_horizontal_graph(data, *display_graph(data)))


def replace_report_graph(html, svg):
    import base64
    import re

    if not svg:
        return html
    encoded = base64.b64encode(svg.encode()).decode()
    updated, count = re.subn(
        r'(<img alt="Attack Graph"[^>]*?\bsrc=")[^"]*(")',
        lambda match: f"{match[1]}data:image/svg+xml;base64,{encoded}{match[2]}",
        html, count=1,
    )
    if count:
        return updated
    return html.replace("<p>No attack graph available.</p>", graph_image(svg), 1)
