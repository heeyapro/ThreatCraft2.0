#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations
import argparse, csv, io, json, os, subprocess, sys, threading, traceback
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


_SCRIPT_DIR    = Path(__file__).resolve().parent
DEFAULT_BACKEND    = (_SCRIPT_DIR / "../../backend/parse_attack_graph_enterprise.py").resolve()
DEFAULT_ASSET_MAP  = (_SCRIPT_DIR / "../../backend/threat_library/enterprise/asset_to_threats_enterprise.json").resolve()
DEFAULT_THREAT_MAP = (_SCRIPT_DIR / "../../backend/threat_library/enterprise/threat_to_tactic_enterprise.json").resolve()
DEFAULT_AV_MAP     = (_SCRIPT_DIR / "../../backend/threat_library/enterprise/attack_vector_feasibility_enterprise.json").resolve()
DEFAULT_DEP_MAP    = (_SCRIPT_DIR / "../../backend/threat_library/enterprise/dependency_enterprise.json").resolve()
DEFAULT_IMPACT_MAP = (_SCRIPT_DIR / "../../backend/threat_library/enterprise/impact_map_enterprise.json").resolve()
DEFAULT_OUT_DIR    = (_SCRIPT_DIR / "../../out").resolve()
HIERARCHY_JSON     = _SCRIPT_DIR / "hierarchy_data_enterprise.json"

_H: Optional[dict] = None
def _load_h() -> dict:
    global _H
    if _H is None:
        if not HIERARCHY_JSON.exists():
            raise FileNotFoundError(f"hierarchy_data_enterprise.json not found: {HIERARCHY_JSON}")
        with open(HIERARCHY_JSON, encoding="utf-8") as f:
            _H = json.load(f)
    return _H

def _list_cats() -> List[str]: return list(_load_h().keys())
def _list_types(cat): return list(_load_h().get(cat, {}).keys())
def _list_kinds(cat, typ): return list(_load_h().get(cat,{}).get(typ,{}).get("kinds",{}).keys())
def _list_props(cat, typ, knd):
    k = _load_h().get(cat,{}).get(typ,{}).get("kinds",{}).get(knd,{})
    p = k.get("properties",{}); return list(p.keys()) if isinstance(p,dict) else []
def _get_source(cat, typ, knd):
    return _load_h().get(cat,{}).get(typ,{}).get("kinds",{}).get(knd,{}).get("source","")

# [CVE mapping fix] Preserve references when the same CWE or CVE appears more than once.
def _merge_cve_entries(*groups):
    records = {}
    for group in groups:
        for entry in group or []:
            if isinstance(entry, str):
                entry = {"id": entry}
            if not isinstance(entry, dict):
                continue
            cid = str(entry.get("id") or entry.get("cve_id") or "").strip().upper()
            if not cid:
                continue
            record = records.setdefault(cid, {"id": cid})
            for key, value in entry.items():
                if key != "id" and value and not record.get(key):
                    record[key] = value
    return list(records.values())


def _get_cwes_merged(cat, typ, knd, props=None):
    if not (cat and typ and knd): return []
    kd  = _load_h().get(cat,{}).get(typ,{}).get("kinds",{}).get(knd,{})
    src = kd.get("source","")
    merged: Dict[str,dict] = {}
    def _add(c, origin):
        cid = str(c.get("id","")).strip()
        if not cid: return
        entry = dict(c); entry.setdefault("sources",[])
        if origin not in entry["sources"]: entry["sources"].append(origin)
        if cid not in merged:
            merged[cid] = entry
        else:
            ex = merged[cid]
            # [CVE mapping fix] Do not discard CVEs on duplicate CWEs.
            if ex.get("cves") or c.get("cves"):
                ex["cves"] = _merge_cve_entries(ex.get("cves"), c.get("cves"))
            if len(str(c.get("name","")))>len(str(ex.get("name",""))): ex["name"]=c["name"]
            if len(str(c.get("desc","") or ""))>len(str(ex.get("desc","") or "")): ex["desc"]=c["desc"]
            if ex.get("likelihood","—") in ("—",None,"") and c.get("likelihood","—") not in ("—",None,""): ex["likelihood"]=c["likelihood"]
            if origin not in ex.get("sources",[]): ex.setdefault("sources",[]).append(origin)
    if src=="CWE-1000":
        for c in kd.get("cwes",[]): _add(c,"CWE-1000")
        for c in kd.get("emb3d_extra_cwes",[]): _add(c,"EMB3D")
    elif src=="EMB3D":
        all_p = kd.get("properties",{}) or {}
        if isinstance(all_p,dict):
            targets = props if props else list(all_p.keys())
            for p in targets:
                for c in (all_p.get(p) or {}).get("cwes") or []: _add(c,"EMB3D")
    return list(merged.values())

def _get_cwes(cat,typ,knd,prop=None): return _get_cwes_merged(cat,typ,knd,[prop] if prop else None)

def _get_threats_from_hierarchy(cat, typ, knd, props=None):
    if not (cat and typ and knd): return []
    kd = _load_h().get(cat,{}).get(typ,{}).get("kinds",{}).get(knd,{})
    result_threats = []
    seen: Set[str] = set()
    if kd.get("source") == "CWE-1000":
        for t in kd.get("emb3d_threats",[]):
            k = t.get("tid","")
            if k and k not in seen: seen.add(k); result_threats.append(t)
        return result_threats
    if kd.get("source") != "EMB3D": return []
    all_p = kd.get("properties",{}) or {}
    if not isinstance(all_p,dict): return []
    targets = props if props else list(all_p.keys())
    for p in targets:
        for t in (all_p.get(p) or {}).get("threats") or []:
            k = t.get("tid","")
            if k not in seen: seen.add(k); result_threats.append(t)
    return result_threats

def _get_threats(cat,typ,knd,prop=None): return _get_threats_from_hierarchy(cat,typ,knd,[prop] if prop else None)

def _get_dfd_threats(asset_name, at_data):
    if not at_data or not asset_name: return []
    for a in at_data.get("assets",[]):
        if a.get("asset_name","") == asset_name: return a.get("threats",[])
    return []

def _merge_threats(hierarchy_threats, dfd_threats):
    seen: Set[str] = set(); out = []
    for t in hierarchy_threats:
        k = t.get("tid","")
        if k and k not in seen: seen.add(k); out.append({**t,"_src":"EMB3D"})
    for t in dfd_threats:
        k = t.get("id","")
        if k and k not in seen:
            seen.add(k)
            out.append({"tid":k,"name":t.get("name",""),"tactics":t.get("tactics",[]),
                        "cwes":[],"cves":[],"maturity":"","_src":"asset_map"})
    return out



def _load_dep_rules(dep_path: str) -> dict:
    try:
        with open(dep_path, encoding="utf-8") as f:
            rules = json.load(f)
    except Exception:
        return {"id_to_class": {}, "compat": {}, "chains": []}

    id_to_class: Dict[str, str] = {}
    compat: Dict[str, List[str]] = {}
    chains: List[dict] = []

    if isinstance(rules, dict):
        iterable = rules.get("rules", []) if isinstance(rules.get("rules", []), list) else []
    else:
        iterable = rules

    for rule in iterable:
        if not isinstance(rule, dict):
            continue
        t = rule.get("type")
        if t == "ASSET_CLASS_MAP":
            for cls, ids in rule.get("classes", {}).items():
                for aid in ids:
                    id_to_class[str(aid)] = cls
        elif t == "THREAT_ASSET_COMPAT":
            compat = rule.get("compat", {}) or {}
        elif t == "THREAT_CHAIN":
            chains.append(rule)

    return {"id_to_class": id_to_class, "compat": compat, "chains": chains}


def _compat_filtered_pred_possible(
    predecessor_ids: Optional[List[str]],
    at_data: Optional[dict],
    id_to_class: Dict[str, str],
    compat: Dict[str, List[str]],
) -> Set[str]:
    result: Set[str] = set()
    for pid in (predecessor_ids or []):
        pred_cls = id_to_class.get(str(pid), "")
        raw = _get_asset_threats_set(pid, at_data)
        if pred_cls and compat:
    
            result |= {t for t in raw if pred_cls in compat.get(t, [pred_cls])}
        else:
            result |= raw
    return result


def _asset_id_from_name(asset_name: str, at_data: Optional[dict]) -> Optional[str]:
    """Look up an Enterprise asset_id such as A0003 from asset_to_threats_enterprise.json."""
    if not at_data or not asset_name:
        return None
    for a in at_data.get("assets", []):
        if a.get("asset_name", "") == asset_name:
            return a.get("asset_id")
    return None


def _get_asset_threats_set(asset_id: Optional[str], at_data: Optional[dict]) -> Set[str]:
    """Return threat IDs applicable to a given asset_id."""
    if not at_data or not asset_id:
        return set()
    for a in at_data.get("assets", []):
        if a.get("asset_id") == asset_id:
            return {str(t.get("id", "")) for t in a.get("threats", []) if t.get("id")}
    return set()


def _build_flow_context(result: dict, at_data: Optional[dict]) -> Dict[str, dict]:
    """Build asset_guid → {name, asset_id, predecessor_ids} from backend graph output."""
    node_map: Dict[str, str] = {}
    for n in result.get("nodes", []):
        g, nm = n.get("asset_guid", ""), n.get("asset_name", "")
        if g and nm:
            node_map[g] = nm

    pred_map: Dict[str, Set[str]] = defaultdict(set)
    for e in result.get("edges", []):
        fn = e.get("from", "")
        tn = e.get("to", "")
        sg = fn.split("::")[0] if "::" in fn else fn
        tg = tn.split("::")[0] if "::" in tn else tn
        if sg and tg and sg != tg:
            pred_map[tg].add(sg)

    context: Dict[str, dict] = {}
    for guid, name in node_map.items():
        aid = _asset_id_from_name(name, at_data)
        pred_ids: List[str] = []
        for pg in pred_map.get(guid, set()):
            pa = _asset_id_from_name(node_map.get(pg, ""), at_data)
            if pa:
                pred_ids.append(pa)
        context[guid] = {"name": name, "asset_id": aid, "predecessor_ids": pred_ids}
    return context


def _filter_threats(
    threats: List[dict],
    asset_id: Optional[str],
    predecessor_ids: Optional[List[str]],
    at_data: Optional[dict],
    dep_rules: dict,
) -> List[dict]:

    if not threats:
        return threats

    id_to_class = dep_rules.get("id_to_class", {}) or {}
    compat      = dep_rules.get("compat", {}) or {}
    chains      = dep_rules.get("chains", []) or []

    def tid(t: dict) -> str:
        return str(t.get("tid", t.get("id", "")))

    asset_class = id_to_class.get(asset_id or "")
    if asset_class and compat:
        threats = [
            t for t in threats
            if asset_class in compat.get(tid(t), [asset_class])
        ]

    if chains:
        pred_possible: Set[str] = _compat_filtered_pred_possible(
            predecessor_ids, at_data, id_to_class, compat
        )
        has_real_pred = bool(pred_possible)

        chain_enables: Dict[str, List[dict]] = {}
        for chain in chains:
            for enabled_tid in chain.get("enables", []):
                chain_enables.setdefault(str(enabled_tid), []).append(chain)

        filtered: List[dict] = []
        for t in threats:
            t_id = tid(t)
            if t_id not in chain_enables:
                filtered.append(t)
                continue

            blocked = False
            for chain in chain_enables[t_id]:
                bypass = bool(chain.get("bypass_at_entry", False))
                if not has_real_pred and bypass:
                    continue
                if not has_real_pred:
                    blocked = True
                    break

                required = {str(x) for x in chain.get("requires_one_of", [])}
                if required and not (required & pred_possible):
                    blocked = True
                    break

            if not blocked:
                filtered.append(t)
        threats = filtered

    return threats

def run_path_filter(backend_path,tm7_path,mode,target,boundary,
                    asset_map,threat_map,av_map,dep_map,impact_map,
                    max_depth=30, llm_api_key=None):
    DEFAULT_OUT_DIR.mkdir(parents=True,exist_ok=True)
    ts=datetime.now().strftime("%H%M%S%f")
    out_json=str(DEFAULT_OUT_DIR/f"_ag_tmp_{ts}.json")
    tmp_report=str(DEFAULT_OUT_DIR/f"_ag_tmp_{ts}.html")
    merged_prefix=str(DEFAULT_OUT_DIR/f"_ag_graph_{ts}")
    merged_png=str(Path(merged_prefix).with_suffix(".png"))

    cmd=[sys.executable,str(backend_path),
         "--tm7",tm7_path,"--type",mode,"--target",target,
         "--boundary",boundary or "","--asset-map",asset_map,
         "--threat-map",threat_map,"--attack-vector-map",av_map,
         "--dependency-map",dep_map,"--impact-map",impact_map,
         "--max-depth",str(max_depth),"--out",out_json,
         "--render-merged-graph",
         "--merged-graph-out",merged_prefix,
         "--merged-graph-format","png",
         "--no-render-attack-tree",
         "--detection-report",tmp_report]

    if llm_api_key:
        cmd.extend(["--llm-api-key", llm_api_key])

    proc=subprocess.run(cmd,cwd=str(backend_path.parent),
                        capture_output=True,text=True,encoding="utf-8",errors="replace")
    out_file=Path(out_json)
    if not out_file.exists():
        raise RuntimeError(f"Backend failed (code={proc.returncode}):\n{(proc.stderr or proc.stdout or '')[:600]}")

    with open(out_file,encoding="utf-8") as f:
        result=json.load(f)

    report_html = tmp_report if Path(tmp_report).exists() else None

    return {
        "result": result,
        "attack_graph_png": merged_png if Path(merged_png).exists() else None,
        "report_html": report_html,
        "backend_stdout": proc.stdout or "",
        "backend_stderr": proc.stderr or "",
    }


def extract_elements(result):
    PRI={"Out":3,"Through":2,"In":1,"Entry":0}
    asset_phase: Dict[str,str]={}
    asset_name:  Dict[str,str]={}
    for n in result.get("nodes",[]):
        g,ph,nm=n.get("asset_guid",""),n.get("phase",""),n.get("asset_name","")
        if not g: continue
        asset_name[g]=nm
        if PRI.get(ph,-1)>PRI.get(asset_phase.get(g,""),-1): asset_phase[g]=ph
    elements=[]
    for g,nm in asset_name.items():
        elements.append({"name":nm,"type":"node","phase":asset_phase.get(g,"?"),"asset_guid":g})
    seen=set()
    for e in result.get("edges",[]):
        fg=e.get("dfd_flow_guid","")
        if not fg or fg in seen: continue
        seen.add(fg)
        fn,tn=e.get("from",""),e.get("to","")
        sg=fn.split("::")[0] if "::" in fn else fn
        tg=tn.split("::")[0] if "::" in tn else tn
        lbl=e.get("dfd_flow_label","") or ""
        elements.append({"name":f"{asset_name.get(sg,sg[:10])} → {asset_name.get(tg,tg[:10])}"+(f" [{lbl}]" if lbl else ""),
                          "type":"edge","phase":asset_phase.get(sg,"?"),
                          "asset_guid":fg,"src_guid":sg,"tgt_guid":tg,"label":lbl})
    ORDER={"In":0,"Entry":1,"Through":2,"Out":3}
    elements.sort(key=lambda x:ORDER.get(x.get("phase",""),9))
    return elements


def build_attack_graph_dot(result: dict, mapping: List[dict]) -> str:
    node_idx = {n['node_id']: n for n in result.get('nodes',[])}
    asset_nm = {n['asset_guid']: n['asset_name'] for n in result.get('nodes',[])}
    for path in result.get('paths',[]):
        for nid in path:
            if nid not in node_idx:
                g=nid.split('::')[0]
                node_idx[nid]={'asset_guid':g,'asset_name':asset_nm.get(g,'Entry'),
                               'phase':'Entry','threat_id':None,'threat_name':None,'tactic':None}
    map_idx = {m['name']: m for m in mapping}

    PH_COLOR = {"In":"#1B7C2E","Through":"#C85000","Out":"#B71C1C","Entry":"#555555"}
    PH_FILL  = {"In":"#EAF3DE","Through":"#FAEEDA","Out":"#FCEBEB","Entry":"#F1EFE8"}
    EDGE_COLOR= {"In":"#1B7C2E","Through":"#C85000","Out":"#B71C1C","Entry":"#888888"}

    PRI={"Out":3,"Through":2,"In":1,"Entry":0}
    asset_phase: Dict[str,str]={}
    asset_threats: Dict[str,List[str]]=defaultdict(list)
    for n in result.get('nodes',[]):
        g,ph=n.get('asset_guid',''),n.get('phase','')
        if PRI.get(ph,-1)>PRI.get(asset_phase.get(g,''),-1): asset_phase[g]=ph
        if n.get('threat_id'): asset_threats[n['asset_guid']].append(n['threat_id'])

    seen_edges: Set[Tuple[str,str]]=set()
    edges_out: List[Tuple[str,str,str,str]]=[]
    for e in result.get('edges',[]):
        fn=e.get('from',''); tn=e.get('to','')
        sg=fn.split('::')[0] if '::' in fn else fn
        tg=tn.split('::')[0] if '::' in tn else tn
        if (sg,tg) in seen_edges: continue
        seen_edges.add((sg,tg))
        ph=asset_phase.get(sg,'Entry')
        lbl=e.get('dfd_flow_label','') or ''
        edges_out.append((sg,tg,lbl,ph))

    def get_mapped_threats(asset_name):
        m=map_idx.get(asset_name,{})
        threats=m.get('threats',[])
        return threats[:4]

    lines=[]
    lines.append('digraph attack_graph {')
    lines.append('  graph [rankdir=LR fontname="Arial" bgcolor="white" pad=0.5 splines=ortho nodesep=0.6 ranksep=1.2]')
    lines.append('  node  [fontname="Arial" fontsize=10 style="filled,rounded" shape=box margin="0.15,0.08"]')
    lines.append('  edge  [fontname="Arial" fontsize=8 arrowsize=0.7]')
    lines.append('')

    entry_gs=[g for g,ph in asset_phase.items() if ph=='Entry']
    in_gs   =[g for g,ph in asset_phase.items() if ph=='In']
    thr_gs  =[g for g,ph in asset_phase.items() if ph=='Through']
    out_gs  =[g for g,ph in asset_phase.items() if ph=='Out']

    def sanitize(s): return s.replace('"','\\\"').replace('\n','\\n')
    def node_id(g): return f"n_{g.replace('-','_').replace('{','').replace('}','')[:30]}"

    for g, ph in asset_phase.items():
        nm  = asset_nm.get(g,g[:12])
        col = PH_COLOR.get(ph,'#555')
        fill= PH_FILL.get(ph,'#F5F5F5')
        m   = map_idx.get(nm,{})
        cats_list = m.get('categories') or []
        kind_parts = [(c.get('asset_kind_full') or c.get('asset_kind') or '') for c in cats_list
                      if (c.get('asset_kind_full') or c.get('asset_kind'))]
        kind= ' | '.join(kind_parts) if kind_parts else (
              m.get('asset_kind_full') or m.get('asset_kind','') or '')
        threats_in_graph = list(dict.fromkeys(asset_threats.get(g,[])))[:3]
        mapped_threats   = get_mapped_threats(nm)
        n_cwe  = m.get('cwe_count',0)
        n_thr  = m.get('threat_count',0)
        n_cat  = len(cats_list)

        label_parts=[f'<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="1" CELLPADDING="3">']
        elem_type = m.get('type','node')
        type_badge = "NODE" if elem_type=="node" else "EDGE"
        type_color = "#1B5E20" if elem_type=="node" else "#0D47A1"
        label_parts.append(f'<TR><TD ALIGN="LEFT"><B><FONT COLOR="{col}">{sanitize(nm)}</FONT></B>  <FONT COLOR="{type_color}" POINT-SIZE="8">[{type_badge}]</FONT></TD></TR>')
        label_parts.append(f'<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="8" COLOR="#888888">{ph}</FONT></TD></TR>')
        if kind:
            label_parts.append(f'<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="8" COLOR="#444">{sanitize(kind)}</FONT></TD></TR>')
        if n_cwe or n_thr or n_cat:
            label_parts.append(f'<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="8" COLOR="#555">Cats:{n_cat}  CWE:{n_cwe}  Threats:{n_thr}</FONT></TD></TR>')
        if threats_in_graph:
            thr_str = ', '.join(threats_in_graph)
            label_parts.append(f'<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="7" COLOR="#854F0B">{sanitize(thr_str)}</FONT></TD></TR>')
        if mapped_threats:
            tname = sanitize(mapped_threats[0].get('name','')[:35])
            label_parts.append(f'<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="7" COLOR="#1565C0">{tname}</FONT></TD></TR>')
        label_parts.append('</TABLE>>')
        label = ''.join(label_parts)
        lines.append(f'  {node_id(g)} [label={label} fillcolor="{fill}" color="{col}" penwidth=1.5]')

    lines.append('')
    if entry_gs: lines.append('  { rank=same; '+'; '.join(node_id(g) for g in entry_gs)+' }')
    if in_gs:    lines.append('  { rank=same; '+'; '.join(node_id(g) for g in in_gs)+' }')
    if thr_gs:   lines.append('  { rank=same; '+'; '.join(node_id(g) for g in thr_gs)+' }')
    if out_gs:   lines.append('  { rank=same; '+'; '.join(node_id(g) for g in out_gs)+' }')

    lines.append('')
    for sg,tg,lbl,ph in edges_out:
        col=EDGE_COLOR.get(ph,'#888')
        lbl_str = f' label="{sanitize(lbl)}"' if lbl else ''
        lines.append(f'  {node_id(sg)} -> {node_id(tg)} [color="{col}" fontcolor="{col}"{lbl_str}]')

    lines.append('}')
    return '\n'.join(lines)

def render_graphviz(dot_src: str, out_path: str) -> bool:
    try:
        result = subprocess.run(
            ['dot','-Tpng','-o',out_path],
            input=dot_src, capture_output=True, text=True,
            encoding='utf-8', timeout=30)
        return result.returncode == 0 and Path(out_path).exists()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False






class _MapRow:
    def to_dict(self):
        categories_list: List[dict] = []
        all_cwes: List[dict] = []
        seen_cwe_ids: Set[str] = set()
        kind_cves: List = []
        all_hier_threats: List[dict] = []
        seen_tids: Set[str] = set()

        for entry in self.entries:
            if not entry.is_filled(): continue
            ed=entry.to_dict()
            categories_list.append(ed)
            cat,typ,knd=ed["category"],ed["asset_type"],ed["asset_kind"]
            props=ed["asset_properties"] or None

            # [CVE mapping fix] Read the selected Asset Kind's own CVE inventory.
            # These are library references, not confirmed version-level findings.
            kd = _load_h().get(cat, {}).get(typ, {}).get("kinds", {}).get(knd, {})
            kind_cves.extend(kd.get("cves") or [])

            for c in _get_cwes_merged(cat,typ,knd,props):
                cid=str(c.get("id",""))
                if cid and cid not in seen_cwe_ids:
                    seen_cwe_ids.add(cid); all_cwes.append(c)
                elif cid and c.get("cves"):
                    existing = next(x for x in all_cwes if str(x.get("id", "")) == cid)
                    existing["cves"] = _merge_cve_entries(existing.get("cves"), c.get("cves"))

            for t in _get_threats_from_hierarchy(cat,typ,knd,props):
                tid=t.get("tid","")
                if tid and tid not in seen_tids:
                    seen_tids.add(tid); all_hier_threats.append(t)

        dfd_thr=_get_dfd_threats(self.el.get("name",""),self.at_data)
        threats=_merge_threats(all_hier_threats,dfd_thr)


        asset_id = _asset_id_from_name(self.el.get("name", ""), self.at_data)
        threats = _filter_threats(
            threats, asset_id, self.predecessor_ids,
            self.at_data, self.dep_rules
        )

        primary=categories_list[0] if categories_list else {
            "category":None,"asset_type":None,"asset_kind":None,
            "asset_kind_detail":None,"asset_kind_full":None,
            "asset_properties":[],"source":None}

        return {
            "name": self.el.get("name",""),
            "type": self.el.get("type","node"),
            "phase": self.el.get("phase",""),
            "asset_guid": self.el.get("asset_guid",""),
            "category":          primary.get("category"),
            "asset_type":        primary.get("asset_type"),
            "asset_kind":        primary.get("asset_kind"),
            "asset_kind_detail": primary.get("asset_kind_detail"),
            "asset_kind_full":   primary.get("asset_kind_full") or primary.get("asset_kind"),
            "asset_properties":  primary.get("asset_properties") or [],
            "source":            primary.get("source"),
            "categories":        categories_list,
            "category_count":    len(categories_list),
            "cwes":              all_cwes,
            # [CVE mapping fix] Prefer detailed CWE records, then include kind-level references.
            "cves":              _merge_cve_entries(
                *(c.get("cves") for c in all_cwes), kind_cves),
            "cwe_count":         len(all_cwes),
            "threats":           threats,
            "threat_count":      len(threats),
        }


class _CategoryEntry:
    def is_filled(self):
        return bool(self.v_cat.get().strip() and
                    self.v_type.get().strip() and
                    self.v_kind.get().strip())

    def to_dict(self):
        cat=self.v_cat.get().strip() or None
        typ=self.v_type.get().strip() or None
        knd=self.v_kind.get().strip() or None
        detail=self.v_detail.get().strip() or None
        props=list(self._selected_props) if self._selected_props else []
        kind_full=f"{knd} {detail}" if (knd and detail) else knd
        return {
            "category": cat,
            "asset_type": typ,
            "asset_kind": knd,
            "asset_kind_detail": detail,
            "asset_kind_full": kind_full,
            "asset_properties": props,
            "source": _get_source(cat,typ,knd) if (cat and typ and knd) else None,
        }




def build_result_json(mapping, meta):
    return {"meta":{"generated_at":datetime.now().isoformat(timespec="seconds"),
                    "tool":"tool_threat_mapper_enterprise (multi-category + Enterprise dependency filter)",**meta},
            "assets":[{"name":m["name"],"element_type":m["type"],"phase":m["phase"],
                        "asset_guid":m.get("asset_guid",""),
                        "category":m.get("category"),
                        "asset_type":m.get("asset_type"),
                        "asset_kind":m.get("asset_kind"),
                        "asset_kind_detail":m.get("asset_kind_detail"),
                        "asset_kind_full":m.get("asset_kind_full") or m.get("asset_kind"),
                        "asset_properties":m.get("asset_properties",[]),
                        "source":m.get("source"),
                        "categories":m.get("categories",[]),
                        "category_count":m.get("category_count",len(m.get("categories",[]))),
                        "cwe_count":m["cwe_count"],
                        "threat_count":m["threat_count"],
                        "cwes":m["cwes"],"cves":m.get("cves",[]),
                        "threats":m.get("threats",[])}
                       for m in mapping]}

def build_result_csv(mapping):
    buf=io.StringIO(); w=csv.writer(buf)
    w.writerow(["element_type","name","phase",
                "category","asset_type","asset_kind","asset_kind_detail",
                "asset_properties","source",
                "all_categories",
                "cwe_id","cwe_name","cwe_sources","cwe_desc",
                "threat_id","threat_name","threat_tactic","threat_source"])
    for m in mapping:
        cats=m.get("categories") or []
        def _fmt_cat(c):
            base=f"{c.get('category','')}>{c.get('asset_type','')}>{c.get('asset_kind','')}"
            if c.get('asset_kind_detail'): base += f" {c.get('asset_kind_detail')}"
            if c.get('asset_properties'):  base += f"({','.join(c.get('asset_properties'))})"
            return base
        all_cats_str=" | ".join(_fmt_cat(c) for c in cats) if cats else ""
        primary=cats[0] if cats else {}
        base=[m.get("type",""), m["name"], m["phase"],
              primary.get("category") or m.get("category") or "",
              primary.get("asset_type") or m.get("asset_type") or "",
              primary.get("asset_kind") or m.get("asset_kind") or "",
              primary.get("asset_kind_detail") or m.get("asset_kind_detail") or "",
              "|".join(primary.get("asset_properties") or m.get("asset_properties") or []),
              primary.get("source") or m.get("source") or "",
              all_cats_str]
        cwes=m.get("cwes",[]); threats=m.get("threats",[])
        if not cwes and not threats:
            w.writerow(base+["","","","","","",""]); continue
        for cwe in cwes:
            w.writerow(base+[f"CWE-{cwe['id']}",cwe.get("name",""),
                             "|".join(cwe.get("sources",[]) or ["—"]),
                             (cwe.get("desc","") or "")[:120],"","","",""])
        for th in threats:
            tacs=",".join(th.get("tactics",[]) or [th.get("tactic","—")])
            src=th.get("_src","EMB3D")
            for cwe in (th.get("cwes") or [{"id":"—","name":""}]):
                w.writerow(base+[f"CWE-{cwe['id']}" if cwe["id"]!="—" else "—",
                                 cwe.get("name",""),"EMB3D","",
                                 th.get("tid",""),th.get("name",""),tacs,src])
    return buf.getvalue()




