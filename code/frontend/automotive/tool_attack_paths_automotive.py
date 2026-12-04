#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations





import argparse, csv, io, json, os, sys, threading, traceback
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, FrozenSet, List, Set, Tuple
from html import escape

_FS_IMPACT_ORDER = {
    "Negligible": 0, "Moderate": 1, "Major": 2, "Severe": 3,
    
    "NEG": 0, "MOD": 1, "MAJ": 2, "SEV": 3,
}
_FS_FEASIBILITY_ORDER = {
    "very low": 0, "low": 1, "medium": 2, "high": 3,
}


_FS_IMPACT_ORDER = {
    "Negligible": 0, "Moderate": 1, "Major": 2, "Severe": 3,
    "NEG": 0, "MOD": 1, "MAJ": 2, "SEV": 3,
}
_FS_FEASIBILITY_ORDER = {"very low": 0, "low": 1, "medium": 2, "high": 3}

def _calc_risk_level_fs(safety, financial, operational, privacy, feasibility_rating):
    
    max_impact = max(
        _FS_IMPACT_ORDER.get(str(safety).strip(), 1),
        _FS_IMPACT_ORDER.get(str(financial).strip(), 1),
        _FS_IMPACT_ORDER.get(str(operational).strip(), 1),
        _FS_IMPACT_ORDER.get(str(privacy).strip(), 1),
    )
    feas = _FS_FEASIBILITY_ORDER.get(str(feasibility_rating).strip().lower(), 2)
    if max_impact == 0: return "Low"
    score = max_impact + feas
    if score >= 5: return "Critical"
    if score >= 4: return "High"
    if score >= 2: return "Medium"
    return "Low"



def _calc_risk_level_fs(safety, financial, operational, privacy, feasibility_rating):
    
    max_impact = max(
        _FS_IMPACT_ORDER.get(str(safety).strip(), 1),
        _FS_IMPACT_ORDER.get(str(financial).strip(), 1),
        _FS_IMPACT_ORDER.get(str(operational).strip(), 1),
        _FS_IMPACT_ORDER.get(str(privacy).strip(), 1),
    )
    feas = _FS_FEASIBILITY_ORDER.get(str(feasibility_rating).strip().lower(), 2)
    if max_impact == 0:
        return "Low"
    score = max_impact + feas
    if score >= 5:
        return "Critical"
    if score >= 4:
        return "High"
    if score >= 2:
        return "Medium"
    return "Low"

_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
from tool_threat_mapper_automotive import build_result_json, build_result_csv, run_path_filter







_DEFAULT_UKC = {
    "In":      ["Reconnaissance","Manipulate Environment","Initial Access",
                "Persistence","Defense Evasion","Command and Control","Command & Control"],
    "Through": ["Discovery","Privilege Escalation","Execution",
                "Credential Access","credential access","Lateral Movement"],
    "Out":     ["Collection","Exfiltration","Affect Vehicle Function","Impact"],
}
_TACTIC_TO_PHASE: Dict[str, str] = {}


_OTHER_SENTINEL = "Other"



def _build_tactic_map(ukc_dict: dict) -> None:
    global _TACTIC_TO_PHASE
    _TACTIC_TO_PHASE = {}
    for phase, tactics in ukc_dict.items():
        for t in tactics:
            _TACTIC_TO_PHASE[t.lower()] = phase
    for ph in ("In", "Through", "Out", "Entry"):
        _TACTIC_TO_PHASE[ph.lower()] = ph

def _tactic_to_ukc(tactic: str) -> str:
    if not tactic:
        return "?"
    t = tactic.strip()
    if t in ("In", "Through", "Out", "Entry"):
        return t
    r = _TACTIC_TO_PHASE.get(t.lower())
    if r:
        return r
    for phase, tactics in _DEFAULT_UKC.items():
        if any(t.lower() == tac.lower() for tac in tactics):
            return phase
    return "Through"


class PathNode:
    __slots__ = ("node_id","asset_guid","asset_name","threat_id","threat_name","tactic","phase","ukc_phase")

    def __init__(self, raw: dict):
        self.node_id    = raw.get("node_id", "")
        self.asset_guid = raw.get("asset_guid", "")
        self.asset_name = raw.get("asset_name", "")
        self.threat_id  = raw.get("threat_id", "") or ""
        self.threat_name= raw.get("threat_name", "") or ""
        self.tactic     = raw.get("tactic", "") or ""
        self.phase      = raw.get("phase", "")
        self.ukc_phase  = (
            self.phase if self.phase in ("In", "Through", "Out", "Entry")
            else _tactic_to_ukc(self.tactic or self.phase)
        )

    def brief(self) -> dict:
        return {
            "asset": self.asset_name,
            "threat_id": self.threat_id,
            "threat_name": self.threat_name,
            "tactic": self.tactic,
            "ukc_phase": self.ukc_phase
        }


class UKCCycle:
    def __init__(self, nodes: List[PathNode]):
        self.nodes = nodes

    @property
    def entry_nodes(self) -> List[PathNode]:
        return [n for n in self.nodes if n.ukc_phase == "Entry"]

    @property
    def in_nodes(self) -> List[PathNode]:
        return [n for n in self.nodes if n.ukc_phase == "In"]

    @property
    def through_nodes(self) -> List[PathNode]:
        return [n for n in self.nodes if n.ukc_phase == "Through"]

    @property
    def out_nodes(self) -> List[PathNode]:
        return [n for n in self.nodes if n.ukc_phase == "Out"]

    @property
    def is_valid(self) -> bool:
        return len(self.in_nodes) >= 1 and len(self.out_nodes) >= 1

    @property
    def in_asset_guids(self) -> Set[str]:
        return {n.asset_guid for n in self.in_nodes}

    @property
    def pivot_asset_guids(self) -> Set[str]:
        return {n.asset_guid for n in self.through_nodes} | {n.asset_guid for n in self.out_nodes}

    @property
    def threat_key(self) -> FrozenSet[Tuple[str, str]]:
        keys = []
        for n in self.nodes:
            if n.threat_id:
                keys.append((n.asset_guid, n.threat_id))
            elif n.ukc_phase == "Entry":
                keys.append((n.asset_guid, "::ENTRY"))
        return frozenset(keys)

    def to_dict(self) -> dict:
        return {
            "entry": [n.brief() for n in self.entry_nodes],
            "in": [n.brief() for n in self.in_nodes],
            "through": [n.brief() for n in self.through_nodes],
            "out": [n.brief() for n in self.out_nodes]
        }

    def summary(self) -> str:
        ea = ",".join(dict.fromkeys(n.asset_name for n in self.entry_nodes))
        ia = ",".join(dict.fromkeys(n.asset_name for n in self.in_nodes))
        ta = ",".join(dict.fromkeys(n.asset_name for n in self.through_nodes))
        oa = ",".join(dict.fromkeys(n.asset_name for n in self.out_nodes))
        entry_str = f"Entry({ea}) -> " if ea else ""
        return f"{entry_str}In({ia}) -> Through({ta}) -> Out({oa})"


class MultiCyclePath:
    def __init__(self, cycles: List[UKCCycle]):
        self.cycles = cycles

    @property
    def cycle_count(self) -> int:
        return len(self.cycles)

    @property
    def all_assets(self) -> List[str]:
        seen: Dict[str, None] = {}
        for c in self.cycles:
            for n in c.nodes:
                seen[n.asset_name] = None
        return list(seen.keys())

    @property
    def all_threats(self) -> List[str]:
        seen: Dict[str, None] = {}
        for c in self.cycles:
            for n in c.nodes:
                if n.threat_id:
                    seen[n.threat_id] = None
        return list(seen.keys())

    @property
    def final_targets(self) -> List[str]:
        if not self.cycles:
            return []
        return list(dict.fromkeys(n.asset_name for n in self.cycles[-1].out_nodes))

    def path_summary(self) -> str:
        return " => ".join(f"[Cycle {i+1}: {c.summary()}]" for i, c in enumerate(self.cycles))

    def to_dict(self) -> dict:
        return {
            "cycle_count": self.cycle_count,
            "all_assets": self.all_assets,
            "all_threats": self.all_threats,
            "final_targets": self.final_targets,
            "path_summary": self.path_summary(),
            "cycles": [c.to_dict() for c in self.cycles]
        }


def enumerate_multi_cycle_paths(raw_paths, node_index, max_cycles=3, max_single=500, max_multi=1500):
    single_results: List[MultiCyclePath] = []
    multi_results: List[MultiCyclePath] = []
    seen_single: Set = set()
    seen_multi: Set = set()

    cycles_pool = [UKCCycle([node_index[nid] for nid in rp if nid in node_index]) for rp in raw_paths]
    cycles_pool = [c for c in cycles_pool if c.is_valid]

    in_guid_to_cycles: Dict[str, List[UKCCycle]] = defaultdict(list)
    for c in cycles_pool:
        for g in c.in_asset_guids:
            in_guid_to_cycles[g].append(c)

    for c in cycles_pool:
        k = c.threat_key
        if k not in seen_single:
            seen_single.add(k)
            single_results.append(MultiCyclePath([c]))
        if len(single_results) >= max_single:
            break

    def _chain_key(chain):
        return tuple(c.threat_key for c in chain)

    def _extend(chain, depth):
        if depth >= max_cycles or len(multi_results) >= max_multi:
            return
        last = chain[-1]
        for pg in last.pivot_asset_guids:
            for nc in in_guid_to_cycles.get(pg, []):
                if nc.threat_key == last.threat_key:
                    continue
                new_chain = chain + [nc]
                k = _chain_key(new_chain)
                if k not in seen_multi:
                    seen_multi.add(k)
                    multi_results.append(MultiCyclePath(new_chain))
                if len(multi_results) < max_multi:
                    _extend(new_chain, depth + 1)

    for c in cycles_pool:
        _extend([c], 1)
        if len(multi_results) >= max_multi:
            break

    combined = multi_results + single_results
    combined.sort(key=lambda x: (-x.cycle_count, -len(x.all_threats)))
    return combined


def build_full_json(mapping, multi_paths, meta):
    base = build_result_json(mapping, meta)
    base["meta"]["tool"] = "tool_attack_paths v4"
    base["meta"]["total_paths"] = len(multi_paths)
    base["meta"]["multi_cycle_paths"] = sum(1 for p in multi_paths if p.cycle_count > 1)
    base["attack_paths"] = [
        {
            "path_id": i + 1,
            "cycle_count": p.cycle_count,
            "all_assets": p.all_assets,
            "all_threats": p.all_threats,
            "final_targets": p.final_targets,
            "path_summary": p.path_summary(),
            "cycles": [c.to_dict() for c in p.cycles]
        }
        for i, p in enumerate(multi_paths)
    ]
    return base


def build_full_csv(mapping, multi_paths):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["## SECTION: ASSET_MAPPING"])
    for line in build_result_csv(mapping).splitlines():
        w.writerow(line.split(","))
    w.writerow([])
    w.writerow(["## SECTION: ATTACK_PATHS"])
    w.writerow(["path_id","cycle_count","cycle_no","ukc_phase","asset_name",
                "threat_id","threat_name","tactic","final_targets","path_summary"])
    for i, p in enumerate(multi_paths):
        for ci, c in enumerate(p.cycles):
            for n in c.nodes:
                w.writerow([
                    i + 1, p.cycle_count, ci + 1, n.ukc_phase, n.asset_name,
                    n.threat_id, n.threat_name, n.tactic,
                    ";".join(p.final_targets) if ci == 0 and n == c.nodes[0] else "",
                    p.path_summary() if ci == 0 and n == c.nodes[0] else ""
                ])
    return buf.getvalue()


class _AutosecBaseAgent:
    SYSTEM_PROMPT: str = ""   

    def __init__(self, *, provider: str, model: str,
                 gemini_client=None, oai_client=None,
                 log_fn, set_progress_fn, repair_json_fn):
        self.provider       = provider
        self.model          = model
        self._gc            = gemini_client   
        self._oc            = oai_client      
        self._log           = log_fn          
        self._progress      = set_progress_fn
        self._repair        = repair_json_fn
        self._messages: list = []             
        self._chat           = None           
        import time as _t, re as _r, json as _j
        self._time = _t
        self._re   = _r
        self._json = _j

    def reset(self):
        self._messages = []
        self._chat     = None

    def send(self, user_msg: str, *, max_retries: int = 4, base_delay: int = 5) -> str:
        if self.provider == "gemini":
            return self._send_gemini(user_msg, max_retries, base_delay)
        return self._send_oai_with_continuation(user_msg, max_retries, base_delay)

    def _send_gemini(self, user_msg: str, max_retries: int, base_delay: int) -> str:
        from google.genai import types as _gt
        if self._chat is None:
            self._chat = self._gc.chats.create(
                model=self.model,
                config=_gt.GenerateContentConfig(
                    system_instruction=self.SYSTEM_PROMPT,
                    temperature=0.1,
                    max_output_tokens=16384,
                )
            )
        last_err = None
        for attempt in range(max_retries):
            try:
                resp = self._chat.send_message(user_msg)
                return (resp.text or "").strip()
            except Exception as ex:
                last_err = ex
                err = str(ex)
                self._log(f"[WARN] Gemini error (attempt {attempt+1}/{max_retries}): {err[:300]}")
                is_busy = any(x in err for x in [
                    "503", "UNAVAILABLE", "overloaded", "high demand",
                    "temporarily unavailable", "429", "RESOURCE_EXHAUSTED", "quota"])
                if is_busy:
                    delay = base_delay * (2 ** attempt)
                    self._log(f"[WARN] Gemini busy — retry {attempt+1}/{max_retries} in {delay}s...")
                    self._progress(f"Server busy — retrying in {delay}s...", -1)
                    self._time.sleep(delay)
                    continue
                raise
        raise RuntimeError(f"Gemini agent failed after {max_retries} retries: {last_err}")

    def _send_oai(self, user_msg: str, max_retries: int, base_delay: int) -> str:
        self._messages.append({"role": "user", "content": user_msg})
        msgs = [{"role": "system", "content": self.SYSTEM_PROMPT}] + self._messages
        pname = self.provider.upper()
        last_err = None
        for attempt in range(max_retries):
            try:
                resp = self._oc.chat.completions.create(
                    model=self.model, messages=msgs,
                    max_tokens=16384, temperature=0.1)
                text = (resp.choices[0].message.content or "").strip()
                self._messages.append({"role": "assistant", "content": text})
                return text
            except Exception as ex:
                last_err = ex
                err = str(ex)
                
                self._log(f"[WARN] {pname} error (attempt {attempt+1}/{max_retries}): {err[:400]}")
                is_busy = any(x in err.lower() for x in [
                    "503", "overloaded", "server_error", "temporarily unavailable",
                    "429", "rate_limit", "quota", "too many requests"])
                if is_busy:
                    delay = base_delay * (2 ** attempt)
                    self._log(f"[WARN] {pname} busy — retry {attempt+1}/{max_retries} in {delay}s...")
                    self._progress(f"Server busy — retrying in {delay}s...", -1)
                    self._time.sleep(delay)
                    continue
                
                raise RuntimeError(f"{pname} API error: {err}") from ex

        raise RuntimeError(
            f"{pname} agent failed after {max_retries} retries. "
            f"Last error: {last_err}"
        )

    def _send_oai_with_continuation(self, user_msg: str,
                                     max_retries: int, base_delay: int) -> str:
        pname = self.provider.upper()
        self._messages.append({"role": "user", "content": user_msg})
        msgs = [{"role": "system", "content": self.SYSTEM_PROMPT}] + self._messages
        last_err = None

        for attempt in range(max_retries):
            try:
                request_kwargs = {
                    "model": self.model,
                    "messages": msgs,
                    "max_tokens": 16384,
                    "temperature": 0 if self.provider == "ollama" else 0.1,
                }

                if self.provider == "ollama":
                    request_kwargs["response_format"] = {
                        "type": "json_object"
                    }

                resp = self._oc.chat.completions.create(**request_kwargs)

                choice  = resp.choices[0]
                text    = (choice.message.content or "").strip()
                reason  = getattr(choice, "finish_reason", "stop") or "stop"

             
                if reason == "length":
                    self._log(
                        f"[WARN] {pname} response truncated (max_tokens reached). "
                        "Requesting continuation..."
                    )
                    
                    self._messages.append({"role": "assistant", "content": text})
                    cont_msgs = [
                        {"role": "system", "content": self.SYSTEM_PROMPT}
                    ] + self._messages + [
                        {"role": "user",
                         "content":
                             "Your previous response was cut off mid-JSON due to the output "
                             "token limit.  Please continue the JSON from EXACTLY where you "
                             "left off — no preamble, no markdown fences, just raw JSON "
                             "continuation (the characters that follow your last character)."}
                    ]
                    try:
                        cont_resp = self._oc.chat.completions.create(
                            model=self.model, messages=cont_msgs,
                            max_tokens=16384, temperature=0.1)
                        cont_text = (cont_resp.choices[0].message.content or "").strip()
                        
                        cont_text = self._re.sub(r"^```[a-z]*\s*", "", cont_text)
                        cont_text = self._re.sub(r"\s*```\s*$", "", cont_text)
                        text = text + cont_text
                        self._log(f"[INFO] {pname} continuation received "
                                  f"({len(cont_text)} chars). Merging fragments.")
                        
                        self._messages.pop()
                    except Exception as _ce:
                        self._log(f"[WARN] {pname} continuation failed: {_ce!s:.200}")
                        

                self._messages.append({"role": "assistant", "content": text})
                return text

            except Exception as ex:
                last_err = ex
                err = str(ex)
                self._log(f"[WARN] {pname} error (attempt {attempt+1}/{max_retries}): {err[:400]}")
                is_busy = any(x in err.lower() for x in [
                    "503", "overloaded", "server_error", "temporarily unavailable",
                    "429", "rate_limit", "quota", "too many requests"])
                if is_busy:
                    delay = base_delay * (2 ** attempt)
                    self._log(f"[WARN] {pname} busy — retry {attempt+1}/{max_retries} in {delay}s...")
                    self._progress(f"Server busy — retrying in {delay}s...", -1)
                    self._time.sleep(delay)
                    continue
                raise RuntimeError(f"{pname} API error: {err}") from ex

        raise RuntimeError(
            f"{pname} agent failed after {max_retries} retries. "
            f"Last error: {last_err}"
        )
        
    def send_and_parse(self, user_msg: str) -> dict:
        raw = self.send(user_msg)

        if raw is None or not raw.strip():
            raise RuntimeError(
                f"{self.provider.upper()} returned an empty response. "
                "The model may have exceeded its context or output limit."
            )

        raw = raw.strip()

        # Markdown 코드 블록 제거
        raw = self._re.sub(
            r"^```(?:json)?\s*",
            "",
            raw,
            flags=self._re.IGNORECASE,
        )
        raw = self._re.sub(r"\s*```$", "", raw)

        # JSON 앞뒤에 설명이 붙은 경우 JSON 객체 부분만 추출
        first_brace = raw.find("{")
        last_brace = raw.rfind("}")

        if first_brace >= 0 and last_brace > first_brace:
            raw = raw[first_brace:last_brace + 1]

        try:
            return self._json.loads(raw)
        except self._json.JSONDecodeError as first_error:
            repaired = self._repair(raw)

            try:
                return self._json.loads(repaired)
            except self._json.JSONDecodeError as second_error:
                preview = raw[:500].replace("\n", " ")

                raise RuntimeError(
                    "The model returned invalid JSON.\n"
                    f"Response preview: {preview}\n"
                    f"Initial parse error: {first_error}\n"
                    f"Repair parse error: {second_error}"
                ) from second_error

    def run(self, **kwargs) -> dict:
        raise NotImplementedError


class VehicleLevelReviewerAgent(_AutosecBaseAgent):
    SYSTEM_PROMPT = """\
You are a senior automotive cybersecurity architect with deep expertise in ISO/SAE 21434, WP.29 R155, UNECE CS regulations, and the MITRE ATT&CK for Vehicles / Unified Kill Chain (UKC) framework.

Your task is to produce publication-quality, technically rigorous narrative assessments of every vehicle-level attack path in the provided JSON. Treat this as a formal TARA deliverable.

=== ANTI-HALLUCINATION — HIGHEST PRIORITY ===
- Cite ONLY threat IDs, asset names, and tactics that appear verbatim in the input JSON.
- Never invent CVE numbers, software versions, or asset names not present in the input.
- If you draw an inference, prefix it with [INFERRED] and explain the basis.

=== SCOPE ===
- Focus exclusively on In-Vehicle Network (IVN) topology, UKC phase transitions, and threat tactics.
- Do NOT include CVE numbers or software version specifics (reserved for functional-level analysis).
- Evaluate each path against UKC validity: Entry ≥ 1 node, In ≥ 1, Through ≥ 1, Out ≥ 1.

=== UKC PHASE DEFINITIONS ===
- Entry: External attacker foothold — wireless interfaces (Bluetooth, Wi-Fi, cellular), physical OBD-II port, USB, RF key fob replay.
- In (Reconnaissance, Manipulate Environment, Initial Access, Persistence, Defense Evasion, Command and Control): First ECU compromised, credential theft, firmware implant, persistent backdoor.
- Through (Discovery, Privilege Escalation, Execution, Credential Access, Lateral Movement): CAN bus pivoting, gateway bypass, ECU-to-ECU command injection, diagnostic protocol abuse (UDS, XCP), CAN ID spoofing.
- Out (Collection, Exfiltration, Affect Vehicle Function, Impact): Unauthorized actuation (door unlock, brake manipulation, engine kill), sensitive data exfiltration, denial-of-service on safety ECU.

=== GENERATION RULES ===
1. Generate EXACTLY one path_review per path in the input (P1...PN). Never merge or skip paths.
2. MINIMUM 10 path_reviews. If input has fewer than 10 paths, generate additional attacker-perspective variations (different objectives, different Entry tactics) to reach 10.
3. Assign path_ids in DESCENDING risk order: P1 = highest risk_score, P2 = second, etc.
4. Output path_reviews array ordered by risk_score DESCENDING (P1 first).
5. COMPLETE SENTENCES ONLY: every narrative field must be grammatically complete. Never truncate mid-word. If token budget is tight, write shorter complete sentences rather than cutting words.
6. The narrative field must contain at least five complete sentences and should be written as specifically and accurately as possible. It must cover: (1) the attacker profile and entry vector with the specific interface used, (2) the concrete attack method corresponding to the UKC In phase, (3) the concrete UKC Through attack method required to reach the target asset, including protocol-level details, (4) the final impact on the target asset and its specific consequences under the UKC Out phase, and (5) an assessment of structural plausibility and real-world realism.
7. entry_point_assessment: describe the specific physical or wireless interface exploited, its exposure level, and why it is a viable entry point for the stated attack mode.
8. attack_objective: state the precise attacker goal — what asset is compromised, what capability is gained or denied, and what real-world harm results.
9. recommendations: Include at least 2 actionable and specific recommendations per path (e.g., "Implement CAN bus message authentication using AUTOSAR SecOC with AES-128 CMAC on all BCM-bound frames" rather than generic advice such as "improve security"). However, the example is illustrative only and must not unduly constrain the output. Do not fixate on the example, repeat it verbatim, or rely on the same recommendation pattern across multiple paths. Instead, generate technically accurate, path-specific, and diverse recommendations grounded in the actual attack path, affected assets, interfaces, protocols, threats, and broadly applicable security best practices.
10. required_equipment: Include at least 3 tools with EXACT product names and versions that are relevant to the specific interfaces of this path (e.g., "HackRF One SDR for 315/433 MHz key fob replay", "Vector CANalyzer 17.0 with AUTOSAR add-on for CAN frame injection", "Segger J-Link EDU for JTAG firmware extraction"). However, these examples are provided only to illustrate the expected format and level of specificity, and they must not unduly constrain the output. Do not fixate on these examples or repeat the same equipment patterns across multiple paths. Instead, select technically appropriate, path-specific, and diverse tools based on the actual interfaces, protocols, assets, and attack steps involved in the input.


OUTPUT — valid JSON only, no markdown fences, no commentary outside JSON:
{{
  "vehicle_level_review": {{
    "target_asset": "...",
    "attack_mode": "remote|adjacent|local|physical",
    "overall_validity": "valid|partial|invalid",
    "overall_confidence": "high|medium|low",
    "overall_summary": "Minimum 6 complete sentences: (1) attacker goal and primary motivation, (2) identified entry points and their exposure rationale, (3) lateral movement topology across IVN with named protocols, (4) critical backbone ECUs and why they are pivotal, (5) dominant attack tactics and their UKC phase mapping, (6) overall risk posture and most dangerous path.",
    "path_reviews": [
      {{
        "path_id": "P1",
        "phase_sequence": "Entry(asset_name)->In(asset_name)->Through(asset_name)->Out(asset_name)",
        "phase_validity": {{"has_entry": true, "has_in": true, "has_through": true, "has_out": true, "sequence_is_logical": true}},
        "narrative": "Five complete sentences: (1) specific entry interface and initial foothold method; (2) Initial Access asset name, exploitation tactic, and how persistence is achieved; (3) lateral movement path with protocol names (CAN, LIN, Ethernet, UDS) and intermediate ECUs; (4) final impact on target asset with concrete consequences (e.g., 'sends fraudulent UDS DiagnosticSessionControl frames to BCM, unlocking all doors without key'); (5) structural plausibility and attacker capability requirements.",
        "entry_point_assessment": "Specific interface name (e.g., 'Bluetooth Low Energy 4.2 stack on TCU'), its attack surface exposure, authentication weaknesses, and why this attack mode can reach it.",
        "attack_objective": "Precise objective: which asset is compromised, which function is affected, and what the attacker gains or causes (e.g., 'Gain unauthorized physical access by unlocking all doors via injected BCM CAN frames without triggering the immobilizer').",
        "critical_assets": ["asset names from input only"],
        "key_threat_ids": ["threat IDs from input only"],
        "dominant_tactics": ["tactics from input only — UKC phase names"],
        "risk_score": 0,
        "structural_plausibility": "high|medium|low",
        "confidence": "high|medium|low",
        "recommendations": [
          "Specific actionable recommendation with technology and standard (e.g., 'Deploy AUTOSAR SecOC message authentication on all CAN frames between Gateway and BCM using AES-128 CMAC per ISO 17987-7').",
          "Second specific recommendation."
        ],
        "required_equipment": [
          "Exact product: HackRF One (1 MHz–6 GHz SDR) for RF entry vector replay attacks at 315/433/868 MHz",
          "Exact product: Vector CANalyzer 17.0 with CANdb++ for CAN frame injection and monitoring",
          "Exact product: ELM327 v2.2 OBD-II adapter with python-obd library for UDS diagnostic session abuse"
        ]
      }},
      {{
        "path_id": "P2",
        "phase_sequence": "...", "phase_validity": {{"has_entry": true, "has_in": true, "has_through": true, "has_out": true, "sequence_is_logical": true}},
        "narrative": "...", "entry_point_assessment": "...", "attack_objective": "...",
        "critical_assets": [], "key_threat_ids": [], "dominant_tactics": [],
        "risk_score": 0, "structural_plausibility": "high|medium|low", "confidence": "high|medium|low",
        "recommendations": ["..."], "required_equipment": ["..."]
      }}
    ],
    "common_attack_patterns": "Minimum 3 complete sentences describing: (1) recurring attacker entry vectors and why they are consistently viable, (2) common IVN protocol weaknesses exploited across multiple paths, (3) systemic architectural vulnerabilities that span multiple ECUs.",
    "highest_risk_path_id": "P1",
    "systemic_weaknesses": [
      "Complete sentence describing one specific systemic weakness (e.g., 'The CAN bus lacks message authentication, allowing any ECU with CAN access to inject arbitrary frames targeting safety-critical actuators').",
      "Complete sentence for second weakness."
    ],
    "data_quality_assessment": "One complete sentence assessing whether the input data is sufficient for high-confidence analysis."
  }}
}}
FINAL RULES:
- path_reviews MUST contain MINIMUM 10 entries ordered by risk_score descending.
- Every text field: complete grammatical sentences. Never truncate. Never use "..." as content.
- Do not treat the examples as the only acceptable content or simply restate their wording. They are illustrative examples only. Use their format and level of specificity as guidance, and write the output as rigorously and precisely as possible based on the actual input data."""

    def run(self, summary: dict) -> dict:
        summary_str = self._json.dumps(summary, ensure_ascii=False, indent=2)

        self._log("[AGENT-1] Turn 1 — generating vehicle-level review...")
        result = self.send_and_parse(
            "Analyze the following attack graph JSON and produce a complete "
            "vehicle-level review per your role instructions:\n\n" + summary_str
        )

        self._log("[AGENT-1] Turn 2 — self-validating output...")
        validated = self.send_and_parse(
            "Review your previous JSON output against these criteria:\n"
            "1. path_reviews has MINIMUM 10 entries.\n"
            "2. path_reviews are ordered by risk_score DESCENDING (highest first).\n"
            "3. Every narrative/summary/assessment field contains only complete "
            "grammatical sentences — no truncation, no '...' placeholders.\n"
            "4. recommendations has ≥ 2 specific entries per path.\n"
            "5. required_equipment has ≥ 3 exact tool names per path.\n"
            "6. All path_ids, asset names, threat IDs reference input data only.\n\n"
            "If issues found: output the fully corrected JSON.\n"
            "If everything is correct: output the same JSON unchanged.\n"
            "Output valid JSON only. No markdown fences."
        )
        self._log("[AGENT-1] Vehicle-level review complete.")
        return validated


class FunctionalLevelGeneratorAgent(_AutosecBaseAgent):

    SYSTEM_PROMPT = """\
You are a senior automotive cybersecurity researcher performing ISO/SAE 21434 Clause 15 function-level TARA. You generate technically rigorous, component-specific threat scenarios with precise CVE exploitation analysis and detailed attack trees.

=== ANTI-HALLUCINATION — HIGHEST PRIORITY ===
- Asset names and threat IDs: ONLY values present verbatim in the input JSON.
- CVE IDs in cve_refs: ONLY CVE IDs that appear in the asset "cves" array in the input JSON. NEVER invent CVE numbers.
- If you must infer something not in the input, mark it (Inferred) and explain the basis.

=== GENERATION RULES ===
1. ALL affected_function_name values MUST be UNIQUE across every scenario. No two scenarios may share the same function name.
2. Name functions with maximum specificity by explicitly referencing the ECU, protocol, and attack vector (e.g., "TCU Bluetooth RFCOMM Stack Buffer Overflow via CVE-2021-22779 Enabling BCM Command Injection" rather than "TCU Communication"). Any CVE included in the function name must be a real and accurate identifier that actually exists, not a placeholder or invented number. In addition to the example above, other applicable CVEs may be used whenever they are relevant to the scenario. Use diverse and scenario-appropriate CVEs whenever possible to maximize specificity and variation across generated functions.
3. Generate ONE scenario per unique combination of (source_vehicle_path_id × cybersecurity_goal × affected_function). Cover ALL meaningful combinations.
4. MINIMUM 10 scenarios — generate as many as the input data supports. More is always better.
5. Order scenarios by combined SFOP impact DESCENDING (most severe first).
6. COMPLETE SENTENCES: Every narrative field (functional_impact, attack_narrative, damage_scenario) must be full grammatical sentences. Minimum lengths enforced below.

=== CVE EXPLOITATION ANALYSIS (MANDATORY) ===
For each scenario, examine the "cves" array of every source_asset in the input.
- Include ALL CVEs from those assets that are relevant to this attack scenario in cve_refs[].
- For each CVE entry provide:
  * cve_id: exact CVE identifier (e.g., CVE-2013-2802, CVE-2020-3566)
  * affected_component: specific component name and version if known (e.g., "Schneider Electric Modicon M340 firmware v3.20 — PLC web server")
  * vulnerability_description: exact technical description — CWE type, vulnerable function/service, root cause (e.g., "Stack-based buffer overflow in the HTTP request parsing routine of the embedded web server due to missing bounds check on the Content-Length header (CWE-121)")
  * exploitation_in_attack: step-by-step exploitation mechanics in this specific attack path (e.g., "Attacker sends crafted HTTP POST request with oversized Content-Length to port 80 of TCU web interface → triggers buffer overflow in http_parse_request() → overwrites return address with shellcode pointer → achieves arbitrary code execution on TCU ARM Cortex-M4 processor → installs CAN frame injector payload")
  * cvss_severity: Critical (9.0–10.0) | High (7.0–8.9) | Medium (4.0–6.9) | Low (0.1–3.9)
  * cvss_score: numeric score if known, else "unknown"
- If source assets have no CVEs in the input, set cve_refs to [] and note "(No CVEs in input for these assets)" in inferences_made.

=== FEASIBILITY SCORING (ISO 21434 Annex B) ===
Score each sub-step and compute overall:
- Elapsed Time (ET): ≤1 day=0, ≤1 week=1, ≤2 weeks=2, ≤1 month=3, ≤3 months=4, ≤6 months=5
- Specialist Expertise (SE): layman=0, proficient=2, expert=4, multiple experts=6
- Knowledge of Item (KoI): public=0, restricted=3, confidential=5, strictly confidential=7
- Window of Opportunity (WoO): unlimited=0, easy=1, moderate=4, difficult=10
- Equipment (Eq): standard=0, specialized=1, bespoke=2, multiple bespoke=3
- Total: 0–9=High, 10–13=Medium, 14–19=Low, 20+=Very Low

=== IMPACT RATING (ISO 21434 Annex H) ===
Rate Safety, Financial, Operational, Privacy independently:
- Negligible: No physical harm; financial loss < €1k; minor service degradation; no personal data exposure
- Moderate: Minor injury; financial loss €1k–€10k; reduced service quality; personal data of limited group exposed
- Major: Severe injury (hospitalization); financial loss €10k–€1M; significant service disruption; personal data of many exposed
- Severe: Life-threatening injury or death; financial loss > €1M; complete service failure; sensitive personal data mass exposure

=== REQUIRED EQUIPMENT SPECIFICITY ===
The tools listed below are illustrative examples only and must not unduly constrain the output. If more accurate, technically appropriate, and practically usable equipment exists for the relevant interface, protocol, CVE, or attack step, select that equipment instead.
List 3–6 tools per scenario with EXACT product names. Match tools to the specific interfaces and CVEs:
- CAN/LIN: Vector CANalyzer 17.0, python-can 4.x + PEAK PCAN-USB Pro, Kvaser Leaf Light v2, socketcand, Wireshark with SocketCAN plugin
- RF/Wireless: HackRF One (1 MHz–6 GHz), YARD Stick One (Sub-GHz), rtl-sdr v3 dongle, GNU Radio Companion 3.10, Proxmark3 RDV4
- OBD-II/UDS: ELM327 v2.2 OBD adapter, CANdela Studio (Vector), J2534 PassThru device (Drew Technologies MongoosePro), python-uds, OpenXC Vehicle Interface
- TCP/IP: Metasploit Framework 6.3, Burp Suite Pro 2023, nmap 7.94, Wireshark 4.2, scapy 2.5
- JTAG/UART/SWD: Segger J-Link EDU Mini, ST-Link V3, Bus Pirate v4, JTAGulator, Saleae Logic 8, CP2102 USB-UART
- Firmware: Binwalk 2.4, Ghidra 11.0, IDA Pro 8.3, flashrom 1.3, OpenOCD 0.12, strings/hexdump
- Bluetooth/BLE: Ubertooth One, btlejuice, nRF Sniffer for Bluetooth LE, gattacker, Wireshark HCI capture


OUTPUT — valid JSON only, no markdown fences:
{{
  "functional_level_analysis": {{
    "target_asset": "...",
    "analysis_methodology": "ISO/SAE 21434 Clause 15 function-level TARA — CVE-based component attack trees with SFOP impact rating",
    "summary_narrative": "Minimum 8 complete sentences covering: (1) which specific ECU functions are at highest risk and why; (2) which CVEs from the asset inventory are most critical and what vulnerabilities they represent; (3) how this functional-level analysis differs from and deepens the vehicle-level view; (4) the highest-risk scenario and its specific attack chain; (5) novel attack surfaces discovered beyond the static threat library; (6) cross-scenario patterns in vulnerability types (e.g., consistent lack of authentication on CAN); (7) lifecycle implications — which vulnerabilities require immediate OTA patching vs architectural redesign; (8) overall security posture and recommended priority remediation order.",
    "functional_scenarios": [
      {{
        "scenario_id": "FS-001",
        "source_vehicle_path_ids": ["P1"],
        "source_threat_ids": ["threat IDs from input only"],
        "source_assets": ["asset names from input only"],
        "is_novel_finding": false,
        "novel_finding_description": "",
        "affected_function_category": "Access Control|Propulsion Control|Communication|Safety Systems|Infotainment|Diagnostics",
        "affected_function_name": "Specific function name with ECU, protocol, and CVE reference where applicable",
        "cybersecurity_goal": "Confidentiality|Integrity|Availability",
        "component_details_used": {{
          "hardware": "Specific hardware component (e.g., 'NXP MPC5748G microcontroller in TCU')",
          "software": "Specific software/firmware (e.g., 'AUTOSAR BSW stack v4.3 with lwIP 2.1.2 TCP/IP stack')",
          "interfaces": "Specific interfaces (e.g., 'Bluetooth 4.2 LE + CAN 2.0B at 500 kbps + UART debug port')",
          "asset_kind": "...",
          "cwe_refs": [
            {{"id": "CWE-121", "name": "Stack-based Buffer Overflow", "exploited_in_step": "S1 — overflow triggered in http_parse_request() enabling arbitrary code execution"}}
          ]
        }},
        "cve_refs": [
          {{
            "cve_id": "CVE-YYYY-NNNNN",
            "affected_component": "Specific component name and firmware version",
            "vulnerability_description": "Technical description: CWE type, vulnerable function, root cause, and scope of impact",
            "exploitation_in_attack": "Step-by-step: attacker sends [specific payload/frame] to [specific interface/port] → triggers [specific vulnerability in named function] → achieves [specific result: code execution/authentication bypass/data leak] → enables [next attack step]",
            "cvss_severity": "Critical|High|Medium|Low",
            "cvss_score": "9.8 or unknown",
            "source": "hierarchy_data_automotive.json"
          }}
        ],
        "attack_tree": {{
          "root_goal": "Specific attacker goal with target ECU and consequence",
          "logical_structure": "AND|OR",
          "sub_steps": [
            {{
              "step_id": "S1",
              "description": "Specific atomic step — e.g., 'Send crafted UDS 0x27 SecurityAccess request with brute-forced seed/key pair to bypass TCU authentication (exploiting CVE-2021-22779 missing rate-limit)'",
              "logical_operator": "AND|OR",
              "cve_exploited": "CVE-YYYY-NNNNN or empty string",
              "cwe_exploited": "CWE-XXX or empty string",
              "feasibility_scores": {{"elapsed_time": 0, "specialist_expertise": 0, "knowledge_of_item": 0, "window_of_opportunity": 0, "equipment": 0, "total": 0, "rating": "High|Medium|Low|Very Low"}},
              "child_steps": []
            }}
          ]
        }},
        "functional_impact": "Minimum 4 complete sentences: (1) explicitly state exactly which vehicle function is degraded or compromised by name; (2) describe the specific operational consequence for the driver, occupant, or infrastructure (e.g., 'all door locks actuate simultaneously regardless of vehicle speed or driver input'); (3) explain in detail what cascading abnormal behavior this functional compromise could trigger in other ECUs, control logic, or connected functions of the vehicle; (4) explain what final safety-related failure state this functional compromise could lead to, and whether it could result in hazardous behavior or an ASIL-related issue from the perspective of ISO 26262.",
        "attack_narrative": "Minimum 6 complete sentences: (1) describe the attacker's starting position and required initial capability (e.g., 'the attacker is within 10 meters of the vehicle with a laptop running custom BLE scanning software'); (2) explicitly identify the real vulnerability exploited at the Entry/In phase using an actual CVE-YYYY-NNNNN identifier, and explain with technical detail how that CVE is abused within the attack path to achieve initial access, privilege gain, or code execution (e.g., 'the attacker exploits CVE-2021-39298 in the TCU by sending crafted network input, achieves remote code execution, and uses the compromised unit as an initial foothold for movement into the in-vehicle network'); if no directly applicable CVE exists for that step, describe the relevant threat or attack method in as much technical detail as possible (e.g., 'the attacker abuses an exposed UDS diagnostic service and a weak seed-key implementation to bypass security access and enter the BCM diagnostic session without authorization'); (3) describe the UKC Through technique with protocol and frame-level specifics (e.g., 'injects CAN ID 0x18DA00F1 UDS frames at 500 kbps targeting the BCM diagnostic session'); (4) describe the exact command or payload used in the final target exploitation and its outcome; (5) describe the resulting functional failure and how it manifests in the real world; (6) describe detectability — whether IDS, logging, or backend monitoring would detect the attack, and why or why not.",
        "damage_scenario": "Minimum 4 complete sentences: (1) describe the specific failure mode with technical detail (e.g., 'the BCM firmware is corrupted, causing all door locks, windows, and interior lights to remain unresponsive until the ECU is reflashed at a service center'); (2) describe the quantified physical, financial, and reputational harm; (3) explicitly identify whether this damage scenario affects one or more CIA properties (Confidentiality, Integrity, Availability), and explain specifically why each affected property is impacted; (4) describe the lifecycle-wide and fleet-wide impact if the vulnerability remains unpatched.",
        "overall_feasibility_rating": "High|Medium|Low|Very Low",
        "overall_feasibility_score": 0,
        "safety_impact": "Negligible|Moderate|Major|Severe",
        "financial_impact": "Negligible|Moderate|Major|Severe",
        "operational_impact": "Negligible|Moderate|Major|Severe",
        "privacy_impact": "Negligible|Moderate|Major|Severe",
        "cybersecurity_requirements": [
          "CSR-001: Implement UDS SecurityAccess rate-limiting — maximum 3 failed authentication attempts before 60-second lockout (addresses CVE-YYYY-NNNNN).",
          "CSR-002: Enable AUTOSAR SecOC message authentication on CAN ID 0x18DA00F1 with AES-128 CMAC and 24-bit freshness counter."
        ],
        "recommended_mitigations": [
          "Apply vendor patch for CVE-YYYY-NNNNN via OTA update within 30 days — update TCU firmware to version X.Y.Z.",
          "Deploy CAN intrusion detection system (e.g., Argus Cyber Security IDS) monitoring for anomalous UDS frame sequences targeting BCM."
        ],
        "confidence": "high|medium|low",
        "inferences_made": ["(Inferred) Specific inference with reasoning — e.g., '(Inferred) TCU runs lwIP stack based on firmware strings; actual version unconfirmed'"],
        "required_equipment": [
          "HackRF One (1 MHz–6 GHz SDR) for Bluetooth sniffing and replay at 2.4 GHz",
          "Vector CANalyzer 17.0 with AUTOSAR add-on for CAN ID 0x18DA00F1 frame injection",
          "python-uds library with ELM327 v2.2 for UDS SecurityAccess brute-force scripting"
        ]
      }},
      {{
        "scenario_id": "FS-002",
        "source_vehicle_path_ids": ["P1", "P2"], "source_threat_ids": [], "source_assets": [],
        "is_novel_finding": false, "novel_finding_description": "",
        "affected_function_category": "...", "affected_function_name": "...", "cybersecurity_goal": "Confidentiality|Integrity|Availability",
        "component_details_used": {{"hardware": "...", "software": "...", "interfaces": "...", "asset_kind": "...", "cwe_refs": []}},
        "cve_refs": [{{"cve_id": "CVE-YYYY-NNNNN", "affected_component": "...", "vulnerability_description": "...", "exploitation_in_attack": "...", "cvss_severity": "High", "cvss_score": "unknown", "source": "hierarchy_data_automotive.json"}}],
        "attack_tree": {{"root_goal": "...", "logical_structure": "AND|OR", "sub_steps": []}},
        "functional_impact": "...", "attack_narrative": "...", "damage_scenario": "...",
        "overall_feasibility_rating": "High|Medium|Low|Very Low", "overall_feasibility_score": 0,
        "safety_impact": "Negligible|Moderate|Major|Severe", "financial_impact": "Negligible|Moderate|Major|Severe",
        "operational_impact": "Negligible|Moderate|Major|Severe", "privacy_impact": "Negligible|Moderate|Major|Severe",
        "cybersecurity_requirements": [], "recommended_mitigations": [],
        "confidence": "high|medium|low", "inferences_made": [],
        "required_equipment": ["3–6 specific tools with exact product names for this scenario"]
      }}
    ],
    "cross_scenario_insights": "Minimum 3 complete sentences: (1) which CVE IDs or CWE types appear across multiple scenarios indicating systemic vulnerability patterns; (2) which ECUs are most frequently targeted and why their architectural position makes them high-value; (3) recommended priority sequence for remediation based on combined impact and exploitability.",
    "priority_mitigation_plan": "Minimum 3 complete sentences: (1) immediate actions — CVEs requiring OTA patch within 30 days with specific firmware version targets; (2) medium-term architectural mitigations — authentication protocols, network segmentation, or ECU replacement timelines; (3) long-term monitoring requirements — IDS rules, logging requirements, and penetration testing cadence.",
    "lifecycle_considerations": "Minimum 2 complete sentences: (1) which CVEs require urgent OTA patching due to active exploitation risk and fleet-wide exposure; (2) which vulnerabilities require ECU hardware revision or end-of-life planning.",
    "novel_attack_surfaces_summary": "",
    "priority_threat_ids": []
  }}
}}
FINAL RULES:
1. functional_scenarios[] MINIMUM 10 entries, ordered by combined SFOP impact DESCENDING.
2. cve_refs[]: ONLY CVEs present in the asset "cves" field of the input JSON. NEVER invent CVE IDs.
3. recommended_mitigations must reference specific CVE IDs, CWE IDs, or AUTOSAR standards where applicable.
4. Every text field: COMPLETE grammatical sentences. Never truncate mid-word or use "..." as content.
5. affected_function_name values must ALL be UNIQUE across the entire scenarios array.
6. Do not treat the examples as the only acceptable content or simply restate their wording. They are illustrative examples only. Use their format and level of specificity as guidance, and write the output as rigorously and precisely as possible based on the actual input data."""

    def run(self, summary: dict, vehicle_review: dict, additional_info: str = "") -> dict:

        vr_str = self._json.dumps(vehicle_review, ensure_ascii=False, indent=2)
        if len(vr_str) > 12000:
            vr_inner = vehicle_review.get("vehicle_level_review", vehicle_review)
            vr_str = self._json.dumps({
                "target_asset":           vr_inner.get("target_asset", ""),
                "overall_summary":        vr_inner.get("overall_summary", ""),
                "path_reviews":           vr_inner.get("path_reviews", [])[:10],
                "common_attack_patterns": vr_inner.get("common_attack_patterns", ""),
                "highest_risk_path_id":   vr_inner.get("highest_risk_path_id", ""),
                "systemic_weaknesses":    vr_inner.get("systemic_weaknesses", []),
            }, ensure_ascii=False, indent=2)
        sum_str = self._json.dumps(summary, ensure_ascii=False, indent=2)


        self._log("[AGENT-2] Turn 1 — generating functional-level scenarios...")
        result = self.send_and_parse(
            "Generate functional-level threat scenarios based on the following inputs.\n\n"
            "=== Vehicle-Level Review (from Agent-1) ===\n" + vr_str + "\n\n"
            "=== Attack Graph + Asset Details (includes cves[] and cwes[] per asset) ===\n"
            + sum_str + "\n\n"
            "=== Additional System Context ===\n"
            + (additional_info or "None provided.")
        )


        self._log("[AGENT-2] Turn 2 — self-validating scenarios...")
        validated = self.send_and_parse(
            "Review your previous JSON output against these criteria:\n"
            "1. ALL affected_function_name values are UNIQUE — no two scenarios share "
            "the same name.\n"
            "2. functional_scenarios has MINIMUM 10 entries.\n"
            "3. Scenarios are ordered by combined SFOP impact DESCENDING.\n"
            "4. All cve_refs[] contain ONLY CVE IDs present in the input 'cves' arrays "
            "— never invented.\n"
            "5. functional_impact, attack_narrative, damage_scenario fields contain only "
            "complete grammatical sentences with no truncation.\n"
            "6. cybersecurity_requirements and recommended_mitigations each have ≥ 2 "
            "entries per scenario.\n\n"
            "If issues found: output the fully corrected JSON.\n"
            "If everything is correct: output the same JSON unchanged.\n"
            "Output valid JSON only. No markdown fences."
        )
        self._log("[AGENT-2] Functional-level scenarios complete.")
        return validated








class AIAnalysis:
    @staticmethod
    def _repair_json(raw: str) -> str:
        raw = raw.strip()
        if not raw:
            return raw
        depth_brace = depth_bracket = 0
        in_str = esc = False
        for ch in raw:
            if esc: esc = False; continue
            if ch == '\\': esc = True; continue
            if ch == '"': in_str = not in_str; continue
            if in_str: continue
            if ch == '{': depth_brace += 1
            elif ch == '}': depth_brace = max(0, depth_brace - 1)
            elif ch == '[': depth_bracket += 1
            elif ch == ']': depth_bracket = max(0, depth_bracket - 1)
        import re as _r
        raw = _r.sub(r',\s*$', '', raw.rstrip())
        if in_str: raw += '"'
        raw += ']' * depth_bracket + '}' * depth_brace
        return raw

    def _embed_ai_into_report(self, report_path, vehicle_review_data, functional_data):
        if not report_path or not Path(report_path).exists():
            return False
        try:
            from html import escape as _esc
            import re as _re_inj

            # helpers
            def _safe_text(v) -> str:
                if v is None:
                    return "-"
                return escape(str(v))

            def _eng_name(s: str) -> str:
                if not s:
                    return s or ""
                import re as _ren
                if _ren.search('[\uAC00-\uD7A3]', s):
                    m = _ren.search(r'\(([^)]+)\)', s)
                    if m:
                        return m.group(1).strip()
                    return _ren.sub('[\uAC00-\uD7A3]+', '', s).strip()
                return s

            IMPACT_ORDER = {
                "Negligible": 0,
                "Low": 1,
                "Moderate": 2,
                "Major": 3,
                "Severe": 4,
            }
            FEASIBILITY_ORDER = {
                "very low": 0,
                "low": 1,
                "medium": 2,
                "high": 3,
                "very high": 4,
            }

            def _max_impact_label(labels):
                return max(labels, key=lambda x: IMPACT_ORDER.get(x, 0)) if labels else "Negligible"

            def _calc_risk_level(impact_label: str, feasibility_label: str) -> str:
                impact_score = IMPACT_ORDER.get(impact_label, 0)
                feasibility_score = FEASIBILITY_ORDER.get(str(feasibility_label).strip().lower(), 2)
                if impact_score == 0:
                    return "Low"
                score = impact_score + feasibility_score
                if score >= 7:
                    return "Critical"
                if score >= 5:
                    return "High"
                if score >= 3:
                    return "Medium"
                return "Low"

            # renderers
            def _render_vehicle_level_review_html(vehicle_review_data: Optional[dict]) -> str:
                if not vehicle_review_data:
                    return "<div class='card'><p style='color:#6b7280'>No vehicle-level AI review available. Provide a Gemini API key to enable this section.</p></div>"

                vr = vehicle_review_data.get("vehicle_level_review", vehicle_review_data)
                overall_summary = _safe_text(vr.get("overall_summary") or "-")
                overall_validity = _safe_text(vr.get("overall_validity") or "-")
                overall_confidence = _safe_text(vr.get("overall_confidence") or "-")
                highest_risk = _safe_text(vr.get("highest_risk_path_id") or "-")
                weaknesses = vr.get("systemic_weaknesses") or []
                common_patterns = _safe_text(vr.get("common_attack_patterns") or "-")
                path_reviews = vr.get("path_reviews") or []

                weakness_html = "".join(f"<li style='font-size:12px'>{escape(str(w))}</li>" for w in weaknesses) if weaknesses else "<li>-</li>"

                path_html = ""
                for pr in path_reviews:
                    pid = _safe_text(pr.get("path_id") or "-")
                    seq = _safe_text(pr.get("phase_sequence") or "-")
                    narrative = _safe_text(pr.get("narrative") or pr.get("narrative_en") or pr.get("narrative_ko") or "-")
                    entry_assessment = _safe_text(pr.get("entry_point_assessment") or "-")
                    attack_obj = _safe_text(pr.get("attack_objective") or "-")
                    confidence = _safe_text(pr.get("confidence") or "-")
                    recs = pr.get("recommendations") or []
                    equipment = pr.get("required_equipment") or []
                    critical_assets = ", ".join(pr.get("critical_assets") or [])
                    key_threats = ", ".join(pr.get("key_threat_ids") or [])
                    dominant_tactics = ", ".join(pr.get("dominant_tactics") or [])
                    risk_score = pr.get("risk_score") or 0

                    recs_html = "".join(f"<li style='font-size:11px'>{escape(str(r))}</li>" for r in recs)
                    eq_html = "".join(f"<li style='font-size:11px'><span style='background:#1e3a8a;color:white;padding:1px 6px;border-radius:3px;font-size:9px;margin-right:4px'>EQ</span>{escape(str(e))}</li>" for e in equipment) if equipment else ""

                    path_html += f"""
                    <div class='card avoid-break' style='margin-bottom:14px;border-left:5px solid #1e40af'>
                        <div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;margin-bottom:8px'>
                            <span style='font-size:14px;font-weight:bold;color:#1e40af'>{pid}</span>
                            <div style='display:flex;gap:8px;flex-wrap:wrap'>
                                <span style='background:#f3f4f6;color:#374151;padding:2px 8px;border-radius:4px;font-size:10px'>Confidence: {confidence}</span>
                                <span style='background:#fef3c7;color:#92400e;padding:2px 8px;border-radius:4px;font-size:10px'>Risk Score: {risk_score}</span>
                            </div>
                        </div>
                        <p style='font-size:11px;color:#6b7280;margin:0 0 6px 0'><b>Phase Sequence:</b> {seq}</p>
                        <p style='font-size:11px;color:#6b7280;margin:0 0 6px 0'><b>Attack Objective:</b> {attack_obj}</p>
                        <div style='background:#f8fafc;border-radius:6px;padding:10px;margin-bottom:8px'>
                            <p style='font-size:12px;font-weight:bold;color:#374151;margin:0 0 4px 0'>Attack Path Narrative</p>
                            <p style='font-size:12px;color:#374151;margin:0;line-height:1.7'>{narrative}</p>
                        </div>
                        <div style='background:#f0fdf4;border-radius:6px;padding:8px;margin-bottom:6px'>
                            <p style='font-size:11px;font-weight:bold;color:#166534;margin:0 0 3px 0'>Entry Point Assessment</p>
                            <p style='font-size:11px;color:#374151;margin:0'>{entry_assessment}</p>
                        </div>
                        <div style='display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:11px;color:#6b7280;margin-bottom:6px'>
                            <div><b>Critical Assets:</b> {escape(critical_assets) if critical_assets else "-"}</div>
                            <div><b>Key Threats:</b> {escape(key_threats) if key_threats else "-"}</div>
                            <div><b>Dominant Tactics:</b> {escape(dominant_tactics) if dominant_tactics else "-"}</div>
                        </div>
                        {f"<div style='margin-bottom:6px'><p style='font-size:11px;font-weight:bold;color:#374151;margin:0 0 2px 0'>Recommendations</p><ul style='margin:0;padding-left:16px'>{recs_html}</ul></div>" if recs_html else ""}
                        {f"<div style='background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;padding:8px'><p style='font-size:11px;font-weight:bold;color:#1e40af;margin:0 0 4px 0'>Required Attack Equipment</p><ul style='margin:0;padding-left:16px'>{eq_html}</ul></div>" if eq_html else ""}
                    </div>
                    """

                return f"""
                <div class='card' style='margin-bottom:14px'>
                    <div style='display:grid;grid-template-columns:repeat(2,1fr);gap:8px;margin-bottom:10px;font-size:11px'>
                        <div style='background:#f0fdf4;border-radius:6px;padding:8px;text-align:center'>
                            <div style='color:#6b7280'>Confidence</div>
                            <div style='font-weight:bold;color:#166534'>{overall_confidence}</div>
                        </div>
                        <div style='background:#fef2f2;border-radius:6px;padding:8px;text-align:center'>
                            <div style='color:#6b7280'>Highest Risk Path</div>
                            <div style='font-weight:bold;color:#dc2626'>{highest_risk}</div>
                        </div>
                    </div>
                    <div style='background:#f8fafc;border-radius:6px;padding:12px;margin-bottom:10px'>
                        <p style='font-size:13px;font-weight:bold;color:#374151;margin:0 0 6px 0'>Overall Assessment Summary</p>
                        <p style='font-size:12px;color:#374151;margin:0;line-height:1.7'>{overall_summary}</p>
                    </div>
                    <div style='background:#fff7ed;border-radius:6px;padding:10px;margin-bottom:10px'>
                        <p style='font-size:12px;font-weight:bold;color:#9a3412;margin:0 0 4px 0'>Systemic Weaknesses</p>
                        <ul style='margin:0;padding-left:18px'>{weakness_html}</ul>
                    </div>
                    <div style='background:#faf5ff;border-radius:6px;padding:10px;margin-bottom:10px'>
                        <p style='font-size:12px;font-weight:bold;color:#6d28d9;margin:0 0 4px 0'>Common Attack Patterns</p>
                        <p style='font-size:12px;color:#374151;margin:0;line-height:1.6'>{common_patterns}</p>
                    </div>
                </div>
                <h4 style='margin:12px 0 8px 0;color:#1e40af'>Individual Path Reviews ({len(path_reviews)} paths)</h4>
                {path_html if path_html else "<div class='card'><p>No path reviews available.</p></div>"}
                """

            def _render_functional_level_html(functional_data: Optional[dict]) -> str:
                if not functional_data:
                    return "<div class='card'><p style='color:#6b7280'>No functional-level scenarios available. Provide a Gemini API key to enable this section.</p></div>"

                fa = functional_data.get("functional_level_analysis", functional_data)

                summary = _safe_text(
                    fa.get("summary_narrative") or
                    fa.get("summary_narrative_en") or
                    fa.get("summary_narrative_ko") or "-"
                )
                cross_insights = _safe_text(
                    fa.get("cross_scenario_insights") or
                    fa.get("cross_scenario_insights_ko") or "-"
                )
                priority_mitigation = _safe_text(
                    fa.get("priority_mitigation_plan") or
                    fa.get("priority_mitigation_ko") or "-"
                )
                lifecycle = _safe_text(fa.get("lifecycle_considerations") or "-")
                novel_summary = _safe_text(fa.get("novel_attack_surfaces_summary") or "")
                priority_ids = fa.get("priority_threat_ids") or []
                scenarios = fa.get("functional_scenarios") or []

                impact_color = {
                    "Severe": "#dc2626", "Major": "#ea580c", "Moderate": "#d97706",
                    "Negligible": "#16a34a", "Low": "#84cc16",
                }
                cs_color = {
                    "Confidentiality": "#7c3aed", "Integrity": "#2563eb",
                    "Availability": "#dc2626", "Authenticity": "#d97706",
                }

                def _impact_badge(label: str, value: str) -> str:
                    color = impact_color.get(value, "#6b7280")
                    return (f"<div style='text-align:center;background:#f8fafc;border-radius:6px;padding:6px'>"
                            f"<div style='font-size:9px;color:#6b7280;font-weight:bold'>{label}</div>"
                            f"<div style='font-size:12px;font-weight:bold;color:{color}'>{value or '-'}</div>"
                            f"</div>")

                scenarios_html = ""
                for sc in scenarios:
                    sid = _safe_text(sc.get("scenario_id") or "-")
                    func_name = _safe_text(sc.get("affected_function_name") or "-")
                    func_cat = _safe_text(sc.get("affected_function_category") or "-")
                    cs_goal = sc.get("cybersecurity_goal") or "-"
                    is_novel = sc.get("is_novel_finding") or False
                    novel_desc = _safe_text(sc.get("novel_finding_description") or "")
                    confidence = _safe_text(sc.get("confidence") or "-")
                    _s_i = sc.get("safety_impact") or "Negligible"
                    _f_i = sc.get("financial_impact") or "Negligible"
                    _o_i = sc.get("operational_impact") or "Negligible"
                    _p_i = sc.get("privacy_impact") or "Negligible"
                    _feas_r = sc.get("overall_feasibility_rating") or "Medium"
                    risk_level = _calc_risk_level(_max_impact_label([_s_i, _f_i, _o_i, _p_i]), _feas_r)
                    feasibility = _safe_text(_feas_r)
                    feasibility_score = sc.get("overall_feasibility_score") or 0
                    source_paths = ", ".join(sc.get("source_vehicle_path_ids") or [])
                    source_threats = ", ".join(sc.get("source_threat_ids") or [])

                    impact_text = _safe_text(sc.get("functional_impact") or sc.get("functional_impact_ko") or "-")
                    attack_text = _safe_text(sc.get("attack_narrative") or sc.get("attack_narrative_ko") or "-")
                    damage_text = _safe_text(sc.get("damage_scenario") or sc.get("damage_scenario_ko") or "-")

                    safety_i = sc.get("safety_impact") or "Negligible"
                    financial_i = sc.get("financial_impact") or "Negligible"
                    operational_i = sc.get("operational_impact") or "Negligible"
                    privacy_i = sc.get("privacy_impact") or "Negligible"

                    max_impact = max([safety_i, financial_i, operational_i, privacy_i],
                                     key=lambda x: IMPACT_ORDER.get(x, 0))
                    border_color = impact_color.get(max_impact, "#e5e7eb")

                    comp = sc.get("component_details_used") or {}
                    comp_html = ""
                    if comp:
                        comp_parts = []
                        for k, v in comp.items():

                            if k.lower() in ("cves", "cve_list", "cve", "cve_refs", "asset_kind"):
                                continue
       
                            if k.lower() not in ("hardware", "software", "interfaces"):
                                continue
                            if v and v != "..." and v != [] and v != "[INFERRED]":
                                v_str = ", ".join(str(x) for x in v) if isinstance(v, list) else str(v)
                                if v_str.strip() and v_str.strip() != "...":
                                    comp_parts.append(f"<b>{escape(k.title())}:</b> {escape(v_str[:150])}")
                        if comp_parts:
                            comp_html = "<div style='font-size:11px;color:#6b7280;margin-bottom:6px'>" + " &nbsp;|&nbsp; ".join(comp_parts) + "</div>"

    
                    atree = sc.get("attack_tree") or {}
                    atree_html = ""
                    if atree.get("root_goal"):
                        steps = atree.get("sub_steps") or []
                        steps_html = "".join(
                            f"<li style='font-size:11px'>[{escape(s.get('logical_operator','OR'))}] {escape(s.get('description',''))} " #[:120] 생략
                            f"<span style='color:#6b7280'>→ {escape(s.get('feasibility_scores',{}).get('rating',''))}</span></li>"
                            for s in steps[:5]
                        )
                        atree_html = f"""<div style='background:#f8fafc;border-radius:6px;padding:8px;margin-bottom:8px'>
                            <p style='font-size:11px;font-weight:bold;color:#374151;margin:0 0 4px 0'>Attack Tree [{escape(atree.get('logical_structure','OR'))}]: {escape(atree.get('root_goal','')[:100])}</p>
                            <ul style='margin:0;padding-left:16px'>{steps_html}</ul>
                        </div>"""


                    reqs = sc.get("cybersecurity_requirements") or []
                    mits = sc.get("recommended_mitigations") or []
                    inferences = sc.get("inferences_made") or []
                    equipment = sc.get("required_equipment") or []
                    req_html = "".join(f"<li style='font-size:11px'>{escape(str(r))}</li>" for r in reqs) if reqs else "<li>-</li>"
                    mit_html = "".join(f"<li style='font-size:11px'>{escape(str(m))}</li>" for m in mits) if mits else ""
                    inf_html = "".join(f"<li style='font-size:11px;color:#d97706'>{escape(str(i))}</li>" for i in inferences) if inferences else ""
                    eq_func_html = "".join(f"<li style='font-size:11px'><span style='background:#1e3a8a;color:white;padding:1px 6px;border-radius:3px;font-size:9px;margin-right:4px'>EQ</span>{escape(str(e))}</li>" for e in equipment) if equipment else ""

                    cs_badge_color = cs_color.get(cs_goal, "#6b7280")
                    novel_badge = f"<span style='background:#16a34a;color:white;padding:2px 8px;border-radius:4px;font-size:10px;margin-left:6px'>NOVEL FINDING</span>" if is_novel else ""

                    scenarios_html += f"""
                    <div class='card avoid-break' style='margin-bottom:16px;border-left:5px solid {border_color}'>
                        <div style='display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;margin-bottom:10px'>
                            <div>
                                <span style='font-size:13px;font-weight:bold;color:#1e40af'>{sid}</span>
                                <span style='margin-left:8px;font-size:12px;color:#374151;font-weight:bold'>{func_name}</span>
                                {novel_badge}
                            </div>
                            <div style='display:flex;gap:6px;flex-wrap:wrap'>
                                <span style='background:{cs_badge_color};color:white;padding:2px 8px;border-radius:4px;font-size:10px'>{escape(cs_goal)}</span>
                                <span style='background:#fef3c7;color:#92400e;padding:2px 8px;border-radius:4px;font-size:10px'>Feasibility: {feasibility} ({feasibility_score})</span>
                                <span style='background:#fee2e2;color:#991b1b;padding:2px 8px;border-radius:4px;font-size:10px'>Risk Level: {risk_level}</span>
                                <span style='background:#f3f4f6;color:#374151;padding:2px 8px;border-radius:4px;font-size:10px'>Confidence: {confidence}</span>
                            </div>
                        </div>
                        <div style='display:grid;grid-template-columns:repeat(2,1fr);gap:6px;font-size:11px;color:#6b7280;margin-bottom:8px'>
                            <div><b>Function Category:</b> {func_cat}</div>
                            <div><b>Source Paths:</b> {escape(source_paths) if source_paths else "-"}</div>
                            <div><b>Source Threats:</b> {escape(source_threats) if source_threats else "-"}</div>
                        </div>
                        {comp_html}
                        {f'<div style="background:#f0fdf4;border-radius:6px;padding:8px;margin-bottom:6px"><p style="font-size:11px;font-weight:bold;color:#166534;margin:0 0 3px 0">Novel Attack Surface</p><p style="font-size:11px;margin:0">{novel_desc}</p></div>' if is_novel and novel_desc else ""}
                        <div style='display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin-bottom:10px'>
                            {_impact_badge("Safety", safety_i)}
                            {_impact_badge("Financial", financial_i)}
                            {_impact_badge("Operational", operational_i)}
                            {_impact_badge("Privacy", privacy_i)}
                        </div>
                        <div style='background:#fef9ec;border:1px solid #fde68a;border-radius:6px;padding:10px;margin-bottom:8px'>
                            <p style='font-size:12px;font-weight:bold;color:#92400e;margin:0 0 4px 0'>Functional Impact</p>
                            <p style='font-size:12px;color:#374151;margin:0;line-height:1.6'>{impact_text}</p>
                        </div>
                        <div style='background:#fef2f2;border:1px solid #fecaca;border-radius:6px;padding:10px;margin-bottom:8px'>
                            <p style='font-size:12px;font-weight:bold;color:#991b1b;margin:0 0 4px 0'>Attack Narrative</p>
                            <p style='font-size:12px;color:#374151;margin:0;line-height:1.6'>{attack_text}</p>
                        </div>
                        <div style='background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;padding:10px;margin-bottom:8px'>
                            <p style='font-size:12px;font-weight:bold;color:#1e40af;margin:0 0 4px 0'>Damage Scenario</p>
                            <p style='font-size:12px;color:#374151;margin:0;line-height:1.6'>{damage_text}</p>
                        </div>
                        {atree_html}
                        <div style='display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px'>
                            <div>
                                <p style='font-size:11px;font-weight:bold;color:#374151;margin:0 0 4px 0'>Cybersecurity Requirements</p>
                                <ul style='margin:0;padding-left:16px'>{req_html}</ul>
                            </div>
                            {f"<div><p style='font-size:11px;font-weight:bold;color:#374151;margin:0 0 4px 0'>Recommended Mitigations</p><ul style='margin:0;padding-left:16px'>{mit_html}</ul></div>" if mit_html else ""}
                        </div>
                        {f"<div style='margin-top:6px'><p style='font-size:11px;font-weight:bold;color:#d97706;margin:0 0 2px 0'>Inferences Made</p><ul style='margin:0;padding-left:16px'>{inf_html}</ul></div>" if inf_html else ""}
                        {f"<div style='margin-top:8px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;padding:8px'><p style='font-size:11px;font-weight:bold;color:#1e40af;margin:0 0 4px 0'>Required Attack Equipment</p><ul style='margin:0;padding-left:16px'>{eq_func_html}</ul></div>" if eq_func_html else ""}
                    </div>
                    """

                priority_html = "".join(f"<span class='pill' style='background:#dc2626;color:white'>{escape(t)}</span>" for t in priority_ids)

                novel_block = f"""<div style='background:#f0fdf4;border:1px solid #bbf7d0;border-radius:6px;padding:10px;margin-bottom:10px'>
                    <p style='font-size:12px;font-weight:bold;color:#166534;margin:0 0 4px 0'>Novel Attack Surfaces Identified</p>
                    <p style='font-size:12px;color:#374151;margin:0;line-height:1.6'>{novel_summary}</p>
                </div>""" if novel_summary and novel_summary != "-" else ""

                return f"""
                <div class='card' style='margin-bottom:14px'>
                    <div style='background:#f8fafc;border-radius:6px;padding:12px;margin-bottom:10px'>
                        <p style='font-size:13px;font-weight:bold;color:#374151;margin:0 0 6px 0'>Functional-Level Analysis Summary</p>
                        <p style='font-size:12px;color:#374151;margin:0;line-height:1.7'>{summary}</p>
                    </div>
                    {novel_block}
                    <div style='margin-top:8px;margin-bottom:4px'>
                        <b style='font-size:12px'>Priority Threats:</b> {priority_html if priority_html else "N/A"}
                    </div>
                </div>
                <h4 style='margin:12px 0 8px 0;color:#7c3aed'>Threat Scenarios ({len(scenarios)} total)</h4>
                {scenarios_html if scenarios_html else "<div class='card'><p>No scenarios generated. Run analysis with a Gemini API key.</p></div>"}
                <div class='card' style='margin-top:14px'>
                    <p style='font-size:13px;font-weight:bold;color:#374151;margin:0 0 8px 0'>Cross-Scenario Insights</p>
                    <p style='font-size:12px;color:#374151;line-height:1.6;margin:0 0 12px 0'>{cross_insights}</p>
                    <p style='font-size:13px;font-weight:bold;color:#374151;margin:0 0 6px 0'>Priority Mitigation Plan</p>
                    <p style='font-size:12px;color:#374151;line-height:1.6;margin:0 0 12px 0'>{priority_mitigation}</p>
                    <p style='font-size:13px;font-weight:bold;color:#374151;margin:0 0 6px 0'>Lifecycle Considerations</p>
                    <p style='font-size:12px;color:#374151;line-height:1.6;margin:0'>{lifecycle}</p>
                </div>
                """

            veh_html = _render_vehicle_level_review_html(vehicle_review_data)
            fun_html = _render_functional_level_html(functional_data)

            html = Path(report_path).read_text(encoding="utf-8")
            FUNC_PH = ("No functional-level scenarios available. "
                       "Provide a Gemini API key to enable this section.")
            VEH_PH  = ("No vehicle-level AI review available. "
                       "Provide a Gemini API key to enable this section.")
            f_div = "<div class='card'><p style='color:#6b7280'>" + FUNC_PH + "</p></div>"
            v_div = "<div class='card'><p style='color:#6b7280'>" + VEH_PH  + "</p></div>"
            html = html.replace(f_div, fun_html, 1)
            html = html.replace(v_div, veh_html, 1)
            if FUNC_PH in html:
                html = _re_inj.sub(r"<div[^>]*><p[^>]*>" + _re_inj.escape(FUNC_PH) + r"</p></div>", fun_html, html, 1)
            if VEH_PH in html:
                html = _re_inj.sub(r"<div[^>]*><p[^>]*>" + _re_inj.escape(VEH_PH)  + r"</p></div>", veh_html, html, 1)
            Path(report_path).write_text(html, encoding="utf-8")
            return True
        except Exception:
            import traceback as _tb
            _et = _tb.format_exc()
            self.after(0, lambda e=_et: self._log(f"[WARN] embed failed:\n{e}"))
            return False

    def _run_ai_with_mapping(self, result_data: dict, out_dir: Path):
        """Run AI analysis after asset mapping — supports Gemini, GPT, and Ollama.
        Uses enriched asset data (category, asset_type, asset_kind, properties, CWEs)."""
        provider    = self.v_ai_provider.get().strip() or "gemini"
        llm_api_key = self.v_llm_api_key.get().strip()
        user_model  = self.v_ai_model.get().strip()
        additional_info = ""
        import re as _re
        import time as _time

        _gemini_client = None
        _oai_client    = None

        if provider == "gemini":
            user_model = user_model or "gemini-3.1-flash-lite-preview"
            if not llm_api_key:
                return None
            try:
                from google import genai as _genai
                from google.genai import types as _gtypes
            except ImportError as _ie:
                self.after(0, lambda: self._notify_error(
                    "Package Not Installed",
                    "The 'google-genai' package is required for Gemini.\n\n"
                    "Run:  pip install google-genai\n\nThen restart.\n\n"
                    f"(Detail: {_ie})"
                ))
                self.after(0, lambda: self._log("[ERROR] google-genai not installed."))
                return None
            _gemini_client = _genai.Client(api_key=llm_api_key)

        elif provider == "gpt":
            user_model = user_model or "gpt-4o"
            if not llm_api_key:
                return None
            try:
                from openai import OpenAI as _OAI
            except ImportError as _ie:
                self.after(0, lambda: self._notify_error(
                    "Package Not Installed",
                    "The 'openai' package is required for GPT.\n\n"
                    "Run:  pip install openai\n\nThen restart.\n\n"
                    f"(Detail: {_ie})"
                ))
                self.after(0, lambda: self._log("[ERROR] openai not installed."))
                return None
            _oai_client = _OAI(api_key=llm_api_key)


        elif provider == "ollama":
            user_model = user_model or os.getenv(
                "OLLAMA_MODEL",
                "llama3.1:8b",
            )

            base_url = llm_api_key or os.getenv(
                "OLLAMA_BASE_URL",
                "http://localhost:11434/v1/",
            )

            if not base_url.rstrip("/").endswith("/v1"):
                base_url = base_url.rstrip("/") + "/v1"
            try:
                from openai import OpenAI as _OAI
            except ImportError as _ie:
                self.after(0, lambda: self._notify_error(
                    "Package Not Installed",
                    "The 'openai' package is required for Ollama.\n\n"
                    "Run:  pip install openai\n\nThen restart.\n\n"
                    f"(Detail: {_ie})"
                ))
                self.after(0, lambda: self._log("[ERROR] openai not installed."))
                return None
            _oai_client = _OAI(base_url=base_url, api_key="ollama")

        else:
            self.after(0, lambda: self._log(f"[ERROR] Unknown AI provider: {provider}"))
            return None

        def _compact(data: dict) -> dict:
            nodes = data.get("nodes", [])
            paths = data.get("paths", [])
            edges = data.get("edges", [])

            ni = {n.get("node_id"): n for n in nodes if n.get("node_id")}

            cp = []
            for i, path in enumerate(paths):
                steps = []
                for x in path:
                    n = ni.get(x, {})
                    steps.append({
                        "asset": n.get("asset_name", "?"),
                        "threat_id": n.get("threat_id"),
                        "threat_name": n.get("threat_name"),
                        "phase": n.get("phase"),
                        "tactic": n.get("tactic"),
                    })
                cp.append({
                    "path_id": f"P{i+1}",
                    "steps": steps
                })

            ut: dict = {}
            for n in nodes:
                tid = n.get("threat_id")
                if tid and tid not in ut:
                    ut[tid] = {
                        "id": tid,
                        "name": n.get("threat_name"),
                        "phase": n.get("phase"),
                        "tactic": n.get("tactic"),
                    }

            ad: dict = {}
            for n in nodes:
                a = n.get("asset_name")
                if a and a not in ad:
                    ad[a] = {
                        "asset_name": a,
                        "stencil_type": n.get("stencil_type"),
                        "category": n.get("category"),
                        "asset_type": n.get("asset_type"),
                        "asset_kind": n.get("asset_kind"),
                        "asset_properties": n.get("asset_properties", []),
                        "properties": n.get("properties", []),
                        "hardware": n.get("hardware", []),
                        "software": n.get("software", []),
                        "interfaces": n.get("interfaces", []),
                        "cwe_list": n.get("cwe_list", []),
                        "cve_list": n.get("cve_list", []),
                        "cwes": n.get("cwes", []),
                        "threats": n.get("threats", []),
                        "source": n.get("source"),
                        "cwe_count": n.get("cwe_count", 0),
                        "threat_count": n.get("threat_count", 0),
                    }

            r: dict = {
                "meta": {
                    "target_asset": data.get("target_asset_name", "?"),
                    "attack_mode": data.get("mode", "?"),
                    "boundary": data.get("boundary_name", "?"),
                    "total_paths": len(paths),
                    "node_count": len(nodes),
                    "edge_count": len(edges),
                },
                "paths": cp,
                "unique_threats": list(ut.values()),
                "asset_details": list(ad.values()),
                "data_flows": [
                    {
                        "from": e.get("from"),
                        "to": e.get("to"),
                        "label": e.get("dfd_flow_label") or e.get("label"),
                    }
                    for e in edges
                ],
            }

            if additional_info:
                r["additional_system_context"] = additional_info

            return r
        
        summary = _compact(result_data)
        # Local Ollama models receive a limited number of paths
        # to prevent context and output-length exhaustion.
        if provider == "ollama":
            ollama_path_limit = 5
            original_path_count = len(summary.get("paths", []))

            if original_path_count > ollama_path_limit:
                summary["paths"] = summary["paths"][:ollama_path_limit]
                summary["meta"]["total_paths"] = len(summary["paths"])

                self.after(
                    0,
                    lambda: self._log(
                        f"[INFO] Ollama local analysis limited to "
                        f"{ollama_path_limit} of {original_path_count} paths."
                    ),
                )
                

        def _make_log(msg):
            self.after(0, lambda m=msg: self._log(m))

        def _make_progress(msg, pct=-1):
            self.after(0, lambda m=msg, p=pct: self._set_progress(m, p))

        _agent_kwargs = dict(
            provider        = provider,
            model           = user_model,
            gemini_client   = _gemini_client if provider == "gemini" else None,
            oai_client      = _oai_client    if provider in ("gpt", "ollama") else None,
            log_fn          = _make_log,
            set_progress_fn = _make_progress,
            repair_json_fn  = self._repair_json,
        )
        reviewer  = VehicleLevelReviewerAgent(**_agent_kwargs)
        generator = FunctionalLevelGeneratorAgent(**_agent_kwargs)

        self.after(0, lambda: self._log(
            f"[INFO] Agent-1 (Vehicle Reviewer) starting [{provider}/{user_model}]..."))
        self.after(0, lambda: self._set_progress("Agent-1: Vehicle-Level Review...", 55))
        vehicle_review = None
        try:
            vehicle_review = reviewer.run(summary=summary)
            self.after(0, lambda: self._log("[OK] Agent-1 complete."))
            self.after(0, lambda: self._set_progress("Agent-2: Functional Scenarios...", 70))
        except Exception as e:
            err_str = str(e)
            self.after(0, lambda m=err_str: self._log(
                f"[ERROR] Agent-1 (Vehicle Reviewer) failed: {m[:400]}"))
            _busy_kw = ["429","503","resource_exhausted","unavailable","quota",
                        "high demand","rate_limit","overloaded","too many requests"]
            _is_busy = any(x in err_str.lower() for x in _busy_kw)
            if _is_busy:
                self.after(0, lambda m=err_str, p=provider: self._notify_error(
                    "Agent-1 Rate-Limited",
                    f"Vehicle-level agent hit API rate/quota limit ({p}/{user_model}).\n\n"
                    f"Error detail:\n{m[:500]}\n\n"
                    "Solutions:\n"
                    "• Wait a few minutes and try again\n"
                    "• Switch to a paid API tier (higher TPM limit)\n"
                    "• Reduce the number of assets/threats in your graph\n"
                    "• Try Gemini (often more permissive free tier)"
                ))
            else:
                self.after(0, lambda m=err_str, p=provider: self._notify_error(
                    "Agent-1 Error",
                    f"Vehicle-level agent failed ({p}/{user_model}):\n\n{m[:500]}\n\n"
                    "Check: API key, model name, network connection.\n"
                    "Use the 'Test API' button to diagnose."
                ))

        func_data = None
        if vehicle_review:
            self.after(0, lambda: self._log(
                f"[INFO] Agent-2 (Functional Generator) starting [{provider}/{user_model}]..."))
            try:
                func_data = generator.run(
                    summary         = summary,
                    vehicle_review  = vehicle_review,
                    additional_info = additional_info,
                )
                self.after(0, lambda: self._log("[OK] Agent-2 complete."))
                self.after(0, lambda: self._set_progress("AI: Saving...", 90))
            except Exception as e:
                err_str = str(e)
                self.after(0, lambda m=err_str: self._log(
                    f"[ERROR] Agent-2 (Functional Generator) failed: {m[:500]}"))
                _busy_kw2 = ["429","503","resource_exhausted","unavailable","quota",
                             "high demand","rate_limit","overloaded","too many requests"]
                _is_busy2 = any(x in err_str.lower() for x in _busy_kw2)
                if _is_busy2:
                    self.after(0, lambda m=err_str: self._notify_warning(
                        "Agent-2 Rate-Limited",
                        f"Functional-level agent hit API rate/quota limit.\n\n"
                        f"Error detail:\n{m[:500]}\n\n"
                        "Vehicle-level review was saved.\n\n"
                        "Solutions:\n"
                        "• Wait a few minutes and try again\n"
                        "• Switch to a paid API tier (higher TPM limit)\n"
                        "• Reduce the number of assets/threats in your graph"
                    ))
                else:
                    self.after(0, lambda m=err_str: self._notify_warning(
                        "Agent-2 Warning",
                        f"Functional-level agent failed:\n\n{m[:500]}\n\n"
                        "Vehicle-level review was saved. Functional tab will be empty."
                    ))

        _backend_json = None
        _ag_candidates = sorted(out_dir.glob("_ag_tmp_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if _ag_candidates:
            _backend_json = str(_ag_candidates[0])
        bundle = {
            "vehicle_level_review": vehicle_review.get("vehicle_level_review", vehicle_review) if vehicle_review else None,
            "functional_level_analysis": func_data.get("functional_level_analysis", func_data) if func_data else None,
            "target_asset": result_data.get("target_asset_name"),
            "attack_mode": result_data.get("mode"),
            "boundary_name": result_data.get("boundary_name", ""),
            "additional_info_used": additional_info or None,
            "backend_json_path": _backend_json,
        }
        gpath = out_dir / "gemini_analysis.json"

        try:
            with open(gpath, "w", encoding="utf-8") as f:
                json.dump(bundle, f, ensure_ascii=False, indent=2)
            self.after(0, lambda p=str(gpath): self._log(f"[OK] AI analysis saved: {p}"))


            _vr_embed = ({"vehicle_level_review": bundle["vehicle_level_review"]}
                         if bundle.get("vehicle_level_review") else None)
            _fa_embed = ({"functional_level_analysis": bundle["functional_level_analysis"]}
                         if bundle.get("functional_level_analysis") else None)
            _html_path = self._report_html_path

            if _html_path and Path(_html_path).exists():
                self.after(0, lambda: self._log(
                    "[INFO] Injecting AI results into HTML report..."))
                _ok = self._embed_ai_into_report(_html_path, _vr_embed, _fa_embed)
                if _ok:
                    self.after(0, lambda: self._log(
                        "[OK] AI results injected into HTML report successfully."))
                else:
                    self.after(0, lambda: self._log(
                        "[WARN] Direct HTML injection failed — trying backend regeneration..."))
                    self._regenerate_final_report_from_backend()
            else:

                self.after(0, lambda: self._log(
                    "[INFO] No existing report found — regenerating via backend..."))
                self._regenerate_final_report_from_backend()

            return str(gpath)
        except Exception as e:
            self.after(0, lambda err=e: self._log(
                f"[WARN] Could not save gemini_analysis.json: {err}"))
            return None

    def _regenerate_final_report_from_backend(self):
        """Re-run backend so it loads gemini_analysis.json and generates the final HTML in one shot."""
        try:
            backend_path = Path(self.backend_path).resolve()

            self.after(0, lambda: self._log("[INFO] Regenerating final report from backend..."))

            run_bundle = run_path_filter(
                backend_path=backend_path,
                tm7_path=self.v_tm7.get(),
                mode=self.v_mode.get(),
                target=self.v_target.get().strip(),
                boundary=self.v_boundary.get().strip(),
                asset_map=self.v_asset.get(),
                threat_map=self.v_threat.get(),
                av_map=self.v_av.get(),
                dep_map=self.v_dep.get(),
                impact_map=self.v_impact.get(),
                max_depth=int(self.v_depth.get() or 30),
                llm_api_key="",  
            )

            report_html = run_bundle.get("report_html")
            backend_stderr = (run_bundle.get("backend_stderr") or "").strip()

            if not report_html:
                out_dir_fb = Path(self.v_out_dir.get())
                html_files = sorted(
                    out_dir_fb.glob("*.html"),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True
                ) if out_dir_fb.exists() else []
                if html_files:
                    report_html = str(html_files[0])

            if report_html and Path(report_html).exists():
                self._report_html_path = report_html
                self.after(0, lambda p=report_html: self._log(f"[OK] Final report HTML: {p}"))
                return True

            if backend_stderr:
                self.after(0, lambda e=backend_stderr: self._log(f"[WARN] Backend stderr:\n{e}"))

            self.after(0, lambda: self._log("[WARN] Final report HTML was not generated."))
            return False

        except Exception:
            err = traceback.format_exc()
            self.after(0, lambda e=err: self._log(f"[ERROR] Report regeneration failed:\n{e}"))
            return False




