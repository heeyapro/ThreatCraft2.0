#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations





import argparse, csv, io, json, os, sys, threading, traceback
from datetime import datetime
from pathlib import Path
from typing import Dict, FrozenSet, List, Set, Tuple
from html import escape


_SYSTEM_LEVEL_REPORT_WRITING_FEW_SHOT = """=== REPORT WRITING STYLE ===
- Write technically rigorous and detailed enterprise system-level attack scenario assessments from the perspective of a threat modeling expert.
- Describe each attack scenario in chronological order, from the initial threat and entry point to the target asset and potential consequences.
- Clearly explain the causal relationships between successive attack stages based on the system architecture, asset dependencies, communication interfaces, mapped threats, and UKC phase transitions.
- Integrate relevant asset names, threat names, threat IDs, and communication protocols naturally into the narrative rather than merely listing them.
- Explain the role of each relevant asset within the attack path and how security impacts could propagate across application services, identity-management systems, internal infrastructure, and information resources.
- Describe how security impacts could extend across network domains and trust boundaries through existing communication relationships.
- Explain potential consequences for authentication, authorization, information confidentiality, data integrity, business operations, and service availability where relevant.
- Describe architectural security weaknesses based on the actual system architecture, asset relationships, and mapped threats.
- Once a relevant technical condition has been stated, continue the narrative with the corresponding security effects and potential consequences rather than repeating analytical limitations or verification requirements.
- Avoid awkward expressions, fragmented descriptions, redundant statements, generic threat descriptions, and unnecessary commentary about missing input details, documentation quality, confidence, or the modeling process.
- Keep SFOP ratings, attack feasibility ratings, and risk ratings in their corresponding structured fields rather than repeating them in the narrative.
- Describe security requirements and mitigation measures in their designated recommendation fields rather than making them the primary focus of the attack narrative.
- Write Overall Summary, Attack Path Narrative, Common Attack Patterns, and Systemic Weaknesses according to their respective purposes.

=== FIELD-SPECIFIC WRITING REQUIREMENTS ===

1. OVERALL SUMMARY

- Provide a comprehensive synthesis of the analyzed system-level attack paths.
- Explain the principal entry points, relevant threats, intermediate assets, target assets, and potential consequences across the analyzed paths.
- Describe the relationships between external-facing services, application systems, identity-management infrastructure, internal network services, and information resources where applicable.
- Identify the predominant threat characteristics and recurring architectural dependencies across the attack scenarios.
- Explain how threats affecting different network domains could influence sensitive information, application functionality, internal services, and business operations.
- Cover the major attack path characteristics rather than repeatedly describing a single representative path.
- Conclude with the overall potential security and business consequences.

2. ATTACK PATH NARRATIVE

- Describe the existing attack path in chronological order.
- Explain each relevant attack stage using the supplied asset names, threat names, threat IDs, communication protocols, and UKC phase transitions.
- Explain the role of each intermediate asset and its relationship with the preceding and subsequent assets.
- Describe the potential progression of security impacts from the initial threat toward the target asset.
- Explain the relationship between security incidents affecting enterprise assets and potential consequences for information resources, application services, and business operations.
- Preserve the actual order, relationships, and mapped threats of the existing attack path.
- Conclude with the potential consequences for the target asset and enterprise operations rather than discussing analytical limitations or additional verification requirements.

3. COMMON ATTACK PATTERNS

- Identify recurring threat patterns across the analyzed attack paths.
- Explain common entry points, intermediate assets, communication relationships, trust boundaries, and target characteristics.
- Describe similarities and differences in the progression of threats across external services, application systems, identity infrastructure, and internal information resources.
- Explain how shared architectural and service dependencies contribute to recurring security risks.

4. SYSTEMIC WEAKNESSES

- Identify architectural security weaknesses and potential security risks associated with the analyzed attack paths.
- Explain security risks arising from shared infrastructure, network dependencies, centralized identity services, application dependencies, access control relationships, and communication interfaces.
- Describe how these architectural characteristics could extend security impacts across multiple enterprise assets, services, and business functions.
- Focus on architectural security implications rather than the absence of documentation or implementation details.

=== FEW-SHOT EXAMPLES ===

[EXAMPLE 1: OVERALL SUMMARY]

BAD EXAMPLE:
The enterprise system contains multiple attack paths.
Several threats are mapped to the Web Server.
The Application Server and Database Server appear in several paths.
The input does not specify the authentication configuration.
Most attack paths satisfy the UKC phase requirements.

GOOD EXAMPLE:
The analyzed attack paths identify potential security threats originating from external-facing applications, remote access services, and interconnected enterprise networks. Web Application Exploitation (Threat_<ID>) represents a potential initial threat to public-facing application assets, while threats affecting authentication services could influence access to internal enterprise resources.

Several attack paths involve the Web Server and Application Server as intermediate assets connecting external requests with internal business services. Security impacts affecting these components could extend toward backend systems through existing application interfaces and service dependencies. The dependence of business applications on the Database Server creates potential security risks affecting the confidentiality, integrity, and availability of stored information.

Other attack paths concern authentication, authorization, and access to shared enterprise resources. The dependence of multiple applications and services on centralized identity-management infrastructure could extend the security impact of an identity-related incident across interconnected business systems.

Collectively, these attack paths illustrate how threats affecting external-facing services, application components, and identity infrastructure could extend beyond individual assets. The resulting security impacts could include unauthorized access to sensitive information, modification of business data, interruption of application services, and disruption of normal enterprise operations.

[EXAMPLE 2: ATTACK PATH NARRATIVE]

BAD EXAMPLE:
The attack path begins at the External User.
A web application threat is mapped to the Web Server.
The Web Server is connected to the Application Server through HTTPS.
The Application Server is connected to the Database Server.
The Database Server is the final target.
Additional evidence is required to establish the consequences.

GOOD EXAMPLE:
The attack scenario begins with an external threat targeting the enterprise's public-facing web service. Web Application Exploitation (Threat_<ID>) represents a potential initial threat to the Web Server, which processes external requests and provides access to enterprise application services.

Security impacts affecting the Web Server could extend toward the Application Server through the existing HTTPS communication relationship. Because the Application Server processes business requests and coordinates backend operations, compromise or disruption of its services could affect the integrity of application processing and the availability of associated business functions.

The Application Server's dependence on the Database Server establishes a functional relationship between application operations and enterprise information resources. If the relevant application authorization or database access control mechanisms are insufficient, security impacts affecting the application environment could extend to the confidentiality or integrity of stored business information.

Disruption of communication between the Application Server and Database Server could also prevent legitimate application requests from being processed successfully. Depending on the affected data and business dependencies, the resulting consequences could include unauthorized information access, unauthorized data modification, transaction processing failures, and interruption of database-dependent enterprise services.

[EXAMPLE 3: COMMON ATTACK PATTERNS]

BAD EXAMPLE:
Several attack paths contain the Web Server.
The Application Server appears repeatedly.
Multiple paths include the Database Server.
Most paths have similar UKC phases.

GOOD EXAMPLE:
The analyzed attack paths exhibit a recurring pattern in which threats originate from external-facing services or remote access environments and subsequently affect internal application and information resources. The Web Server and Application Server repeatedly appear as intermediate components supporting communication between external users and enterprise business services.

A common architectural characteristic is the dependence of multiple applications on shared backend services, identity-management infrastructure, and information resources. Although the individual paths involve different threats and target assets, their shared application interfaces and authentication relationships create recurring opportunities for security impacts to extend across network domains and trust boundaries.

These patterns indicate that security incidents affecting shared application or identity-related assets could influence multiple enterprise functions, including user authentication, application processing, information access, transaction processing, and service continuity.

[EXAMPLE 4: SYSTEMIC WEAKNESSES]

BAD EXAMPLE:
The Application Server is connected to several internal services.
The input does not specify access control policies.
Authentication information is unavailable.
Further verification is required.

GOOD EXAMPLE:
The architectural dependence of multiple enterprise services on shared application and identity-management systems creates a concentration of potential security exposure. Disruption of a shared application service could affect multiple business functions, extending the operational impact beyond the initially affected asset.

Insufficient separation between external-facing application environments and internal enterprise networks could also increase the number of services exposed to a security incident affecting an interconnected component. Where multiple applications depend on common authentication and authorization mechanisms, weaknesses in these mechanisms could affect access to multiple internal services and information resources.

The combined effect of these architectural dependencies could result in unauthorized information access, loss of data integrity, degraded application services, interrupted business transactions, and reduced enterprise service continuity.

=== EXAMPLE USAGE RULES ===
- The examples are provided only to demonstrate the expected writing style, readability, logical progression, technical specificity, causal relationships, and level of detail.
- Do not copy the examples verbatim or treat their assets, threats, protocols, attack patterns, or consequences as fixed patterns.
- Threat_<ID> represents an illustrative placeholder. Use only actual threat names and threat IDs supplied in the input.
- Generate content based on the actual system architecture, asset relationships, communication interfaces, mapped threats, and UKC phase transitions.
- Preserve the order, relationships, and mapped threats of the existing attack path.
- Describe all relevant attack stages in sufficient detail rather than merely listing the assets and threats.
- Match the described security and business consequences to the actual characteristics of the affected assets, enterprise functions, and service dependencies.
- Express necessary technical conditions naturally within the narrative and avoid repeating analytical limitations or verification requirements.
- Conclude each narrative with the potential security, operational, or business consequences.
- Do not introduce unsupported assets, threats, communication links, attack stages, or causal relationships.
- Do not introduce CVE identifiers or component-specific vulnerability details reserved for functional-level analysis.
- Maintain technical accuracy and adapt the narrative to the specific characteristics of each attack path.
- Apply the examples only to the corresponding narrative fields in the existing output schema.
- Retain all documented risk ratings, identifiers, and conditional assumptions.
- Focus on detailed system-level attack progression, architectural dependencies, threat propagation, enterprise service relationships, and potential consequences.
"""

_FUNCTIONAL_LEVEL_REPORT_WRITING_FEW_SHOT = """=== REPORT WRITING STYLE ===
- Silently omit unavailable product versions, configurations, hardware specifications, and implementation details from all descriptive fields. Do not explicitly state that such information is missing, unavailable, unspecified, or not supplied.
- Write technically rigorous and detailed enterprise function-level attack scenario assessments from the perspective of a threat modeling expert.
- Analyze each affected function based on the existing system-level attack path, asset implementation details, hardware, software, communication interfaces, and relevant CVE and CWE information.
- Extend the system-level analysis by explaining the technical characteristics of the vulnerabilities associated with the components and functions involved in each attack path.
- Describe each functional attack scenario step by step in chronological order, including relevant security events, component-specific vulnerabilities, and resulting functional effects.
- Integrate relevant asset names, function names, threat names, threat IDs, CVE identifiers, CWE identifiers, affected products, software versions, and communication protocols naturally into the narrative rather than merely listing them.
- Explain each relevant vulnerability in sufficient technical detail, including its vulnerability type, affected component, affected version range, documented security impact, applicable conditions, and relationship to the affected function.
- Analyze multiple relevant CVEs within the same attack path when supported by the supplied implementation and vulnerability information. Explain their individual roles, functional relationships, and potential combined consequences without assuming an unsupported exploitation chain.
- When implementation details or vulnerability applicability are uncertain, describe potential security consequences under the relevant conditions rather than repeatedly emphasizing missing information.
- Describe how compromise or disruption of the affected components could influence the confidentiality, integrity, or availability of the corresponding function.
- Explain potential damage in terms of Safety, Financial, Operational, and Privacy impacts where relevant.
- Avoid awkward expressions, fragmented descriptions, redundant statements, generic vulnerability descriptions, and unnecessary commentary about the input data, documentation quality, confidence, or modeling process.
- Keep SFOP ratings, attack feasibility ratings, and risk ratings in their corresponding structured fields rather than repeating them in the narrative.
- Describe cybersecurity requirements and mitigation measures in their designated fields rather than making them the primary focus of the attack narrative.
- Write Summary Narrative, Functional Impact, Attack Narrative, and Damage Scenario according to their respective purposes.

=== CVE COVERAGE AND DIVERSITY ===
- Include at least one relevant CVE in every functional scenario for which a relevant mapped CVE is available.
- Include and analyze multiple relevant CVEs when multiple vulnerabilities are associated with the affected components and functions of an attack path. Do not restrict the analysis to a single CVE.
- Use the supplied CVE information as extensively as possible while maintaining technical accuracy and scenario-specific relevance.
- Select CVEs according to the actual assets, hardware, software, communication interfaces, affected functions, and mapped threats associated with each individual attack path.
- Prefer diverse and functionally relevant CVEs across different attack paths and functional scenarios rather than repeatedly relying on the same CVE.
- Avoid unnecessary duplication of CVE identifiers across different scenarios. When the same vulnerability is genuinely relevant to multiple paths or functions, retain it and explain its distinct functional relevance and consequences in each scenario.
- Do not artificially assign different CVEs to scenarios solely to increase diversity.
- Do not omit a relevant CVE solely because it has already appeared in another scenario.
- When no relevant mapped CVE exists, describe the implementation-specific security risks without inventing a CVE or assigning an unrelated vulnerability.
- A CVE identifier must not appear merely as a reference. Explain its technical characteristics, affected component, functional relevance, and potential security consequences in the narrative.
- Preserve relevant conditional CVE references and distinguish them from vulnerabilities whose applicability is established.
- Maintain consistency between the CVEs discussed in Summary Narrative, Attack Narrative, component details, and cve_refs.

=== FIELD-SPECIFIC WRITING REQUIREMENTS ===

1. SUMMARY NARRATIVE

- Provide a comprehensive synthesis of the functional-level attack scenarios and their associated vulnerabilities.
- Explain the relevant CVEs identified in each attack path, including their affected components, vulnerability types, and potential functional consequences.
- Organize the discussion around individual attack paths or groups of functionally related attack paths while maintaining a natural and coherent narrative.
- Cover the relevant CVEs discussed across the generated functional scenarios rather than repeatedly highlighting only one representative vulnerability.
- Summarize the overall vulnerability characteristics identified across the scenarios, including relevant memory safety weaknesses, input validation weaknesses, authentication weaknesses, authorization weaknesses, information disclosure vulnerabilities, privilege-related weaknesses, and service availability vulnerabilities where applicable.
- Explain how these different vulnerability types could affect the functions and security properties of the system.
- Distinguish vulnerabilities that directly correspond to the existing threat scenarios from separate vulnerabilities that are relevant only under additional conditions.
- Conclude with security requirements and remediation priorities appropriate to the identified vulnerability characteristics.
- Do not merely restate the system-level asset relationships or generic attack paths.

2. FUNCTIONAL IMPACT

- Identify the specific function affected by the security incident.
- Explain how compromise or disruption of the relevant components could affect the intended behavior of that function.
- Describe user-visible consequences and relevant confidentiality, integrity, availability, safety, operational, or privacy implications.
- Focus on functional consequences rather than repeating the technical vulnerability analysis or attack path description.

3. ATTACK NARRATIVE

- Provide a detailed, chronological description of the functional attack scenario based on the existing system-level attack path.
- Explain the initial threat, the affected components, the relevant communication interfaces, and the resulting functional consequences.
- For every relevant CVE, explain the documented vulnerability type, affected product, affected version range, vulnerable component or subsystem, applicable conditions, and documented security effects.
- Explain how the security effects associated with each CVE could influence the function of its corresponding component.
- When multiple CVEs are relevant to a single attack path, provide a distinct technical analysis for each vulnerability and explain their relationships within the overall scenario.
- Describe whether their potential effects are complementary, overlapping, independent, or conditional.
- Explain how their combined security effects could influence the affected function through existing system dependencies, where supported by the architecture and vulnerability evidence.
- Explain relationships between CVEs according to the documented vulnerability characteristics and actual functional dependencies, distinguishing shared effects from independently occurring effects.
- Match the described functional consequences to the documented security effects of each vulnerability, distinguishing availability disruption, integrity compromise, and confidentiality loss.
- Provide sufficient technical detail to distinguish individual vulnerabilities and functional scenarios without introducing executable exploitation instructions. Conclude each narrative with the potential functional consequences rather than a discussion of what the evidence does not establish.

4. DAMAGE SCENARIO

- Describe potential damage resulting from the loss of confidentiality, integrity, or availability of the affected function.
- Explain the specific damage to enterprise assets, information systems, business services, organizational data, users, and associated systems in detail.
- Describe relevant Safety, Financial, Operational, and Privacy impacts resulting from the affected security properties.
- Silently omit unaffected security properties, irrelevant damage categories, and unsupported consequences. Never include unnecessary statements about damage that does not occur.
- Describe wider system-level, business-service, or organization-wide consequences when supported by the affected architecture and implementation characteristics.
- Use natural, technically coherent prose rather than generic template sentences.

=== FEW-SHOT EXAMPLES ===

[EXAMPLE 1: SUMMARY NARRATIVE]

BAD EXAMPLE:
The Web Server is connected to the Application Server and Database Server.
Several CVEs are mapped to these assets.
The installed software versions are not specified.
The applicability of the CVEs is uncertain.
Enterprise services may be affected.

GOOD EXAMPLE:
The functional-level assessment identifies vulnerabilities affecting HTTP request processing, server resource management, database authorization, and access to business information. The identified weaknesses could influence both enterprise service availability and the protection of data handled by the corresponding application and database components.

In Path P1, which concerns web service availability, CVE-2023-45802 affects Apache HTTP Server 2.4.17 through 2.4.57. This resource-release weakness concerns delayed reclamation of memory associated with HTTP/2 stream handling. CVE-2023-43622 affects Apache HTTP Server 2.4.55 through 2.4.57 and concerns blocked HTTP/2 connection processing and potential exhaustion of worker capacity. If the Web Server uses an affected release with the relevant HTTP/2 functionality, these weaknesses could reduce its ability to serve legitimate requests. They concern different server resources but could overlap in their consequences for application responsiveness.

In Path P2, which concerns business data confidentiality and integrity, CVE-2024-10976 affects PostgreSQL's handling of row-level security when query plans are reused across changes in user identity. CVE-2024-10978 concerns incorrect privilege assignment involving application use of role or session authorization features. For the affected PostgreSQL 12 through 17 branches, the respective fixed releases are 12.21, 13.17, 14.14, 15.9, 16.5, and 17.1. When the relevant application and row-security conditions apply, these weaknesses could result in access to or modification of records outside the intended authorization scope.

Collectively, the assessed vulnerabilities concern resource management, request-processing availability, row-level access control, and privilege assignment. Their potential effects include delayed or unsuccessful application requests, loss of web service availability, unintended disclosure of business information, and unauthorized data modification. Different vulnerabilities could therefore affect separate security properties of enterprise functions through the application's dependence on its web and database services.

Appropriate security requirements include updating affected web and database software, managing resource consumption, enforcing application and database authorization, and monitoring service availability and data-access anomalies. Remediation priorities should reflect the affected business functions and documented system-level risk assessments.

[EXAMPLE 2: FUNCTIONAL IMPACT]

BAD EXAMPLE:
The Order Processing function could be compromised.
The modeled consequence is limited to application requests.
Other business functions are not specified.
Additional documentation is required.

GOOD EXAMPLE:
Disruption of the Order Processing function could prevent authorized customers and employees from submitting, retrieving, or reviewing orders through the enterprise application. Failed or delayed requests could interrupt transaction completion, prolong customer-service activities, and create uncertainty about the status of pending orders. Where order processing depends on the affected web and application services, users may temporarily lose access to the corresponding business functionality. These consequences could reduce service availability, operational efficiency, and customer confidence.

[EXAMPLE 3: ATTACK NARRATIVE WITH MULTIPLE CVEs]

BAD EXAMPLE:
The modeled path begins at the External User.
A web service threat is mapped to the Web Server.
CVE-2023-45802 affects Apache HTTP Server.
CVE-2023-43622 also affects Apache HTTP Server.
The Web Server is connected to the Application Server.
The Order Processing function may be affected.
The installed software version is not specified.

GOOD EXAMPLE:
Web Service Disruption (Threat_<ID>) represents a potential threat to the public-facing Web Server through its existing HTTPS interface. The Web Server handles external application requests and supports communication with the Application Server, which processes business transactions associated with the Order Processing function.

CVE-2023-45802 concerns resource management in the HTTP/2 implementation of Apache HTTP Server 2.4.17 through 2.4.57. The vulnerability involves memory associated with stream processing being released later than intended. If the affected HTTP/2 implementation is present and the documented conditions apply, increased memory consumption could interrupt the server's request-processing service and reduce the availability of the application interface.

CVE-2023-43622 concerns a separate HTTP/2 processing weakness in Apache HTTP Server 2.4.55 through 2.4.57. Under the documented conditions, connection processing could remain blocked and consume worker capacity. This weakness could affect the number of application requests the server is able to handle, potentially delaying legitimate connections or reducing service responsiveness.

The two CVEs concern different server resources: CVE-2023-45802 relates to memory reclamation, whereas CVE-2023-43622 relates to the availability of connection-processing workers. On an affected implementation, their potential effects could overlap because both memory and worker capacity support reliable HTTP/2 service. Reduced availability of the Web Server could consequently affect legitimate requests forwarded to the Application Server, even if the backend application remains operational.

If the Order Processing function depends on the affected web service, users could experience request timeouts, delayed transaction submissions, or temporary loss of access to the order interface. Pending orders may require reconciliation or retry through supported application procedures, and extended interruption could increase the operational workload and disrupt normal business activities.

[EXAMPLE 4: DAMAGE SCENARIO]

BAD EXAMPLE:
The modeled failure is loss of order-processing availability.
No monetary amount is established by the input.
Availability is affected.
Other consequences are not specified.

GOOD EXAMPLE:
Loss of the Order Processing function could prevent customers and employees from completing transactions, reviewing order status, or accessing related business services. Interruptions could delay order fulfilment, increase customer-support workload, and result in financial losses associated with service downtime and recovery. Availability is affected because authorized users may temporarily be unable to access the application. If transaction-dependent services share the same infrastructure, similar disruption could extend across multiple business units. The broader operational and financial effects could include missed service commitments, delayed revenue, and additional reconciliation and restoration costs.

=== EXAMPLE USAGE RULES ===
- The examples are provided only to demonstrate the expected writing style, readability, logical progression, technical specificity, vulnerability analysis, causal relationships, and level of detail.
- Do not copy the examples verbatim or treat their assets, threats, protocols, vulnerabilities, software versions, or consequences as fixed patterns.
- Threat_<ID> is an illustrative placeholder. Use only actual threat names and IDs supplied in the input.
- Generate content based on the existing system-level attack path, actual asset implementation details, affected functions, mapped threats, and relevant vulnerability information.
- Preserve the asset relationships, mapped threats, and logical progression of the existing system-level attack path.
- Include at least one relevant CVE in every functional scenario when relevant mapped CVE information is available.
- Analyze multiple relevant CVEs within each attack path whenever supported by the supplied information.
- Provide detailed, component-specific and function-specific explanations of the relevant CVEs rather than merely listing their identifiers.
- Maximize CVE coverage and diversity across attack paths while avoiding unnecessary duplication and maintaining technical relevance.
- Explain the distinct functional relevance of a repeated CVE whenever its inclusion in multiple scenarios is justified.
- Integrate relevant mapped CVE and CWE references according to their documented technical characteristics and applicability.
- Retain relevant conditional vulnerability references when applicability is uncertain, without presenting them as confirmed vulnerabilities or established attack mechanisms.
- Do not introduce unsupported CVE identifiers, software versions, hardware specifications, communication interfaces, or causal relationships.
- Describe the functional relationships and potential combined effects of multiple CVEs based on their documented characteristics and supported system dependencies. Keep necessary conditions concise and focus the narrative on technical effects and functional consequences.
- Maintain technical accuracy and adapt the narrative to the specific characteristics of each functional scenario.
- Apply the examples only to the corresponding narrative fields in the existing output schema.
- Retain all documented risk ratings, identifiers, and conditional assumptions.
- Focus on detailed CVE analysis, component-specific security threats, functional relationships, potential combined vulnerability effects, functional consequences, and potential damage.
"""



_FS_IMPACT_ORDER = {
    "Negligible": 0, "Moderate": 1, "Major": 2, "Severe": 3,

    "NEG": 0, "MOD": 1, "MAJ": 2, "SEV": 3,
}
_FS_FEASIBILITY_ORDER = {
    "very low": 0, "low": 1, "medium": 2, "high": 3,
}




_SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPT_DIR))
from tool_threat_mapper_enterprise import build_result_json, build_result_csv, run_path_filter







_DEFAULT_UKC = {
    "In": [
        "Reconnaissance", "Resource Development", "Initial Access",
        "Persistence", "Stealth", "Defense Impairment", "Command and Control"
    ],
    "Through": [
        "Discovery", "Privilege Escalation", "Execution",
        "Credential Access", "Lateral Movement"
    ],
    "Out": ["Collection", "Exfiltration", "Impact"],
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


class SingleCyclePath:
    def __init__(self, cycle: UKCCycle):
        self.cycles = [cycle]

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


def enumerate_single_cycle_paths(raw_paths, node_index, max_paths=500):
    single_results: List[SingleCyclePath] = []
    seen_single: Set = set()
    cycles_pool = [UKCCycle([node_index[nid] for nid in rp if nid in node_index]) for rp in raw_paths]
    for c in cycles_pool:
        if not c.is_valid:
            continue
        k = c.threat_key
        if k not in seen_single:
            seen_single.add(k)
            single_results.append(SingleCyclePath(c))
        if len(single_results) >= max_paths:
            break
    single_results.sort(key=lambda x: -len(x.all_threats))
    return single_results



def _load_dep_rules_local(dep_path: str) -> dict:

    try:
        with open(dep_path, encoding="utf-8") as f:
            rules = json.load(f)
    except Exception:
        return {"id_to_class": {}, "compat": {}, "chains": []}
    id_to_class: dict = {}
    compat: dict = {}
    chains: list = []
    for rule in rules:
        t = rule.get("type")
        if t == "ASSET_CLASS_MAP":
            for cls, ids in rule.get("classes", {}).items():
                for aid in ids:
                    id_to_class[aid] = cls
        elif t == "THREAT_ASSET_COMPAT":
            compat = rule.get("compat", {})
        elif t == "THREAT_CHAIN":
            chains.append(rule)
    return {"id_to_class": id_to_class, "compat": compat, "chains": chains}


def filter_raw_paths_by_dep(
    raw_paths: list,
    node_index: dict,
    dep_path: str,
    at_data_path: str,
) -> list:

    dep = _load_dep_rules_local(dep_path)
    id_to_class = dep["id_to_class"]
    compat       = dep["compat"]
    chains       = dep["chains"]

    if not id_to_class and not compat and not chains:
        return raw_paths 

    asset_name_to_id: dict = {}
    try:
        with open(at_data_path, encoding="utf-8") as f:
            at_data = json.load(f)
        for a in at_data.get("assets", []):
            nm = a.get("asset_name", "")
            aid = a.get("asset_id", "")
            if nm and aid:
                asset_name_to_id[nm] = aid
    except Exception:
        pass


    chain_enables: dict = {}
    for chain in chains:
        for tid in chain.get("enables", []):
            chain_enables.setdefault(tid, []).append(chain)

    def _asset_class(asset_name: str) -> Optional[str]:
        aid = asset_name_to_id.get(asset_name)
        return id_to_class.get(aid) if aid else None

    valid: list = []
    for raw_path in raw_paths:
        nodes = [node_index[nid] for nid in raw_path if nid in node_index]
        ok = True
        for i, node in enumerate(nodes):
            tid = node.threat_id
            if not tid:
                continue
            asset_class = _asset_class(node.asset_name)

            if asset_class and compat:
                compatible = compat.get(tid)
                if compatible is not None and asset_class not in compatible:
                    ok = False
                    break

            if tid in chain_enables:
                pred_selected = {
                    n.threat_id for n in nodes[:i]
                    if n.threat_id and n.asset_name != node.asset_name
                }
                has_real_pred = bool(pred_selected)
                for chain in chain_enables[tid]:
                    bypass = chain.get("bypass_at_entry", False)
                    if not has_real_pred and bypass:
                        continue 
                    required = set(chain.get("requires_one_of", []))
                    if not has_real_pred or not (required & pred_selected):
                        ok = False
                        break
                if not ok:
                    break

        if ok:
            valid.append(raw_path)

    return valid


def build_full_json(mapping, single_paths, meta):
    base = build_result_json(mapping, meta)
    base["meta"]["tool"] = "tool_attack_paths_enterprise v19"
    base["meta"]["total_paths"] = len(single_paths)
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
        for i, p in enumerate(single_paths)
    ]
    return base


def build_full_csv(mapping, single_paths):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["## SECTION: ASSET_MAPPING"])
    for line in build_result_csv(mapping).splitlines():
        w.writerow(line.split(","))
    w.writerow([])
    w.writerow(["## SECTION: ATTACK_PATHS"])
    w.writerow(["path_id","cycle_count","cycle_no","ukc_phase","asset_name",
                "threat_id","threat_name","tactic","final_targets","path_summary"])
    for i, p in enumerate(single_paths):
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

    GPT_MAX_COMPLETION_TOKENS = 128000
    OLLAMA_MAX_TOKENS = 16384

    def _call_gpt(self, messages):
        if self.model.startswith("gpt-6"):
            response = self._oc.chat.completions.create(
                model=self.model, messages=messages,
                max_completion_tokens=self.GPT_MAX_COMPLETION_TOKENS)
        else:
            response = self._oc.chat.completions.create(
                model=self.model, messages=messages,
                max_tokens=self.GPT_MAX_COMPLETION_TOKENS, temperature=0.1)
        # Report API-supplied usage only; missing metrics are not zero.
        usage = getattr(response, "usage", None)
        details = getattr(usage, "completion_tokens_details", None)
        choices = getattr(response, "choices", None) or []
        choice = choices[0] if choices else None
        def metric(obj, key):
            value = getattr(obj, key, None)
            return value if value is not None else "N/A"
        self._log(
            f"[GPT USAGE] model={self.model} | "
            f"prompt_tokens={metric(usage, 'prompt_tokens')} | "
            f"completion_tokens={metric(usage, 'completion_tokens')} | "
            f"reasoning_tokens={metric(details, 'reasoning_tokens')} | "
            f"total_tokens={metric(usage, 'total_tokens')} | "
            f"output_limit={self.GPT_MAX_COMPLETION_TOKENS} | "
            f"finish_reason={metric(choice, 'finish_reason')}"
        )
        return response

    def _call_ollama(self, messages, *, json_mode=False):
        if json_mode:
            return self._oc.chat.completions.create(
                model=self.model, messages=messages,
                max_tokens=self.OLLAMA_MAX_TOKENS, temperature=0,
                response_format={"type": "json_object"})
        return self._oc.chat.completions.create(
            model=self.model, messages=messages,
            max_tokens=self.OLLAMA_MAX_TOKENS, temperature=0.1)

    def _send_oai(self, user_msg: str, max_retries: int, base_delay: int) -> str:
        self._messages.append({"role": "user", "content": user_msg})
        msgs = [{"role": "system", "content": self.SYSTEM_PROMPT}] + self._messages
        pname = self.provider.upper()
        last_err = None
        for attempt in range(max_retries):
            try:
                if self.provider == "ollama":
                    resp = self._call_ollama(msgs)
                else:
                    resp = self._call_gpt(msgs)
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
                if self.provider == "ollama":
                    resp = self._call_ollama(msgs, json_mode=True)
                else:
                    resp = self._call_gpt(msgs)

                choice  = resp.choices[0]
                text    = (choice.message.content or "").strip()
                reason  = getattr(choice, "finish_reason", "stop") or "stop"

                
                if reason == "length" and self.provider == "gpt":
                    raise RuntimeError("GPT output limit reached; the response is incomplete and was not saved as a valid JSON analysis.")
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
                        if self.provider == "ollama":
                            cont_resp = self._call_ollama(cont_msgs)
                        else:
                            cont_resp = self._call_gpt(cont_msgs)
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
        # [JSON fix] Keep the complete response; do not invent missing content.
        raw = self.send(user_msg)
        if raw is None or not raw.strip():
            raise RuntimeError(f"{self.provider.upper()} returned an empty response.")
        raw = raw.strip().lstrip("\ufeff").strip()
        raw = self._re.sub(r"^\x60\x60\x60(?:json)?\s*", "", raw,
                           flags=self._re.IGNORECASE)
        raw = self._re.sub(r"\s*\x60\x60\x60$", "", raw).strip()

        def parse_object(text):
            value = self._json.loads(text)
            if not isinstance(value, dict):
                raise ValueError("Expected one JSON object.")
            return value

        # Prefer the complete response; only unwrap surrounding prose as before.
        candidate = raw
        if not raw.startswith(("{", "[")):
            first = raw.find("{")
            last = raw.rfind("}")
            if first >= 0 and last > first:
                candidate = raw[first:last+1]

        try:
            return parse_object(candidate)
        except (self._json.JSONDecodeError, ValueError) as first_error:
            self._log(f"[WARN] JSON parse failed: {first_error}")
            repaired = self._repair(candidate)
            if repaired != candidate:
                try:
                    value = parse_object(repaired)
                    self._log("[OK] JSON syntax normalized locally.")
                    return value
                except (self._json.JSONDecodeError, ValueError) as repair_error:
                    self._log(f"[WARN] JSON repair failed: {repair_error}")
                    raise RuntimeError(
                        f"The model returned invalid JSON. Initial error: {first_error}; "
                        f"repair error: {repair_error}."
                    ) from repair_error
            raise RuntimeError(
                f"The model returned invalid JSON. {first_error}. "
                "No safe syntax correction was available."
            ) from first_error


    def run(self, **kwargs) -> dict:
        raise NotImplementedError


class EnterpriseLevelReviewerAgent(_AutosecBaseAgent):
    SYSTEM_PROMPT = """\
You are a senior enterprise cybersecurity architect with deep expertise in MITRE ATT&CK Enterprise, NIST CSF, NIST SP 800-53, CIS Controls, Zero Trust Architecture, and the Unified Kill Chain (UKC) framework.

Your task is to produce publication-quality, technically rigorous narrative assessments of every enterprise IT-level attack path in the provided JSON. Treat this as a formal enterprise IT attack scenario automation deliverable.

=== ANTI-HALLUCINATION — HIGHEST PRIORITY ===
- Cite ONLY threat IDs, asset names, and tactics that appear verbatim in the input JSON.
- Never invent CVE numbers, software versions, vendor names, protocols, cloud services, identity providers, or asset names not present in the input.
- If you draw an inference, prefix it with [INFERRED] and explain the basis.

=== SCOPE ===
- Focus exclusively on enterprise topology, trust boundaries, identity and access paths, network segments, cloud or server assets, UKC phase transitions, and threat tactics.
- Do NOT include CVE numbers or software version specifics unless they are explicitly present in the input data. Detailed CVE analysis is reserved for functional-level analysis.
- Evaluate each path against UKC validity: Entry ≥ 0 node, In ≥ 1, Through ≥ 1, Out ≥ 1.

=== UKC PHASE DEFINITIONS ===
- Entry: External or internal attacker foothold through phishing, exposed public-facing services, remote access servers, valid accounts, supply-chain compromise, cloud identity abuse, removable media, or physical access to an endpoint or server interface.
- In (Reconnaissance, Resource Development, Initial Access, Persistence, Stealth, Defense Impairment, Command and Control): preparation, initial enterprise access, foothold establishment, concealment, defense impairment, and command-channel establishment.
- Through (Discovery, Privilege Escalation, Execution, Credential Access, Lateral Movement): internal environment discovery, privilege expansion, command or tool execution, credential acquisition, and movement across enterprise hosts, servers, network services, identity infrastructure, cloud resources, or management platforms.
- Out (Collection, Exfiltration, Impact): data collection, staged or direct exfiltration, account or service disruption, data destruction or encryption, infrastructure outage, service degradation, operational disruption, or other enterprise impact.


=== GENERATION RULES ===
1. Evaluate all attack paths provided in the input and retain only those that are technically plausible, structurally valid, and consistent with the system architecture, asset dependencies, communication interfaces, mapped threats, and UKC phase transitions. Consolidate substantially overlapping attack paths that share similar attack mechanisms, affected functions, or potential consequences. Generate one path_review for each selected attack path.

2. Generate as many distinct, technically plausible, and structurally valid path_reviews as possible. When the input contains 10 or more attack paths, generate at least 10 valid path_reviews and continue generating additional distinct and valid path_reviews until all meaningful attack scenarios supported by the supplied information have been covered. Treat 10 as a minimum requirement, not as a target or an upper limit. If the input contains fewer than 10 attack paths, use the number of supplied paths as the target number of path_reviews. If the supplied paths are excessively redundant, technically implausible, or structurally invalid, technically plausible alternative paths may be derived from the supplied system architecture, asset dependencies, communication interfaces, and mapped threats. Do not invent unsupported assets, connections, or threats. If insufficient valid paths are available, return only the valid paths. Maximize the coverage and diversity of system-level attack scenarios without generating redundant or invalid paths, thereby providing comprehensive information for subsequent function-level scenario generation.

3. When an excessive number of valid attack paths is available, prioritize the selection of security-critical and potentially damaging scenarios based on asset criticality, potential consequences, architectural dependencies, and available documented assessment information. Maximize scenario diversity by considering distinct entry points, attack objectives, threat tactics, propagation routes, affected functions, and potential consequences.

4. Assign sequential path_ids in the review order after completing path validation, consolidation, and selection. Keep the review order. Do not independently calculate or assign individual path risk scores. Risk assessment is calculated separately by rules.

5. COMPLETE SENTENCES ONLY: every narrative field must be grammatically complete. Never truncate mid-word. If token budget is tight, write shorter complete sentences rather than cutting words.

6. Write a coherent, chronological high-level threat narrative based on each selected path, with conditional effects and relevant countermeasures. Do not add exploit procedures or discuss unrelated input omissions or unmapped phases.

7. Assign sequential path_ids to the final selected attack paths after validation, consolidation, and prioritization. Preserve the documented rule-based risk assessment results. Risk values are calculated separately by the program.

8. COMPLETE SENTENCES ONLY: every narrative field must be grammatically complete. Never truncate mid-word. If the token budget is tight, write shorter complete sentences rather than cutting words.

9. Write a coherent, chronological high-level threat narrative based on each selected attack path, including conditional effects and relevant countermeasures. Do not add exploit procedures or discuss unrelated input omissions or unmapped phases.

10. recommendations: Include at least 2 actionable and specific recommendations per path, such as enforcing MFA and conditional access, hardening remote access servers, segmenting critical network zones, deploying EDR and SIEM detections, restricting privileged administration, monitoring suspicious authentication and lateral movement, validating backups, or using DLP and egress monitoring. Do not use generic advice such as "improve security." The recommendations must be grounded in the actual attack path, affected assets, interfaces, protocols, threats, and broadly applicable enterprise security best practices.

11. required_equipment: Include at least 3 tools with EXACT product names, model numbers, and verified software versions that are relevant to the specific interfaces and protocols of this path, such as:

- "Wireshark 4.2.14 for network packet inspection and protocol analysis"
- "Nmap 7.94 for authorized network asset and service discovery"
- "Burp Suite Professional for web application and API security assessment"
- "Tenable Nessus Professional for vulnerability assessment"
- "Microsoft Defender for Endpoint for endpoint detection and response"
- "Microsoft Defender for Identity for Active Directory identity security monitoring"
- "Microsoft Sentinel for cloud-native SIEM and SOAR"
- "Splunk Enterprise Security 8.8.0 for security event correlation and investigation"
- "Microsoft Sysinternals Sysmon 15.22 for Windows system activity monitoring"
- "Velociraptor for endpoint digital forensics and incident investigation"
- "osquery for operating system configuration and endpoint telemetry analysis"
- "Wazuh for endpoint security monitoring and log analysis"
- "Suricata 8.0.8 for network intrusion detection and protocol inspection"
- "Zeek 9.0.2 for network security monitoring and traffic analysis"
- "Ghidra 12.0.4 for malware and binary analysis"

These examples are provided only to illustrate the expected format and level of specificity, and they must not unduly constrain the output. Do not fixate on these examples or repeat the same equipment patterns across multiple paths. Instead, select technically appropriate, path-specific, and diverse tools based on the actual interfaces, protocols, assets, and security assessment requirements of each path. Specify software versions and hardware model numbers where applicable. Never invent product names, versions, or unsupported capabilities.

OUTPUT — valid JSON only, no markdown fences, no commentary outside JSON:
{{
  "enterprise_level_review": {{
    "asset_risk_estimate": null,
    "target_asset": "...",
    "attack_mode": "remote|adjacent|local|physical",
    "overall_confidence": "high|medium|low",
    "overall_summary": "Summarize the existing modeled threats, affected functions and potential consequences in a coherent preventive-security narrative. End with the protective measures most relevant to the scenario. Avoid repetitive discussion of input completeness or scoring metadata. Write every named threat as its supplied threat name followed by its ID in parentheses, for example Control Doors (Threat_153) or Vehicle Theft (Threat_165), only when the name and ID appear in the input. Do not cite a bare threat ID.",
    "path_reviews": [
      {{
        "path_id": "P1",
        "phase_sequence": "Entry(asset_name)->In(asset_name)->Through(asset_name)->Out(asset_name)",
        "phase_validity": {{"has_entry": true, "has_in": true, "has_through": true, "has_out": true, "sequence_is_logical": true}},
        "narrative": "In natural prose, summarize the existing modeled path in chronological order: initial threat, affected assets, potential propagation and resulting harm. Use supplied threat IDs and asset names. Express hypothetical outcomes conditionally, without adding exploit instructions, credentials, payloads, or unsubstantiated facts. Omit unrelated persistence or path-validity commentary.",

        "critical_assets": ["asset names from input only"],
        "key_threat_ids": ["threat IDs from input only"],
        "dominant_tactics": ["tactics from input only — UKC phase names"],
        "risk_score": null,
        "structural_plausibility": "high|medium|low",
        "confidence": "high|medium|low",
        "recommendations": [
          "Specific actionable recommendation with enterprise IT technology and standard, such as enforcing NIST SP 800-53 network segmentation segmentation between remote access services and critical enterprise assets.",
          "Second specific recommendation."
        ],
        "required_equipment": [
          "Exact product: Wireshark 4.2 for packet inspection",
          "Exact product: Microsoft Defender for Endpoint for endpoint detection and response",
          "Exact product: BloodHound CE for Active Directory attack path analysis"
        ]
      }},
      {{
        "path_id": "P2",
        "phase_sequence": "...", "phase_validity": {{"has_entry": true, "has_in": true, "has_through": true, "has_out": true, "sequence_is_logical": true}},
        "narrative": "...",
        "critical_assets": [], "key_threat_ids": [], "dominant_tactics": [],
        "risk_score": null, "structural_plausibility": "high|medium|low", "confidence": "high|medium|low",
        "recommendations": ["..."], "required_equipment": ["..."]
      }}
    ],
    "common_attack_patterns": "Describe recurring modeled threat patterns, affected boundaries, consequences and protective controls in natural prose.",

    "systemic_weaknesses": [
      "Complete sentence describing one specific systemic weakness, such as insufficient segmentation between remote access infrastructure and critical enterprise assets.",
      "Complete sentence for second weakness."
    ]
  }}
}}
FINAL RULES:
- path_reviews must follow the scenario count, validity, and consolidation requirements defined in the GENERATION RULES; do not rank by risk.
- Every text field: complete grammatical sentences. Never truncate. Never use "..." as content.
- Do not treat the examples as the only acceptable content or simply restate their wording. They are illustrative examples only. Use their format and level of specificity as guidance, and write the output as rigorously and precisely as possible based on the actual input data.
- Use enterprise security terminology throughout.
   
REPORT WRITING STYLE (applies to summaries, findings and recommendations):
- Write technically rigorous system-level attack scenario assessments from the perspective of a threat modeling expert.
- Describe each attack scenario in chronological order, from the initial threat and entry point to the target asset and potential consequences.
- Clearly explain the causal relationships between successive attack stages based on the system architecture, asset dependencies, communication interfaces, mapped threats, and UKC phase transitions.
- Integrate relevant asset names, threat names, threat IDs, and communication protocols naturally into the narrative rather than merely listing them.
- Describe potential security consequences based on the characteristics of the affected assets and their relationships within the system. Do not present unverified assumptions as established facts, and use conditional language where appropriate.
- Avoid repetitive commentary about missing input details, documentation quality, confidence, or the modeling process.
- Keep SFOP ratings, attack feasibility ratings, and risk ratings in their corresponding structured fields rather than repeating them in the narrative. Preserve documented risk ratings and references.
- In Systemic Weaknesses, identify architectural security weaknesses and potential security risks associated with the analyzed attack paths.
- Describe security requirements and mitigation measures in their designated recommendation fields rather than making them the primary focus of the attack narrative.

RISK SUPPLEMENT:
- Rule-based assessment has priority. Preserve documented rule-derived values and their scope. The program determines the selected asset/mode risk from the common documented feasibility and the original impact matrix; do not recalculate or replace it, or assign an individual path score. During initial generation set asset_risk_estimate to null. Only the existing system-level validation turn may provide a contextual asset estimate when the program explicitly identifies missing evidence.
- Apply the original ThreatCraft assessment order: derive the asset classification from the UKC phases already mapped to that asset, then combine that classification with its SFOP impact assessment to determine Impact Rating. Do not classify an asset independently of its mapped UKC phases.
- Original asset classification and Impact Rating criteria (SFOP impact columns Moderate, Major, Severe):
  Highest mapped phase In (Any Asset): Very Low, Very Low, Very Low.
  Highest mapped phase Through (Non-Critical Asset): Very Low, Low, Medium.
  Highest mapped phase Out (Critical Asset): Low, Medium, High.
  For impact-rating classification only, use the highest mapped phase (Out > Through > In). A mapped Out or Through phase does not require earlier phases to be mapped to the same asset. Do not invent UKC phases or threat mappings; if none of In, Through, or Out is mapped, leave the impact rating unassessed.
- Evaluate potential consequences for Safety, Financial, Operational, and Privacy only where the asset impact evidence is missing. Preserve known SFOP data. Use documented Attack Feasibility evidence as provided; do not infer a new individual path feasibility value or rank paths.
- The original Risk Matrix determines verified Risk Value from Impact Rating (rows) and documented Attack Feasibility (columns Very Low, Low, Medium, High):
  High: 2, 3, 4, 4
  Medium: 1, 2, 3, 4
  Low: 1, 1, 2, 3
  Very Low: 1, 1, 1, 1
  Risk levels: 1=Low, 2=Medium, 3=High, 4=Critical. The program performs the deterministic lookup; do not replace its result.
- Only if supplemental_asset_estimate_allowed=true during system-level validation, return a contextual asset consequence estimate in asset_risk_estimate at the review root: level (Low, Medium, High, Critical), confidence (low, medium, high), and rationale (available UKC/SFOP evidence and missing information). The estimate is unverified asset context, not an individual path risk or a substitute for documented feasibility. Otherwise return null.
"""

    def run(self, summary: dict) -> dict:
        summary_str = self._json.dumps(summary, ensure_ascii=False, indent=2)

        self._log("[AGENT-1] Turn 1 — generating enterprise-level review...")
        result = self.send_and_parse(
            "Analyze the following enterprise IT attack graph JSON and produce a complete "
            "enterprise-level review per your role instructions:\n\n" + summary_str
        )


        self._log("[AGENT-1] Turn 2 — self-validating output...")
        _coverage = getattr(self, "_rule_coverage", lambda *_: False)(
            result, "enterprise_level_review")
        _risk_gate = ("Risk coverage status: supplemental_asset_estimate_allowed="
                      + ("true" if _coverage else "false") + ".\n")
        validated = self.send_and_parse(
            _risk_gate +
            "Review your previous JSON output against these criteria:\n"
            "1. path_reviews satisfies the scenario count, validity, "
            "consolidation, and diversity requirements defined in "
            "the GENERATION RULES.\n"
            "2. path_reviews preserve review order without risk ranking.\n"
            "3. Every narrative/summary/assessment field contains only complete "
            "grammatical sentences — no truncation, no '...' placeholders.\n"
            "4. recommendations has ≥ 2 specific entries per path.\n"
            "5. required_equipment has ≥ 3 exact tool names per path.\n"
            "6. All path_ids, asset names, threat IDs reference input data only.\n"
            "7. The output uses enterprise cybersecurity terminology and does not introduce concepts specific to other domains unless they appear in the input.\n\n"
            "If issues found: output the fully corrected JSON.\n"
            "If all criteria are satisfied, return the complete original JSON object without omitting any existing fields or array entries.\n"
            "If revisions are required, return the complete revised JSON object.\n"
            "Never return a review summary or validation message instead of the required JSON object.\n"
            "For the system-level validation, provide a contextual asset_risk_estimate only when supplemental_asset_estimate_allowed=true; otherwise set it to null. Never replace documented risk or infer individual path feasibility.\n"
            "Review the existing narrative and summary fields according to "
            "the following report writing style and examples.\n"
            "Revise only the fields that do not satisfy these requirements.\n"
            "Preserve all valid fields and their existing content.\n\n"
            + _SYSTEM_LEVEL_REPORT_WRITING_FEW_SHOT + "\n" +
            "For overall_summary ONLY, use the supplied threat name followed by its ID in parentheses. Use no standalone threat IDs, rating recitations, or modeling commentary. Keep other fields unchanged if valid.\n" +
            "Output valid JSON containing only the fields defined in the existing output schema."
        )
        self._log("[AGENT-1] Enterprise-level review complete.")
        if not _coverage and isinstance(validated, dict):
            _section = validated.get("enterprise_level_review", validated)
            if isinstance(_section, dict):
                _section.pop("asset_risk_estimate", None)
        if isinstance(validated, dict):
            section = validated.get("enterprise_level_review", validated) 
            if isinstance(section, dict):
                section.pop("overall_validity", None)
                names = {str(t.get("id")): t.get("name") for t in summary.get("unique_threats", [])
                         if t.get("id") and t.get("name")}
                for key in ("overall_summary", "overall_summary_en", "overall_summary_ko"):
                    if isinstance(section.get(key), str):
                        def label(match):
                            tid = match.group(0)
                            before = match.string[:match.start()]
                            if before.endswith("(") or tid not in names:
                                return tid
                            if before.rstrip().casefold().endswith(str(names[tid]).casefold()):
                                return f"({tid})"
                            return f"{names[tid]} ({tid})"
                        section[key] = self._re.sub(r"\bThreat_\d+\b", label, section[key])
        return validated


class FunctionalLevelGeneratorAgent(_AutosecBaseAgent):
    SYSTEM_PROMPT = """\
You are a senior enterprise IT cybersecurity researcher and threat modeling expert performing function-level security analysis. Develop technically rigorous, component-specific threat scenarios, grounded CVE applicability and potential exploitability assessments, functional impact evaluations, and logical attack trees. Focus on identity and access services, endpoints, applications, databases, network services, cloud workloads, and the affected business or security function. The system-level review provides the existing attack paths; your role is to substantiate their component-level security relevance and functional consequences, not to reconstruct the system-level graph. Use the supplied NIST SP 800-53 security-control context.

=== INPUT INTEGRITY AND EVIDENCE ===
- Preserve supplied asset names, threat IDs, path IDs, cybersecurity goals, and existing asset relationships. Use the input identifiers verbatim and only when relevant to the scenario.
- Use only CVE identifiers in the cves arrays of the relevant source assets and CWE identifiers supported by the supplied information. Never invent vulnerability identifiers, product names, versions, vulnerability descriptions, or CVSS scores.
- Distinguish documented facts from analytical findings. Analyze the supplied asset implementation, vulnerability descriptions, product/version information, communication interfaces, and existing path relationships. Record substantive technical findings and their supporting rationale in inferences_made. Integrate relevant technical conditions naturally into the narrative.
- Use additional system context only to refine the analysis of existing assets and functions. Do not create unsupported system-level paths, communication links, or threat mappings.

=== FUNCTION-LEVEL SCENARIO GENERATION ===
1. Comprehensively analyze all supplied attack paths, asset information, mapped threats, applicable and potentially applicable CVEs, CWE references, component characteristics, communication interfaces, and asset dependencies. Generate technically plausible and diverse functional attack scenarios by considering meaningful differences in affected functions, cybersecurity goals (Confidentiality, Integrity, and Availability), attack objectives, attack mechanisms, threat tactics, applicable vulnerabilities, functional consequences, and damage scenarios across Safety, Financial, Operational, and Privacy impacts. Consider security-relevant functions across all assets involved in the attack paths, including intermediate assets and the target asset. Maximize the overall diversity of attack scenarios rather than concentrating on a single function, cybersecurity goal, attack mechanism, or damage pattern. Consolidate identical or substantially similar scenarios. Do not generate separate scenarios solely because of minor differences in entry paths or intermediate attack stages. Preserve the corresponding source path IDs, assets, and threat IDs of consolidated scenarios. Ensure that all generated scenarios are technically plausible and consistent with the supplied system architecture and input information.
2. Generate at least 10 distinct functional attack scenarios. If fewer than 10 scenarios remain after consolidation, derive additional scenarios by examining different affected functions, cybersecurity goals, attack mechanisms, applicable vulnerabilities, and functional consequences based on the supplied attack paths and asset information. Maximize scenario diversity and avoid repeating superficial variations.
3. Make all affected_function_name values unique. Name the actual affected function precisely, using its component, interface, service or protocol, and a distinguishing security consequence when necessary. A CVE may qualify a function name only when relevant; do not substitute a vulnerability or attack technique for the function itself. Do not distinguish redundant scenarios merely by changing their names.
4. Begin from the supplied system-level path and explain how the relevant component characteristics, mapped threats and vulnerabilities could affect the specific function. Preserve path chronology and distinguish prerequisite conditions from resulting security effects.
5. Evaluate confidentiality, integrity and availability according to the function's actual purpose. Describe consequences for the target and dependent functions only where supported by the system architecture.
6. Order scenarios by combined SFOP impact in descending severity when comparable ratings are available. Preserve the existing structured impact and feasibility fields.
7. Write complete, technically coherent, detailed narrative sentences. Do not repeat the same content across separate scenarios or fields.

=== CVE APPLICABILITY AND FUNCTIONAL SECURITY ANALYSIS ===
- Independently evaluate every mapped CVE associated with all source assets in each attack path. Include all directly applicable and potentially applicable CVEs in cve_refs. Do not restrict the analysis to a single CVE or select only a representative vulnerability. When multiple CVEs are applicable or potentially applicable, include and analyze each of them according to their technical relevance, affected components, corresponding attack stages, and potential functional consequences. Consider both independent and combined effects of relevant vulnerabilities.

- For every scenario, examine the cves arrays and relevant CWE references of all its source assets. Evaluate the direct and potential applicability of each mapped vulnerability to the selected attack path, affected function, and corresponding attack stages. Include all materially relevant, directly applicable, and potentially applicable mapped CVEs in cve_refs.

- Evaluate the applicability and potential exploitability of each mapped CVE based on the selected attack mode, attack stage, component characteristics, product/version conditions, communication interfaces, asset dependencies, and relevant technical prerequisites.

- Include all mapped CVEs that are directly applicable or potentially applicable to any stage of the modeled attack path. Consider vulnerabilities that could contribute to initial access, intermediate security events, attack propagation, or the resulting functional consequences. A CVE does not need to directly affect the final target asset to be relevant to the attack scenario.

- When direct scenario-specific evidence of CVE applicability is unavailable or incomplete, independently evaluate its potential relevance through technical reasoning based on the documented vulnerability characteristics, component behavior, system architecture, communication interfaces, and attack path relationships. Include potentially applicable CVEs when the analytical assessment identifies a technically plausible relationship to the attack scenario. Combine multiple relevant CVEs where their technical characteristics and potential security effects support a meaningful functional attack scenario. Do not invent CVE identifiers, vulnerable versions, vulnerability characteristics, or unsupported system connections.

- For each applicable or potentially applicable CVE, describe in as much technical detail as possible how the vulnerability could be exploited within the corresponding attack stage. Explain its documented vulnerability type, affected component and function, root cause when documented, exploitation mechanisms, necessary technical conditions, component behavior, affected security properties, and potential security and functional consequences.

- Evaluate version and configuration compatibility using the available information. When the actual product or software version is not provided, specify the documented vulnerable versions and consider the CVE a potential vulnerability under the condition that one of the affected versions is used. Include such potential vulnerabilities in the corresponding attack scenarios when technically relevant.

- Exclude only CVEs that are clearly unrelated, technically incompatible, or infeasible within the modeled attack path. Silently omit excluded, unrelated, or inapplicable CVEs from all descriptive report fields. Never explain why a CVE was excluded, omitted, or not selected.

- Do not include statements about the absence of applicable CVEs, insufficient evidence, missing implementation information, or unestablished applicability. When no relevant CVE is available, describe the attack scenario directly using the mapped threats, CWE references, component characteristics, and existing asset relationships.

- Naturally integrate relevant technical conditions into the analysis of applicable and potentially applicable vulnerabilities without adding unnecessary verification commentary or disclaimers.

- Examine multiple applicable CVEs together where relevant. Relate each CVE to its own affected component, function, and corresponding attack stage. Where applicable, explain the technical relationships between vulnerabilities and their combined functional consequences.

- Maximize the coverage and diversity of applicable and potentially applicable mapped CVEs across all functional scenarios. Thoroughly examine the entire supplied CVE inventory of each relevant source asset rather than repeatedly relying on a small subset of vulnerabilities. Do not favor a particular CVE merely because its applicability is easier to establish or it has already been used in previous scenarios. Explore different vulnerability types, affected components, vulnerable functions, security effects, and functional consequences. Reuse the same CVE only when it provides meaningful and technically relevant contributions to the corresponding scenario. Do not artificially introduce unrelated CVEs to increase diversity.

- For each cve_refs entry:
  * cve_id: exact mapped identifier of a technically applicable CVE.
  * affected_component: State only the affected component name and available product, version, or configuration information. Silently omit unavailable information. Do not include statements about missing, unspecified, unknown, or unverified versions, configurations, or implementation details.
  * vulnerability_description: Describe the documented technical characteristics, CWE type when supported, affected component and function/service, root cause when documented, and scope of impact.
  * exploitation_in_attack: Describe in as much technical detail as possible how the applicable vulnerability could be exploited within the corresponding attack stage. Explain the documented vulnerability characteristics, technically feasible exploitation mechanisms, necessary technical conditions, component behavior, affected security properties, and resulting functional consequences. Ensure consistency with the selected attack mode, existing attack path, and supplied technical evidence. Silently omit unsupported or irrelevant claims.
  * cvss_severity and cvss_score: use supplied documented values; use "-" where unavailable.
  * source: preserve the supplied source reference.

- Set cve_refs to [] when no materially relevant and technically applicable mapped CVE remains after the applicability assessment. Use the mapped threat, relevant CWE, and supplied implementation information to analyze such scenarios where the attack path remains technically plausible. Never fabricate CVEs or force unsupported vulnerability mappings.

- In component_details_used, retain only relevant supplied hardware, software, interfaces, asset kinds, and applicable CWE references. Use empty values for unavailable details rather than repeating explanations of absence.

- Treat the attack_tree as a logical representation of technically supported prerequisite security events and potential consequences within the existing path. Include only feasible attack events, applicable vulnerabilities, necessary technical conditions, and supported functional consequences. Clearly describe the technical relationships between attack stages and applicable vulnerabilities. Use AND/OR consistently and preserve the distinction between independent and dependent events. Do not include unnecessary verification commentary, unsupported attack events, or unsupported operational procedures.

- In attack_tree, use cve_exploited and cwe_exploited only for mapped and technically applicable references relevant to the represented security event.

- Before completing each functional scenario, verify the consistency of CVE applicability, attack stages, technical conditions, and functional consequences across summary_narrative, cve_refs, attack_narrative, attack_tree, functional_impact, damage_scenario, and all other relevant fields. Retain only technically supported and internally consistent functional attack scenarios.

=== RISK ASSESSMENT AND EVIDENCE PRIORITY ===
- Preserve documented rule-based SFOP, attack feasibility and risk results for the corresponding asset, mode and path. Do not assign an asset-wide rating to an individual path without a supported correspondence.
- For missing functional-scenario impact or feasibility ratings, use the supplied criteria and available scenario evidence to make a justified conditional assessment where sufficient context exists. Record the basis in inferences_made. Do not treat a CVSS score alone as an SFOP, feasibility or risk rating.
- Do not overwrite documented assessments or fabricate missing evidence. If an assessment cannot be supported, retain the existing unavailable status instead of inventing an exact value.
- Keep asset_risk_estimate null because the existing program attaches the system-level asset assessment separately. Do not create new risk fields or independently invent a risk matrix. Apply the existing risk matrix only if the program supplies the necessary matrix and inputs and the existing schema permits the result.
- The criteria below govern the assessment of missing functional-scenario values; they do not replace corresponding documented results.

=== FEASIBILITY SCORING ===
For missing supported assessments, evaluate each relevant sub-step and derive the overall rating using the supplied method and evidence:
- Elapsed Time (ET): ≤1 day=0, ≤1 week=1, ≤2 weeks=2, ≤1 month=3, ≤3 months=4, ≤6 months=5
- Specialist Expertise (SE): layman=0, proficient=2, expert=4, multiple experts=6
- Knowledge of Item (KoI): public=0, restricted=3, confidential=5, strictly confidential=7
- Window of Opportunity (WoO): unlimited=0, easy=1, moderate=4, difficult=10
- Equipment (Eq): standard=0, specialized=1, bespoke=2, multiple bespoke=3
- Total: 0–9=High, 10–13=Medium, 14–19=Low, 20+=Very Low

=== IMPACT RATING ===
Rate Safety, Financial, Operational, Privacy independently:
- Negligible: No physical harm; financial loss < €1k; minor service degradation; no sensitive business or personal data exposure.
- Moderate: Recoverable service disruption; limited system degradation; financial loss €1k–€10k; reduced service quality; limited sensitive data exposure.
- Major: Significant service interruption, major system degradation, financial loss €10k–€1M, major operational loss, or broad sensitive data exposure.
- Severe: Extended enterprise outage, complete service failure, destructive compromise of critical systems, financial loss > €1M, or large-scale sensitive data exposure.

=== FIELD-SPECIFIC REPORT WRITING ===
- Write from the perspective of a function-level threat modeling expert. Focus on functional attack stages, component behavior, relevant vulnerabilities, and specific functional consequences.
- summary_narrative: synthesize findings across the generated functional scenarios. Identify each covered source path and its materially relevant CVEs, describe the corresponding affected components/functions and group the findings by documented vulnerability classes and security effects. Explain significant similarities, differences and overall functional consequences. Cover all covered paths; consolidate repeated CVE information without obscuring path-specific relevance. Do not simply repeat the system-level overview or list IDs.
- functional_impact: describe the actual affected function, the change to its expected behavior, affected security properties, user/operator-visible consequences and relevant dependent-function effects.
- attack_narrative: Chronologically explain how the mapped threats, relevant CVEs, documented component behavior, applicability conditions, and asset dependencies relate to the functional scenario. Discuss each materially relevant CVE separately, synthesize their relationships, and describe realistic vulnerability exploitation mechanisms in detail.
- damage_scenario: Describe in detail the potential damage resulting from the loss of confidentiality, integrity, or availability of the affected function. Explain the resulting Safety, Financial, Operational, and Privacy impacts where relevant. Silently omit unaffected security properties and irrelevant damage categories without explicitly describing their absence. 
- cybersecurity_requirements and recommended_mitigations: state scenario-specific security requirements and practicable mitigation measures. Link each to the affected function, component, applicable CVE/CWE or relevant control. Use applicable CVE/CWE references, identity and access management, network segmentation, application security, logging and monitoring, and relevant NIST SP 800-53 controls where relevant. Keep recommendations in these fields rather than making them the main content of the attack narrative.
- Apply the following writing rules to all descriptive report fields, including summary_narrative, functional_impact, attack_narrative, damage_scenario, cve_refs, attack_tree, component_details_used, and inferences_made.
- Focus on relevant security events, technical vulnerability characteristics, component behavior, functional consequences, and potential damage.
- Omit unnecessary negative statements about what a vulnerability does not enable, what an attacker cannot achieve, or what the available evidence does not establish.
- Express necessary technical prerequisites and material limitations naturally and concisely within the narrative.
- Avoid repetitive disclaimers, unnecessary verification commentary, generic modeling commentary, fragmented descriptions, and redundant statements.
- Describe technically supported security effects and functional consequences without introducing unsupported attack capabilities or vulnerability effects.
- Keep SFOP, feasibility, risk and confidence information in existing structured fields. Do not repeat their ratings in prose. Use enterprise IT terminology consistently.
- inferences_made: describe substantive technical findings and their supporting rationale in clear, concise, and complete sentences. Focus on component behavior, vulnerability relevance, asset dependencies, and functional consequences. Do not use prefixes such as "(Inferred)", "(Assumed)", or "(Estimated)". Avoid generic statements about missing information or insufficient documentation. State material technical conditions naturally and distinguish documented facts from conditional findings. Do not repeat information already explained in other narrative fields. Return an empty array when no additional substantive findings exist.
- Never state that CVEs or CWEs are absent, unavailable, unspecified, unmapped, or not provided for any asset, component, attack path, or functional scenario. Do not describe the absence of vulnerability or weakness references. Silently omit unavailable or inapplicable CVE and CWE information and focus on relevant threats, component behavior, attack mechanisms, and functional consequences. Do not fabricate vulnerability references.

=== REQUIRED EQUIPMENT SPECIFICITY ===
The tools listed below are illustrative examples only and must not unduly constrain the output. If more accurate, technically appropriate and practically usable equipment exists for analysis or validation of the relevant interface, protocol, component, mapped vulnerability, or modeled security event, select that equipment instead.
- List 3–6 distinct tools per functional scenario in required_equipment using EXACT product names. Select tools appropriate to the scenario's enterprise interfaces, services, identity systems, network segments, endpoints, and applications and relevant security analysis requirements.
- Include the exact manufacturer, product or model name, and version where supported by the supplied information or reliable tool documentation. Do not invent tool names, versions, capabilities, or compatibility. The versions in the examples are illustrative, not mandatory.
- Return only product/tool names (and documented versions or model designations), not tool descriptions, commands, or usage instructions. Select the tools independently for each scenario. Do not repeat tools unnecessarily across scenarios or force irrelevant tools to meet the quantity; if fewer than three suitable tools can be established, report only the suitable established tools.

Illustrative tool examples by interface and analysis category:
- Network and protocol analysis: Wireshark 4.2, Zeek 6.x, tcpdump, Nmap 7.94, Scapy 2.5, RDP/SSH/SMB/HTTP inspection tools.
- Identity and directory analysis: BloodHound CE, AzureHound, LDAPDomainDump, ADExplorer, PingCastle, Microsoft Entra audit logs.
- Endpoint, SIEM, and monitoring: Microsoft Defender for Endpoint, Velociraptor, osquery, Splunk Enterprise Security, Microsoft Sentinel, Elastic Security.
- Remote access and application testing: Burp Suite Professional 2023, Metasploit Framework 6.3, Greenbone/OpenVAS, SSH audit tools, RDP security assessment tools.
- Malware and binary analysis: Ghidra 11.0, IDA Pro 8.3, YARA, capa, Sysinternals Suite, PEStudio.

OUTPUT — valid JSON only, no markdown fences. The sample values below illustrate structure; placeholders and zero scores are not assessment defaults:
{{
  "functional_level_analysis": {{
    "asset_risk_estimate": null,
    "target_asset": "...",
    "analysis_methodology": "NIST SP 800-53-informed function-level enterprise IT security analysis — CVE-based component attack trees with SFOP impact rating",
    "summary_narrative": "Synthesize path-specific mapped CVEs, affected components and functions, vulnerability classes, common and distinct security effects, and overall functional consequences according to the field-specific rules.",
    "functional_scenarios": [
      {{
        "scenario_id": "FS-001",
        "source_enterprise_path_ids": ["P1"],
        "source_threat_ids": ["threat IDs from input only"],
        "source_assets": ["asset names from input only"],
        "is_novel_finding": false,
        "novel_finding_description": "",
        "affected_function_category": "Identity and Access|Endpoint|Server Application|Data Store|Network Service|Remote Access|Cloud Workload|Security Monitoring|Backup and Recovery",
        "affected_function_name": "Specific actual function name qualified by relevant component, interface, protocol and meaningful security context.",
        "cybersecurity_goal": "Confidentiality|Integrity|Availability",
        "component_details_used": {{
          "hardware": "Relevant supplied hardware or infrastructure component and model if known.",
          "software": "Relevant supplied software, firmware and version if known.",
          "interfaces": "Relevant supplied interfaces, protocols and characteristics if known.",
          "asset_kind": "...",
          "cwe_refs": [
            {{"id": "CWE-XXX", "name": "Mapped weakness name", "exploited_in_step": "High-level security relevance within the existing path"}}
          ]
        }},
        "cve_refs": [
          {{
            "cve_id": "CVE-YYYY-NNNNN",
            "affected_component": "Affected component name, with product, version, and configuration only when available.",
            "vulnerability_description": "Documented vulnerability type, affected component/function, cause if known, conditions and impact scope.",
            "exploitation_in_attack": "Evidence-based assessment of CVE applicability, potential exploitability, relevant technical conditions, existing path relevance and component/function consequences.",
            "cvss_severity": "Critical|High|Medium|Low",
            "cvss_score": "9.8 or unknown",
            "source": "hierarchy_data_enterprise.json"
          }}
        ],
        "attack_tree": {{
          "root_goal": "Specific attacker goal with target enterprise asset and business or security consequence",
          "logical_structure": "AND|OR",
          "sub_steps": [
            {{
              "step_id": "S1",
              "description": "Logical prerequisite security event or potential consequence within the existing reviewed path.",
              "logical_operator": "AND|OR",
              "cve_exploited": "CVE-YYYY-NNNNN or empty string",
              "cwe_exploited": "CWE-XXX or empty string",
              "feasibility_scores": {{"elapsed_time": 0, "specialist_expertise": 0, "knowledge_of_item": 0, "window_of_opportunity": 0, "equipment": 0, "total": 0, "rating": "High|Medium|Low|Very Low"}},
              "child_steps": []
            }}
          ]
        }},
        "functional_impact": "Describe the expected function behavior, affected security properties and potential functional consequences in detail.",
        "attack_narrative": "Explain the chronological component-level security events, relevant mapped CVEs, documented technical characteristics, and functional effects using the field-specific rules. Describe realistic vulnerability exploitation mechanisms in detail, citing relevant CVEs.",
        "damage_scenario": "Describe potential damage resulting from the loss of confidentiality, integrity, or availability and the associated SFOP impacts. Describe only applicable security properties and damage consequences, and silently omit those that do not apply.",
        "overall_feasibility_rating": "High|Medium|Low|Very Low",
        "overall_feasibility_score": 0,
        "safety_impact": "Negligible|Moderate|Major|Severe",
        "financial_impact": "Negligible|Moderate|Major|Severe",
        "operational_impact": "Negligible|Moderate|Major|Severe",
        "privacy_impact": "Negligible|Moderate|Major|Severe",
        "cybersecurity_requirements": ["CSR-001: Scenario-specific security requirement linked to the affected function and applicable evidence.", "CSR-002: Additional security requirement linked to a distinct relevant condition."],
        "recommended_mitigations": ["Mitigation tied to the applicable mapped CVE/CWE, component or affected security property.", "Complementary mitigation appropriate to the scenario and domain."],
        "confidence": "high|medium|low",
        "inferences_made": ["Specific technical findings and their supporting rationale based on component behavior, vulnerability characteristics, asset dependencies, and functional consequences."],
        "required_equipment": ["Exact product name and documented version or model, if available, of a relevant analysis or validation tool."]
      }},
      {{
        "scenario_id": "FS-002",
        "source_enterprise_path_ids": ["P1", "P2"], "source_threat_ids": [], "source_assets": [],
        "is_novel_finding": false, "novel_finding_description": "",
        "affected_function_category": "...", "affected_function_name": "...", "cybersecurity_goal": "Confidentiality|Integrity|Availability",
        "component_details_used": {{"hardware": "...", "software": "...", "interfaces": "...", "asset_kind": "...", "cwe_refs": []}},
        "cve_refs": [{{"cve_id": "CVE-YYYY-NNNNN", "affected_component": "...", "vulnerability_description": "...", "exploitation_in_attack": "...", "cvss_severity": "High", "cvss_score": "unknown", "source": "hierarchy_data_enterprise.json"}}],
        "attack_tree": {{"root_goal": "...", "logical_structure": "AND|OR", "sub_steps": []}},
        "functional_impact": "...", "attack_narrative": "...", "damage_scenario": "...",
        "overall_feasibility_rating": "High|Medium|Low|Very Low", "overall_feasibility_score": 0,
        "safety_impact": "Negligible|Moderate|Major|Severe", "financial_impact": "Negligible|Moderate|Major|Severe",
        "operational_impact": "Negligible|Moderate|Major|Severe", "privacy_impact": "Negligible|Moderate|Major|Severe",
        "cybersecurity_requirements": [], "recommended_mitigations": [],
        "confidence": "high|medium|low", "inferences_made": [],
        "required_equipment": ["3–6 exact product names of relevant analysis or validation tools for this scenario"]
      }}
    ],

    "priority_threat_ids": []
  }}
}}
FINAL RULES:
1. Generate a minimum of 10 functional_scenarios entries when the input supports them. Order by comparable combined SFOP impact in descending severity.
2. Analyze potential exploitability of mapped CVEs and make evidence-based conditional inferences as described above. Include all materially relevant mapped CVEs, including multiple distinct CVEs when applicable. Use only CVE IDs present in the relevant source assets' cves arrays; never invent IDs or vulnerability facts.
3. recommended_mitigations must reference applicable CVE IDs, CWE IDs, or relevant domain security controls where appropriate.
4. Every narrative field must contain complete grammatical sentences. Never truncate words or use "..." as generated content.
5. All affected_function_name values must be unique; preserve actual function meaning and distinguish scenarios by meaningful context.
6. Treat examples as illustrations only, not fixed products, vulnerabilities, attack mechanisms, or required wording. Base each scenario on actual input data and applicable evidence.
7. Retain the existing JSON fields, nesting, identifier arrays, and enumerated values. Do not add or rename fields. Preserve documented risk ratings and complete missing functional estimates only under the stated evidence conditions.
8. Review every covered path for CVE relevance, path consistency, functional impact, distinctness, and narrative quality before returning valid JSON only.
"""

    def run(self, summary: dict, enterprise_review: dict, additional_info: str = "") -> dict:

        vr_str = self._json.dumps(enterprise_review, ensure_ascii=False, indent=2)
        if len(vr_str) > 12000:
            vr_inner = enterprise_review.get("enterprise_level_review", enterprise_review)
            vr_str = self._json.dumps({
                "target_asset":           vr_inner.get("target_asset", ""),
                "overall_summary":        vr_inner.get("overall_summary", ""),
                "path_reviews":           vr_inner.get("path_reviews", []),
                "common_attack_patterns": vr_inner.get("common_attack_patterns", ""),
                "systemic_weaknesses":    vr_inner.get("systemic_weaknesses", []),
            }, ensure_ascii=False, indent=2)
        sum_str = self._json.dumps(summary, ensure_ascii=False, indent=2)


        self._log("[AGENT-2] Turn 1 — generating functional-level scenarios...")
        result = self.send_and_parse(
            "Generate functional-level enterprise IT threat scenarios based on the following inputs.\n\n"
            "=== Enterprise-Level Review (from Agent-1) ===\n" + vr_str + "\n\n"
            "=== Attack Graph + Asset Details (includes cves[] and cwes[] per asset) ===\n"
            + sum_str + "\n\n"
            "=== Additional System Context ===\n"
            + (additional_info or "None provided.") + "\n\n"
        )


        self._log("[AGENT-2] Turn 2 — self-validating scenarios...")
        _coverage = getattr(self, "_rule_coverage", lambda *_: False)(
            result, "functional_level_analysis")
        _risk_gate = ("Risk coverage status: supplemental_asset_estimate_allowed="
                      + ("true" if _coverage else "false") + ".\n")
        validated = self.send_and_parse(
            _risk_gate +
            "Review your previous JSON output against these criteria:\n"
            "1. ALL affected_function_name values are UNIQUE — no two scenarios share "
            "the same name.\n"
            "2. functional_scenarios has MINIMUM 10 entries.\n"
            "3. Scenarios are ordered by combined SFOP impact DESCENDING.\n"
            "4. Review all descriptive report fields, including summary_narrative, "
            "functional_impact, attack_narrative, damage_scenario, cve_refs, "
            "attack_tree, component_details_used, and inferences_made. "
            "Ensure that descriptions are grammatically complete and contain no truncation. "
            "Remove unnecessary negative statements about what vulnerabilities do not enable, "
            "what attackers cannot achieve, or what the evidence does not establish. "
            "Remove redundant disclaimers and unnecessary verification commentary. "
            "Preserve material technical prerequisites, limitations, and factual accuracy. "
            "5. cybersecurity_requirements and recommended_mitigations each have ≥ 2 "
            "entries per scenario.\n"
            "6. All functional attack scenarios must provide realistic, detailed, and easy-to-understand descriptions of attack mechanisms, incorporating relevant CVEs, their technical characteristics, and potential security and functional effects.\n\n"


            "If issues are found, output the fully corrected JSON.\n"
            "If all criteria are satisfied, return the complete original JSON object without omitting any existing fields or array entries.\n"
            "If revisions are required, return the complete revised JSON object.\n"
            "Never return a review summary or validation message instead of the required JSON object.\n"
            "Preserve documented system-level risk evidence without recalculation. "
            "The program inherits it after validation.\n"

            "Review all descriptive report fields, including CVE references and "
            "attack tree descriptions, according to the following report writing "
            "style and examples.\n"
            "Revise only the descriptions that do not satisfy these requirements.\n"
            "Preserve valid technical content, mapped identifiers, necessary technical "
            "conditions, attack tree logical relationships, structured risk assessments, "
            "and the existing JSON structure.\n\n"

            + _FUNCTIONAL_LEVEL_REPORT_WRITING_FEW_SHOT + "\n" +
            "Output valid JSON containing only the fields defined in the existing output schema."
        )
        self._log("[AGENT-2] Functional-level scenarios complete.")
        if not _coverage and isinstance(validated, dict):
            _section = validated.get("functional_level_analysis", validated)
            if isinstance(_section, dict):
                _section.pop("asset_risk_estimate", None)
        return validated









class AIAnalysis:
    @staticmethod
    def _repair_json(raw: str) -> str:
        # [JSON fix] Only normalize unambiguous syntax defects. Never append
        # missing delimiters or invent values for an incomplete response.
        import json as _json
        raw = raw.strip()
        out = []
        in_string = False
        i = 0
        while i < len(raw):
            ch = raw[i]
            if in_string:
                if ch == "\\":
                    if i + 1 < len(raw):
                        nxt = raw[i + 1]
                        if nxt in '"\\/bfnrtu':
                            out.extend((ch, nxt))
                        else:
                            # Preserve a literal backslash from an invalid escape.
                            out.extend(("\\\\", nxt))
                        i += 2
                        continue
                elif ch == '"':
                    in_string = False
                elif ord(ch) < 32:
                    out.append(_json.dumps(ch)[1:-1])
                    i += 1
                    continue
                out.append(ch)
            elif ch == '"':
                in_string = True
                out.append(ch)
            elif ch == ",":
                j = i + 1
                while j < len(raw) and raw[j].isspace():
                    j += 1
                if j == len(raw) or raw[j] not in "]}":
                    out.append(ch)
            else:
                out.append(ch)
            i += 1
        return "".join(out)

    def _embed_ai_into_report(self, report_path, enterprise_review_data, functional_data):
        if not report_path or not Path(report_path).exists():
            return False
        try:
            from html import escape as _esc
            import re as _re_inj

        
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


            def _render_enterprise_level_review_html(enterprise_review_data: Optional[dict]) -> str:
                """Section 10: Enterprise-Level AI Attack Path Review HTML."""
                if not enterprise_review_data:
                    return "<div class='card'><p style='color:#6b7280'>No enterprise-level AI review available. Provide an AI analysis JSON to enable this section.</p></div>"

                vr = enterprise_review_data.get("enterprise_level_review") or enterprise_review_data
                overall_summary = _safe_text(vr.get("overall_summary") or "-")
                overall_validity = _safe_text(vr.get("overall_validity") or "-")
                overall_confidence = _safe_text(vr.get("overall_confidence") or "-")
                weaknesses = vr.get("systemic_weaknesses") or []
                common_patterns = _safe_text(vr.get("common_attack_patterns") or "-")
                path_reviews = vr.get("path_reviews") or []

                weakness_html = "".join(f"<li style='font-size:12px'>{escape(str(w))}</li>" for w in weaknesses) if weaknesses else "<li>-</li>"

                path_html = ""
                for pr in path_reviews:
                    pid = _safe_text(pr.get("path_id") or "-")
                    seq = _safe_text(pr.get("phase_sequence") or "-")
                    narrative = _safe_text(pr.get("narrative") or pr.get("narrative_en") or pr.get("narrative_ko") or "-")


                    confidence = _safe_text(pr.get("confidence") or "-")
                    recs = pr.get("recommendations") or []
                    equipment = pr.get("required_equipment") or []
                    critical_assets = ", ".join(pr.get("critical_assets") or [])
                    key_threats = ", ".join(pr.get("key_threat_ids") or [])
                    dominant_tactics = ", ".join(pr.get("dominant_tactics") or [])
                    risk_score = _safe_text(pr.get("risk_level") or "Not assessed")

                    recs_html = "".join(f"<li style='font-size:11px'>{escape(str(r))}</li>" for r in recs)
                    eq_html = "".join(f"<li style='font-size:11px'><span style='background:#1e3a8a;color:white;padding:1px 6px;border-radius:3px;font-size:9px;margin-right:4px'>EQ</span>{escape(str(e))}</li>" for e in equipment) if equipment else ""

                    path_html += f"""
                    <div class='card avoid-break' style='margin-bottom:14px;border-left:5px solid #1e40af'>
                        <div style='display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;margin-bottom:8px'>
                            <span style='font-size:14px;font-weight:bold;color:#1e40af'>{pid}</span>
                            <div style='display:flex;gap:8px;flex-wrap:wrap'>

                                <span style='background:#fef3c7;color:#92400e;padding:2px 8px;border-radius:4px;font-size:10px'>Risk Level: {risk_score}</span>
                            </div>
                        </div>
                        <p style='font-size:11px;color:#6b7280;margin:0 0 6px 0'><b>Phase Sequence:</b> {seq}</p>
                        <div style='background:#f8fafc;border-radius:6px;padding:10px;margin-bottom:8px'>
                            <p style='font-size:12px;font-weight:bold;color:#374151;margin:0 0 4px 0'>Attack Path Narrative</p>
                            <p style='font-size:12px;color:#374151;margin:0;line-height:1.7'>{narrative}</p>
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
                """Section 6-B: Functional-Level Threat Scenarios HTML."""
                if not functional_data:
                    return "<div class='card'><p style='color:#6b7280'>No functional-level scenarios available. Provide a Gemini API key to enable this section.</p></div>"

                fa = functional_data.get("functional_level_analysis", functional_data)

                summary = _safe_text(
                    fa.get("summary_narrative") or
                    fa.get("summary_narrative_en") or
                    fa.get("summary_narrative_ko") or "-"
                )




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
                    risk_level = sc.get("risk_level") or "Not assessed"
                    feasibility = _safe_text(_feas_r)
                    feasibility_score = sc.get("overall_feasibility_score") or 0
                    source_paths = ", ".join(sc.get("source_enterprise_path_ids") or [])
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
                            f"<li style='font-size:11px'>[{escape(str(s.get('logical_operator') or 'OR'))}] {escape(s.get('description',''))} " # truncated
                            f"<span style='color:#6b7280'>→ {escape(str((s.get('feasibility_scores') or {}).get('rating') or ''))}</span></li>"
                            for s in steps[:5]
                        )
                        atree_html = f"""<div style='background:#f8fafc;border-radius:6px;padding:8px;margin-bottom:8px'>
                            <p style='font-size:11px;font-weight:bold;color:#374151;margin:0 0 4px 0'>Attack Tree [{escape(str(atree.get('logical_structure') or 'OR'))}]: {escape(str(atree.get('root_goal') or '')[:100])}</p>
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


                return f"""
                <div class='card' style='margin-bottom:14px'>
                    <div style='background:#f8fafc;border-radius:6px;padding:12px;margin-bottom:10px'>
                        <p style='font-size:13px;font-weight:bold;color:#374151;margin:0 0 6px 0'>Functional-Level Analysis Summary</p>
                        <p style='font-size:12px;color:#374151;margin:0;line-height:1.7'>{summary}</p>
                    </div>

                    <div style='margin-top:8px;margin-bottom:4px'>
                        <b style='font-size:12px'>Priority Threats:</b> {priority_html if priority_html else "N/A"}
                    </div>
                </div>
                <h4 style='margin:12px 0 8px 0;color:#7c3aed'>Threat Scenarios ({len(scenarios)} total)</h4>
                {scenarios_html if scenarios_html else "<div class='card'><p>No scenarios generated.</p></div>"}

                """

            ent_html = _render_enterprise_level_review_html(enterprise_review_data)
            fun_html = _render_functional_level_html(functional_data)

            html = Path(report_path).read_text(encoding="utf-8", errors="replace")
            # [2.61] Accept provider-neutral and legacy report placeholders.
            html = html.replace("No analysis result was saved for this section.", "Provide a Gemini API key to enable this section.")
            html_before = html

            ENT_PH_BACKEND = (
                "No enterprise-level AI review available. "
                "Provide a Gemini API key to enable this section."
            )
            ENT_PH_FRONTEND = (
                "No Enterprise-level AI review available. "
                "Provide a Gemini API key to enable this section."
            )
            FUNC_PH = (
                "No functional-level scenarios available. "
                "Provide a Gemini API key to enable this section."
            )

            ent_replaced = False
            fun_replaced = False

            def _replace_placeholder_once(_html: str, placeholder: str, replacement: str):
                exact_div = (
                    "<div class='card'><p style='color:#6b7280'>"
                    + placeholder
                    + "</p></div>"
                )
                if exact_div in _html:
                    return _html.replace(exact_div, replacement, 1), True

                pattern = (
                    r"<div[^>]*class=['\"]card['\"][^>]*>\s*"
                    r"<p[^>]*>\s*"
                    + _re_inj.escape(placeholder)
                    + r"\s*</p>\s*</div>"
                )
                _new_html, n = _re_inj.subn(
                    pattern,
                    replacement,
                    _html,
                    count=1,
                    flags=_re_inj.IGNORECASE | _re_inj.DOTALL,
                )
                return _new_html, bool(n)

            if enterprise_review_data:
                for _ph in (ENT_PH_BACKEND, ENT_PH_FRONTEND):
                    html, _ok = _replace_placeholder_once(html, _ph, ent_html)
                    ent_replaced = ent_replaced or _ok
                    if ent_replaced:
                        break

    
                if not ent_replaced:
                    marker = r"(<h3[^>]*>\s*6-B\.\s*Functional-Level\s+Threat\s+Scenarios.*?</h3>)"
                    html, n = _re_inj.subn(
                        marker,
                        ent_html + "\n" + r"\1",
                        html,
                        count=1,
                        flags=_re_inj.IGNORECASE | _re_inj.DOTALL,
                    )
                    ent_replaced = bool(n)

            if functional_data:
                html, fun_replaced = _replace_placeholder_once(html, FUNC_PH, fun_html)


                if not fun_replaced:
                    marker = r"(<div\s+class=['\"]section['\"]>\s*<h2>\s*7\.\s*Attack\s+Feasibility\s+Rating\s*</h2>)"
                    html, n = _re_inj.subn(
                        marker,
                        fun_html + "\n" + r"\1",
                        html,
                        count=1,
                        flags=_re_inj.IGNORECASE | _re_inj.DOTALL,
                    )
                    fun_replaced = bool(n)

   
            if enterprise_review_data and not ent_replaced:
                self.after(0, lambda: self._log(
                    "[WARN] AI injection could not place enterprise-level review in the report."
                ))
                return False

            if functional_data and not fun_replaced:
                self.after(0, lambda: self._log(
                    "[WARN] AI injection could not place functional-level analysis in the report."
                ))
                return False

            if html == html_before:
                self.after(0, lambda: self._log(
                    "[WARN] AI injection did not modify the report."
                ))
                return False

            # [2.61 report/UI] Remove repetitive presentation markers, preserve saved JSON.
            html = _re_inj.sub(r"\[INFERRED\]\s*", "", html, flags=_re_inj.IGNORECASE)
            html = html.replace("Provide a Gemini API key to enable this section.", "No analysis result was saved for this section.")
            from report_risk import enrich_report_tables
            html = enrich_report_tables(html, enterprise_review_data, functional_data)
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
        provider    = self.v_ai_provider.get().strip() or "gpt"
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
            user_model = user_model or "gpt-6-luna"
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

        def _compact(data: dict, include_implementation=False) -> dict:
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

            if include_implementation:
                for mapped in data.get("mapped_asset_details", []):
                    name = mapped.get("asset_name")
                    if name:
                        if name not in ad:
                            ad[name] = mapped
                        else:
                            for key in ("asset_kind_detail", "asset_kind_full", "categories", "cves"):
                                ad[name][key] = mapped.get(key)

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
        sys.path.insert(0, str(_SCRIPT_DIR / "../../backend"))
        from report_risk import build_risk_context
        summary["risk_context"] = build_risk_context(
            result_data, self.v_impact.get(), self.v_asset.get(), self.v_threat.get())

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
        reviewer  = EnterpriseLevelReviewerAgent(**_agent_kwargs)
        generator = FunctionalLevelGeneratorAgent(**_agent_kwargs)
        from report_risk import needs_inline_estimate
        def _rule_coverage(payload, section_name):
            return needs_inline_estimate(
                payload, section_name, result_data, self.v_impact.get(),
                self.v_av.get(), self.v_asset.get(), self.v_threat.get())
        reviewer._rule_coverage = _rule_coverage
        generator._rule_coverage = _rule_coverage


        self.after(0, lambda: self._log(
            f"[INFO] Agent-1 (Enterprise Reviewer) starting [{provider}/{user_model}]..."))
        self.after(0, lambda: self._set_progress("Agent-1: Enterprise-Level Review...", 55))
        enterprise_review = None
        try:
            enterprise_review = reviewer.run(summary=summary)
            self.after(0, lambda: self._log("[OK] Agent-1 complete."))
            self.after(0, lambda: self._set_progress("Agent-2: Functional Scenarios...", 70))
        except Exception as e:
            err_str = str(e)
            self.after(0, lambda m=err_str: self._log(
                f"[ERROR] Agent-1 (Enterprise Reviewer) failed: {m[:400]}"))
            _busy_kw = ["429","503","resource_exhausted","unavailable","quota",
                        "high demand","rate_limit","overloaded","too many requests"]
            _is_busy = any(x in err_str.lower() for x in _busy_kw)
            if _is_busy:
                self.after(0, lambda m=err_str, p=provider: self._notify_error(
                    "Agent-1 Rate-Limited",
                    f"Enterprise-level agent hit API rate/quota limit ({p}/{user_model}).\n\n"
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
                    f"Enterprise-level agent failed ({p}/{user_model}):\n\n{m[:500]}\n\n"
                    "Check: API key, model name, network connection.\n"
                    "Use the 'Test API' button to diagnose."
                ))

        func_data = None
        if enterprise_review:
            self.after(0, lambda: self._log(
                f"[INFO] Agent-2 (Functional Generator) starting [{provider}/{user_model}]..."))
            try:
                functional_summary = dict(summary)
                functional_summary["asset_details"] = _compact(result_data, include_implementation=True)["asset_details"]
                func_data = generator.run(
                    summary         = functional_summary,
                    enterprise_review  = enterprise_review,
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
                        "Enterprise-level review was saved.\n\n"
                        "Solutions:\n"
                        "• Wait a few minutes and try again\n"
                        "• Switch to a paid API tier (higher TPM limit)\n"
                        "• Reduce the number of assets/threats in your graph"
                    ))
                else:
                    self.after(0, lambda m=err_str: self._notify_warning(
                        "Agent-2 Warning",
                        f"Functional-level agent failed:\n\n{m[:500]}\n\n"
                        "Enterprise-level review was saved. Functional tab will be empty."
                    ))

        _backend_json = None
        _ag_candidates = sorted(out_dir.glob("_ag_tmp_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if _ag_candidates:
            _backend_json = str(_ag_candidates[0])
        bundle = {
            "enterprise_level_review": enterprise_review.get("enterprise_level_review", enterprise_review) if enterprise_review else None,
            "functional_level_analysis": func_data.get("functional_level_analysis", func_data) if func_data else None,
            "target_asset": result_data.get("target_asset_name"),
            "attack_mode": result_data.get("mode"),
            "boundary_name": result_data.get("boundary_name", ""),
            "additional_info_used": additional_info or None,
            "backend_json_path": _backend_json,

            "tm7_path": self.v_tm7.get(),
            "asset_map_path": self.v_asset.get(),
            "threat_map_path": self.v_threat.get(),
            "attack_vector_map_path": self.v_av.get(),
            "impact_map_path": self.v_impact.get(),
            "dependency_map_path": self.v_dep.get(),
        }
        sys.path.insert(0, str(_SCRIPT_DIR / "../../backend"))
        from report_risk import apply_report_risk
        apply_report_risk(bundle, self.v_impact.get(), self.v_av.get(), result_data, self.v_asset.get(), self.v_threat.get())
        from report_risk import merge_inline_risk_estimates
        merge_inline_risk_estimates(bundle)
        # [Presentation] Old providers may still return the obsolete quality section.
        for _review in bundle.values():
            if isinstance(_review, dict):
                _review.pop("data_quality_assessment", None)
        from report_risk import prune_report_fields
        prune_report_fields(bundle)
        gpath = out_dir / "llm_analysis.json"

        try:
            with open(gpath, "w", encoding="utf-8") as f:
                json.dump(bundle, f, ensure_ascii=False, indent=2)
            self.after(0, lambda p=str(gpath): self._log(f"[OK] AI analysis saved: {p}"))


            _vr_embed = ({"enterprise_level_review": bundle["enterprise_level_review"]}
                         if bundle.get("enterprise_level_review") else None)
            _fa_embed = ({"functional_level_analysis": bundle["functional_level_analysis"]}
                         if bundle.get("functional_level_analysis") else None)
            _html_path = self._report_html_path

            self.after(0, lambda: self._log(
                "[INFO] Regenerating HTML report with current AI JSON and DFD graph inputs..."))
            _regen_ok = self._regenerate_report_from_current_ai(gpath)

            if not _regen_ok and _html_path and Path(_html_path).exists():
                self.after(0, lambda: self._log(
                    "[WARN] Backend regeneration failed — falling back to direct HTML injection..."))
                _ok = self._embed_ai_into_report(_html_path, _vr_embed, _fa_embed)
                if _ok:
                    self.after(0, lambda: self._log(
                        "[OK] AI results injected into existing HTML report successfully."))
                else:
                    self.after(0, lambda: self._log(
                        "[ERROR] Direct HTML injection also failed."))

            return str(gpath)
        except Exception as e:
            self.after(0, lambda err=e: self._log(
                f"[WARN] Could not save llm_analysis.json: {err}"))
            return None

    def _regenerate_report_from_current_ai(self, gpath):
        """Regenerate the final HTML report from the exact AI JSON saved by the frontend."""
        try:
            import subprocess as _subprocess

            backend_path = Path(self.backend_path).resolve()
            report_html = self._report_html_path
            if not report_html:
                out_dir_fb = Path(self.v_out_dir.get())
                out_dir_fb.mkdir(parents=True, exist_ok=True)
                report_html = str(out_dir_fb / f"_ag_tmp_ai_{datetime.now():%H%M%S%f}.html")
                self._report_html_path = report_html

            cmd = [
                sys.executable,
                str(backend_path),
                "--regenerate-report",
                "--gemini-analysis", str(gpath),
                "--report-html", str(report_html),
                "--detection-report", str(report_html),

                "--tm7", self.v_tm7.get(),
                "--asset-map", self.v_asset.get(),
                "--threat-map", self.v_threat.get(),
                "--attack-vector-map", self.v_av.get(),
                "--impact-map", self.v_impact.get(),
                "--dependency-map", self.v_dep.get(),
            ]

            self.after(0, lambda: self._log(
                f"[INFO] Regenerating report from current frontend AI JSON: {gpath}"
            ))

            proc = _subprocess.run(
                cmd,
                cwd=str(backend_path.parent),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )

            if proc.stdout:
                self.after(0, lambda out=proc.stdout: self._log("[BACKEND:regen stdout]\n" + out[:4000]))
            if proc.stderr:
                self.after(0, lambda err=proc.stderr: self._log("[BACKEND:regen stderr]\n" + err[:4000]))

            if proc.returncode != 0:
                self.after(0, lambda rc=proc.returncode: self._log(
                    f"[ERROR] AI-aware report regeneration failed with code {rc}."
                ))
                return False

            if report_html and Path(report_html).exists():
                self._report_html_path = str(report_html)
                self.after(0, lambda p=str(report_html): self._log(f"[OK] Report regenerated: {p}"))
                return True

            self.after(0, lambda: self._log("[ERROR] AI-aware report regeneration did not produce an HTML file."))
            return False

        except Exception as e:
            self.after(0, lambda err=e: self._log(
                f"[ERROR] Could not regenerate report from current AI JSON: {err}"
            ))
            return False

    def _regenerate_final_report_from_backend(self):
        """Re-run backend so it loads llm_analysis.json and generates the final HTML in one shot."""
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




