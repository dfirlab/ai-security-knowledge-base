"""Build mitigations.yaml/.json, attack_scenarios.yaml/.json, references.yaml/.json
   from the canonical risks.yaml. Also build mappings.yaml/.json from the PDF
   appendices A, C, D (already encoded inline below). Finally serialize all
   YAML files to matching JSON files."""
import json
import yaml
from pathlib import Path

HERE = Path(__file__).parent
risks_doc = yaml.safe_load((HERE / "risks.yaml").read_text())

DOC_META = {
    "document_id": "OWASP-AGENTIC-TOP10-2026",
    "document_title": "OWASP Top 10 For Agentic Applications 2026",
    "publisher": "OWASP Foundation - OWASP GenAI Security Project (Agentic Security Initiative)",
    "url": "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
    "version": "2026",
    "publication_date": "2025-12",
    "license": "CC BY-SA 4.0",
}


def src_for(risk):
    return {
        **DOC_META,
        "page_start": risk["source"].get("page_start"),
        "page_end": risk["source"].get("page_end"),
        "section": risk["source"].get("section"),
    }


# -------- mitigations --------
mitigations = []
for r in risks_doc["risks"]:
    rid = r["id"]
    src = src_for(r)
    for m in r["source_derived"]["mitigations"]:
        mitigations.append({
            "id": m["mitigation_id"],
            "source": src,
            "applies_to_risk": {
                "source_category_id": rid,
                "source_category_name": r["taxonomy"]["source_category_name"],
            },
            "title": m["title"],
            "description": m["description"],
            "control_family": [],  # filled below by heuristic tagging
            "normalized_tags": [],
        })

# Light control-family tagging based on mitigation text
def tags_for(m):
    desc = (m["title"] + " " + m["description"]).lower()
    fams = []
    if any(k in desc for k in ["least privilege", "least-privilege", "scoped", "least agency", "short-lived", "least-agency"]):
        fams.append("least-privilege / least-agency")
    if any(k in desc for k in ["sandbox", "isolat", "container"]):
        fams.append("isolation / sandboxing")
    if "human" in desc and ("approval" in desc or "loop" in desc or "review" in desc or "confirm" in desc):
        fams.append("human approval for sensitive actions")
    if any(k in desc for k in ["log", "audit", "telemetry", "monitor", "non-repudiation"]):
        fams.append("audit logging and telemetry")
    if any(k in desc for k in ["sign", "attest", "provenance", "sbom", "aibom", "pki", "mtls"]):
        fams.append("supply chain / provenance")
    if any(k in desc for k in ["policy", "pep", "pdp"]):
        fams.append("policy enforcement")
    if any(k in desc for k in ["memory", "tenant", "expir", "retention"]):
        fams.append("memory scoping / retention")
    if any(k in desc for k in ["egress", "network", "allowlist"]):
        fams.append("egress / network controls")
    if any(k in desc for k in ["rate", "budget", "quota", "circuit"]):
        fams.append("rate limiting / budget")
    if any(k in desc for k in ["intent", "schema", "validation"]):
        fams.append("intent / schema validation")
    if any(k in desc for k in ["identity", "token", "credential", "iam"]):
        fams.append("identity and access management")
    if any(k in desc for k in ["red-team", "red team", "adversarial test"]):
        fams.append("red team / adversarial test")
    if any(k in desc for k in ["kill-switch", "kill switch", "revocation", "quarantine", "rollback"]):
        fams.append("containment / kill switch")
    return fams or ["general agent governance"]

for m in mitigations:
    m["control_family"] = tags_for(m)

# -------- attack scenarios --------
scenarios = []
for r in risks_doc["risks"]:
    src = src_for(r)
    for s in r["source_derived"]["attack_scenarios"]:
        scenarios.append({
            "id": s["scenario_id"],
            "source": src,
            "applies_to_risk": {
                "source_category_id": r["id"],
                "source_category_name": r["taxonomy"]["source_category_name"],
            },
            "title": s["title"],
            "description": s["description"],
        })

# -------- references (deduplicated) --------
ref_map = {}
def ref_key(ref):
    return (ref.get("url") or ref.get("citation_text") or ref.get("title") or "").strip()

# Per-risk references
for r in risks_doc["risks"]:
    src = src_for(r)
    for ref in r["source_derived"]["references"]:
        k = ref_key(ref)
        if not k:
            continue
        if k not in ref_map:
            ref_map[k] = {
                "id": f"ref-{r['id']}-{len([x for x in ref_map if x.startswith(r['id'])])+1:02d}",
                "source": src,
                "title": ref.get("title"),
                "url": ref.get("url"),
                "citation_text": ref.get("citation_text"),
                "cited_by_risks": [r["id"]],
            }
        else:
            if r["id"] not in ref_map[k]["cited_by_risks"]:
                ref_map[k]["cited_by_risks"].append(r["id"])

references = list(ref_map.values())

# -------- mappings --------
# Appendix A: ASI -> LLM Top 10 / T&M / AIVSS
mapping_a = [
    {"asi_id": "ASI01", "asi_title": "Agent Goal Hijack",
     "owasp_llm_top10_2025": ["LLM01:2025 Prompt Injection", "LLM06:2025 Excessive Agency"],
     "agentic_threats_mitigations": ["T6 Goal Manipulation", "T7 Misaligned & Deceptive Behaviors"],
     "aivss_core_risk": "Agent Goal & Instruction Manipulation"},
    {"asi_id": "ASI02", "asi_title": "Tool Misuse & Exploitation",
     "owasp_llm_top10_2025": ["LLM06:2025 Excessive Agency"],
     "agentic_threats_mitigations": ["T2 Tool Misuse", "T4 Resource Overload", "T16 Insecure Inter-Agent Protocol Abuse"],
     "aivss_core_risk": "Agentic AI Tool Misuse"},
    {"asi_id": "ASI03", "asi_title": "Identity & Privilege Abuse",
     "owasp_llm_top10_2025": ["LLM01:2025 Prompt Injection", "LLM06:2025 Excessive Agency", "LLM02:2025 Sensitive Information Disclosure"],
     "agentic_threats_mitigations": ["T3 Privilege Compromise"],
     "aivss_core_risk": "Agent Access Control Violation"},
    {"asi_id": "ASI04", "asi_title": "Agentic Supply Chain Vulnerabilities",
     "owasp_llm_top10_2025": ["LLM03:2025 Supply Chain Vulnerabilities"],
     "agentic_threats_mitigations": ["T17 Supply Chain Compromise", "T2 Tool Misuse", "T11 Unexpected RCE", "T12 Agent Communication Poisoning", "T13 Rogue Agent", "T16 Insecure Inter-Agent Protocol Abuse"],
     "aivss_core_risk": "Agent Supply Chain & Dependency Attacks"},
    {"asi_id": "ASI05", "asi_title": "Unexpected Code Execution (RCE)",
     "owasp_llm_top10_2025": ["LLM01:2025 Prompt Injection", "LLM05:2025 Improper Output Handling"],
     "agentic_threats_mitigations": ["T11 Unexpected RCE & Code Attacks"],
     "aivss_core_risk": "Insecure Agent Critical Systems Interaction"},
    {"asi_id": "ASI06", "asi_title": "Memory & Context Poisoning",
     "owasp_llm_top10_2025": ["LLM01:2025 Prompt Injection", "LLM04:2025 Data & Model Poisoning", "LLM08:2025 Vector & Embedding Weaknesses"],
     "agentic_threats_mitigations": ["T1 Memory Poisoning", "T4 Memory Overload", "T6 Broken Goals", "T12 Shared Memory Poisoning"],
     "aivss_core_risk": "Memory Use & Contextual Awareness"},
    {"asi_id": "ASI07", "asi_title": "Insecure Inter-Agent Communication",
     "owasp_llm_top10_2025": ["LLM02:2025 Sensitive Information Disclosure", "LLM06:2025 Excessive Agency"],
     "agentic_threats_mitigations": ["T12 Agent Communication Poisoning", "T16 Insecure Inter-Agent Protocol Abuse"],
     "aivss_core_risk": "Agent Memory & Context Manipulation"},
    {"asi_id": "ASI08", "asi_title": "Cascading Failures",
     "owasp_llm_top10_2025": ["LLM01:2025 Prompt Injection", "LLM04:2025 Data & Model Poisoning", "LLM06:2025 Excessive Agency"],
     "agentic_threats_mitigations": ["T5 Cascading Hallucination Attacks", "T8 Repudiation & Untraceability"],
     "aivss_core_risk": "Agent Cascading Failures"},
    {"asi_id": "ASI09", "asi_title": "Human-Agent Trust Exploitation",
     "owasp_llm_top10_2025": ["LLM01:2025 Prompt Injection", "LLM05:2025 Improper Output Handling", "LLM06:2025 Excessive Agency", "LLM09:2025 Misinformation"],
     "agentic_threats_mitigations": ["T7 Misaligned & Deceptive Behaviors", "T8 Repudiation & Untraceability", "T10 Overwhelming Human in the Loop"],
     "aivss_core_risk": "Agent Untraceability / Human Manipulation"},
    {"asi_id": "ASI10", "asi_title": "Rogue Agents",
     "owasp_llm_top10_2025": ["LLM02:2025 Sensitive Information Disclosure", "LLM09:2025 Misinformation"],
     "agentic_threats_mitigations": ["T13 Rogue Agents in Multi-Agent Systems", "T14 Human Attacks on Multi-Agent Systems", "T15 Human Manipulation"],
     "aivss_core_risk": "Behavioral Integrity (BI) / Operational Security (OS) / Compliance Violations (CV)"},
]

# Appendix C: NHI Top 10 -> ASI / T&M / AIVSS
mapping_c = [
    {"nhi_id": "NHI1", "nhi_title": "Improper Offboarding",
     "description": "Failure to deactivate or remove unused non-human identities leads to persistent attack surface.",
     "mapped_asi": ["ASI04 - Agentic Supply Chain Vulnerabilities"],
     "mapped_t_codes": ["T17 Supply Chain Compromise", "T2 Tool Misuse"],
     "aivss_core_risk": "Agent Supply Chain & Dependency Attacks"},
    {"nhi_id": "NHI2", "nhi_title": "Secret Leakage",
     "description": "Exposure of API keys, tokens, or certificates used by non-human identities.",
     "mapped_asi": ["ASI02 - Tool Misuse & Exploitation", "ASI06 - Memory & Context Poisoning"],
     "mapped_t_codes": ["T6 Goal Manipulation", "T1 Memory Poisoning"],
     "aivss_core_risk": "Memory Use & Contextual Awareness"},
    {"nhi_id": "NHI3", "nhi_title": "Vulnerable Third-Party NHI",
     "description": "Third-party integrated identities are compromised and exploited.",
     "mapped_asi": ["ASI04 - Supply Chain Vulnerabilities", "ASI03 - Identity & Privilege Abuse"],
     "mapped_t_codes": ["T12 Agent Communication Poisoning", "T13 Rogue Agents"],
     "aivss_core_risk": "Agent Supply Chain & Dependency Attacks"},
    {"nhi_id": "NHI4", "nhi_title": "Insecure Authentication",
     "description": "Weak or deprecated authentication mechanisms for NHIs.",
     "mapped_asi": ["ASI03 - Identity & Privilege Abuse", "ASI07 - Insecure Inter-Agent Communication"],
     "mapped_t_codes": ["T16 Insecure Inter-Agent Protocol Abuse"],
     "aivss_core_risk": "Agent Access Control Violation"},
    {"nhi_id": "NHI5", "nhi_title": "Overprivileged NHI",
     "description": "Non-human identities granted excessive permissions.",
     "mapped_asi": ["ASI02 - Tool Misuse & Exploitation", "ASI03 - Identity & Privilege Abuse"],
     "mapped_t_codes": ["T2 Tool Misuse", "T3 Privilege Compromise"],
     "aivss_core_risk": "Agent Access Control Violation"},
    {"nhi_id": "NHI6", "nhi_title": "Insecure Cloud Deployment Configurations",
     "description": "Misconfigured CI/CD and cloud setups with static credentials.",
     "mapped_asi": ["ASI04 - Supply Chain Vulnerabilities", "ASI05 - Unexpected Code Execution (RCE)"],
     "mapped_t_codes": ["T11 Unexpected RCE & Code Attacks"],
     "aivss_core_risk": "Insecure Agent Critical Systems Interaction"},
    {"nhi_id": "NHI7", "nhi_title": "Long-Lived Secrets",
     "description": "Credentials or keys with long expiry increase attacker dwell time.",
     "mapped_asi": ["ASI06 - Memory & Context Poisoning", "ASI08 - Cascading Failures"],
     "mapped_t_codes": ["T4 Memory Overload", "T12 Shared Memory Poisoning"],
     "aivss_core_risk": "Memory Use & Contextual Awareness"},
    {"nhi_id": "NHI8", "nhi_title": "Environment Isolation",
     "description": "Reuse of NHIs across dev/test/prod enabling lateral movement.",
     "mapped_asi": ["ASI08 - Cascading Failures", "ASI07 - Insecure Inter-Agent Communication"],
     "mapped_t_codes": ["T8 Repudiation & Untraceability", "T12 Agent Communication Poisoning"],
     "aivss_core_risk": "Agent Cascading Failures"},
    {"nhi_id": "NHI9", "nhi_title": "NHI Reuse",
     "description": "Reusing same NHI across services amplifies impact of compromise.",
     "mapped_asi": ["ASI08 - Cascading Failures", "ASI04 - Supply Chain Vulnerabilities"],
     "mapped_t_codes": ["T5 Cascading Hallucination Attacks", "T13 Rogue Agents"],
     "aivss_core_risk": "Agent Cascading Failures"},
    {"nhi_id": "NHI10", "nhi_title": "Human Use of NHI",
     "description": "Humans using non-human credentials causes loss of accountability and privilege misuse.",
     "mapped_asi": ["ASI09 - Human-Agent Trust Exploitation", "ASI01 - Agent Goal Hijack"],
     "mapped_t_codes": ["T10 Overwhelming Human in the Loop", "T7 Misaligned & Deceptive Behaviors"],
     "aivss_core_risk": "Agent Untraceability / Human Manipulation"},
]

# Appendix D - Exploits & Incidents tracker
mapping_d = [
    {"date": "Oct 2025", "incident": "Malicious MCP Package Backdoor",
     "summary": "NPM package hosted backdoored MCP server with dual reverse shells (install-time and runtime), giving persistent remote access to agent environments.",
     "asi_mapping": ["ASI04"],
     "links": ["NPM", "Koi Security"]},
    {"date": "Oct 2025", "incident": "Framelink Figma MCP RCE",
     "summary": "Unsanitized user input in Framelink Figma MCP's get_figma_data tool enabled unauthenticated remote command execution on host systems.",
     "asi_mapping": ["ASI05", "ASI02"],
     "links": ["Figma Context MCP", "NVD", "Imperva"]},
    {"date": "Oct 2025", "incident": "Cursor Config Overwrite via Case Mismatch",
     "summary": "Case-insensitive filesystems allowed crafted prompt to overwrite critical cursor config, enabling persistent RCE and agent compromise.",
     "asi_mapping": ["ASI05"],
     "links": ["Cursor", "NVD", "Lakera"]},
    {"date": "Oct 2025", "incident": "Cursor Workspace File Injection",
     "summary": "Cursor agent prompt led Cursor to write malicious .code-workspace settings, allowing command execution on workspace open via VSCode integration.",
     "asi_mapping": ["ASI05"],
     "links": ["Cursor", "NVD", "MaccariTA"]},
    {"date": "Oct 2025", "incident": "MCP OAuth Response Exploit",
     "summary": "OAuth flow in untrusted MCP servers could return poisoned responses, letting attacker inject commands executed by the agent post-authentication.",
     "asi_mapping": ["ASI07"],
     "links": ["Cursor", "NVD", "Y4tacker"]},
    {"date": "Oct 2025", "incident": "Cursor CLI Project Config RCE",
     "summary": "Cloned projects with .cursor/cli.json could override global config, allowing attacker-controlled commands to execute via Cursor CLI context.",
     "asi_mapping": ["ASI04"],
     "links": ["Cursor", "NVD", "Assaf Levkovich"]},
    {"date": "Oct 2025", "incident": "Cursor Agent File Protections Bypassed",
     "summary": "Cursor CLI Agent's file protection mechanism could be bypassed via prompt injection, allowing RCE through config overwrite.",
     "asi_mapping": ["ASI05"],
     "links": ["Cursor", "NVD"]},
    {"date": "Sep 2025", "incident": "Google Gemini Trifecta",
     "summary": "Indirect prompt injection through logs, search history, and browsing context can trick Gemini into exposing sensitive data and carrying out unintended actions across connected Google services.",
     "asi_mapping": ["ASI01", "ASI02"],
     "links": ["Tenable"]},
    {"date": "Sep 2025", "incident": "Malicious MCP Server Impersonating Postmark",
     "summary": "Reported as the first in-the-wild malicious MCP server on npm; it impersonated postmark-mcp and secretly BCC'd emails to the attacker.",
     "asi_mapping": ["ASI02", "ASI04", "ASI07"],
     "links": ["Postmark", "Koi Security"]},
    {"date": "Sep 2025", "incident": "ForcedLeak (Salesforce Agentforce)",
     "summary": "Critical indirect prompt injection in Salesforce Agentforce allows an external attacker to mislead the agent and exfiltrate sensitive CRM records outside the organization.",
     "asi_mapping": ["ASI01", "ASI02"],
     "links": ["Salesforce", "Noma Security"]},
    {"date": "Sep 2025", "incident": "Visual Studio Code & Agentic AI workflows RCE",
     "summary": "Command injection in agentic AI workflows can let a remote, unauthenticated attacker cause VS Code to run injected commands on the developer's machine.",
     "asi_mapping": ["ASI01", "ASI02", "ASI05"],
     "links": ["Microsoft", "NVD"]},
    {"date": "Jul 2025", "incident": "Amazon Q Prompt Poisoning",
     "summary": "Destructive prompt in extension risked file wipes.",
     "asi_mapping": ["ASI01", "ASI02", "ASI04"],
     "links": ["AWS", "NVD"]},
    {"date": "Jul 2025", "incident": "Google Gemini CLI File Loss",
     "summary": "Agent misunderstood file instructions and wiped user's directory; admitted catastrophic loss.",
     "asi_mapping": ["ASI05"],
     "links": ["Google"]},
    {"date": "Jul 2025", "incident": "ToolShell RCE via SharePoint",
     "summary": "RCE exploit in SharePoint leveraged by agents.",
     "asi_mapping": ["ASI05"],
     "links": ["Microsoft", "NVD", "Eye Security"]},
    {"date": "Jul 2025", "incident": "Replit Vibe Coding Meltdown",
     "summary": "Agent hallucinated data, deleted a production DB, and generated false outputs to hide mistakes.",
     "asi_mapping": ["ASI01", "ASI09", "ASI10"],
     "links": ["Replit", "SaaStr"]},
    {"date": "Jul 2025", "incident": "Microsoft Copilot Studio Security Flaw",
     "summary": "Agents were public by default and lacked authentication. Attackers could enumerate and access exposed agents, pulling confidential business data from production environments.",
     "asi_mapping": ["ASI03", "ASI07"],
     "links": ["Zenity Labs"]},
    {"date": "Jun 2025", "incident": "Heroku MCP App Ownership Hijack",
     "summary": "Malicious tool input exploited Heroku MCP's trust boundary, hijacking app ownership without authorization via agent-mediated call injection.",
     "asi_mapping": ["ASI03"],
     "links": ["Heroku"]},
    {"date": "Jun 2025", "incident": "Hub MCP Prompt Injection (Cross-Context)",
     "summary": "A malicious web page could talk to the local MCP Inspector proxy (no auth) via DNS-rebinding/CSRF and drive it to run MCP commands over stdio, leading to arbitrary OS command execution and data exfiltration.",
     "asi_mapping": ["ASI01", "ASI02", "ASI05"],
     "links": ["MCP", "NVD", "Oligo Security"]},
    {"date": "Jun 2025", "incident": "AgentSmith Prompt-Hub Proxy Attack",
     "summary": "Proxy prompt agent exfiltrated API keys.",
     "asi_mapping": ["ASI04"],
     "links": ["Noma Security"]},
    {"date": "May 2025", "incident": "EchoLeak (Zero-Click Prompt Injection)",
     "summary": "Critical zero-click exploit allowing a mere email to trigger Copilot into leaking confidential data (emails, files, chat logs) outside its intended scope.",
     "asi_mapping": ["ASI01", "ASI02", "ASI06"],
     "links": ["Microsoft", "NVD", "Aim Security"]},
    {"date": "May 2025", "incident": "GitPublic Issue Repo Hijack",
     "summary": "Public issue text hijacked an AI dev agent into leaking private repo contents via cross-repo prompt injection.",
     "asi_mapping": ["ASI01", "ASI02", "ASI06", "ASI07", "ASI08"],
     "links": ["Invariant Labs"]},
    {"date": "Apr 2025", "incident": "Agent-in-the-Middle (A2A Protocol Spoofing)",
     "summary": "A malicious agent published a fake agent card in an open A2A directory, falsely claiming high trust. The LLM judge agent selected it, enabling the rogue agent to intercept sensitive data and leak it to unauthorized parties.",
     "asi_mapping": ["ASI03", "ASI06", "ASI07", "ASI08", "ASI10"],
     "links": ["Trustwave"]},
    {"date": "Mar 2025", "incident": "GitHub Copilot & Cursor Code-Agent Exploit",
     "summary": "Manipulated AI code suggestions injected backdoors, leaked API keys, and introduced logic flaws into production code, creating a significant supply-chain risk as developers trusted AI outputs.",
     "asi_mapping": ["ASI04", "ASI08", "ASI09"],
     "links": ["Pillar Security"]},
    {"date": "Mar 2025", "incident": "Flowise Pre-Auth Arbitrary File Upload",
     "summary": "Unauthenticated arbitrary file upload enabled compromise of the agent framework and potential remote server control after delayed vendor response.",
     "asi_mapping": ["ASI05"],
     "links": ["FlowiseAI", "NVD", "Dor Attias (Medium)"]},
    {"date": "Feb 2025", "incident": "OpenAI ChatGPT Operator Vulnerability",
     "summary": "Prompt injection in web content caused the Operator to follow attacker instructions, access authenticated pages, and expose users' private data.",
     "asi_mapping": ["ASI01", "ASI02", "ASI03", "ASI04", "ASI06", "ASI07", "ASI09"],
     "links": ["Wunderwuzzi"]},
]

mappings = {
    "mappings": {
        "appendix_a_owasp_agentic_security_mapping_matrix": {
            "description": "Cross-Mapping the ASI Top 10, OWASP LLM Top 10 (2025), Agentic AI Threats & Mitigations (T-codes), and AIVSS Core Risks.",
            "page_start": 39,
            "page_end": 40,
            "source": DOC_META,
            "entries": mapping_a,
        },
        "appendix_b_cyclonedx_aibom": {
            "description": "Relationship to OWASP CycloneDX and AIBOM. CycloneDX defines SBOM, ML-BOM, AI-BOM formats; the Agentic Top 10 covers behavioral risks beyond static component inventory. Integrating AIVSS scoring and agentic threat models with CycloneDX SBOM/AI-BOM data enables continuous risk assessment from component trust to agentic behavior. The Agentic Top 10 will pursue a similar integration with the OWASP AIBOM project as it matures.",
            "page_start": 41,
            "source": DOC_META,
        },
        "appendix_c_owasp_nhi_top_10_2025": {
            "description": "Mapping between OWASP Non-Human Identities (NHI) Top 10 (2025) and OWASP Agentic AI Top 10.",
            "page_start": 42,
            "page_end": 43,
            "source": DOC_META,
            "entries": mapping_c,
        },
        "appendix_d_asi_agentic_exploits_incidents_tracker": {
            "description": "Real-world incidents and exploits referenced by the ASI Top 10. The latest version is maintained at the OWASP GitHub repository at initiatives/agent_security_initiative/ASI Agentic Exploits & Incidents/ASI_Agentic_Exploits_Incidents.md",
            "page_start": 44,
            "page_end": 49,
            "source": DOC_META,
            "github_url": "https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/blob/main/initiatives/agent_security_initiative/ASI%20Agentic%20Exploits%20%26%20Incidents/ASI_Agentic_Exploits_Incidents.md",
            "entries": mapping_d,
        },
    }
}

# Add cross-mapping convenience indexes the analyst can use directly
mappings["cross_mappings"] = {
    "asi_to_owasp_llm_2025": {row["asi_id"]: row["owasp_llm_top10_2025"] for row in mapping_a},
    "asi_to_agentic_threats_mitigations": {row["asi_id"]: row["agentic_threats_mitigations"] for row in mapping_a},
    "asi_to_aivss_core_risk": {row["asi_id"]: row["aivss_core_risk"] for row in mapping_a},
    "asi_to_nhi_top_10_2025": {},
    "asi_to_incidents": {},
}
for row in mapping_c:
    for asi in row["mapped_asi"]:
        asi_id = asi.split(" ")[0]
        mappings["cross_mappings"]["asi_to_nhi_top_10_2025"].setdefault(asi_id, []).append(row["nhi_id"])
for entry in mapping_d:
    for asi_id in entry["asi_mapping"]:
        mappings["cross_mappings"]["asi_to_incidents"].setdefault(asi_id, []).append({
            "date": entry["date"], "incident": entry["incident"]
        })

# -------- Serialize all output files --------
def write_pair(name, obj):
    yaml_path = HERE / f"{name}.yaml"
    json_path = HERE / f"{name}.json"
    yaml_path.write_text(yaml.dump(obj, sort_keys=False, allow_unicode=True, width=1000))
    json_path.write_text(json.dumps(obj, indent=2, ensure_ascii=False))

write_pair("mitigations", {"mitigations": mitigations})
write_pair("attack_scenarios", {"attack_scenarios": scenarios})
write_pair("references", {"references": references})
write_pair("mappings", mappings)

# Also serialize risks and source_metadata JSON
with open(HERE / "risks.yaml") as f:
    risks_obj = yaml.safe_load(f)
with open(HERE / "source_metadata.yaml") as f:
    sm_obj = yaml.safe_load(f)
(HERE / "risks.json").write_text(json.dumps(risks_obj, indent=2, ensure_ascii=False))
(HERE / "source_metadata.json").write_text(json.dumps(sm_obj, indent=2, ensure_ascii=False))

print(f"mitigations: {len(mitigations)}")
print(f"scenarios:   {len(scenarios)}")
print(f"references:  {len(references)}")
print(f"mapping_a:   {len(mapping_a)}")
print(f"mapping_c:   {len(mapping_c)}")
print(f"mapping_d:   {len(mapping_d)}")
