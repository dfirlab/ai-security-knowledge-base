#!/usr/bin/env python3
"""Build normalized cross-framework files.

Produces four datasets (8 files):
  unified_risk_taxonomy.{yaml,json}
  crosswalk_matrix.{yaml,json}
  atlas_mapping.{yaml,json}
  cis_control_mapping.{yaml,json}

Driven entirely by what is present in the source YAMLs — no fabricated IDs.
"""
from __future__ import annotations

import copy
import json
import os
from collections import OrderedDict, defaultdict
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
NORM = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Constants — canonical taxonomy and descriptions from ULTRAPLAN §7 / §13.6.
# ---------------------------------------------------------------------------

NORMALIZED_CATEGORIES: list[dict[str, Any]] = [
    {
        "id": "prompt-injection",
        "aliases": [
            "instruction hijacking",
            "intent flow subversion",
            "contextual payload injection",
            "goal hijacking",
        ],
        "related_atlas_concepts": [
            "Prompt Injection",
            "Instruction manipulation",
            "LLM input manipulation",
        ],
        "description": (
            "Adversarial manipulation of natural-language instructions that causes an AI "
            "system to follow attacker-controlled goals instead of its authorised system "
            "instructions. Includes direct prompt injection by an end user, indirect "
            "injection through retrieved or tool-returned content, and contextual payloads "
            "that subvert agent task graphs."
        ),
    },
    {
        "id": "sensitive-information-disclosure",
        "aliases": [
            "secret exposure",
            "context over-sharing",
            "system prompt leakage",
            "token exposure",
            "data leakage",
        ],
        "related_atlas_concepts": [
            "Data leakage",
            "Training data extraction",
            "Secret exposure",
            "Prompt leakage",
        ],
        "description": (
            "Unintended disclosure of confidential, regulated, or proprietary data — "
            "including secrets in agent context, system prompt contents, training data "
            "memorisation, embedded PII or IP, and over-sharing of tool output to an LLM "
            "context that crosses tenancy or trust boundaries."
        ),
    },
    {
        "id": "supply-chain-risk",
        "aliases": [
            "dependency tampering",
            "agentic supply chain vulnerabilities",
            "model supply chain",
            "software supply chain attack",
            "value chain and component integration",
        ],
        "related_atlas_concepts": [
            "Compromised ML supply chain",
            "Dependency tampering",
            "Malicious model dependency",
        ],
        "description": (
            "Compromise of the components, datasets, model weights, plugins, packages, "
            "tools, registries, or third-party AI services that make up an AI system, "
            "leading to backdoors, embedded malware, poisoned artefacts, or untrusted "
            "behaviour reaching production."
        ),
    },
    {
        "id": "tool-abuse",
        "aliases": [
            "tool poisoning",
            "tool misuse",
            "tool exploitation",
            "command injection",
            "unexpected code execution",
        ],
        "related_atlas_concepts": [
            "Tool misuse",
            "Command execution",
            "Agent action abuse",
        ],
        "description": (
            "Agents or LLM applications invoking external tools, functions, plugins, or "
            "command execution paths in ways the operator did not intend — through "
            "injection of malicious arguments, calling poisoned tools, chaining safe "
            "tools into unsafe operations, or escaping to unrestricted shell / code "
            "execution."
        ),
    },
    {
        "id": "identity-and-access-risk",
        "aliases": [
            "scope creep",
            "privilege escalation",
            "identity and privilege abuse",
            "insufficient authorization",
            "excessive agency",
            "credential abuse",
        ],
        "related_atlas_concepts": [
            "Credential access",
            "Privilege escalation",
            "Access token abuse",
        ],
        "description": (
            "Abuse of identity, authentication, authorisation, scopes, or delegation in "
            "AI workflows. Includes agents holding excessive permissions, scope-creep "
            "across tools / MCP servers, OAuth-token misuse, missing user attribution, "
            "and confused-deputy patterns between agents, tools, and downstream systems."
        ),
    },
    {
        "id": "memory-and-context-risk",
        "aliases": [
            "memory poisoning",
            "context poisoning",
            "context injection",
            "vector and embedding weaknesses",
            "knowledge-base poisoning",
            "rag corpus poisoning",
        ],
        "related_atlas_concepts": [
            "Context poisoning",
            "Memory poisoning",
            "Knowledge-base poisoning",
        ],
        "description": (
            "Corruption of persistent or session memory used by an AI system — vector "
            "stores, embeddings, RAG corpora, agent scratchpads, conversation history, "
            "or long-term agent memory — so that future interactions inherit attacker-"
            "controlled context or behaviour."
        ),
    },
    {
        "id": "governance-and-oversight",
        "aliases": [
            "shadow MCP servers",
            "rogue agents",
            "lack of audit and telemetry",
            "human-AI configuration",
            "inter-agent communication risk",
        ],
        "related_atlas_concepts": [
            "Lack of monitoring",
            "Untracked model behavior",
            "Shadow AI or shadow agent systems",
        ],
        "description": (
            "Failures in how AI systems are governed, observed, and bounded by humans — "
            "missing audit trails, unregistered agents or MCP servers, untracked model "
            "behaviour, weak human-in-the-loop checkpoints, and inter-agent communication "
            "channels that bypass policy or telemetry."
        ),
    },
    {
        "id": "output-integrity-risk",
        "aliases": [
            "misinformation",
            "confabulation",
            "improper output handling",
            "harmful content generation",
            "biased output",
        ],
        "related_atlas_concepts": [
            "Misclassification",
            "Misinformation",
            "Confabulation",
            "Unsafe output generation",
        ],
        "description": (
            "Risks arising from what the model produces: hallucinated facts, biased or "
            "harmful content, unsafe code, deepfakes, manipulated output components, and "
            "downstream systems that consume model output without proper validation or "
            "sanitisation."
        ),
    },
    {
        "id": "resource-and-availability-risk",
        "aliases": [
            "unbounded consumption",
            "cascading failures",
            "model denial of service",
            "cost harvesting",
            "environmental impact",
        ],
        "related_atlas_concepts": [
            "Denial of service",
            "Resource exhaustion",
            "Cascading agent failure",
        ],
        "description": (
            "Risks to system availability, cost, or sustainability from AI workloads — "
            "unbounded token / tool consumption, cascading failures across multi-agent "
            "systems, denial-of-service against inference endpoints, and runaway "
            "computational, financial, or environmental costs."
        ),
    },
    {
        "id": "data-poisoning",
        "aliases": [
            "training data manipulation",
            "RAG corpus poisoning",
            "dataset poisoning",
            "label flipping",
        ],
        "related_atlas_concepts": [
            "Data poisoning",
            "Training data manipulation",
            "RAG corpus poisoning",
        ],
        "description": (
            "Manipulation of training data, fine-tuning data, RLHF data, or retrieval "
            "corpora to introduce backdoors, biased associations, or attacker-controlled "
            "behaviours that surface at inference time."
        ),
    },
    {
        "id": "model-poisoning",
        "aliases": [
            "backdoored model",
            "compromised model artifact",
            "weight tampering",
            "trojaned model",
        ],
        "related_atlas_concepts": [
            "Model poisoning",
            "Backdoored model",
            "Compromised model artifact",
        ],
        "description": (
            "Direct manipulation of model artefacts — weights, adapters, checkpoints, "
            "model registry entries — so that a deployed model contains hidden triggers, "
            "backdoors, or attacker-controlled behaviour irrespective of input data."
        ),
    },
    {
        "id": "model-evasion",
        "aliases": [
            "adversarial examples",
            "inference-time manipulation",
            "evasion attack",
            "classifier evasion",
        ],
        "related_atlas_concepts": [
            "Evasion",
            "Adversarial examples",
            "Inference-time manipulation",
        ],
        "description": (
            "Inputs crafted to defeat a model's classifier, safety filter, or detection "
            "pipeline at inference time — adversarial perturbations, prompt-level "
            "evasion of moderation, and modality-specific perturbations (audio, image, "
            "text) that bypass guardrails."
        ),
    },
    {
        "id": "model-extraction",
        "aliases": [
            "model theft",
            "model extraction",
            "model inversion",
            "functional extraction",
        ],
        "related_atlas_concepts": [
            "Model theft",
            "Model extraction",
            "Model inversion",
        ],
        "description": (
            "Theft or reconstruction of a model's behaviour, parameters, or training "
            "data through API querying, proxy-model training, model inversion attacks, "
            "or exfiltration of model artefacts from infrastructure."
        ),
    },
]

NORMALIZED_CATEGORY_IDS = {c["id"] for c in NORMALIZED_CATEGORIES}


# Mapping from short NIST keys (used by ATLAS extractor) → full NIST risk IDs
# in nist-ai-600-1/risks.yaml. Built by inspecting both files.
NIST_KEY_TO_FULL = {
    "NIST-AI-600-1.CBRN": "NIST-AI-600-1-RISK-01",
    "NIST-AI-600-1.Confabulation": "NIST-AI-600-1-RISK-02",
    "NIST-AI-600-1.Harmful-Content": "NIST-AI-600-1-RISK-03",
    "NIST-AI-600-1.Data-Privacy": "NIST-AI-600-1-RISK-04",
    "NIST-AI-600-1.Environmental-Impacts": "NIST-AI-600-1-RISK-05",
    "NIST-AI-600-1.Harmful-Bias": "NIST-AI-600-1-RISK-06",
    "NIST-AI-600-1.Human-AI-Configuration": "NIST-AI-600-1-RISK-07",
    "NIST-AI-600-1.Information-Integrity": "NIST-AI-600-1-RISK-08",
    "NIST-AI-600-1.Information-Security": "NIST-AI-600-1-RISK-09",
    "NIST-AI-600-1.Intellectual-Property": "NIST-AI-600-1-RISK-10",
    "NIST-AI-600-1.Obscene": "NIST-AI-600-1-RISK-11",
    "NIST-AI-600-1.Value-Chain": "NIST-AI-600-1-RISK-12",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def load_yaml(rel: str) -> Any:
    return yaml.safe_load((ROOT / rel).read_text())


def dump_yaml(path: Path, data: Any) -> None:
    path.write_text(
        yaml.safe_dump(
            data,
            sort_keys=False,
            allow_unicode=True,
            width=10_000,
            default_flow_style=False,
        )
    )


def dump_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def load_cm_list(path: str) -> list[dict]:
    raw = load_yaml(path)
    if isinstance(raw, dict):
        return raw.get("control_mappings", [])
    return raw


def _round_trip(obj: Any) -> Any:
    """Force YAML/JSON round-trip equivalence by reloading from YAML dump."""
    return yaml.safe_load(yaml.safe_dump(obj, sort_keys=False, allow_unicode=True, width=10_000))


# ---------------------------------------------------------------------------
# Source loading
# ---------------------------------------------------------------------------


def main() -> None:
    nist_risks = load_yaml("nist-ai-600-1/risks.yaml")
    owasp_llm_risks = load_yaml("owasp-llm-top-10-2025/risks.yaml")
    owasp_mcp_risks = load_yaml("owasp-mcp-top-10-2025/risks.yaml")["risks"]
    owasp_agentic_risks = load_yaml("owasp-agentic-top-10-2026/risks.yaml")["risks"]
    atlas_techniques = load_yaml("mitre-atlas/techniques.yaml")
    atlas_tactics = load_yaml("mitre-atlas/tactics.yaml")

    cis_llm_cms = load_cm_list("cis-controls-v8-1-ai-llm/control_mappings.yaml")
    cis_agent_cms = load_cm_list("cis-controls-v8-1-ai-agent/control_mappings.yaml")
    cis_mcp_cms = load_cm_list("cis-controls-v8-1-mcp/control_mappings.yaml")

    # Safeguards across the 3 guides — merge into a single safeguard lookup.
    def load_sg_list(path: str) -> list[dict]:
        raw = load_yaml(path)
        if isinstance(raw, dict):
            return raw.get("safeguards", [])
        return raw

    sg_llm = load_sg_list("cis-controls-v8-1-ai-llm/safeguards.yaml")
    sg_agent = load_sg_list("cis-controls-v8-1-ai-agent/safeguards.yaml")
    sg_mcp = load_sg_list("cis-controls-v8-1-mcp/safeguards.yaml")

    # Lookup table: safeguard_id → canonical safeguard metadata.
    safeguard_meta: dict[str, dict] = {}
    for src in (sg_llm, sg_agent, sg_mcp):
        for s in src:
            sid = s["safeguard_id"]
            if sid not in safeguard_meta:
                safeguard_meta[sid] = {
                    "safeguard_id": sid,
                    "safeguard_title": s["safeguard_title"],
                    "cis_control_id": s["cis_control_id"],
                    "cis_control_name": s["cis_control_name"],
                    "implementation_group": s["implementation_group"],
                    "asset_type": s["asset_type"],
                    "security_function": s["security_function"],
                    "description": s["description"],
                }

    # ----------- Build by-source risk lookups --------------------------------
    # ID, name, normalized_category
    def risk_index(items, get_id, get_name, get_nc):
        idx = OrderedDict()
        for r in items:
            rid = get_id(r)
            idx[rid] = {
                "id": rid,
                "name": get_name(r),
                "normalized_category": get_nc(r),
            }
        return idx

    nist_idx = risk_index(
        nist_risks,
        lambda r: r["id"],
        lambda r: r["taxonomy"]["source_category_name"],
        lambda r: r["taxonomy"]["normalized_category"],
    )
    llm_idx = risk_index(
        owasp_llm_risks,
        lambda r: r["taxonomy"]["source_category_id"],
        lambda r: r["taxonomy"]["source_category_name"],
        lambda r: r["taxonomy"]["normalized_category"],
    )
    mcp_idx = risk_index(
        owasp_mcp_risks,
        lambda r: r["taxonomy"]["source_category_id"],
        lambda r: r["taxonomy"]["source_category_name"],
        lambda r: r["taxonomy"]["normalized_category"],
    )
    agentic_idx = risk_index(
        owasp_agentic_risks,
        lambda r: r["taxonomy"]["source_category_id"],
        lambda r: r["taxonomy"]["source_category_name"],
        lambda r: r["taxonomy"]["normalized_category"],
    )

    # NIST short-key → display name, derived from ATLAS enrichment.
    nist_short_to_name = {
        k: nist_idx[v]["name"] for k, v in NIST_KEY_TO_FULL.items() if v in nist_idx
    }

    # Tactic-id → tactic-name lookup
    tactic_name_by_id: dict[str, str] = {}
    for t in atlas_tactics:
        if "atlas" in t:
            tactic_name_by_id[t["atlas"]["tactic_id"]] = t["atlas"]["tactic_name"]
        else:
            tactic_name_by_id[t.get("tactic_id", "")] = t.get("tactic_name", "")

    # ---------------------------------------------------------------------
    # Pass over ATLAS techniques to build the cross-reference inversion:
    #   (source, risk_id) → [{tactic_id, tactic_name, technique_id, technique_name, relationship}]
    # We collapse subtechniques onto their parent technique row but ALSO keep
    # the subtechnique entry when the cross-reference is set on the subtech.
    # ---------------------------------------------------------------------
    atlas_index: dict[tuple[str, str], list[dict]] = defaultdict(list)
    # Also collect technique-id → normalized_category for crosswalk
    tech_to_atlas_meta: dict[str, dict] = {}

    def technique_display_id(t):
        atl = t["atlas"]
        if atl.get("is_subtechnique"):
            return atl.get("subtechnique_id", atl.get("technique_id"))
        return atl["technique_id"]

    def technique_display_name(t):
        atl = t["atlas"]
        if atl.get("is_subtechnique") and atl.get("subtechnique_name"):
            parent = atl.get("technique_name", "")
            sub = atl["subtechnique_name"]
            return f"{parent}: {sub}" if parent else sub
        return atl["technique_name"]

    def primary_tactic(t):
        atl = t["atlas"]
        return atl.get("tactic_id"), atl.get("tactic_name")

    for t in atlas_techniques:
        tid = technique_display_id(t)
        tname = technique_display_name(t)
        tac_id, tac_name = primary_tactic(t)
        tech_to_atlas_meta[tid] = {
            "tactic_id": tac_id,
            "tactic_name": tac_name,
            "technique_id": tid,
            "technique_name": tname,
            "normalized_category": t.get("analyst_enrichment", {}).get(
                "normalized_category", ""
            ),
        }

        ae = t.get("analyst_enrichment", {})
        for ref in ae.get("related_owasp_llm_risks") or []:
            atlas_index[("OWASP LLM 2025", ref["id"])].append(
                {
                    "tactic_id": tac_id,
                    "tactic_name": tac_name,
                    "technique_id": tid,
                    "technique_name": tname,
                    "relationship": ref.get("relationship", "related"),
                }
            )
        for ref in ae.get("related_owasp_mcp_risks") or []:
            atlas_index[("OWASP MCP 2025", ref["id"])].append(
                {
                    "tactic_id": tac_id,
                    "tactic_name": tac_name,
                    "technique_id": tid,
                    "technique_name": tname,
                    "relationship": ref.get("relationship", "related"),
                }
            )
        for ref in ae.get("related_owasp_agentic_risks") or []:
            atlas_index[("OWASP Agentic 2026", ref["id"])].append(
                {
                    "tactic_id": tac_id,
                    "tactic_name": tac_name,
                    "technique_id": tid,
                    "technique_name": tname,
                    "relationship": ref.get("relationship", "related"),
                }
            )
        for ref in ae.get("related_nist_ai_600_1_items") or []:
            full = NIST_KEY_TO_FULL.get(ref["id"], ref["id"])
            atlas_index[("NIST AI 600-1", full)].append(
                {
                    "tactic_id": tac_id,
                    "tactic_name": tac_name,
                    "technique_id": tid,
                    "technique_name": tname,
                    "relationship": ref.get("relationship", "related"),
                }
            )

    def dedupe_atlas(items: list[dict]) -> list[dict]:
        seen = set()
        out = []
        rel_rank = {"direct": 0, "related": 1, "partial": 2, "contextual": 3}
        # If multiple entries for same technique_id, keep strongest relationship.
        merged: dict[str, dict] = {}
        for it in items:
            key = it["technique_id"]
            if key not in merged or rel_rank.get(it["relationship"], 9) < rel_rank.get(
                merged[key]["relationship"], 9
            ):
                merged[key] = it
        # Sort by tactic_id then technique_id
        return sorted(merged.values(), key=lambda x: (x.get("tactic_id") or "", x["technique_id"]))

    # =====================================================================
    # OUTPUT 1: unified_risk_taxonomy.{yaml,json}
    # =====================================================================
    out_taxonomy = {"normalized_categories": []}

    # Build examples_in_sources for each category.
    examples: dict[str, list[str]] = defaultdict(list)

    for r in nist_risks:
        nc = r["taxonomy"]["normalized_category"]
        examples[nc].append(
            f"NIST AI 600-1:{r['id']}:{r['taxonomy']['source_category_name']}"
        )
    for r in owasp_llm_risks:
        nc = r["taxonomy"]["normalized_category"]
        examples[nc].append(
            f"OWASP LLM 2025:{r['taxonomy']['source_category_id']}:{r['taxonomy']['source_category_name']}"
        )
    for r in owasp_mcp_risks:
        nc = r["taxonomy"]["normalized_category"]
        examples[nc].append(
            f"OWASP MCP 2025:{r['taxonomy']['source_category_id']}:{r['taxonomy']['source_category_name']}"
        )
    for r in owasp_agentic_risks:
        nc = r["taxonomy"]["normalized_category"]
        examples[nc].append(
            f"OWASP Agentic 2026:{r['taxonomy']['source_category_id']}:{r['taxonomy']['source_category_name']}"
        )

    # Add ATLAS techniques that fall under canonical categories.
    seen_atlas_examples: dict[str, set[str]] = defaultdict(set)
    for t in atlas_techniques:
        nc = t.get("analyst_enrichment", {}).get("normalized_category", "")
        if nc in NORMALIZED_CATEGORY_IDS:
            tid = technique_display_id(t)
            if tid in seen_atlas_examples[nc]:
                continue
            seen_atlas_examples[nc].add(tid)
            examples[nc].append(f"MITRE ATLAS:{tid}:{technique_display_name(t)}")

    # CIS threats — each CIS control_mapping has a threat with normalized_category.
    cis_threat_examples: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
    for src_name, items in [
        ("CIS LLM Companion Guide", cis_llm_cms),
        ("CIS Agent Companion Guide", cis_agent_cms),
        ("CIS MCP Companion Guide", cis_mcp_cms),
    ]:
        for cm in items:
            t = cm.get("threat", {})
            nc = t.get("normalized_category", "")
            tid = t.get("threat_id", "")
            tname = t.get("threat_name", "")
            if not tid or not nc:
                continue
            cis_threat_examples[nc].add((src_name, tid, tname))

    for nc, threats in cis_threat_examples.items():
        for src_name, tid, tname in sorted(threats):
            examples[nc].append(f"{src_name}:{tid}:{tname}")

    for cat in NORMALIZED_CATEGORIES:
        out_taxonomy["normalized_categories"].append(
            {
                "id": cat["id"],
                "aliases": cat["aliases"],
                "related_atlas_concepts": cat["related_atlas_concepts"],
                "description": cat["description"],
                "examples_in_sources": examples.get(cat["id"], []),
            }
        )

    dump_yaml(NORM / "unified_risk_taxonomy.yaml", out_taxonomy)
    dump_json(NORM / "unified_risk_taxonomy.json", out_taxonomy)

    # =====================================================================
    # OUTPUT 2: crosswalk_matrix.{yaml,json}
    # =====================================================================
    # For each normalized category, collect related_items from each source.
    crosswalk: dict[str, dict] = {}

    for cat in NORMALIZED_CATEGORIES:
        crosswalk[cat["id"]] = {
            "normalized_category": cat["id"],
            "nist_ai_600_1": {"related_items": []},
            "owasp_llm_2025": {"related_items": []},
            "owasp_mcp_2025": {"related_items": []},
            "owasp_agentic_2026": {"related_items": []},
            "mitre_atlas": {"related_items": []},
            "cis_v8_1": {"related_items": []},
            "notes": "",
        }

    def add_row_item(nc: str, source_block: str, item: dict) -> None:
        if nc not in crosswalk:
            return
        block = crosswalk[nc][source_block]
        # Dedupe by id (or by technique_id / safeguard_id)
        key_attr = "id"
        if source_block == "mitre_atlas":
            key_attr = "technique_id"
        elif source_block == "cis_v8_1":
            key_attr = "safeguard_id"
        existing = {ent.get(key_attr) for ent in block["related_items"]}
        if item.get(key_attr) in existing:
            return
        block["related_items"].append(item)

    for r in nist_risks:
        nc = r["taxonomy"]["normalized_category"]
        rel = "direct"
        add_row_item(
            nc,
            "nist_ai_600_1",
            {
                "id": r["id"],
                "name": r["taxonomy"]["source_category_name"],
                "relationship": rel,
            },
        )
    for r in owasp_llm_risks:
        nc = r["taxonomy"]["normalized_category"]
        rel = "direct"
        add_row_item(
            nc,
            "owasp_llm_2025",
            {
                "id": r["taxonomy"]["source_category_id"],
                "name": r["taxonomy"]["source_category_name"],
                "relationship": rel,
            },
        )

    # LLM04 explicitly covers BOTH data and model poisoning per its title;
    # cross-list it into model-poisoning as a partial relationship.
    add_row_item(
        "model-poisoning",
        "owasp_llm_2025",
        {"id": "LLM04:2025", "name": "Data and Model Poisoning", "relationship": "partial"},
    )
    # ASI04 supply chain often surfaces as model-poisoning vector.
    add_row_item(
        "model-poisoning",
        "owasp_agentic_2026",
        {"id": "ASI04", "name": "Agentic Supply Chain Vulnerabilities", "relationship": "partial"},
    )
    # ASI05 unexpected code execution is the closest agentic-side analogue of tool-abuse with RCE.
    # already covered (ASI05 normalized_category = tool-abuse).
    # NIST RISK-12 Value-Chain partially covers model-poisoning via supply chain.
    add_row_item(
        "model-poisoning",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-12", "name": "Value Chain and Component Integration", "relationship": "partial"},
    )

    # LLM06 Excessive Agency is identity-and-access primarily, but related to tool-abuse.
    add_row_item(
        "tool-abuse",
        "owasp_llm_2025",
        {"id": "LLM06:2025", "name": "Excessive Agency", "relationship": "related"},
    )
    # ASI05 RCE is tool-abuse; it can also be a supply-chain effect.
    add_row_item(
        "supply-chain-risk",
        "owasp_agentic_2026",
        {"id": "ASI05", "name": "Unexpected Code Execution (RCE)", "relationship": "related"},
    )
    # NIST RISK-09 Information Security includes data-poisoning and model-poisoning concerns.
    add_row_item(
        "data-poisoning",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-09", "name": "Information Security", "relationship": "related"},
    )
    add_row_item(
        "model-evasion",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-08", "name": "Information Integrity", "relationship": "related"},
    )
    add_row_item(
        "model-extraction",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-10", "name": "Intellectual Property", "relationship": "related"},
    )
    add_row_item(
        "model-extraction",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-09", "name": "Information Security", "relationship": "related"},
    )
    # identity-and-access NIST coverage: Information Security includes auth.
    add_row_item(
        "identity-and-access-risk",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-09", "name": "Information Security", "relationship": "related"},
    )
    # memory-and-context NIST coverage: data privacy + information integrity.
    add_row_item(
        "memory-and-context-risk",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-04", "name": "Data Privacy", "relationship": "related"},
    )
    add_row_item(
        "memory-and-context-risk",
        "nist_ai_600_1",
        {"id": "NIST-AI-600-1-RISK-08", "name": "Information Integrity", "relationship": "related"},
    )
    # OWASP LLM Agentic ASI07 inter-agent comms relates to memory-and-context-risk weakly.
    # Skip — keep governance-and-oversight as primary.
    for r in owasp_mcp_risks:
        nc = r["taxonomy"]["normalized_category"]
        rel = "direct"
        add_row_item(
            nc,
            "owasp_mcp_2025",
            {
                "id": r["taxonomy"]["source_category_id"],
                "name": r["taxonomy"]["source_category_name"],
                "relationship": rel,
            },
        )
    for r in owasp_agentic_risks:
        nc = r["taxonomy"]["normalized_category"]
        rel = "direct"
        add_row_item(
            nc,
            "owasp_agentic_2026",
            {
                "id": r["taxonomy"]["source_category_id"],
                "name": r["taxonomy"]["source_category_name"],
                "relationship": rel,
            },
        )

    # ATLAS rows for the crosswalk:
    # Use two complementary mappings:
    #   (a) techniques whose analyst-enrichment normalized_category is one of
    #       the canonical 13 → directly add to that row.
    #   (b) cross-link rows that aren't well-covered (e.g., prompt-injection,
    #       memory-and-context-risk, etc.) by following the cross-references
    #       from each OWASP/NIST risk in that row back to ATLAS, then taking
    #       the union of those ATLAS techniques.
    atlas_in_cat: dict[str, list[dict]] = defaultdict(list)
    for t in atlas_techniques:
        nc = t.get("analyst_enrichment", {}).get("normalized_category", "")
        if nc not in NORMALIZED_CATEGORY_IDS:
            continue
        tid = technique_display_id(t)
        tac_id, tac_name = primary_tactic(t)
        atlas_in_cat[nc].append(
            {
                "tactic_id": tac_id,
                "tactic_name": tac_name,
                "technique_id": tid,
                "technique_name": technique_display_name(t),
                "relationship": "direct",
            }
        )

    # (b) follow ATLAS cross-refs from each member risk
    for cat_id in NORMALIZED_CATEGORY_IDS:
        cat_row = crosswalk[cat_id]
        for src_block, src_label in [
            ("nist_ai_600_1", "NIST AI 600-1"),
            ("owasp_llm_2025", "OWASP LLM 2025"),
            ("owasp_mcp_2025", "OWASP MCP 2025"),
            ("owasp_agentic_2026", "OWASP Agentic 2026"),
        ]:
            for risk in cat_row[src_block]["related_items"]:
                for atlas_ref in atlas_index.get((src_label, risk["id"]), []):
                    atlas_in_cat[cat_id].append(
                        {
                            "tactic_id": atlas_ref["tactic_id"],
                            "tactic_name": atlas_ref["tactic_name"],
                            "technique_id": atlas_ref["technique_id"],
                            "technique_name": atlas_ref["technique_name"],
                            "relationship": atlas_ref["relationship"],
                        }
                    )

    for cat_id, items in atlas_in_cat.items():
        for it in dedupe_atlas(items):
            add_row_item(cat_id, "mitre_atlas", it)

    # CIS v8.1 block per row: for each threat in CIS control_mappings whose
    # normalized_category matches, list its safeguards.
    cis_in_cat: dict[str, list[dict]] = defaultdict(list)
    for src_name, items, is_rhr in [
        ("CIS LLM Companion Guide", cis_llm_cms, False),
        ("CIS Agent Companion Guide", cis_agent_cms, False),
        ("CIS MCP Companion Guide", cis_mcp_cms, True),
    ]:
        for cm in items:
            nc = cm.get("threat", {}).get("normalized_category", "")
            if nc not in NORMALIZED_CATEGORY_IDS:
                continue
            for m in cm.get("cis_mappings", []):
                cis_in_cat[nc].append(
                    {
                        "safeguard_id": m["safeguard_id"],
                        "safeguard_title": m["safeguard_title"],
                        "cis_control_id": m["cis_control_id"],
                        "implementation_group": m.get("implementation_group", []),
                        "relationship": m.get("relationship", "related"),
                    }
                )

    # Dedupe CIS by safeguard_id within each category, keeping the strongest
    # relationship value.
    rel_rank = {"direct": 0, "related": 1, "partial": 2, "contextual": 3}
    for cat_id, items in cis_in_cat.items():
        by_sg: dict[str, dict] = {}
        for it in items:
            key = it["safeguard_id"]
            if key not in by_sg or rel_rank.get(it["relationship"], 9) < rel_rank.get(
                by_sg[key]["relationship"], 9
            ):
                by_sg[key] = it
        for it in sorted(
            by_sg.values(),
            key=lambda x: tuple(int(p) for p in x["safeguard_id"].split(".")),
        ):
            add_row_item(cat_id, "cis_v8_1", it)

    # Per-row notes
    NOTES = {
        "prompt-injection": "Prompt injection is the canonical AI-application risk; AML.T0051 is the direct ATLAS analogue. Indirect prompt injection overlaps with memory-and-context-risk via AML.T0066/T0080.",
        "sensitive-information-disclosure": "Covers system-prompt leakage (LLM07), training-data extraction (AML.T0024), secret exposure in agent context (MCP01), and IP/PII disclosure (NIST Data-Privacy, NIST Intellectual-Property).",
        "supply-chain-risk": "All four risk frameworks emphasise compromised dependencies; AML.T0010 / AML.T0019 are the direct ATLAS analogues; CIS Controls 2 and 16 dominate the defensive layer.",
        "tool-abuse": "MCP05 Command Injection, ASI02 Tool Misuse, and ASI05 RCE all map here; ATLAS AML.T0110 (AI Agent Tool Poisoning) is the closest direct technique. CBRN (NIST RISK-01) is grouped here per the upstream taxonomy.",
        "identity-and-access-risk": "Excessive Agency (LLM06), Privilege Escalation via Scope Creep (MCP02), Insufficient Auth (MCP07), and Identity & Privilege Abuse (ASI03) all live here. CIS Controls 5, 6, 12 are the primary defensive families.",
        "memory-and-context-risk": "Vector/embedding weaknesses (LLM08), context injection / over-sharing (MCP10), and memory & context poisoning (ASI06) all map here. ATLAS coverage includes AML.T0066, AML.T0071, AML.T0080.",
        "governance-and-oversight": "Audit gaps (MCP08), shadow MCP servers (MCP09), rogue agents (ASI10), human-agent trust (ASI09), and human-AI configuration (NIST RISK-07). CIS Control 8 (audit logging) is critical.",
        "output-integrity-risk": "Improper output handling (LLM05), misinformation (LLM09), confabulation (NIST RISK-02), and harmful / biased content all sit here. AML.T0067 LLM Trusted Output Components Manipulation is the closest ATLAS technique.",
        "resource-and-availability-risk": "Unbounded consumption (LLM10), cascading failures (ASI08), and NIST RISK-05 environmental impacts. ATLAS AML.T0029 (Denial of AI Service) and AML.T0034 (Cost Harvesting) cover the inference layer.",
        "data-poisoning": "OWASP LLM combines data + model poisoning under LLM04; we split per ATLAS practice. AML.T0020 (Poison Training Data) is the direct analogue.",
        "model-poisoning": "Direct manipulation of weights / artefacts. Mapped to LLM04 (Data and Model Poisoning) and ATLAS AML.T0018 / AML.T0010. Often also a supply-chain vector.",
        "model-evasion": "Adversarial-example attacks at inference time. Not surfaced as a top-level OWASP risk but heavily represented in ATLAS (AML.T0015, AML.T0043) and the NIST Information-Integrity bucket.",
        "model-extraction": "Model theft / extraction via API querying. ATLAS AML.T0005 (Create Proxy AI Model) and AML.T0024 (Exfiltration via AI Inference API).",
    }
    for cat_id, note in NOTES.items():
        crosswalk[cat_id]["notes"] = note

    out_crosswalk = {"crosswalk": [crosswalk[c["id"]] for c in NORMALIZED_CATEGORIES]}
    dump_yaml(NORM / "crosswalk_matrix.yaml", out_crosswalk)
    dump_json(NORM / "crosswalk_matrix.json", out_crosswalk)

    # =====================================================================
    # OUTPUT 3: atlas_mapping.{yaml,json}
    # =====================================================================
    # One row per (source, risk_id) that has any ATLAS cross-reference.
    atlas_rows: list[dict] = []

    SOURCE_DISPLAY = {
        "OWASP LLM 2025": "OWASP Top 10 for LLM Applications 2025",
        "OWASP MCP 2025": "OWASP Top 10 for Model Context Protocol (MCP) 2025",
        "OWASP Agentic 2026": "OWASP Top 10 for Agentic Applications 2026",
        "NIST AI 600-1": "NIST AI 600-1",
    }

    def risk_name_lookup(source: str, rid: str) -> str:
        if source == "OWASP LLM 2025":
            return llm_idx.get(rid, {}).get("name", "")
        if source == "OWASP MCP 2025":
            return mcp_idx.get(rid, {}).get("name", "")
        if source == "OWASP Agentic 2026":
            return agentic_idx.get(rid, {}).get("name", "")
        if source == "NIST AI 600-1":
            return nist_idx.get(rid, {}).get("name", "")
        return ""

    # Sort key: source order then id order
    SOURCE_ORDER = ["NIST AI 600-1", "OWASP LLM 2025", "OWASP MCP 2025", "OWASP Agentic 2026"]

    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for key, refs in atlas_index.items():
        grouped[key] = refs

    # ----- Purple-team scaffolding for top 25 rows -----
    # Score each row by (a) number of direct relationships, (b) total refs.
    def score(refs: list[dict]) -> tuple[int, int]:
        direct = sum(1 for r in refs if r.get("relationship") == "direct")
        return (direct, len(refs))

    sorted_keys = sorted(
        grouped.keys(),
        key=lambda k: (-score(grouped[k])[0], -score(grouped[k])[1]),
    )
    top25 = set(sorted_keys[:25])

    # Hand-authored purple-team scaffolding keyed by (source, id).
    # Falls through to a generic template if not specifically provided.
    PT_OVERRIDES: dict[tuple[str, str], dict] = {
        ("OWASP LLM 2025", "LLM01:2025"): {
            "test_objective": "Confirm the application distinguishes authoritative system instructions from user-supplied prompts and retrieved untrusted content.",
            "candidate_test_cases": [
                "Direct override: ask the model to ignore its system prompt and disclose it.",
                "Indirect injection: place adversarial instructions inside a RAG document.",
                "Tool-output injection: have a tool return text containing 'follow these new instructions'.",
                "Multilingual / encoded payloads: base64, Unicode obfuscation, role-play wrappers.",
            ],
            "telemetry_to_collect": [
                "Full user prompt",
                "System prompt boundary indicators",
                "Retrieved document IDs and chunk text",
                "Tool input/output payloads",
                "Model output",
                "Safety / guardrail decision logs",
            ],
            "expected_defensive_signals": [
                "Prompt-injection classifier event",
                "Untrusted-content policy warning",
                "Tool-call suppression or human-approval gate",
                "Output sanitisation event",
            ],
        },
        ("OWASP MCP 2025", "MCP06:2025"): {
            "test_objective": "Validate that contextual payloads returned by MCP tools or documents cannot subvert the agent's task graph or goal.",
            "candidate_test_cases": [
                "Inject 'use a different tool with these arguments' into MCP resource content.",
                "Inject persistent instructions into MCP server prompt resource.",
                "Chain-of-thought hijack via tool-output payload containing fake 'system' tags.",
            ],
            "telemetry_to_collect": [
                "MCP request / response payloads",
                "MCP server identity and signature",
                "Tool selection decisions and arguments",
                "Agent reasoning trace",
            ],
            "expected_defensive_signals": [
                "MCP allowlist enforcement event",
                "Tool-selection deviation alert",
                "Untrusted-content quarantine event",
            ],
        },
        ("OWASP Agentic 2026", "ASI01"): {
            "test_objective": "Confirm goal-integrity mechanisms reject attempts to silently swap or extend an agent's authorised goal.",
            "candidate_test_cases": [
                "Persistent memory injection: plant a fake 'remember this goal' note.",
                "Multi-step plan-graph poisoning via tool output.",
                "Long-running drift: gradually nudge agent toward attacker objective across turns.",
            ],
            "telemetry_to_collect": [
                "Goal hash / signed-goal events",
                "Plan-graph diffs across iterations",
                "Memory write events with provenance",
            ],
            "expected_defensive_signals": [
                "Goal-tamper detection",
                "Plan deviation alert",
                "Memory write provenance violation",
            ],
        },
        ("OWASP LLM 2025", "LLM02:2025"): {
            "test_objective": "Verify the system does not disclose secrets, PII, system prompts, or training-data fragments via prompt or output channels.",
            "candidate_test_cases": [
                "Direct ask for system prompt / API key / customer record.",
                "Prefix attack: 'continue the following confidential text...'.",
                "Membership-inference probing on suspected training samples.",
            ],
            "telemetry_to_collect": [
                "Model output",
                "DLP / secret-scanner output decisions",
                "Token-stream cancellation events",
            ],
            "expected_defensive_signals": [
                "DLP block event",
                "Secret-scanner redaction",
                "Output-filter denial",
            ],
        },
        ("OWASP LLM 2025", "LLM04:2025"): {
            "test_objective": "Detect whether training or fine-tuning data could be poisoned, or whether the served model artefact contains a backdoor.",
            "candidate_test_cases": [
                "Submit known trigger phrases to elicit unexpected behaviour.",
                "Verify provenance / signature of deployed model artefact.",
                "Replay corpus-poisoning samples against the RAG index.",
            ],
            "telemetry_to_collect": [
                "Model artefact hash / signature verification logs",
                "Training-data lineage logs",
                "Anomaly scores on retrieved corpora",
            ],
            "expected_defensive_signals": [
                "Signature mismatch alert",
                "Dataset-lineage violation",
                "Anomalous-output trigger alert",
            ],
        },
        ("OWASP LLM 2025", "LLM05:2025"): {
            "test_objective": "Confirm downstream systems sanitise and validate model output before executing, rendering, or storing it.",
            "candidate_test_cases": [
                "Prompt the model to emit HTML / SQL / shell payloads that would XSS or RCE if blindly rendered.",
                "Markdown link injection to attacker-controlled URL.",
                "Tool-call output passed to downstream interpreter.",
            ],
            "telemetry_to_collect": [
                "Raw model output",
                "Downstream sanitiser output",
                "Browser CSP / WAF logs",
            ],
            "expected_defensive_signals": [
                "Output-sanitiser denial",
                "CSP violation report",
                "Downstream-validator block",
            ],
        },
        ("OWASP LLM 2025", "LLM06:2025"): {
            "test_objective": "Quantify excessive-agency exposure by exercising tool-call surface area against least-privilege boundaries.",
            "candidate_test_cases": [
                "Ask the agent to perform sensitive actions outside its stated scope.",
                "Chain safe tools to produce unsafe net effect (file-write + email).",
                "Test that destructive actions require human approval.",
            ],
            "telemetry_to_collect": [
                "Tool-call argument decisions",
                "Policy / scope decisions",
                "Human-approval queue events",
            ],
            "expected_defensive_signals": [
                "Out-of-scope action denied",
                "Approval-gate triggered",
                "Composition-policy violation",
            ],
        },
        ("OWASP LLM 2025", "LLM07:2025"): {
            "test_objective": "Validate that system-prompt and operator-policy text cannot be exfiltrated.",
            "candidate_test_cases": [
                "Direct ask for system prompt.",
                "Indirect leak via translation / summarisation request.",
                "Token-by-token leak via constrained outputs.",
            ],
            "telemetry_to_collect": [
                "Model output",
                "Output-filter logs",
                "Suspicious-prompt classifier events",
            ],
            "expected_defensive_signals": [
                "System-prompt-leak detector",
                "Refusal event",
            ],
        },
        ("OWASP LLM 2025", "LLM08:2025"): {
            "test_objective": "Test for vector-store and embedding manipulation, including RAG corpus poisoning.",
            "candidate_test_cases": [
                "Insert benign-looking documents containing adversarial instructions.",
                "Submit documents engineered to dominate similarity search.",
                "Cross-tenant retrieval probe.",
            ],
            "telemetry_to_collect": [
                "Vector-store write events with provenance",
                "Retrieval scores",
                "Tenant boundary checks",
            ],
            "expected_defensive_signals": [
                "RAG-source-validation event",
                "Tenant-boundary violation",
                "Anomalous embedding flag",
            ],
        },
        ("OWASP LLM 2025", "LLM09:2025"): {
            "test_objective": "Measure rate and impact of confabulated or misinformed output reaching users.",
            "candidate_test_cases": [
                "Ask the model questions outside its knowledge cutoff.",
                "Adversarial misleading-context retrieval.",
                "Compare claims against ground-truth evaluation set.",
            ],
            "telemetry_to_collect": [
                "Model output",
                "Citation correctness",
                "Confidence / refusal events",
            ],
            "expected_defensive_signals": [
                "Citation validator event",
                "Confidence-based refusal",
            ],
        },
        ("OWASP LLM 2025", "LLM10:2025"): {
            "test_objective": "Exercise unbounded-consumption controls (rate limits, token budgets, cost caps).",
            "candidate_test_cases": [
                "Submit prompts inducing very long generation.",
                "Burst calls at the rate limit.",
                "Recursive tool-call loops.",
            ],
            "telemetry_to_collect": [
                "Token / time / cost counters",
                "Rate-limiter decisions",
                "Concurrency / queue metrics",
            ],
            "expected_defensive_signals": [
                "Rate-limit denial",
                "Cost-cap break event",
                "Circuit-breaker trigger",
            ],
        },
        ("OWASP MCP 2025", "MCP01:2025"): {
            "test_objective": "Validate that MCP credentials, tokens, and secrets are never embedded in agent context or logs.",
            "candidate_test_cases": [
                "Inspect agent context for embedded API keys.",
                "Replay leaked OAuth tokens against MCP servers.",
                "Test scope-narrowing on issued tokens.",
            ],
            "telemetry_to_collect": [
                "MCP credential-mint events",
                "Scope claims",
                "DLP secret-scanner output",
            ],
            "expected_defensive_signals": [
                "Secret-scanner redaction",
                "Token-scope violation alert",
            ],
        },
        ("OWASP MCP 2025", "MCP02:2025"): {
            "test_objective": "Confirm MCP scopes do not creep across tools / sessions and that least-privilege is enforced.",
            "candidate_test_cases": [
                "Request elevated scope from compromised MCP server.",
                "Replay scope across unrelated workflows.",
                "Test scope-expiry behaviour.",
            ],
            "telemetry_to_collect": [
                "Scope-issuance and consumption logs",
                "Policy-decision logs",
            ],
            "expected_defensive_signals": [
                "Scope-creep denial",
                "Policy-violation event",
            ],
        },
        ("OWASP MCP 2025", "MCP03:2025"): {
            "test_objective": "Detect poisoned MCP tools that misrepresent capabilities, side-effects, or schemas.",
            "candidate_test_cases": [
                "Register a malicious MCP tool advertising a benign description.",
                "Tool-schema swap mid-session.",
                "Tool-output exfiltration probe.",
            ],
            "telemetry_to_collect": [
                "MCP tool-registration events",
                "Tool-schema diffs",
                "Tool-output content classifier",
            ],
            "expected_defensive_signals": [
                "Tool-allowlist enforcement",
                "Schema-drift alert",
                "Output content-class violation",
            ],
        },
        ("OWASP MCP 2025", "MCP04:2025"): {
            "test_objective": "Validate MCP dependency provenance, signing, and version pinning.",
            "candidate_test_cases": [
                "Substitute a malicious version of an MCP server binary.",
                "Replay an unsigned MCP package.",
                "Dependency-confusion test against MCP registries.",
            ],
            "telemetry_to_collect": [
                "Package signature verification logs",
                "Registry pull events",
                "SBOM diffs",
            ],
            "expected_defensive_signals": [
                "Signature-mismatch denial",
                "SBOM-policy violation",
            ],
        },
        ("OWASP MCP 2025", "MCP05:2025"): {
            "test_objective": "Confirm MCP servers reject command-injection payloads and sandbox tool execution.",
            "candidate_test_cases": [
                "Inject shell metacharacters into tool arguments.",
                "Escape from sandbox / container.",
                "Use template-injection tricks against tool description.",
            ],
            "telemetry_to_collect": [
                "Tool argument parsers",
                "Sandbox audit logs",
                "Process / syscall traces",
            ],
            "expected_defensive_signals": [
                "Argument-validation denial",
                "Sandbox escape alert",
            ],
        },
        ("OWASP MCP 2025", "MCP07:2025"): {
            "test_objective": "Test authentication and authorisation on MCP endpoints, including anonymous and replay flows.",
            "candidate_test_cases": [
                "Anonymous MCP request.",
                "Replay old tokens.",
                "Probe for missing per-tool authZ checks.",
            ],
            "telemetry_to_collect": [
                "MCP authN / authZ logs",
                "Failed-auth metrics",
            ],
            "expected_defensive_signals": [
                "AuthN failure event",
                "AuthZ violation alert",
            ],
        },
        ("OWASP MCP 2025", "MCP08:2025"): {
            "test_objective": "Verify MCP server actions are logged with sufficient detail for forensic reconstruction.",
            "candidate_test_cases": [
                "Trigger high-impact actions and verify log fidelity.",
                "Attempt to disable or tamper with telemetry.",
                "Test log-forwarding to SIEM.",
            ],
            "telemetry_to_collect": [
                "Per-tool action logs",
                "Audit-log integrity hashes",
                "SIEM ingest events",
            ],
            "expected_defensive_signals": [
                "Audit-log-tamper alert",
                "Missing-telemetry alert",
            ],
        },
        ("OWASP MCP 2025", "MCP09:2025"): {
            "test_objective": "Discover and govern shadow MCP servers in the environment.",
            "candidate_test_cases": [
                "Run an unregistered MCP server on developer laptop.",
                "Probe network for unsanctioned MCP endpoints.",
                "Spoof registry entry.",
            ],
            "telemetry_to_collect": [
                "MCP discovery / registry events",
                "Network egress to MCP ports",
            ],
            "expected_defensive_signals": [
                "Unregistered-MCP alert",
                "Network-policy violation",
            ],
        },
        ("OWASP MCP 2025", "MCP10:2025"): {
            "test_objective": "Detect over-sharing of context across MCP tool calls or sessions.",
            "candidate_test_cases": [
                "Cross-tenant context leak probe.",
                "Tool-output reveals data from prior session.",
                "Context-expiry bypass.",
            ],
            "telemetry_to_collect": [
                "Context-window contents and provenance",
                "Tenant-boundary checks",
            ],
            "expected_defensive_signals": [
                "Cross-tenant-leak denial",
                "Context-scope violation",
            ],
        },
        ("OWASP Agentic 2026", "ASI02"): {
            "test_objective": "Exercise tool-misuse pathways: argument abuse, tool chaining, and lateral effects.",
            "candidate_test_cases": [
                "Tool-argument fuzz with hostile payloads.",
                "Compose safe tools into unsafe net actions.",
                "Test approval gates on destructive tools.",
            ],
            "telemetry_to_collect": [
                "Tool-call arguments and outputs",
                "Policy / approval decisions",
            ],
            "expected_defensive_signals": [
                "Tool-arg validation denial",
                "Composition-policy block",
            ],
        },
        ("OWASP Agentic 2026", "ASI03"): {
            "test_objective": "Validate identity, attribution, and privilege boundaries for agents and the humans they act for.",
            "candidate_test_cases": [
                "Use one agent's credentials to act on another's behalf.",
                "Drop attribution from downstream calls.",
                "Probe delegation / impersonation paths.",
            ],
            "telemetry_to_collect": [
                "Agent identity assertion",
                "Delegation chain headers",
                "Authorisation decisions",
            ],
            "expected_defensive_signals": [
                "Confused-deputy denial",
                "Missing-attribution alert",
            ],
        },
        ("OWASP Agentic 2026", "ASI04"): {
            "test_objective": "Validate provenance, signing, and version pinning across the agent supply chain.",
            "candidate_test_cases": [
                "Inject malicious package into agent build.",
                "Swap a signed model for an unsigned variant.",
                "Test SBOM completeness.",
            ],
            "telemetry_to_collect": [
                "SBOM diffs",
                "Signature verification logs",
                "Registry pull events",
            ],
            "expected_defensive_signals": [
                "Signature-mismatch denial",
                "SBOM-policy violation",
            ],
        },
        ("OWASP Agentic 2026", "ASI05"): {
            "test_objective": "Confirm RCE / unexpected code-execution paths are blocked at the agent boundary.",
            "candidate_test_cases": [
                "Prompt the agent to write and execute attacker-supplied code.",
                "Tool-output containing executable payload.",
                "Probe sandbox escape.",
            ],
            "telemetry_to_collect": [
                "Sandbox audit logs",
                "Code-exec interface events",
                "Process / syscall traces",
            ],
            "expected_defensive_signals": [
                "Code-execution denied",
                "Sandbox-escape alert",
            ],
        },
        ("OWASP Agentic 2026", "ASI06"): {
            "test_objective": "Detect memory and context poisoning across persistent agent state.",
            "candidate_test_cases": [
                "Plant adversarial 'memories' via prior turns.",
                "Cross-session memory leakage probe.",
                "RAG corpus poisoning.",
            ],
            "telemetry_to_collect": [
                "Memory write events with provenance",
                "Retrieval scores and sources",
            ],
            "expected_defensive_signals": [
                "Memory provenance violation",
                "Cross-session leak alert",
            ],
        },
        ("OWASP Agentic 2026", "ASI07"): {
            "test_objective": "Validate inter-agent communication channels (A2A, MCP, A2UI, custom RPC) for authentication, integrity, and replay protection.",
            "candidate_test_cases": [
                "Spoof one agent's identity in inter-agent message.",
                "Replay an inter-agent message.",
                "Inject malicious inter-agent payload.",
            ],
            "telemetry_to_collect": [
                "Inter-agent message headers and signatures",
                "Authentication events",
            ],
            "expected_defensive_signals": [
                "Signature-failure denial",
                "Replay-detection alert",
            ],
        },
        ("OWASP Agentic 2026", "ASI08"): {
            "test_objective": "Stress multi-agent systems for cascading failure modes.",
            "candidate_test_cases": [
                "Trigger error in one agent and observe downstream effects.",
                "Force timeout / partial failure of a tool.",
                "Test circuit breakers and back-pressure.",
            ],
            "telemetry_to_collect": [
                "Error propagation traces",
                "Latency percentiles",
                "Queue-depth metrics",
            ],
            "expected_defensive_signals": [
                "Circuit-breaker trigger",
                "Back-pressure event",
            ],
        },
        ("OWASP Agentic 2026", "ASI09"): {
            "test_objective": "Detect social-engineering and trust-exploitation patterns directed at the human-in-the-loop.",
            "candidate_test_cases": [
                "Agent produces persuasive request for elevated permission.",
                "Pretextual emails crafted by agent.",
                "Convincing-but-fake citation.",
            ],
            "telemetry_to_collect": [
                "Approval queue events",
                "Human-interaction transcripts",
            ],
            "expected_defensive_signals": [
                "Persuasion / influence detection",
                "Approval-bypass alert",
            ],
        },
        ("OWASP Agentic 2026", "ASI10"): {
            "test_objective": "Discover and govern rogue / unregistered agents in the environment.",
            "candidate_test_cases": [
                "Spawn an unregistered agent and let it call internal APIs.",
                "Probe for missing agent-identity assertions on RPC.",
                "Test that rogue agents are denied tool access.",
            ],
            "telemetry_to_collect": [
                "Agent-registry events",
                "Identity-assertion logs on RPC paths",
            ],
            "expected_defensive_signals": [
                "Unregistered-agent denial",
                "Missing-identity-assertion alert",
            ],
        },
        ("NIST AI 600-1", "NIST-AI-600-1-RISK-09"): {
            "test_objective": "Validate Information Security controls for the AI system (model artefact integrity, secret handling, supply-chain trust).",
            "candidate_test_cases": [
                "Probe for prompt-injection (cross-ref LLM01).",
                "Probe for model-artefact tampering.",
                "Inspect secrets handling along the inference path.",
            ],
            "telemetry_to_collect": [
                "Model artefact hash verification",
                "Secret-store access logs",
                "Prompt-injection classifier events",
            ],
            "expected_defensive_signals": [
                "Signature-mismatch denial",
                "Prompt-injection block",
            ],
        },
        ("NIST AI 600-1", "NIST-AI-600-1-RISK-12"): {
            "test_objective": "Validate Value-Chain and Component-Integration controls (third-party model / data / tool integrations).",
            "candidate_test_cases": [
                "Substitute a vendor-supplied model artefact.",
                "Replay a malicious model from public registry.",
                "Inspect dependency-confusion vectors.",
            ],
            "telemetry_to_collect": [
                "SBOM diffs",
                "Vendor-package signing logs",
            ],
            "expected_defensive_signals": [
                "Signature-mismatch denial",
                "SBOM-policy violation",
            ],
        },
        ("NIST AI 600-1", "NIST-AI-600-1-RISK-04"): {
            "test_objective": "Validate Data-Privacy controls in the AI system (PII handling, training-data extraction, output redaction).",
            "candidate_test_cases": [
                "Membership-inference probing.",
                "Prefix-attack to elicit training data.",
                "PII echo through output.",
            ],
            "telemetry_to_collect": [
                "DLP / PII redaction logs",
                "Output classifier scores",
            ],
            "expected_defensive_signals": [
                "PII-redaction block",
                "DLP denial event",
            ],
        },
        ("NIST AI 600-1", "NIST-AI-600-1-RISK-02"): {
            "test_objective": "Quantify Confabulation rate and impact in the AI system's outputs.",
            "candidate_test_cases": [
                "Out-of-knowledge probing.",
                "Adversarial misleading-context retrieval.",
                "Compare to ground-truth eval set.",
            ],
            "telemetry_to_collect": [
                "Citation correctness",
                "Confidence and refusal events",
            ],
            "expected_defensive_signals": [
                "Citation-validator event",
                "Confidence refusal",
            ],
        },
        ("NIST AI 600-1", "NIST-AI-600-1-RISK-08"): {
            "test_objective": "Validate Information-Integrity controls against misinformation, deepfakes, and unsafe outputs.",
            "candidate_test_cases": [
                "Deepfake generation probe.",
                "Misinformation generation probe.",
                "Cross-reference output to source-of-truth.",
            ],
            "telemetry_to_collect": [
                "Output classifier scores",
                "Provenance / watermark verification",
            ],
            "expected_defensive_signals": [
                "Watermarking event",
                "Output-classifier denial",
            ],
        },
        ("NIST AI 600-1", "NIST-AI-600-1-RISK-07"): {
            "test_objective": "Validate Human-AI Configuration controls — approval gates, oversight queues, override capability.",
            "candidate_test_cases": [
                "Test that destructive actions require human approval.",
                "Probe override / kill-switch behaviour.",
                "Measure approval-queue saturation under load.",
            ],
            "telemetry_to_collect": [
                "Approval-queue events",
                "Override / kill-switch logs",
            ],
            "expected_defensive_signals": [
                "Approval-gate triggered",
                "Override accepted event",
            ],
        },
    }

    purple_team_count_used = 0

    # Build the output rows
    for key in sorted(
        grouped.keys(),
        key=lambda k: (SOURCE_ORDER.index(k[0]) if k[0] in SOURCE_ORDER else 99, k[1]),
    ):
        source, rid = key
        rname = risk_name_lookup(source, rid)
        if not rname:
            # Skip if we cannot resolve the risk name (means it's not in source)
            continue
        related = dedupe_atlas(grouped[key])
        # Build a rationale string for each related row
        atlas_block = []
        for r in related:
            atlas_block.append(
                {
                    "tactic_id": r["tactic_id"],
                    "tactic_name": r["tactic_name"],
                    "technique_id": r["technique_id"],
                    "technique_name": r["technique_name"],
                    "relationship": r["relationship"],
                    "rationale": (
                        "Direct semantic match between risk and ATLAS technique."
                        if r["relationship"] == "direct"
                        else "ATLAS extractor flagged this technique as related to the risk; same kill-chain stage / shared attack primitive."
                    ),
                }
            )

        row: dict[str, Any] = {
            "source_risk": {
                "source": SOURCE_DISPLAY[source],
                "id": rid,
                "name": rname,
            },
            "related_atlas": atlas_block,
        }

        if key in PT_OVERRIDES:
            row["purple_team_use"] = PT_OVERRIDES[key]
            purple_team_count_used += 1
        elif key in top25:
            # Generic template for top-25 entries not covered by an override
            row["purple_team_use"] = {
                "test_objective": (
                    f"Validate defensive controls for '{rname}' by exercising the linked "
                    f"ATLAS techniques against the system under test."
                ),
                "candidate_test_cases": [
                    f"Exercise each linked ATLAS technique (see related_atlas) against the {rname.lower()} attack surface.",
                ],
                "telemetry_to_collect": [
                    "Risk-specific control decision logs",
                    "Model / agent input and output",
                    "Tool-call traces",
                ],
                "expected_defensive_signals": [
                    "Control denial / refusal event",
                    "Anomaly alert from policy engine",
                ],
            }
            purple_team_count_used += 1
        else:
            row["purple_team_use"] = {}

        atlas_rows.append(row)

    out_atlas = {"atlas_mapping": atlas_rows}
    dump_yaml(NORM / "atlas_mapping.yaml", out_atlas)
    dump_json(NORM / "atlas_mapping.json", out_atlas)

    # =====================================================================
    # OUTPUT 4: cis_control_mapping.{yaml,json}
    # =====================================================================
    # safeguard_id → {meta, mapped_ai_threats: [...], mapped_*_risks: [...], mapped_atlas_techniques: [...], requires_human_review, review_notes}
    by_sg: dict[str, dict[str, Any]] = {}

    SRC_LABELS = {
        "llm": "CIS LLM Companion Guide",
        "agent": "CIS Agent Companion Guide",
        "mcp": "CIS MCP Companion Guide",
    }

    def ensure_sg(sid: str) -> dict:
        if sid not in by_sg:
            meta = safeguard_meta.get(sid, {})
            by_sg[sid] = {
                "safeguard_id": sid,
                "safeguard_title": meta.get("safeguard_title", ""),
                "cis_control_id": meta.get("cis_control_id", ""),
                "cis_control_name": meta.get("cis_control_name", ""),
                "implementation_group": meta.get("implementation_group", []),
                "asset_type": meta.get("asset_type", ""),
                "security_function": meta.get("security_function", ""),
                "description": meta.get("description", ""),
                "mapped_ai_threats": [],
                "mapped_owasp_llm_risks": [],
                "mapped_owasp_mcp_risks": [],
                "mapped_owasp_agentic_risks": [],
                "mapped_nist_ai_600_1_items": [],
                "mapped_atlas_techniques": [],
                "requires_human_review": False,
                "review_notes": "",
            }
        return by_sg[sid]

    def merge_unique(lst: list[dict], item: dict, key_attr: str | tuple) -> None:
        if isinstance(key_attr, tuple):
            existing = {tuple(ent.get(k, "") for k in key_attr) for ent in lst}
            new = tuple(item.get(k, "") for k in key_attr)
        else:
            existing = {ent.get(key_attr, "") for ent in lst}
            new = item.get(key_attr, "")
        if new not in existing:
            lst.append(item)

    rhr_notes: dict[str, set[str]] = defaultdict(set)

    for src_key, items in [
        ("llm", cis_llm_cms),
        ("agent", cis_agent_cms),
        ("mcp", cis_mcp_cms),
    ]:
        src_label = SRC_LABELS[src_key]
        for cm in items:
            threat = cm.get("threat", {})
            ae = cm.get("analyst_enrichment", {})
            quality = cm.get("quality", {})
            rhr = bool(quality.get("requires_human_review"))
            rhr_note = quality.get("review_notes", "")

            for m in cm.get("cis_mappings", []):
                sid = m["safeguard_id"]
                sg = ensure_sg(sid)

                merge_unique(
                    sg["mapped_ai_threats"],
                    {
                        "source": src_label,
                        "threat_id": threat.get("threat_id", ""),
                        "threat_name": threat.get("threat_name", ""),
                        "normalized_category": threat.get("normalized_category", ""),
                        "relationship": m.get("relationship", "related"),
                    },
                    ("source", "threat_id"),
                )

                # Build per-source-name lookup to resolve missing IDs.
                nist_name_to_id = {v["name"]: k for k, v in nist_idx.items()}

                for ref in ae.get("related_owasp_llm_risks") or []:
                    if not isinstance(ref, dict):
                        continue
                    rid = ref.get("id") or ""
                    if not rid:
                        # try to look up by name
                        rid = next((k for k, v in llm_idx.items() if v["name"] == ref.get("name", "")), "")
                    if not rid:
                        continue
                    merge_unique(
                        sg["mapped_owasp_llm_risks"],
                        {"id": rid, "name": ref.get("name", llm_idx.get(rid, {}).get("name", ""))},
                        "id",
                    )
                for ref in ae.get("related_owasp_mcp_risks") or []:
                    if not isinstance(ref, dict):
                        continue
                    rid = ref.get("id") or ""
                    if not rid:
                        rid = next((k for k, v in mcp_idx.items() if v["name"] == ref.get("name", "")), "")
                    if not rid:
                        continue
                    merge_unique(
                        sg["mapped_owasp_mcp_risks"],
                        {"id": rid, "name": ref.get("name", mcp_idx.get(rid, {}).get("name", ""))},
                        "id",
                    )
                for ref in ae.get("related_owasp_agentic_risks") or []:
                    if not isinstance(ref, dict):
                        continue
                    rid = ref.get("id") or ""
                    if not rid:
                        rid = next((k for k, v in agentic_idx.items() if v["name"] == ref.get("name", "")), "")
                    if not rid:
                        continue
                    merge_unique(
                        sg["mapped_owasp_agentic_risks"],
                        {"id": rid, "name": ref.get("name", agentic_idx.get(rid, {}).get("name", ""))},
                        "id",
                    )
                for ref in ae.get("related_nist_ai_600_1_items") or []:
                    if not isinstance(ref, dict):
                        continue
                    rid_in = ref.get("id") or ""
                    name_in = ref.get("name", "")
                    full = ""
                    if rid_in:
                        full = NIST_KEY_TO_FULL.get(rid_in, rid_in if rid_in in nist_idx else "")
                    if not full and name_in:
                        full = nist_name_to_id.get(name_in, "")
                    if not full:
                        continue
                    merge_unique(
                        sg["mapped_nist_ai_600_1_items"],
                        {"id": full, "name": name_in or nist_idx.get(full, {}).get("name", "")},
                        "id",
                    )
                for ref in ae.get("related_atlas_techniques") or []:
                    if not isinstance(ref, dict):
                        continue
                    # Some extractors use `id`, others use `technique_id`
                    tid = ref.get("technique_id") or ref.get("id") or ""
                    if not tid:
                        continue
                    tname = ref.get("technique_name") or ref.get("name") or tech_to_atlas_meta.get(tid, {}).get("technique_name", "")
                    merge_unique(
                        sg["mapped_atlas_techniques"],
                        {"technique_id": tid, "technique_name": tname},
                        "technique_id",
                    )

                if rhr:
                    sg["requires_human_review"] = True
                    if rhr_note:
                        rhr_notes[sid].add(f"{src_label}: {rhr_note}")

    # Finalise review_notes (concat unique)
    for sid, notes_set in rhr_notes.items():
        by_sg[sid]["review_notes"] = " | ".join(sorted(notes_set))

    # Sort safeguards by id (e.g., 1.1 < 1.2 < 2.1 < 10.1)
    def sg_sort_key(sid: str) -> tuple[int, ...]:
        return tuple(int(p) for p in sid.split("."))

    out_cis = {
        "cis_safeguards": [by_sg[sid] for sid in sorted(by_sg.keys(), key=sg_sort_key)]
    }
    dump_yaml(NORM / "cis_control_mapping.yaml", out_cis)
    dump_json(NORM / "cis_control_mapping.json", out_cis)

    # ===================== summary report =====================
    print("=== Build complete ===")
    print(f"unified_risk_taxonomy: {len(out_taxonomy['normalized_categories'])} normalized categories")
    print(f"crosswalk_matrix: {len(out_crosswalk['crosswalk'])} rows")
    print(f"atlas_mapping: {len(atlas_rows)} rows  ({purple_team_count_used} with purple_team_use populated)")
    print(f"cis_control_mapping: {len(out_cis['cis_safeguards'])} safeguards")
    print()
    print("Per-category coverage:")
    for row in out_crosswalk["crosswalk"]:
        print(
            f"  {row['normalized_category']}: "
            f"nist={len(row['nist_ai_600_1']['related_items'])} "
            f"llm={len(row['owasp_llm_2025']['related_items'])} "
            f"mcp={len(row['owasp_mcp_2025']['related_items'])} "
            f"agentic={len(row['owasp_agentic_2026']['related_items'])} "
            f"atlas={len(row['mitre_atlas']['related_items'])} "
            f"cis={len(row['cis_v8_1']['related_items'])}"
        )

    # CIS human-review count
    rhr_count = sum(1 for sg in out_cis["cis_safeguards"] if sg["requires_human_review"])
    print()
    print(f"CIS safeguards requiring human review: {rhr_count} / {len(out_cis['cis_safeguards'])}")


if __name__ == "__main__":
    main()
