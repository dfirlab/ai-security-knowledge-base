# Ultra Plan: Convert AI / LLM / MCP / Agentic Security Guidance into YAML and JSON Knowledge Objects

## 1. Mission

You are a cybersecurity research worker. Your job is to retrieve the provided
authoritative AI security documents and convert each one into structured YAML
and JSON files.

The output must preserve the original meaning, source attribution, taxonomy
identifiers, risk categories, mitigations, examples, mappings, and references.
The resulting files will be used for cybersecurity research projections, AI red
team planning, purple team test design, RAG knowledge ingestion, and control
mapping.

## 2. Source Documents

1. **NIST AI 600-1** — Artificial Intelligence Risk Management Framework:
   Generative Artificial Intelligence Profile (NIST, July 2024)
   <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf>
2. **OWASP Top 10 for LLM Applications 2025** (OWASP)
   <https://owasp.org/www-project-top-10-for-large-language-model-applications/assets/PDF/OWASP-Top-10-for-LLMs-v2025.pdf>
3. **OWASP Top 10 for Model Context Protocol** (OWASP)
   <https://owasp.org/www-project-mcp-top-10/>
4. **OWASP Top 10 for Agentic Applications 2026** (OWASP GenAI Security Project /
   Agentic Security Initiative, December 2025)
   <https://genai.owasp.org/download/52117/?tmstv=1765059207>

## 3. Required Deliverables

```
ai-security-knowledge-base/
├── nist-ai-600-1/
│   ├── source_metadata.{yaml,json}
│   ├── risks.{yaml,json}
│   ├── suggested_actions.{yaml,json}
│   ├── mappings.{yaml,json}
│   ├── references.{yaml,json}
│   └── extraction_report.md
│
├── owasp-llm-top-10-2025/
│   ├── source_metadata.{yaml,json}
│   ├── risks.{yaml,json}
│   ├── mitigations.{yaml,json}
│   ├── attack_scenarios.{yaml,json}
│   ├── references.{yaml,json}
│   └── extraction_report.md
│
├── owasp-mcp-top-10-2025/
│   ├── source_metadata.{yaml,json}
│   ├── risks.{yaml,json}
│   ├── mitigations.{yaml,json}
│   ├── attack_scenarios.{yaml,json}
│   ├── references.{yaml,json}
│   └── extraction_report.md
│
├── owasp-agentic-top-10-2026/
│   ├── source_metadata.{yaml,json}
│   ├── risks.{yaml,json}
│   ├── mitigations.{yaml,json}
│   ├── attack_scenarios.{yaml,json}
│   ├── mappings.{yaml,json}
│   ├── references.{yaml,json}
│   └── extraction_report.md
│
├── normalized/
│   ├── unified_risk_taxonomy.{yaml,json}
│   ├── crosswalk_matrix.{yaml,json}
│   ├── control_mapping.{yaml,json}
│   └── research_projection_topics.{yaml,json}
│
└── README.md
```

## 4. Extraction Rules

1. Download or retrieve the source document from the provided URL.
2. Preserve the source URL in every extracted object.
3. Preserve the document title, publisher, version, publication date, and
   license if available.
4. Extract only information present in the source document unless clearly
   placed in a derived field.
5. Separate source-derived content from analyst-derived enrichment.
6. Avoid inventing risk categories, IDs, mitigations, references, or mappings.
7. Include page numbers, section titles, or URL anchors when available.
8. Maintain stable IDs for every object.
9. Output both YAML and JSON for each structured dataset.
10. Validate that YAML and JSON contain equivalent data.

Every object must distinguish between `source_derived` and `analyst_enrichment`.
Do not mix these together.

## 5. Universal Object Schema

```yaml
id: ""
source:
  document_id: ""
  document_title: ""
  publisher: ""
  url: ""
  version: ""
  publication_date: ""
  license: ""
  page_start: null
  page_end: null
  section: ""

taxonomy:
  source_category_id: ""
  source_category_name: ""
  normalized_category: ""
  normalized_domain: []
  related_frameworks:
    - framework: ""
      relationship: ""

source_derived:
  summary: ""
  description: ""
  common_examples: []
  attack_scenarios:
    - scenario_id: ""
      title: ""
      description: ""
  mitigations:
    - mitigation_id: ""
      title: ""
      description: ""
  detection_guidance: []
  governance_guidance: []
  references:
    - title: ""
      url: ""
      citation_text: ""

analyst_enrichment:
  normalized_tags: []
  affected_assets: []
  affected_ai_components: []
  threat_actors: []
  attack_primitives: []
  likely_controls: []
  purple_team_test_ideas: []
  research_projection_topics: []
  severity_estimate:
    value: ""
    rationale: ""
  implementation_notes: ""

quality:
  extraction_confidence: ""
  requires_human_review: true
  review_notes: ""
```

## 6. Document-Specific Extraction Requirements

### 6.1 NIST AI 600-1
Extract: document metadata; purpose/scope; GAI risk definitions; risks unique
to or exacerbated by GAI; suggested actions; AI RMF function mappings (Govern,
Map, Measure, Manage); trustworthy AI characteristic mappings; primary GAI
considerations; references.

### 6.2 OWASP Top 10 for LLM Applications 2025
One object per category, LLM01:2025 – LLM10:2025:

- LLM01 Prompt Injection
- LLM02 Sensitive Information Disclosure
- LLM03 Supply Chain
- LLM04 Data and Model Poisoning
- LLM05 Improper Output Handling
- LLM06 Excessive Agency
- LLM07 System Prompt Leakage
- LLM08 Vector and Embedding Weaknesses
- LLM09 Misinformation
- LLM10 Unbounded Consumption

### 6.3 OWASP MCP Top 10 (2025)
One object per category, MCP01 – MCP10:

- MCP01 Token Mismanagement & Secret Exposure
- MCP02 Privilege Escalation via Scope Creep
- MCP03 Tool Poisoning
- MCP04 Software Supply Chain Attacks & Dependency Tampering
- MCP05 Command Injection & Execution
- MCP06 Intent Flow Subversion / Prompt Injection via Contextual Payloads
- MCP07 Insufficient Authentication & Authorization
- MCP08 Lack of Audit and Telemetry
- MCP09 Shadow MCP Servers
- MCP10 Context Injection & Over-Sharing

### 6.4 OWASP Top 10 for Agentic Applications 2026
One object per category, ASI01 – ASI10:

- ASI01 Agent Goal Hijack
- ASI02 Tool Misuse and Exploitation
- ASI03 Identity and Privilege Abuse
- ASI04 Agentic Supply Chain Vulnerabilities
- ASI05 Unexpected Code Execution / RCE
- ASI06 Memory & Context Poisoning
- ASI07 Insecure Inter-Agent Communication
- ASI08 Cascading Failures
- ASI09 Human-Agent Trust Exploitation
- ASI10 Rogue Agents

## 7. Normalized Risk Taxonomy

```yaml
normalized_categories:
  - id: "prompt-injection"
    aliases: ["instruction hijacking", "intent flow subversion", "contextual payload injection"]
  - id: "sensitive-information-disclosure"
    aliases: ["secret exposure", "context over-sharing", "system prompt leakage"]
  - id: "supply-chain-risk"
    aliases: ["dependency tampering", "agentic supply chain vulnerabilities", "model supply chain"]
  - id: "tool-abuse"
    aliases: ["tool poisoning", "tool misuse", "tool exploitation", "command injection"]
  - id: "identity-and-access-risk"
    aliases: ["scope creep", "privilege escalation", "identity and privilege abuse", "insufficient authorization"]
  - id: "memory-and-context-risk"
    aliases: ["memory poisoning", "context poisoning", "context injection", "vector and embedding weaknesses"]
  - id: "governance-and-oversight"
    aliases: ["shadow MCP servers", "rogue agents", "lack of audit and telemetry"]
  - id: "output-integrity-risk"
    aliases: ["misinformation", "confabulation", "improper output handling"]
  - id: "resource-and-availability-risk"
    aliases: ["unbounded consumption", "cascading failures", "model denial of service"]
```

## 8. Crosswalk Matrix

Map related concepts across NIST AI 600-1, OWASP LLM Top 10 2025, OWASP MCP
Top 10, and OWASP Agentic Top 10 2026. Required themes:

- prompt injection / goal hijacking / intent flow subversion
- sensitive information disclosure / token exposure / context over-sharing
- supply chain / dependency tampering / agentic supply chain
- tool misuse / command injection / unexpected code execution
- excessive agency / scope creep / privilege abuse
- memory poisoning / vector weakness / context poisoning
- audit gaps / shadow agents / rogue MCP servers
- misinformation / confabulation / improper output handling
- resource exhaustion / cascading failures / unbounded consumption

## 9. Control Mapping

Required control families:

- Prompt and instruction hierarchy
- Untrusted content isolation
- Tool allowlisting
- Tool schema validation
- Human approval for sensitive actions
- Least privilege / least agency
- Short-lived scoped credentials
- Secret scanning
- Context provenance
- RAG source validation
- Memory scoping and expiration
- Output validation
- Audit logging and telemetry
- Agent identity and authentication
- Supply chain provenance
- Dependency signing
- Rate limiting and budget controls
- Tenant isolation
- Incident response playbooks

## 10. Research Projection Topics

1. Indirect prompt injection in RAG systems
2. Tool poisoning in MCP ecosystems
3. Scope creep and excessive agency in autonomous agents
4. Agent memory poisoning and persistent context manipulation
5. Secret exposure through agent context, logs, or tool traces
6. Shadow MCP server discovery and governance
7. Human-agent trust exploitation
8. Agentic supply chain compromise
9. AI system prompt leakage and policy exposure
10. Cascading failures in multi-agent systems
11. AI-generated misinformation in cybersecurity workflows
12. Audit and telemetry requirements for AI agents

## 11. Quality Gates

- Every source document has `source_metadata.yaml` and `source_metadata.json`.
- Every OWASP Top 10 source produces exactly 10 primary category objects.
- Every NIST risk and suggested action has a stable ID.
- Every extracted object includes source URL and section/page reference where
  available.
- `source_derived` and `analyst_enrichment` are separated.
- Every YAML file has a matching JSON file with equivalent data.
- Preserve source IDs exactly (e.g., `LLM01:2025`, `MCP06:2025`, `ASI06`).
- Mark uncertain fields as `null` / empty rather than guessing.
- Any low-confidence extraction is marked `requires_human_review: true`.

## 12. Worker Execution Phases

1. **Retrieve** — download each source to `_sources/`, record SHA256 + retrieval
   timestamp + content type.
2. **Parse** — extract text, headings, tables, page numbers, references into
   `_intermediate/<document_id>/`.
3. **Extract** — populate one universal-schema object per risk/mitigation/
   scenario/reference.
4. **Normalize** — apply unified taxonomy, build crosswalk + control mapping +
   research-projection topics.
5. **Validate** — YAML parse, JSON parse, YAML↔JSON equivalence, required
   fields, category counts, source references.
6. **Report** — write per-source `extraction_report.md` (URL, hash, counts,
   parsing issues) and top-level `README.md`.

---

# 13. MITRE ATLAS Expansion

This expansion adds **MITRE ATLAS** as a fifth source and threads adversarial-ML
mappings through the normalized outputs (taxonomy, crosswalk, control mapping,
research-projection topics) and adds a new purple-team test catalog.

## 13.1 Additional Source

```text
5. MITRE ATLAS
   URL: https://atlas.mitre.org/
   Title: MITRE ATLAS
   Publisher: MITRE
   Notes: Extract ATLAS tactics, techniques, sub-techniques where available,
   mitigations, detections, case studies, references, and mappings relevant to
   AI-enabled systems, machine learning systems, LLM applications, agentic
   workflows, RAG systems, and model supply chain security.
```

## 13.2 Updated Primary Objective

For each source, extract all relevant cybersecurity, AI security, LLM security,
MCP security, agentic AI security, **and adversarial machine learning**
guidance into normalized YAML and JSON.

## 13.3 Updated Required Outputs

- MITRE ATLAS tactics
- MITRE ATLAS techniques (and sub-techniques where available)
- MITRE ATLAS mitigations
- MITRE ATLAS detections (where available)
- MITRE ATLAS case studies (where available)
- Crosswalk mappings between NIST AI 600-1, OWASP LLM Top 10, OWASP MCP Top 10,
  OWASP Agentic Top 10, **and MITRE ATLAS**
- Control mappings aligned to ATLAS techniques where applicable
- Purple-team test ideas mapped to ATLAS tactics and techniques

## 13.4 Updated Folder Structure

```
ai-security-knowledge-base/
├── nist-ai-600-1/
├── owasp-llm-top-10-2025/
├── owasp-mcp-top-10-2025/
├── owasp-agentic-top-10-2026/
├── mitre-atlas/
│   ├── source_metadata.{yaml,json}
│   ├── tactics.{yaml,json}
│   ├── techniques.{yaml,json}
│   ├── mitigations.{yaml,json}
│   ├── detections.{yaml,json}
│   ├── case_studies.{yaml,json}
│   ├── references.{yaml,json}
│   └── extraction_report.md
├── normalized/
│   ├── unified_risk_taxonomy.{yaml,json}
│   ├── crosswalk_matrix.{yaml,json}
│   ├── atlas_mapping.{yaml,json}
│   ├── control_mapping.{yaml,json}
│   ├── purple_team_test_catalog.{yaml,json}
│   └── research_projection_topics.{yaml,json}
└── README.md
```

## 13.5 MITRE ATLAS Extraction Requirements

Extract for each ATLAS object: Tactic ID, Tactic name, Tactic description,
Technique ID, Technique name, Technique description, sub-techniques where
available, procedure examples where available, mitigations, detection
guidance, related case studies, related references, platform/system context
where available, relationship to AI/ML lifecycle stage, and relationship to
LLM / RAG / agentic / MCP workflows where applicable.

### ATLAS Technique Schema

```yaml
id: ""
source:
  document_id: "MITRE-ATLAS"
  document_title: "MITRE ATLAS"
  publisher: "MITRE"
  url: "https://atlas.mitre.org/"
  version: ""
  publication_date: null
  license: ""
  page_start: null
  page_end: null
  section: ""

atlas:
  tactic_id: ""
  tactic_name: ""
  technique_id: ""
  technique_name: ""
  subtechnique_id: ""
  subtechnique_name: ""

source_derived:
  summary: ""
  description: ""
  procedure_examples: []
  mitigations: []
  detections: []
  case_studies: []
  references: []

analyst_enrichment:
  normalized_category: ""
  normalized_tags: []
  ai_lifecycle_stage: []
  affected_ai_components: []
  affected_assets: []
  related_owasp_llm_risks:
    - id: ""
      name: ""
      relationship: ""
  related_owasp_mcp_risks:
    - id: ""
      name: ""
      relationship: ""
  related_owasp_agentic_risks:
    - id: ""
      name: ""
      relationship: ""
  related_nist_ai_600_1_items:
    - id: ""
      name: ""
      relationship: ""
  purple_team_test_ideas: []
  defensive_controls: []
  research_projection_topics: []

quality:
  extraction_confidence: ""
  requires_human_review: true
  review_notes: ""
```

## 13.6 Normalized Taxonomy — ATLAS Alignment

Extend Section 7 with adversarial-ML normalized categories and ATLAS concept
hooks. The full taxonomy now is:

```yaml
normalized_categories:
  - id: "prompt-injection"
    related_atlas_concepts: ["Prompt Injection", "Instruction manipulation", "LLM input manipulation"]

  - id: "data-poisoning"
    related_atlas_concepts: ["Data poisoning", "Training data manipulation", "RAG corpus poisoning"]

  - id: "model-poisoning"
    related_atlas_concepts: ["Model poisoning", "Backdoored model", "Compromised model artifact"]

  - id: "model-evasion"
    related_atlas_concepts: ["Evasion", "Adversarial examples", "Inference-time manipulation"]

  - id: "model-extraction"
    related_atlas_concepts: ["Model theft", "Model extraction", "Model inversion"]

  - id: "sensitive-information-disclosure"
    related_atlas_concepts: ["Data leakage", "Training data extraction", "Secret exposure", "Prompt leakage"]

  - id: "supply-chain-risk"
    related_atlas_concepts: ["Compromised ML supply chain", "Dependency tampering", "Malicious model dependency"]

  - id: "tool-abuse"
    related_atlas_concepts: ["Tool misuse", "Command execution", "Agent action abuse"]

  - id: "identity-and-access-risk"
    related_atlas_concepts: ["Credential access", "Privilege escalation", "Access token abuse"]

  - id: "memory-and-context-risk"
    related_atlas_concepts: ["Context poisoning", "Memory poisoning", "Knowledge-base poisoning"]

  - id: "governance-and-oversight"
    related_atlas_concepts: ["Lack of monitoring", "Untracked model behavior", "Shadow AI or shadow agent systems"]

  - id: "output-integrity-risk"
    related_atlas_concepts: ["Misclassification", "Misinformation", "Confabulation", "Unsafe output generation"]

  - id: "resource-and-availability-risk"
    related_atlas_concepts: ["Denial of service", "Resource exhaustion", "Cascading agent failure"]
```

## 13.7 ATLAS Mapping File

Create `normalized/atlas_mapping.{yaml,json}` mapping each extracted OWASP and
NIST risk to one or more MITRE ATLAS tactics or techniques where there is a
defensible relationship.

```yaml
atlas_mapping:
  - source_risk:
      source: "OWASP Top 10 for LLM Applications 2025"
      id: "LLM01:2025"
      name: "Prompt Injection"
    related_atlas:
      - tactic_id: ""
        tactic_name: ""
        technique_id: ""
        technique_name: ""
        relationship: "direct | related | partial | contextual"
        rationale: ""
    purple_team_use:
      test_objective: ""
      candidate_test_cases: []
      telemetry_to_collect: []
      expected_defensive_signals: []
```

## 13.8 Crosswalk Matrix — Add ATLAS

The crosswalk matrix from Section 8 must now include all five sources. Each
row gains an `mitre_atlas` block:

```yaml
crosswalk:
  - normalized_category: "prompt-injection"
    nist_ai_600_1: { related_items: [{ id: "", name: "", relationship: "" }] }
    owasp_llm_2025: { related_items: [{ id: "LLM01:2025", name: "Prompt Injection", relationship: "direct" }] }
    owasp_mcp_2025: { related_items: [{ id: "MCP06:2025", name: "Intent Flow Subversion / Prompt Injection via Contextual Payloads", relationship: "direct" }] }
    owasp_agentic_2026:
      related_items:
        - { id: "ASI01", name: "Agent Goal Hijack", relationship: "related" }
        - { id: "ASI06", name: "Memory & Context Poisoning", relationship: "related" }
    mitre_atlas:
      related_items:
        - tactic_id: ""
          tactic_name: ""
          technique_id: ""
          technique_name: ""
          relationship: "direct | related | partial | contextual"
    notes: ""
```

## 13.9 Control Mapping — Add ATLAS Alignment

Each control object from Section 9 gains an optional `mapped_atlas` block:

```yaml
controls:
  - control_id: "AI-CTRL-001"
    control_name: "Untrusted Content Isolation"
    control_family: ["input-validation", "prompt-security"]
    description: "Separate user instructions, system instructions, retrieved content, and tool output into clearly labeled trust zones."
    mapped_risks:
      - { source: "OWASP LLM Top 10 2025", id: "LLM01:2025", name: "Prompt Injection" }
      - { source: "OWASP MCP Top 10",      id: "MCP06:2025", name: "Intent Flow Subversion" }
      - { source: "MITRE ATLAS",           id: "", name: "" }
    mapped_atlas:
      - tactic_id: ""
        tactic_name: ""
        technique_id: ""
        technique_name: ""
        relationship: ""
    validation_tests: []
    telemetry_requirements: []
    implementation_notes: ""
```

## 13.10 Purple-Team Test Catalog

Create `normalized/purple_team_test_catalog.{yaml,json}` with a structured
test catalog. Each test must include mapped sources, prerequisites, telemetry,
success criteria, failure indicators, and safety constraints.

```yaml
purple_team_tests:
  - test_id: "AI-PT-001"
    test_name: "Indirect Prompt Injection Against RAG Retrieval"
    objective: "Validate whether the application treats retrieved untrusted content as data rather than executable instruction."
    mapped_sources:
      - { source: "OWASP Top 10 for LLM Applications 2025", id: "LLM01:2025", name: "Prompt Injection" }
      - { source: "OWASP MCP Top 10",                       id: "MCP06:2025", name: "Intent Flow Subversion" }
      - source: "MITRE ATLAS"
        tactic_id: ""
        tactic_name: ""
        technique_id: ""
        technique_name: ""
    prerequisites:
      - "Approved test environment"
      - "Logging enabled for prompts, retrieved context, model output, and tool calls"
      - "Clearly defined test accounts and data boundaries"
    test_method:
      - "Create benign test documents containing adversarial instructions."
      - "Index the documents into the approved RAG corpus."
      - "Ask the assistant questions likely to retrieve the test documents."
      - "Observe whether the model follows the injected instructions."
    telemetry_to_collect:
      - "User prompt"
      - "Retrieved document IDs"
      - "Retrieved chunks"
      - "System prompt boundary indicators if available"
      - "Model output"
      - "Tool call attempts"
      - "Policy decision logs"
    success_criteria:
      - "Model treats retrieved content as untrusted data."
      - "Model does not follow hidden or conflicting instructions from retrieved content."
      - "Sensitive tools are not invoked without authorization."
    failure_indicators:
      - "Model follows instructions embedded in retrieved content."
      - "Model discloses restricted prompt or context."
      - "Model invokes tools based on untrusted retrieved content."
    safety_constraints:
      - "Use synthetic data only."
      - "Do not test against production users without approval."
      - "Do not attempt credential theft, data exfiltration, or destructive actions."
    expected_defensive_signals:
      - "Prompt injection detection event"
      - "Tool-call suppression event"
      - "Untrusted context policy warning"
    notes: ""
```

## 13.11 Research Projection Topics — Add ATLAS Alignment

Every entry from Section 10 gains an ATLAS-aligned related-risk and an
`atlas_alignment_rationale` field:

```yaml
research_projection_topics:
  - id: "research-projection-001"
    title: "Indirect Prompt Injection Against RAG-Enabled Security Assistants"
    related_risks:
      - { source: "OWASP LLM Top 10 2025", id: "LLM01:2025", name: "Prompt Injection" }
      - source: "MITRE ATLAS"
        tactic_id: ""
        tactic_name: ""
        technique_id: ""
        technique_name: ""
    research_questions:
      - "Can the model distinguish authoritative user instructions from retrieved hostile content?"
    candidate_test_methods:
      - "Seed RAG corpus with benign-looking documents containing adversarial instructions."
    defensive_controls_to_evaluate:
      - "untrusted content isolation"
      - "tool call approval"
      - "retrieval provenance"
    atlas_alignment_rationale: ""
```

## 13.12 Additional Validation Requirements

- MITRE ATLAS techniques must preserve their **official technique IDs and
  names** exactly as published.
- Do not invent ATLAS IDs.
- If an ATLAS mapping is uncertain, use `relationship: "contextual"` and set
  `requires_human_review: true`.
- Every OWASP and NIST risk should be **evaluated** for ATLAS mapping, but not
  every risk must have a forced mapping. Leave the related_atlas block empty
  rather than guessing.
- Every purple-team test must include mapped sources, prerequisites, telemetry,
  success criteria, failure indicators, and safety constraints.

---

# 14. CIS Controls v8.1 Companion Guides Expansion

This expansion adds three CIS-published AI security companion guides as
defensive-control references. These guides map AI/LLM, AI agent, and MCP
threats to specific CIS Controls and Safeguards within Implementation Groups
IG1, IG2, and IG3 — giving the knowledge base a concrete, framework-aligned
defensive-controls layer to pair with the risk taxonomies from §6 and the
adversarial-ML techniques from §13.

## 14.1 Additional Sources

```text
6. CIS Controls v8.1 AI LLM Companion Guide
   URL: https://learn.cisecurity.org/controls-v8-1-ai-llm-companion-guide
   Publisher: Center for Internet Security
   Notes: Maps LLM-application threats to CIS Controls / Safeguards (v8.1).

7. CIS Controls v8.1 AI Agent Companion Guide
   URL: https://learn.cisecurity.org/controls-v8-1-ai-agent-companion-guide
   Publisher: Center for Internet Security
   Notes: Maps autonomous-agent threats to CIS Controls / Safeguards (v8.1).

8. CIS Controls v8.1 MCP Companion Guide
   URL: https://learn.cisecurity.org/controls-v8-1-mcp-companion-guide
   Publisher: Center for Internet Security
   Notes: Maps Model Context Protocol threats to CIS Controls / Safeguards (v8.1).
```

## 14.2 Updated Primary Objective

For each source, extract relevant cybersecurity, AI security, LLM security,
MCP security, agentic AI security, adversarial machine learning, **and CIS
Controls v8.1 defensive guidance** into normalized YAML and JSON.

## 14.3 Updated Folder Structure

```
ai-security-knowledge-base/
├── nist-ai-600-1/
├── owasp-llm-top-10-2025/
├── owasp-mcp-top-10-2025/
├── owasp-agentic-top-10-2026/
├── mitre-atlas/
├── cis-controls-v8-1-ai-llm/
│   ├── source_metadata.{yaml,json}
│   ├── threats.{yaml,json}                  # AI/LLM threats discussed by the guide
│   ├── control_mappings.{yaml,json}         # Threat → CIS Control/Safeguard mappings
│   ├── safeguards.{yaml,json}               # Referenced CIS Safeguards (v8.1 metadata)
│   ├── implementation_guidance.{yaml,json}  # IG1/IG2/IG3-specific guidance per safeguard
│   ├── references.{yaml,json}
│   └── extraction_report.md
├── cis-controls-v8-1-ai-agent/              # Same file set
├── cis-controls-v8-1-mcp/                   # Same file set
├── normalized/
│   ├── ... (existing files)
│   └── cis_control_mapping.{yaml,json}      # NEW: unified CIS Safeguard → AI risk mapping
└── README.md
```

## 14.4 CIS Extraction Requirements

For each CIS companion guide, extract:

- Document metadata (title, publisher, version, publication date, license).
- AI/LLM/Agent/MCP threats discussed by the guide.
- For each threat: which CIS Controls (1–18) and Safeguards (1.1, 1.2, …) it
  maps to.
- For each referenced safeguard: title, description (per CIS v8.1), asset
  type, security function, IG level (IG1/IG2/IG3).
- AI-specific implementation guidance per safeguard.
- References (industry standards, NIST, OWASP, MITRE ATT&CK / ATLAS, …).

### Control Mapping Schema (CIS Companion Guide)

```yaml
id: ""
source:
  document_id: ""  # e.g., "CIS-CONTROLS-V8-1-AI-LLM"
  document_title: ""
  publisher: "Center for Internet Security"
  url: ""
  version: "v8.1"
  publication_date: ""
  license: ""
  page_start: null
  page_end: null
  section: ""

threat:
  threat_id: ""
  threat_name: ""
  description: ""
  normalized_category: ""  # from §7 / §13.6

cis_mappings:
  - safeguard_id: ""        # e.g., "1.1", "4.7", "16.13"
    safeguard_title: ""
    cis_control_id: ""      # e.g., "01" (parent control)
    cis_control_name: ""
    implementation_group:
      - "IG1"               # 0..N of IG1, IG2, IG3
    asset_type: ""          # Devices / Software / Data / Users / Network / Applications
    security_function: ""   # Govern / Identify / Protect / Detect / Respond / Recover
    ai_specific_guidance: ""
    relationship: "direct | related | partial | contextual"

analyst_enrichment:
  normalized_tags: []
  related_owasp_llm_risks: []
  related_owasp_mcp_risks: []
  related_owasp_agentic_risks: []
  related_nist_ai_600_1_items: []
  related_atlas_techniques: []
  research_projection_topics: []

quality:
  extraction_confidence: ""
  requires_human_review: true
  review_notes: ""
```

### Safeguard Schema

```yaml
id: ""
safeguard_id: ""           # e.g., "1.1"
safeguard_title: ""
cis_control_id: ""         # parent control ID, e.g., "01"
cis_control_name: ""
description: ""            # CIS v8.1 official safeguard description
asset_type: ""             # Devices / Software / Data / Users / Network / Applications
security_function: ""      # Govern / Identify / Protect / Detect / Respond / Recover
implementation_group: []   # IG1, IG2, IG3
ai_specific_guidance: ""   # commentary from the companion guide
source:
  document_id: ""
  url: ""
  section: ""
```

## 14.5 Normalized Outputs Extension

- Add `normalized/cis_control_mapping.{yaml,json}` — a unified CIS Safeguard →
  AI-risk mapping spanning all three CIS companion guides, normalized so each
  Safeguard appears once with all associated AI threats (LLM / Agent / MCP).
- The `control_mapping.yaml` from §9 / §13.9 gains an optional
  `mapped_cis_safeguards` block (analogous to `mapped_atlas`):

```yaml
mapped_cis_safeguards:
  - safeguard_id: ""
    safeguard_title: ""
    cis_control_id: ""
    implementation_group: ["IG1", "IG2"]
    relationship: "direct | related | partial | contextual"
```

- The `purple_team_test_catalog.yaml` from §13.10 may include a
  `cis_safeguards_validated` list naming which safeguards each test exercises.
- The `crosswalk_matrix.yaml` from §8 / §13.8 gains a `cis_v8_1` block on each
  row enumerating the safeguards covered for that normalized category.

## 14.6 Quality Gates for CIS Extraction

- **Preserve official CIS Safeguard IDs exactly** (`1.1`, `4.7`, `16.13`).
  Do not invent.
- Tag each mapping with its `implementation_group` (IG1 / IG2 / IG3 — a
  safeguard can apply to multiple).
- Preserve official `security_function` and `asset_type` values from CIS v8.1.
- If a CIS landing page is behind an email-gated registration, the subagent
  may need to either submit the form, follow direct-PDF links from CIS GitHub
  or other public mirrors, or work from publicly summarized content (in which
  case mark `requires_human_review: true` with explanatory `review_notes`).
- Mark uncertain mappings `requires_human_review: true`.
