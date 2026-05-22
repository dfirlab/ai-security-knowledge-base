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
