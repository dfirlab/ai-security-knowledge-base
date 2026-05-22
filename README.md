# AI Security Governance Knowledge Base

Structured YAML + JSON knowledge objects extracted from authoritative AI / LLM
/ MCP / agentic-AI security guidance, for use in cybersecurity research,
purple-team test design, control mapping, and RAG ingestion.

See [`ULTRAPLAN.md`](./ULTRAPLAN.md) for the full extraction specification.

## Sources

| ID | Document | Publisher |
| -- | -------- | --------- |
| `NIST.AI.600-1` | Artificial Intelligence Risk Management Framework: Generative AI Profile (Jul 2024) | NIST |
| `OWASP-LLM-TOP10-2025` | OWASP Top 10 for Large Language Model Applications 2025 | OWASP |
| `OWASP-MCP-TOP10-2025` | OWASP Top 10 for Model Context Protocol | OWASP |
| `OWASP-AGENTIC-TOP10-2026` | OWASP Top 10 for Agentic Applications 2026 (Dec 2025) | OWASP GenAI Security Project |
| `MITRE-ATLAS` | MITRE ATLAS — Adversarial Threat Landscape for AI Systems | MITRE |
| `CIS-CONTROLS-V8-1-AI-LLM` | CIS Controls v8.1 AI LLM Companion Guide | Center for Internet Security |
| `CIS-CONTROLS-V8-1-AI-AGENT` | CIS Controls v8.1 AI Agent Companion Guide | Center for Internet Security |
| `CIS-CONTROLS-V8-1-MCP` | CIS Controls v8.1 MCP Companion Guide | Center for Internet Security |

## Layout

```
ai-security-knowledge-base/
├── nist-ai-600-1/
├── owasp-llm-top-10-2025/
├── owasp-mcp-top-10-2025/
├── owasp-agentic-top-10-2026/
├── mitre-atlas/
├── cis-controls-v8-1-ai-llm/
├── cis-controls-v8-1-ai-agent/
├── cis-controls-v8-1-mcp/
└── normalized/
```

Per-source folders contain `source_metadata`, `risks` (or for MITRE ATLAS:
`tactics`, `techniques`, `case_studies`, `detections`; for CIS guides:
`threats`, `control_mappings`, `safeguards`, `implementation_guidance`),
`mitigations`, `attack_scenarios`, `mappings`, `references` (each in both
`.yaml` and `.json`), plus an `extraction_report.md`.

The `normalized/` folder contains the unified risk taxonomy, cross-source
crosswalk matrix, MITRE ATLAS mapping, defensive control mapping (with CIS
v8.1 Safeguard alignment), unified CIS Safeguard → AI-risk mapping,
purple-team test catalog, and research projection topics.

## Status

**Complete.** Local extraction performed across 8 sources → 53 YAML+JSON
pairs (106 data files, ~3,200 structured objects). All YAML↔JSON equivalence
checks pass; all 3 OWASP Top 10 sources have exactly 10 primary risks;
zero malformed CIS Safeguard IDs.

## Inventory

| Source folder | Risks / Techniques | Mitigations / Safeguards | Scenarios / Cases | References |
|---|---:|---:|---:|---:|
| `nist-ai-600-1/` | 12 GAI risks | 212 suggested actions | — | 104 |
| `owasp-llm-top-10-2025/` | 10 risks | 87 mitigations | 50 scenarios | 83 |
| `owasp-mcp-top-10-2025/` | 10 risks | 71 mitigations | 33 scenarios | 30 |
| `owasp-agentic-top-10-2026/` | 10 ASI risks | 86 mitigations | 65 scenarios | 45 |
| `mitre-atlas/` | 16 tactics, 170 techniques | 35 mitigations | 57 case studies | 101 |
| `cis-controls-v8-1-ai-llm/` | 16 threats | 153 safeguards (157 mappings) | 339 IG records | 10 |
| `cis-controls-v8-1-ai-agent/` | 22 threats | 153 safeguards (212 mappings) | 153 IG records | 18 |
| `cis-controls-v8-1-mcp/` | 10 threats | 99 safeguards (164 mappings) | 99 IG records | 12 |

`normalized/` cross-source outputs:

| File | Objects |
|---|---:|
| `unified_risk_taxonomy` | 13 normalized categories with aliases + ATLAS concept hooks |
| `crosswalk_matrix` | 13 cross-framework rows (NIST × OWASP × ATLAS × CIS) |
| `atlas_mapping` | 39 source-risk → ATLAS mappings (35 with purple-team test blocks) |
| `cis_control_mapping` | 145 of 153 CIS v8.1 Safeguards, indexed by Safeguard |
| `control_mapping` | 22 defensive controls across the 19 ULTRAPLAN §9 families |
| `purple_team_test_catalog` | 32 purple-team tests across all 13 normalized categories |
| `research_projection_topics` | 16 topics (12 required from §10 + 4 derived) |

## Known limitations

- **CIS MCP Companion Guide PDF is email-gated** — no public mirror was
  found. All 164 mappings in `cis-controls-v8-1-mcp/control_mappings.yaml`
  carry `requires_human_review: true` and were derived from the OWASP MCP
  Top 10 threat side plus the public CIS v8.1 Safeguard baseline. 99 of 145
  entries in `normalized/cis_control_mapping.yaml` inherit this flag.
- The MITRE ATLAS `dist/stix-atlas.json` artifact is no longer published in
  v5.6.0; extraction switched to the canonical `dist/ATLAS.yaml`.
- A small number of analyst-judgment items in `purple_team_test_catalog`
  (3 tests) and `research_projection_topics` (2 topics) are flagged for
  review where source evidence is weaker.

See each folder's `extraction_report.md` for full provenance, SHA256 hashes,
retrieval timestamps, and per-source caveats.
