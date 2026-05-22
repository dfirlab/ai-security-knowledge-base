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

Scaffolded — extraction pending. The work will be executed by `/ultraplan`
(remote planning) and then implemented against this repository.
