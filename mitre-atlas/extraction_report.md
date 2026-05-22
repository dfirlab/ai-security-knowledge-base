# MITRE ATLAS Extraction Report

- Source URL: https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml
- Source format: ATLAS canonical YAML bundle (dist/ATLAS.yaml)
- ATLAS version: 5.6.0 (release tag: v5.6.0)
- Retrieved at (UTC): 2026-05-22T12:58:54.339533+00:00
- SHA256: 8a5693df51135721796607b8f29cba8ed33d745d5592ed80efbaaab0fba978f2
- Bytes: 452932

## Object counts
- tactics: 16
- techniques_total: 170
- parent_techniques: 101
- sub_techniques: 69
- mitigations: 35
- detections: 0
- case_studies: 57
- references: 101
- techniques_with_owasp_llm_mapping: 77
- techniques_with_owasp_mcp_mapping: 41
- techniques_with_owasp_agentic_mapping: 63
- techniques_with_nist_mapping: 59
- techniques_flagged_for_review: 0

## Notes
- The build plan listed `dist/stix-atlas.json` as the primary structured source, but that file is no longer published in the upstream atlas-data repository for v5.6.0. The canonical machine-readable distribution is now `dist/ATLAS.yaml`, which carries the same content as the data subdirectory.
- ATLAS v5.6.0 does not publish detection objects (no `x-mitre-data-component` equivalent in the YAML schema). `detections.{yaml,json}` is therefore an empty list, as specified in the build plan.
- Cross-framework mappings (OWASP LLM/MCP/Agentic, NIST AI 600-1) were applied only where the relationship is well-supported by the ATLAS technique description. Techniques without an obvious mapping have empty related_* arrays so a human reviewer can add them later.

## Items flagged for human review
- (none)

## Techniques using default enrichment (tactic-derived; not flagged as needing review): 0

## Validation
- YAML and JSON files written for every dataset.
- Equivalence check performed in a separate step by reading both back and comparing.
