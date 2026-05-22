# Extraction Report — OWASP Top 10 for LLM Applications 2025

## Source

- **Document:** OWASP Top 10 for Large Language Model Applications 2025
- **Publisher:** OWASP (Open Worldwide Application Security Project) GenAI Security Project
- **Version:** 2025
- **Publication date:** 2024-11-18
- **License:** CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/legalcode)
- **PDF URL:** https://owasp.org/www-project-top-10-for-large-language-model-applications/assets/PDF/OWASP-Top-10-for-LLMs-v2025.pdf
- **Project page:** https://owasp.org/www-project-top-10-for-large-language-model-applications/
- **PDF SHA256:** `d8596f2c6b3384081574d392619ee3e9065c4f86e5b1fed1bb56be78de2ce382`
- **PDF size:** 10,716,216 bytes (45 pages)
- **Retrieved:** 2026-05-22 (UTC)

## Files Produced

| File | Object count |
| --- | --- |
| `source_metadata.yaml` / `source_metadata.json` | 1 metadata document |
| `risks.yaml` / `risks.json` | **10** risks (LLM01:2025 through LLM10:2025) |
| `mitigations.yaml` / `mitigations.json` | 87 mitigations (broken out per risk) |
| `attack_scenarios.yaml` / `attack_scenarios.json` | 50 attack scenarios (broken out per risk) |
| `references.yaml` / `references.json` | 83 references (deduplicated by URL) |
| `extraction_report.md` | This report |

## Per-Risk Counts

| Risk ID | Name | Common examples | Scenarios | Mitigations |
| --- | --- | ---: | ---: | ---: |
| LLM01:2025 | Prompt Injection | 6 | 9 | 7 |
| LLM02:2025 | Sensitive Information Disclosure | 3 | 3 | 12 |
| LLM03:2025 | Supply Chain | 9 | 13 | 10 |
| LLM04:2025 | Data and Model Poisoning | 5 | 5 | 10 |
| LLM05:2025 | Improper Output Handling | 5 | 6 | 7 |
| LLM06:2025 | Excessive Agency | 6 | 1 | 10 |
| LLM07:2025 | System Prompt Leakage | 4 | 2 | 4 |
| LLM08:2025 | Vector and Embedding Weaknesses | 5 | 3 | 4 |
| LLM09:2025 | Misinformation | 4 | 2 | 8 |
| LLM10:2025 | Unbounded Consumption | 7 | 6 | 15 |

## Quality Gates Run

- [x] `risks.yaml` contains exactly 10 top-level objects.
- [x] All IDs match `LLM01:2025` ... `LLM10:2025` (colon preserved).
- [x] `source.document_id` == `OWASP-LLM-TOP10-2025` on every object.
- [x] `source.version` == `2025` on every object.
- [x] `taxonomy.source_category_id` matches the risk `id` for all ten risks.
- [x] YAML parse: `python3 -c "import yaml; ..."` — passed.
- [x] JSON parse: `python3 -c "import json; ..."` — passed.
- [x] YAML↔JSON equivalence per pair — passed for all five pairs.
- [x] `source_derived` and `analyst_enrichment` are kept strictly separate.
- [x] `analyst_enrichment` populated for every risk with normalized_tags, affected_assets, affected_ai_components, threat_actors, attack_primitives, likely_controls, purple_team_test_ideas, research_projection_topics, and severity_estimate with rationale.

## Items Flagged for Human Review

No risks were flagged `requires_human_review: true`. Two notes captured in `review_notes`:

1. **LLM01:2025** — In the source PDF, the Reference Links list skips number 7 (jumps from 6 to 8). Numbering preserved as printed; no content gap.
2. **LLM04** — The source PDF prints the header as "LLM04: Data and Model Poisoning" without the `:2025` suffix. The OWASP project page and the canonical ID scheme use `LLM04:2025`, which is used throughout this extraction for consistency with LLM01–LLM03 and LLM05–LLM10.
3. **LLM06:2025** — The source PDF presents the "Example Attack Scenarios" for Excessive Agency as a single consolidated narrative rather than numbered sub-scenarios; we represent it as one scenario object (LLM06-S1) that preserves all the source text and mitigation guidance the original paragraph contains.

## Extraction Problems / Notes

- **PDF parser warnings.** `pypdf` emitted several non-fatal warnings ("incorrect startxref pointer", "Error -3 while decompressing data: invalid code lengths set") while extracting text. All 45 pages were returned successfully; spot-checks of the extracted text against the visible PDF content showed clean prose. Some sponsor/supporter pages (pages 44–45) contain decorative scrambled glyphs in the original PDF — these are not part of the substantive content.
- **MITRE ATLAS technique IDs.** The source explicitly cites MITRE ATLAS technique IDs in the "Related Frameworks and Taxonomies" sections (AML.T0051.000, AML.T0051.001, AML.T0054, AML.T0024.x, AML.T0018, AML.T0048.002, AML.T0029, AML.T0034, AML.T0025, AML.TA0000, AML.T0010 for Supply Chain). Preserved verbatim in `taxonomy.related_frameworks`.
- **Reference URLs.** The OWASP PDF prints titles and short publisher names (e.g., "BBC", "Wired", "Cornell University") but does not always print canonical URLs. For each reference we recorded the title and publisher exactly as printed in the source PDF (`citation_text`) and supplied a best-effort canonical URL (`url`). Where a URL maps to a generic project landing page rather than the exact article, the citation_text remains authoritative.
- **Source page ranges.** Page numbers refer to PDF page numbers as extracted (1-indexed, matching the page numbering in the upper-right of each PDF page).

## Normalized Taxonomy Mapping

Per ULTRAPLAN §7 and §13.6, each risk has been mapped to a normalized category:

| Risk | normalized_category |
| --- | --- |
| LLM01:2025 Prompt Injection | `prompt-injection` |
| LLM02:2025 Sensitive Information Disclosure | `sensitive-information-disclosure` |
| LLM03:2025 Supply Chain | `supply-chain-risk` |
| LLM04:2025 Data and Model Poisoning | `data-poisoning` |
| LLM05:2025 Improper Output Handling | `output-integrity-risk` |
| LLM06:2025 Excessive Agency | `identity-and-access-risk` |
| LLM07:2025 System Prompt Leakage | `sensitive-information-disclosure` |
| LLM08:2025 Vector and Embedding Weaknesses | `memory-and-context-risk` |
| LLM09:2025 Misinformation | `output-integrity-risk` |
| LLM10:2025 Unbounded Consumption | `resource-and-availability-risk` |

## Validation Commands

```bash
# YAML parse
python3 -c "import yaml,sys; [yaml.safe_load(open(p)) for p in sys.argv[1:]]" owasp-llm-top-10-2025/*.yaml

# JSON parse
python3 -c "import json,sys; [json.load(open(p)) for p in sys.argv[1:]]" owasp-llm-top-10-2025/*.json

# YAML/JSON equivalence
python3 - <<'PY'
import yaml, json, glob
for yp in sorted(glob.glob('owasp-llm-top-10-2025/*.yaml')):
    jp = yp[:-5] + '.json'
    assert yaml.safe_load(open(yp)) == json.load(open(jp)), yp
print('all pairs equivalent')
PY
```

All checks pass.
