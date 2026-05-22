# Extraction Report — OWASP Top 10 for Agentic Applications 2026

## Source

- **Document**: OWASP Top 10 For Agentic Applications 2026
- **Publisher**: OWASP Foundation — OWASP GenAI Security Project (Agentic Security Initiative)
- **Version**: 2026
- **Publication date**: December 2025 (PDF creation date 2025-12-10)
- **License**: CC BY-SA 4.0
- **Project page**: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- **Download URL**: https://genai.owasp.org/download/52117/?tmstv=1765059207
- **Document ID assigned**: `OWASP-AGENTIC-TOP10-2026`

## Retrieval

- **Retrieved at**: 2026-05-22T12:47:00Z
- **Retrieval method**: WebFetch tool (initial `curl` attempts returned HTTP 429 from the genai.owasp.org WAF/rate-limiter even with browser User-Agent + referer)
- **Local copy**: `_sources/owasp-agentic-top-10-2026/owasp-agentic-top-10-2026.pdf`
- **PDF SHA256**: `a2db94cd00b08e0b3a5e5b619afe024bdbcd74503111085705e4f3dd886fcb5c`
- **File size**: 1,274,186 bytes
- **PDF page count**: 57
- **PDF metadata title**: `Microsoft Word - OWASP Top 10 for Agentic Applications 2026 12.6.docx`
- **Text extraction tool**: `pypdf` v6.9.2 (output stored at `_sources/owasp-agentic-top-10-2026/owasp-agentic-top-10-2026.txt`)

## Output files

All files produced under `owasp-agentic-top-10-2026/`:

| File | Count of primary objects |
|---|---|
| `source_metadata.yaml` / `.json` | 1 metadata object |
| `risks.yaml` / `.json` | **10** ASI risks (ASI01–ASI10) |
| `mitigations.yaml` / `.json` | 86 mitigations (flattened from risks) |
| `attack_scenarios.yaml` / `.json` | 65 attack scenarios (flattened from risks) |
| `mappings.yaml` / `.json` | 10 Appendix A rows, 10 Appendix C rows, 25 Appendix D incidents, plus cross_mappings indexes |
| `references.yaml` / `.json` | 45 unique references (deduplicated) |

Helper files (not deliverables, kept for reproducibility):

- `_build_supporting.py` — generator script
- `_validate.py` — equivalence and field-presence validator

## Risk IDs and titles (preserved from PDF)

| ID | Title (as published) |
|---|---|
| ASI01 | Agent Goal Hijack |
| ASI02 | Tool Misuse and Exploitation |
| ASI03 | Identity and Privilege Abuse |
| ASI04 | Agentic Supply Chain Vulnerabilities |
| ASI05 | Unexpected Code Execution (RCE) |
| ASI06 | Memory & Context Poisoning |
| ASI07 | Insecure Inter-Agent Communication |
| ASI08 | Cascading Failures |
| ASI09 | Human-Agent Trust Exploitation |
| ASI10 | Rogue Agents |

The document uses the bare form `ASI01`–`ASI10` throughout headings; no
`:2026` suffix is used by the source. `source_category_id` matches that
exactly. The appendix tables occasionally render the IDs as `ASI 01` (with a
space) but the heading form is canonical.

Note: The companion GitHub draft (Sprint-1) titled ASI01 as "Agent Behaviour
Hijack". The final published 2026 PDF uses "Agent Goal Hijack" as the section
heading and as the row title in Appendix A. The PDF's published wording is
the one preserved here. (Appendix D refers to the September 2025 ForcedLeak
incident as touching "ASI01 (Agent Behaviour Hijack)", reflecting the older
draft title — this is a known editorial inconsistency in the PDF itself and
has been preserved verbatim in the incident table.)

## Validation results

```
OK  source_metadata: YAML and JSON match
OK  risks: YAML and JSON match
OK  mitigations: YAML and JSON match
OK  attack_scenarios: YAML and JSON match
OK  mappings: YAML and JSON match
OK  references: YAML and JSON match
OK  risks.yaml has exactly 10 objects
OK  risk IDs are ASI01..ASI10 in order
All validation passed.
```

## Items flagged for human review

All 10 ASI risk objects were extracted directly from the published PDF and
are marked `requires_human_review: false`. One specific extraction-level
concern was logged:

- **ASI02 Scenario 4 ("Confused-Deputy Tool Orchestration")**: In the PDF
  this scenario's title is rendered as a corrupted hexadecimal/symbol string
  (a font/encoding glitch in the OWASP document). The canonical title
  ("Confused-Deputy Tool Orchestration") was inferred from the textual
  description (an agent chained an internal-only CRM tool with an external
  email tool, exfiltrating customer data — the textbook confused-deputy
  pattern). The risk object preserves the description verbatim and notes
  this inference in `quality.review_notes`.

No other ambiguous items were encountered. The remaining 9 risks have
`extraction_confidence: high` with `requires_human_review: false`.

## Extraction problems

1. **Download URL**: The published URL
   `https://genai.owasp.org/download/52117/?tmstv=1765059207` is the correct
   URL listed on both the project page and the OWASP press release. However
   `curl` requests to it returned HTTP 429 (`429 Too Many Requests`) even
   with browser User-Agent + Accept + Referer headers (the OWASP site is
   behind an aggressive anti-bot rate limiter). The PDF was successfully
   retrieved via Claude's WebFetch tool, which downloaded the raw bytes from
   a separate egress.

2. **Companion GitHub repo content was not used as primary source**. The
   in-development draft pages at
   `OWASP/www-project-top-10-for-large-language-model-applications` (under
   `initiatives/agent_security_initiative/agentic-top-10/Sprint 1-first-public-draft-expanded/`)
   contain only the *template* (placeholder) content for each ASI risk;
   substantive content (descriptions, examples, mitigations, scenarios,
   references) lives only in the published PDF. The PDF is the canonical
   source for this extraction.

3. **PDF page count quirk**: The PDF reports 57 pages but is internally
   paginated with the cover as page 1 and risk content starting on internal
   page 1 (which is page 2 of the PDF). The `page_start` values used in
   `source_metadata.yaml` and per-risk objects follow the document's own
   internal page-number annotation (matching the PDF's table of contents),
   not the absolute PDF-page index.

4. **No direct MITRE ATLAS or NIST AI 600-1 mappings in the document**.
   Appendices A and C map to OWASP LLM Top 10 2025, OWASP Agentic AI Threats
   & Mitigations (T1–T17), OWASP AIVSS, and the OWASP NHI Top 10 (2025).
   Cross-mappings to MITRE ATLAS and NIST AI 600-1 are out of scope for the
   source document and will be added during the `normalized/` crosswalk
   phase of the larger build (per ULTRAPLAN.md §13).

5. **Page 8 'Agentic Top 10 At A Glance' diagram** was extracted only as
   text labels; its visual layout (ASI numbers labeled onto a system-context
   diagram with prompts, tools, memory, external agents) is not captured.

## Notes for downstream consumers

- The Appendix D incident tracker maintained inside the PDF is described as
  "updated weekly"; the GitHub-hosted current version is at
  `OWASP/www-project-top-10-for-large-language-model-applications/blob/main/initiatives/agent_security_initiative/ASI%20Agentic%20Exploits%20%26%20Incidents/ASI_Agentic_Exploits_Incidents.md`.
  Downstream agents querying for current incident data should fetch that
  Markdown rather than rely on the snapshot baked into the PDF.
- `mappings.yaml.cross_mappings` provides convenience lookups
  (`asi_to_owasp_llm_2025`, `asi_to_agentic_threats_mitigations`,
  `asi_to_aivss_core_risk`, `asi_to_nhi_top_10_2025`, `asi_to_incidents`)
  derived from Appendix A, C, and D content for fast crosswalk use.
- Each risk's `taxonomy.normalized_category` is drawn from ULTRAPLAN.md
  §7/§13.6; multiple `normalized_domain` aliases are provided where the
  risk straddles several categories (e.g., ASI03 covers identity AND memory
  AND disclosure).
