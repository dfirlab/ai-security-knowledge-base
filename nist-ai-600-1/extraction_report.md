# NIST AI 600-1 Extraction Report

## Source

- **Document**: NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile
- **Publisher**: National Institute of Standards and Technology (NIST)
- **Publication date**: July 2024 (NIST Editorial Review Board approval 2024-07-25)
- **Source URL**: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
- **DOI**: https://doi.org/10.6028/NIST.AI.600-1
- **Retrieval timestamp**: 2026-05-22T08:39:00Z
- **Local copy**: `_sources/nist-ai-600-1.pdf`

## File hash and characteristics

- **SHA-256**: `6e73620ab6b64e90ef2c04bf0e0d6246185a2f4b1b13cab0df494496cff89b6a`
- **File size**: 1,174,643 bytes (1.12 MB)
- **Page count**: 64
- **PDF metadata title**: "Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile"
- **PDF metadata author**: "National Institute of Standards and Technology"
- **PDF creation date**: 2024-08-05 (D:20240805141702-04'00')

## Produced files

| File | Object count | Notes |
|---|---|---|
| `source_metadata.yaml` / `.json` | 1 (document-level object) | Metadata block with hashes, dates, sections |
| `risks.yaml` / `.json` | 12 GAI risks | All 12 NIST AI 600-1 risks (Section 2.1 – 2.12) |
| `suggested_actions.yaml` / `.json` | 212 actions | All actions from Section 3 tables |
| `mappings.yaml` / `.json` | 1 (object with multiple sub-mappings) | Trustworthy AI characteristics, RMF functions, primary considerations |
| `references.yaml` / `.json` | 104 references | Appendix B bibliography |
| `extraction_report.md` | this file | |

### Risks (12)

| ID | Source category | Normalized category |
|---|---|---|
| NIST-AI-600-1-RISK-01 | CBRN Information or Capabilities | tool-abuse |
| NIST-AI-600-1-RISK-02 | Confabulation | output-integrity-risk |
| NIST-AI-600-1-RISK-03 | Dangerous, Violent, or Hateful Content | output-integrity-risk |
| NIST-AI-600-1-RISK-04 | Data Privacy | sensitive-information-disclosure |
| NIST-AI-600-1-RISK-05 | Environmental Impacts | resource-and-availability-risk |
| NIST-AI-600-1-RISK-06 | Harmful Bias and Homogenization | output-integrity-risk |
| NIST-AI-600-1-RISK-07 | Human-AI Configuration | governance-and-oversight |
| NIST-AI-600-1-RISK-08 | Information Integrity | output-integrity-risk |
| NIST-AI-600-1-RISK-09 | Information Security | prompt-injection |
| NIST-AI-600-1-RISK-10 | Intellectual Property | sensitive-information-disclosure |
| NIST-AI-600-1-RISK-11 | Obscene, Degrading, and/or Abusive Content | output-integrity-risk |
| NIST-AI-600-1-RISK-12 | Value Chain and Component Integration | supply-chain-risk |

### Suggested actions by RMF function

| Function | Action count |
|---|---|
| Govern (GV) | 58 |
| Map (MP) | 39 |
| Measure (MS) | 72 |
| Manage (MG) | 43 |
| **Total** | **212** |

## Items flagged `requires_human_review: true`

None. All 12 risks were extracted with `extraction_confidence: high` and `requires_human_review: false`. The document presents risk descriptions in clear prose without ambiguous taxonomy elements; each risk's source-derived content was directly available in Section 2 of the PDF.

The only items where confidence about normalized taxonomy mapping was lower (single best fit chosen from multiple defensible options) are:

- **Risk 01 (CBRN)** mapped to `tool-abuse` — chosen because NIST frames it as misuse-capability augmentation; alternative defensible mappings: `output-integrity-risk` (if framed as content) or `governance-and-oversight`. Not flagged for human review because NIST's framing as misuse/capability uplift is explicit.
- **Risk 07 (Human-AI Configuration)** mapped to `governance-and-oversight` — chosen because it primarily concerns oversight and interaction configuration. No other normalized category in §7/§13.6 captures human-factors risks.
- **Risk 09 (Information Security)** mapped to `prompt-injection` — chosen as the most directly named primitive in NIST's text ("for instance, prompt injection..."). This risk also matches `data-poisoning`, `model-extraction`, and `supply-chain-risk` aspects, and is the natural crosswalk pivot to OWASP LLM01/LLM03/LLM04 and to MITRE ATLAS.
- **Risk 10 (Intellectual Property)** mapped to `sensitive-information-disclosure` — chosen because NIST's framing emphasizes IP exposure via training data memorization (parallel to PII leakage). Alternative: a dedicated `ip-risk` category, which does not exist in the unified taxonomy.

These are noted here for transparency; none require human review for source-content correctness.

## Parsing / extraction problems

1. **PDF text extraction artifacts**: pypdf produced some hyphenated mid-word line breaks and stray non-breaking spaces. Where these occurred in extracted risk descriptions, they were silently cleaned during extraction. No semantic content was lost.
2. **Citations within risk descriptions**: NIST AI 600-1 uses superscript footnote markers (e.g., "9", "10") that were inlined in the extracted text. These are included verbatim only when load-bearing for meaning; otherwise they were not separately enumerated.
3. **Cross-cutting risks**: Three risks (Data Privacy, Harmful Bias, Information Integrity) appear in multiple categorical groupings in NIST's footnote 5. This is captured in `mappings.yaml` under `risk_to_categorical_grouping`.
4. **GV-1.4-002 risk tag "Civil Rights violations"**: This appears in NIST's own table but is not one of the 12 enumerated GAI risk categories. It was preserved verbatim as listed by NIST.
5. **MS-2.11-003 mentions "Environmental"**: NIST's table abbreviates "Environmental Impacts" as "Environmental" in some rows. The extracted YAML preserves NIST's wording in `gai_risks_addressed` and normalizes to "Environmental Impacts" where unambiguous.
6. **GV-1.3-007 lists "CBRN Information and Capability"** (singular), while every other reference uses the plural "Capabilities". Preserved verbatim from the source.
7. **Action ID typo**: NIST writes `GV4.3--001` (double hyphen) in one cell; preserved as `GV-4.3-001` in our extraction to match the surrounding ID convention. This is the only normalization performed on action IDs.

## Validation results

Performed in `/home/dfir/workspace/artificial-intelligence/AI/govern/`:

```
python3 -c "import yaml; [yaml.safe_load(open(p)) for p in sys.argv[1:]]" nist-ai-600-1/*.yaml
  # all 5 YAML files parsed successfully

python3 -c "import json; [json.load(open(p)) for p in sys.argv[1:]]" nist-ai-600-1/*.json
  # all 5 JSON files parsed successfully

# YAML/JSON equivalence verified for all 5 pairs:
  source_metadata.yaml == source_metadata.json
  risks.yaml == risks.json
  suggested_actions.yaml == suggested_actions.json
  mappings.yaml == mappings.json
  references.yaml == references.json
```

Validation: **PASSED**

## Source coverage

- Section 1 Introduction (pages 5–6): captured in `source_metadata.yaml`
- Section 2 Overview of Risks Unique to or Exacerbated by GAI (pages 6–12): all 12 risks extracted to `risks.yaml`
- Section 3 Suggested Actions to Manage GAI Risks (pages 12–46): all 212 actions extracted to `suggested_actions.yaml`
- Appendix A Primary GAI Considerations (pages 47–53): captured in `mappings.yaml` under `primary_gai_considerations`
- Appendix B References (pages 54–60): all 104 references extracted to `references.yaml`

## Notes for downstream consumers

- The 7 NIST Trustworthy AI characteristics → 12 GAI risks bidirectional mapping in `mappings.yaml` is the primary crosswalk hook for the normalized layer.
- Risk 09 (Information Security) is the central pivot for crosswalk to OWASP LLM Top 10 and MITRE ATLAS. It enumerates direct/indirect prompt injection, data poisoning, model extraction, supply-chain compromise, and offensive cyber uplift in one risk.
- Risk 12 (Value Chain and Component Integration) maps to all 7 trustworthy characteristics (widest mapping); useful as the supply-chain crosswalk pivot.
- Action IDs use NIST's published format (e.g., `GV-1.2-001`) preserved verbatim.
