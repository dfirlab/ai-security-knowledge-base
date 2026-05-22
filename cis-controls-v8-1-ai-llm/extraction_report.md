# CIS Controls v8.1 AI LLM Companion Guide — Extraction Report

## Source Access

- **Companion guide page (HTML)**: https://www.cisecurity.org/insights/white-papers/controls-v8-1-ai-llm-companion-guide
- **Registration landing (HTML)**: https://learn.cisecurity.org/controls-v8-1-ai-llm-companion-guide
- **Direct PDF (no email gate)**: https://storage.pardot.com/799323/1776780495JBV57qtE/CIS_Controls_v8.1_AI_and_LLM_Companion_Guide_April_2026.pdf
- **PDF SHA256**: `fae3d032d78cd9564f145b60ec4b0e3595a78835556fd43145d9c4cbd23008f4`
- **PDF size**: 906 KiB / 73 pages
- **Publication date**: 2026-04-20
- **Companion guide version**: v1.0 (under CIS Controls v8.1)
- **License**: CC BY-NC-ND 4.0

The companion guide was retrieved directly as a PDF; no email gate was triggered.
The Pardot storage URL was extracted from the `learn.cisecurity.org` landing page
markup. Base v8.1 metadata (asset_type, security_function, IG memberships, and
canonical safeguard descriptions) was sourced from the public CIS Controls v8.1
Guide PDF (`cis_controls_v8_1_guide.pdf`,
SHA256 `79072ae8bdf102ad60cfb8a1510c4a117f16124b376d8d48b56bb13adc3d4090`).

## Output Files

| File | Object Count | Notes |
|------|--------------|-------|
| `source_metadata.yaml` / `.json` | 1 | Document metadata, scope, model-hosting types, authors, license, extraction metadata |
| `threats.yaml` / `.json` | 16 | AI/LLM threats the guide addresses, normalized to ULTRAPLAN §7 / §13.6 categories |
| `safeguards.yaml` / `.json` | 153 | All 153 CIS v8.1 safeguards, each with the companion guide's AI-specific guidance text |
| `implementation_guidance.yaml` / `.json` | 339 | One row per safeguard × IG combination |
| `control_mappings.yaml` / `.json` | 157 | One row per (threat, safeguard) pair where a defensible relationship exists |
| `references.yaml` / `.json` | 10 | Primary source plus cross-framework citations |

## Coverage

- **CIS Controls covered**: 1–18 (all 18 controls)
- **Safeguards covered**: 153 (all of CIS v8.1)
- **Safeguards with AI-specific guidance**: 135
- **Safeguards marked "No Additional AI LLM Guidance"**: 18
- **Threats catalogued**: 16 (covering prompt injection, RAG/data poisoning, multimodal injection, supply chain, sensitive-data exposure, shadow AI, behavioral drift, model extraction, unbounded consumption, output handling, prompt/guardrail exposure, identity abuse, concentration risk)
- **IG distribution of safeguards**:
  - IG1: 56
  - IG2: 130
  - IG3: 153

## Quality Notes

- Every `safeguards.yaml` entry preserves the official CIS Safeguard ID (e.g. `1.1`, `4.7`, `16.13`),
  the official `asset_type` and `security_function`, and the IG memberships from CIS Controls v8.1.
- Asset type distribution (preserved verbatim from CIS v8.1): Data (33), Users (29),
  Devices (25), Software (24), Network (22), Documentation (20). Note: "Documentation" is
  the seventh asset type introduced by CIS v8.1 for policy/process safeguards
  (e.g. Safeguards 4.1, 8.1, 16.1, 17.2); the task spec listed six but the authoritative
  v8.1 catalogue includes Documentation as a distinct type.
- Security function values are restricted to the official six: Govern / Identify / Protect / Detect / Respond / Recover.
- AI-specific guidance text is extracted verbatim from the companion guide using
  a deterministic parser anchored on the per-row IG-bullet marker (`•`, `• •`, `• • •`),
  which cleanly separates the canonical CIS description from the appended AI-specific commentary.
- Threats were enumerated by reading the Executive Summary, Scope, Glossary, and
  per-Control "AI LLM Applicability" sections; each threat object cites the
  in-guide evidence and is normalized to the ULTRAPLAN §7/§13.6 categories.
- Threat→safeguard mappings are derived from the AI LLM Applicability text and
  the per-safeguard AI-specific guidance; relationship strength is recorded as
  `direct` (named explicitly), `related`, `partial`, or `contextual`.
- Cross-framework links (`related_owasp_llm_risks`, `related_atlas_techniques`)
  are populated from the IDs catalogued in
  `owasp-llm-top-10-2025/risks.yaml` and `mitre-atlas/techniques.yaml`.

## Items Flagged for Human Review

- **None** are flagged `requires_human_review: true` in this extraction.
- The companion guide content was retrieved authoritatively (direct PDF, SHA256 verified),
  so mappings are not stub mappings — they reflect the guide's own AI LLM Applicability
  text. The `relationship` field downgrades from `direct` to `related/partial/contextual`
  where the guide implies rather than names the threat.

## Extraction Problems

- The base CIS v8.1 PDF interleaves the canonical safeguard description with
  page-footer noise ("CIS Controls v8.1A12 ...", "CONTROL 18", "Procedures and Tools").
  This noise was trimmed by splitting on those markers in `safeguards.yaml.description`,
  but a small amount of layout-bleed remained in earlier passes — it is now cleaned out.
- A handful of safeguard titles span 2–3 PDF lines with stray double-spaces
  (e.g. "Address" / "Unauthorized  Assets" for Safeguard 1.2); the parser handles these
  by detecting safeguard ID markers as standalone tokens and using the IG bullet
  marker as the cut-point between canonical and AI-specific text.

## Validation

- YAML parse: passed for all 6 files
- JSON parse: passed for all 6 files
- YAML ↔ JSON content equivalence: verified
