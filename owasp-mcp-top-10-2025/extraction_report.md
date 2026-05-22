# Extraction Report — OWASP Top 10 for Model Context Protocol (MCP) 2025

## 1. Source

- **Title:** OWASP Top 10 for Model Context Protocol (v0.1, beta)
- **Publisher:** OWASP Foundation
- **Project URL:** https://owasp.org/www-project-mcp-top-10/
- **GitHub repository:** https://github.com/OWASP/www-project-mcp-top-10
- **License:** CC BY-NC-SA 4.0
- **Release phase:** Phase 3 — Beta Release and Pilot Testing
- **Retrieved at (UTC):** 2026-05-22T12:42:44Z

## 2. Source Provenance

The OWASP project page (HTML) is an index that links to one Markdown file per
risk in the `2025/` directory of the GitHub repo. The Markdown files are the
canonical source content; the OWASP Jekyll site renders them with a `col-sidebar`
layout. WebFetch on the per-risk sub-URLs returned HTTP 404 (the live HTML routes
use em-dashes / ampersands that the fetcher could not resolve), so the Markdown
sources were retrieved directly via `https://raw.githubusercontent.com/.../2025/`.

The 10 source files were saved to
`/home/dfir/workspace/artificial-intelligence/AI/govern/_sources/owasp-mcp-top-10-2025/`
with the following SHA-256 hashes:

| Risk    | Source file | SHA-256 |
|---------|-------------|---------|
| MCP01   | MCP01-2025-Token-Mismanagement-and-Secret-Exposure.md | `75674495cd088c26bb39612c9c507bd6b9eee694b123b21e839a41c0ae639633` |
| MCP02   | MCP02-2025–Privilege-Escalation-via-Scope-Creep.md | `1fe5150d9986202c4eb5fb2472982e1c840842c1cf7bb1902ff76986cb500f36` |
| MCP03   | MCP03-2025–Tool-Poisoning.md | `38e6b38390570a38f1689fb4bc127e0608bb01ca44744400e4e2f555ef3dac42` |
| MCP04   | MCP04-2025–Software-Supply-Chain-Attacks&Dependency-Tampering.md | `89c6921309eda354b795327a7668b2ac0b7851287706443502026f9bfb124b67` |
| MCP05   | MCP05-2025–Command-Injection&Execution.md | `fad5d40c1ceaa49ce9baed93b6172fd8b11be2fa86611dab60c8270e46769218` |
| MCP06   | MCP06-2025–Intent-Flow-Subversion.md | `b8af55de6ee7c3387a18e0c0538a2076a9151b1fcce109bb048d179f1be276c6` |
| MCP07   | MCP07-2025–Insufficient-Authentication&Authorization.md | `f46951bcad33029fa21fc7ce78298162920bf758a833a94196a99d511fd69870` |
| MCP08   | MCP08-2025–Lack-of-Audit-and-Telemetry.md | `c038c9e4c4f20d48967920ac5abb4da1221b5d3b9b95cd16ecf92af7395365fc` |
| MCP09   | MCP09-2025–Shadow-MCP-Servers.md | `d367653ccb3b3488ea21b0d5e93902030995cb535184b30d354c0e7c3f5ddeb0` |
| MCP10   | MCP10-2025–ContextInjection&OverSharing.md | `5566630e6513c428a710143bfa595be02125cd53132449d5041ce986ebd46de1` |

## 3. Output Inventory

All files reside under
`/home/dfir/workspace/artificial-intelligence/AI/govern/owasp-mcp-top-10-2025/`.

| File | Object count |
|------|--------------|
| `source_metadata.yaml` / `.json` | 1 source-metadata object |
| `risks.yaml` / `.json` | **10 risks** (MCP01:2025 through MCP10:2025) |
| `mitigations.yaml` / `.json` | 60 standalone mitigations |
| `attack_scenarios.yaml` / `.json` | 30 standalone attack scenarios |
| `references.yaml` / `.json` | 30 unique references (deduplicated across risks) |
| `extraction_report.md` | this file |

## 4. Title Preservation

Per-risk `source_category_id` values are preserved exactly with `:2025` suffix:

```
MCP01:2025  Token Mismanagement & Secret Exposure
MCP02:2025  Privilege Escalation via Scope Creep
MCP03:2025  Tool Poisoning
MCP04:2025  Software Supply Chain Attacks & Dependency Tampering
MCP05:2025  Command Injection & Execution
MCP06:2025  Intent Flow Subversion / Prompt Injection via Contextual Payloads
MCP07:2025  Insufficient Authentication & Authorization
MCP08:2025  Lack of Audit and Telemetry
MCP09:2025  Shadow MCP Servers
MCP10:2025  Context Injection & Over-Sharing
```

`source.section` records the heading as it appears in each Markdown file
(with em-dash separators where the source uses them).

## 5. MCP06 — Name Variance

MCP06 is rendered on the OWASP index as **Intent Flow Subversion**, while the
ULTRAPLAN.md canonical spec uses the longer name **Intent Flow Subversion /
Prompt Injection via Contextual Payloads** (matching the underlying GitHub
filename slug `MCP06-2025–Prompt-InjectionviaContextual-Payloads.md` linked
from the Markdown). Both forms are preserved: `section` uses the in-document
heading "MCP06:2025 – Intent Flow Subversion", while `source_category_name`
preserves the full ULTRAPLAN form.

## 6. Mapping to Universal Schema (ULTRAPLAN §5)

Every risk object contains:

- `id` (knowledge-base ID, e.g., `OWASP-MCP-2025-MCP01`)
- `source` block with `document_id`, `document_title`, `publisher`, `url`,
  `version`, `license`, `section`, `page_start`/`page_end` (null — page-less HTML)
- `taxonomy` with `source_category_id`, `source_category_name`,
  `normalized_category` (from ULTRAPLAN §7 / §13.6), `normalized_domain`,
  and `related_frameworks`
- `source_derived` containing only verbatim or close-paraphrase content from
  the Markdown: `summary`, `description`, `common_examples`,
  `attack_scenarios`, `mitigations`, `detection_guidance`,
  `governance_guidance`, `references`
- `analyst_enrichment` (clearly separated): `normalized_tags`,
  `affected_assets`, `affected_ai_components`, `threat_actors`,
  `attack_primitives`, `likely_controls` (from ULTRAPLAN §9 vocabulary),
  `purple_team_test_ideas` (2-4 per risk), `research_projection_topics`,
  `severity_estimate`, `implementation_notes`
- `quality` with `extraction_confidence`, `requires_human_review`,
  `review_notes`

## 7. Items Requiring Human Review

No risks were flagged `requires_human_review: true`. All ten MCP risk pages
provided substantive content (Description, Impact, Is the Application
Vulnerable? checklist, How to Prevent / Remediation, Example Attack
Scenarios, References). Confidence was uniformly assessed as `high`.

Items to revisit if the OWASP project advances out of beta:

- The project lacks a formal publication date; `source.publication_date` is
  `null` for all objects. Update once OWASP publishes a release date.
- MCP06's dual naming (Intent Flow Subversion vs Prompt Injection via
  Contextual Payloads) may resolve to a single canonical form in a future
  release.
- MCP04 cites only two external references on the page (OWASP LLM03:2025 and
  MITRE ATLAS AML.T0010); other risks have 6–7 references. This is a feature
  of the source content, not an extraction gap.
- Some scenario IDs in the source use letters (Scenario A/B/C in MCP02 and
  MCP06) while others use numbers; this report preserved the source's
  ordering and labeled IDs sequentially (e.g., `MCP02-S1`, `MCP02-S2`).

## 8. Extraction Problems Encountered

- **WebFetch 404 on OWASP rendered HTML subpages.** The em-dash and ampersand
  in slug URLs are URL-encoded inconsistently across the index and the
  rendered routes. Workaround: pulled the raw Markdown from the GitHub
  source of truth (which the Jekyll layout uses). Same content; canonical.
- **MCP05 has a malformed footer "Make suggestions on Github" link** that
  points to MCP10's edit URL. The source content for MCP05 is otherwise
  consistent and complete; this is an upstream bug, not an extraction issue.
- **MCP10's "Remediation" block is missing the bullet point's leading hyphen
  in one line** (`-Purge existing...`). The text was extracted faithfully.

## 9. Validation

Validated with Python (yaml.safe_load + json.dump + equality check):

```
source_metadata.yaml  -> .json   EQUAL
risks.yaml            -> .json   EQUAL (10 risks)
mitigations.yaml      -> .json   EQUAL (60 mitigations)
attack_scenarios.yaml -> .json   EQUAL (30 scenarios)
references.yaml       -> .json   EQUAL (30 references)
```

Errors: 0.
Risk count: 10 (matches ULTRAPLAN §11 quality gate).
All `source_category_id` values preserve the `:2025` suffix.

## 10. Notes for Downstream Steps

- The crosswalk-matrix builder can directly use `taxonomy.normalized_category`
  and the explicit `related_frameworks` block from each risk to seed entries
  for prompt-injection (MCP06), supply-chain (MCP04), tool-abuse (MCP03,
  MCP05), identity-and-access-risk (MCP02, MCP07), governance-and-oversight
  (MCP08, MCP09), memory-and-context-risk (MCP10), and
  sensitive-information-disclosure (MCP01).
- For the MITRE ATLAS mapping pass, MCP04 already explicitly cites
  `AML.T0010` in its References block — that link is preserved verbatim in
  `references.yaml` (REF-MCP-021).
