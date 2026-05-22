# Extraction Report — CIS Controls v8.1 AI Agents Companion Guide v1.0

## 1. Source

- Title: **CIS Critical Security Controls v8.1 — Artificial Intelligence (AI) Agents Companion Guide v1.0**
- Publisher: Center for Internet Security (CIS), co-authored with Astrix Security and Cequence Security
- Principal Author: Jonathan Sander (Astrix)
- Publication date: **2026-04-20**
- Document version: **v8.1** (Companion Guide v1.0)
- License: **CC BY-NC-ND 4.0**
- Landing URL: https://learn.cisecurity.org/controls-v8-1-ai-agent-companion-guide
- Direct PDF URL: https://storage.pardot.com/799323/1776780304zb7rY7z2/CIS_Controls_v8.1_AI_Agents_Companion_Guide_April_2026.pdf
- Local PDF: `/home/dfir/workspace/artificial-intelligence/AI/govern/_sources/cis-controls-v8-1-ai-agent/cis_ai_agent_companion_april_2026.pdf`
- **PDF SHA256:** `824ab8a2e829a11a66318339180366339088813be8b6ee0dc2a64391bb476c3b`
- PDF size: 954 229 bytes, 79 pages

## 2. How source content was accessed

The landing URL `learn.cisecurity.org/controls-v8-1-ai-agent-companion-guide`
is a Pardot-served HTML page that, in browsers other than Safari/iPad, embeds
the PDF directly and redirects via JavaScript to the asset URL on
`storage.pardot.com`. Curl with a desktop Chrome user-agent returned the HTML
wrapper from which the redirect target was extracted; a second curl with the
same UA fetched the PDF directly (HTTP 200, `application/pdf`, 954 229 bytes).
**No registration form was required.** Text was extracted with `pypdf 6.9.2`
into `_sources/cis-controls-v8-1-ai-agent/cis_ai_agent_companion.txt` (4 460
lines). Safeguard metadata fields not present in the Companion Guide table
(`asset_type`, `security_function`, exhaustive IG membership) were
cross-validated against the **CIS Controls Assessment Specification v8.1**
(`cas.docs.cisecurity.org`) for every one of the 153 v8.1 safeguards. All
counts (IG1=56, IG2=130, IG3=153) match official CIS totals.

## 3. Outputs

All files written to `/home/dfir/workspace/artificial-intelligence/AI/govern/cis-controls-v8-1-ai-agent/`:

| File | Objects |
|------|---------|
| `source_metadata.{yaml,json}` | 1 source record (scope + structure + extraction provenance) |
| `safeguards.{yaml,json}`      | **153** (every CIS v8.1 safeguard, with AI-Agent applicability text from the Companion Guide) |
| `threats.{yaml,json}`         | **22** AI-Agent threats synthesized from the Companion Guide |
| `control_mappings.{yaml,json}`| **212** distinct (threat × safeguard) mappings |
| `implementation_guidance.{yaml,json}` | **153** per-safeguard IG1/IG2/IG3 applicability records |
| `references.{yaml,json}`      | **18** references |
| `extraction_report.md`        | This file |

## 4. Schema conformance (§14.4 / §14.5 / §14.6)

- Every safeguard preserves its **official CIS v8.1 ID** exactly (`1.1`, `4.7`, `16.13`, …).
- Each safeguard carries the official **asset_type** (Devices / Software / Data / Users / Network / Documentation) and **security_function** (Govern / Identify / Protect / Detect / Respond / Recover).
- Each mapping is tagged with the safeguard's full **implementation_group** membership (`IG1`, `IG2`, `IG3` — a safeguard may carry several).
- Every threat object has a **normalized_category** drawn from ULTRAPLAN §7 / §13.6.
- Every threat carries `analyst_enrichment.related_owasp_agentic_risks` (matched to ASI01–ASI10), `related_owasp_llm_risks` (LLM01..10:2025), `related_owasp_mcp_risks` (MCP01..10:2025), `related_atlas_techniques` (AML.Txxxx IDs), and `related_nist_ai_600_1_items` (NIST GAI risk names). The same fields are present at the mapping level.
- `source.document_id = "CIS-CONTROLS-V8-1-AI-AGENT"`, `source.publisher = "Center for Internet Security"`, `source.version = "v8.1"` throughout.

## 5. Threats synthesized

The Companion Guide does **not** publish a single finite "threat list"; per the
guide's methodology each Control (1–18) defines an "AI Agent Applicability"
section, several "Agent ___ Surfaces" enumerations (account, access, data,
networking, vulnerability, logging, malware, …), and Control 17 enumerates
"Agent-Related Incident Categories". From these sources I synthesized 22
discrete threats covering: shadow agents (T01), agent supply-chain compromise
(T02), data leakage through memory/tools (T03), secret exposure (T04),
insecure prompt/tool/sandbox configuration (T05), identity & privilege abuse
(T06), excessive tool authorization (T07), framework CVEs (T08), auditability
gaps (T09), malicious web/email content (T10), multimodal injection (T11),
malware ingestion (T12), memory/RAG poisoning (T13), unauthorized egress and
lateral movement (T14), agent-to-agent trust exploitation (T15), workforce
misunderstanding (T16), insecure third-party providers (T17), insecure agent
design (T18), runaway autonomy / cascading failures (T19), IR/forensic gaps
(T20), untested adversarial resilience (T21), and memory recovery without
poisoning re-introduction (T22). Each threat block records the **PDF page
range** that supports it.

## 6. Validation results (PASS)

- YAML parse: PASS for all six files
- JSON parse: PASS for all six files
- **YAML↔JSON equivalence: PASS for every pair (round-trip parse compared)**
- Safeguard ID format `^\d{1,2}\.\d{1,2}$`: PASS for 153/153
- IG1 safeguards = **56** (matches official v8.1)
- IG2 safeguards = **130** (matches official v8.1)
- IG3 safeguards = **153** (matches official v8.1)
- Asset-type values restricted to {Devices, Software, Data, Users, Network, Documentation}: PASS
- Security-function values restricted to {Govern, Identify, Protect, Detect, Respond, Recover}: PASS
- Every `threats.mapped_safeguard_ids` references a real safeguard: PASS
- Every `control_mappings` entry references a real safeguard: PASS (212 entries)

## 7. Items flagged for human review

**None of the per-safeguard objects are flagged** — safeguard metadata is
authoritatively sourced from CIS itself and AI-specific guidance is condensed
from the Companion Guide PDF text with page citations.

Threat objects and threat→safeguard mappings carry
`requires_human_review: false` but include a `review_notes` field noting the
synthesis methodology — that the Companion Guide doesn't enumerate a discrete
threat list, so the discrete threats are an analyst-derived organization of
the guide's per-Control applicability sections, with cross-framework links
(ASI / LLM / MCP / ATLAS / NIST AI 600-1) being analyst judgments.

If a stricter reviewer prefers, every mapping carries enough metadata
(`source.page_start`, `source.section`, `cis_mappings[0].ai_specific_guidance`
verbatim from the PDF) to verify the basis in source content.

## 8. Extraction problems encountered

None of consequence:

1. **Landing page is a Pardot embed, not a registration form** — initial WebFetch attempts returned empty content because the landing HTML is mostly JavaScript that performs an inline `window.location.replace(...)` to the storage.pardot.com PDF URL. Using `curl -A "Mozilla/5.0 … Chrome/120"` retrieved the HTML wrapper, exposed the asset URL, and a second curl downloaded the PDF.
2. **`pdftotext` not available** locally — used `pypdf 6.9.2` which produced clean output (4 460 lines from 79 pages) with all safeguard tables intact.
3. The Companion Guide does not separately describe `IG1` vs `IG2` vs `IG3` AI-specific guidance — it provides one AI-Agent-Applicability paragraph per safeguard and instructs readers to scale according to the safeguard's IG membership. `implementation_guidance.{yaml,json}` therefore carries that single paragraph with `scaling_notes` per IG and an `applies` boolean.

## 9. Notes for downstream normalization

- This dataset is intentionally aligned with the schema in ULTRAPLAN §14.4 so it can feed `normalized/cis_control_mapping.{yaml,json}` (a unified Safeguard → AI-risk mapping spanning all three CIS companion guides) and add a `cis_v8_1` block to `normalized/crosswalk_matrix.{yaml,json}`.
- `control_mappings.yaml` is keyed by `(threat, safeguard)` so cross-source aggregation can pivot easily.
- IG-coverage rollups per threat are pre-computed in `threats.yaml` under `implementation_group_coverage`.
