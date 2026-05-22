# Extraction Report: CIS Controls v8.1 MCP Companion Guide

## Source

- **Document ID:** `CIS-CONTROLS-V8-1-MCP`
- **Title:** CIS Critical Security Controls v8.1 Model Context Protocol (MCP) Companion Guide
- **Publisher:** Center for Internet Security
- **Version:** v8.1 (companion guide layer)
- **Publication date:** 2026-04-20
- **Landing URL (gated):** https://learn.cisecurity.org/controls-v8-1-mcp-companion-guide
- **Public listing:** https://www.cisecurity.org/insights/white-papers/controls-v8-1-model-context-protocol-companion-guide
- **Partner contributors:** Astrix Security (AI agents, MCP servers, Non-Human Identities), Cequence Security (enterprise applications, APIs, governance/visibility)

## Source-Access Outcome

The MCP Companion Guide landing page is an email-gated lead form. Direct PDF
requests to plausible paths returned either HTTP 404 or an HTML lead-capture
page rather than a PDF:

| URL probed | Result |
|---|---|
| `https://learn.cisecurity.org/controls-v8-1-mcp-companion-guide.pdf` | HTTP 200 but body = HTML lead form (sha256 `12cda651dcb59d412c341f7e639990ab9819d1ff2cd746d98ad90649b83a05d2`) |
| `https://www.cisecurity.org/wp-content/uploads/2026/04/CIS-Controls-v8-1-MCP-Companion-Guide.pdf` | HTTP 404 |
| `https://www.cisecurity.org/-/jssmedia/...MCP-Companion-Guide.pdf` | HTTP 404 |
| `https://www.cisecurity.org/wp-content/uploads/2026/04/CIS_Controls_v8_1_MCP_Companion_Guide.pdf` | HTTP 404 |

Web searches for `"CIS Controls" "v8.1" "MCP Companion Guide" filetype:pdf`
and `site:cisecurity.org "Model Context Protocol Companion Guide" PDF` also
failed to return a public PDF mirror.

Per ULTRAPLAN.md §14 fallback policy, the build proceeded using:

1. **OWASP MCP Top 10 (2025)** categories (already extracted at
   `/home/dfir/workspace/artificial-intelligence/AI/govern/owasp-mcp-top-10-2025/`),
2. The **public CIS + Astrix + Cequence press materials** that enumerate the
   companion guide's focus areas (secure tool access, Non-Human Identity
   management, auditable interactions, application security; with explicit
   risk surfaces of credential exposure, ungoverned local execution,
   unapproved third-party connections, uncontrolled data flows),
3. The publicly available **CIS Critical Security Controls v8.1 PDF** for
   authoritative safeguard IDs, titles, asset types, security functions, and
   Implementation Group tags.

### Provenance hashes

| Artifact | SHA256 |
|---|---|
| CIS Controls v8.1 framework PDF | `79072ae8bdf102ad60cfb8a1510c4a117f16124b376d8d48b56bb13adc3d4090` |
| MCP Companion Guide gated landing (HTML) | `12cda651dcb59d412c341f7e639990ab9819d1ff2cd746d98ad90649b83a05d2` |

The authoritative MCP companion guide PDF was **not retrieved**.

## Files Produced

All files exist in
`/home/dfir/workspace/artificial-intelligence/AI/govern/cis-controls-v8-1-mcp/`.
Both `.yaml` and `.json` are produced for each dataset and validated to be
byte-equivalent in structured form.

| File | Object count |
|---|---|
| `source_metadata.{yaml,json}` | 1 source record (with retrieval metadata) |
| `threats.{yaml,json}` | 10 MCP threats |
| `control_mappings.{yaml,json}` | 164 threat-safeguard mappings |
| `safeguards.{yaml,json}` | 99 distinct CIS v8.1 safeguards referenced |
| `implementation_guidance.{yaml,json}` | 99 per-safeguard IG1/IG2/IG3 records |
| `references.{yaml,json}` | 12 references |
| `extraction_report.md` | this file |

### Threat list (`threats.yaml`)

| ID | Name | Normalized category | OWASP MCP cross-ref |
|---|---|---|---|
| `MCP-CRED-EXPOSURE` | Credential and Token Exposure in MCP Sessions | sensitive-information-disclosure | MCP01:2025 |
| `MCP-SCOPE-CREEP` | Privilege Escalation via Scope Creep on MCP Agents | identity-and-access-risk | MCP02:2025 / MCP07:2025 |
| `MCP-TOOL-POISONING` | Tool Poisoning and Schema Tampering | tool-abuse | MCP03:2025 |
| `MCP-SUPPLY-CHAIN` | MCP Software Supply Chain Attacks and Dependency Tampering | supply-chain-risk | MCP04:2025 |
| `MCP-COMMAND-INJECTION` | Command Injection and Ungoverned Local Execution via MCP Tools | tool-abuse | MCP05:2025 |
| `MCP-INTENT-FLOW-SUBVERSION` | Intent Flow Subversion / Prompt Injection via Contextual Payloads | prompt-injection | MCP06:2025 |
| `MCP-INSUFFICIENT-AUTHN-AUTHZ` | Insufficient Authentication and Authorization on MCP Servers | identity-and-access-risk | MCP07:2025 |
| `MCP-AUDIT-TELEMETRY-GAP` | Lack of Audit and Telemetry for MCP Interactions | governance-and-oversight | MCP08:2025 |
| `MCP-SHADOW-SERVERS` | Shadow MCP Servers and Unapproved Third-Party Connections | governance-and-oversight | MCP09:2025 |
| `MCP-CONTEXT-INJECTION-OVERSHARING` | Context Injection and Over-Sharing Across MCP Resources | memory-and-context-risk | MCP10:2025 |

### Safeguard coverage

- 99 distinct CIS v8.1 safeguards are referenced (out of 153 total).
- All 18 CIS Controls (1-18) appear in at least one mapping.
- Implementation Group counts across the mapped safeguards reflect the
  v8.1 official totals (IG1=56, IG2=130, IG3=153 across the full framework).
- Asset types in use: Devices, Software, Data, Documentation, Users, Network.
- Security functions in use: Govern, Identify, Protect, Detect, Respond.

## Cross-Framework Linking

Every threat carries `analyst_enrichment` with cross-references to:

- OWASP Top 10 for Model Context Protocol (MCP01-MCP10:2025)
- OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10:2025)
- OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10)
- NIST AI 600-1 GAI risks (NIST-AI-600-1-RISK-*)
- MITRE ATLAS techniques (AML.T0010, AML.T0051, AML.T0053, AML.T0054,
  AML.T0055, AML.T0057, AML.T0066, AML.T0067, AML.T0069, AML.T0070,
  AML.T0071, AML.T0075, AML.T0077)

These IDs were taken from the already-extracted sibling folders, so all
cross-references resolve to existing knowledge-base objects.

## Items Flagged for Human Review

**All 164 control mappings and all 10 threats** carry
`quality.requires_human_review: true` with the same
`review_notes`:

> Mapping derived without authoritative CIS MCP Companion Guide content;
> verify against published PDF. Threats from OWASP MCP Top 10 (2025) plus
> public CIS+Astrix+Cequence press materials. Safeguard data parsed from the
> official CIS Critical Security Controls v8.1 PDF.

The 99 safeguard entries themselves are flagged
`requires_human_review: false` because they are parsed directly from the
authoritative CIS Controls v8.1 PDF.

The 99 implementation-guidance entries carry `requires_human_review: true`
because the IG-specific phrasing is analyst-synthesized for the MCP context,
not extracted from the gated companion-guide PDF.

## Extraction Problems

1. **Gated companion guide PDF.** Three retrieval strategies failed. The
   knowledge-base record carries explicit `requires_human_review: true` flags
   to invite verification when the PDF is later obtained.
2. **Safeguard parser tuning.** The first pass of the v8.1 PDF parser
   produced 136/153 safeguards because (a) some titles wrap across two
   lines and (b) the appendix index uses a single `|` separator instead of
   `| |` between Security Function and IG markers. After tightening the
   regex to allow `|+` and a DOTALL multi-line title, all 153 safeguards
   parse cleanly. Verified against the per-control expected counts:
   C1=5, C2=7, C3=14, C4=12, C5=6, C6=8, C7=7, C8=12, C9=7, C10=7, C11=5,
   C12=8, C13=11, C14=9, C15=7, C16=14, C17=9, C18=5 -> 153.

## Validation

- YAML parse: 6/6 datasets PASS.
- JSON parse: 6/6 datasets PASS.
- YAML <-> JSON equivalence: 6/6 datasets PASS.
- Safeguard ID format: all use `N.M` numeric form (no inventions).
- Every mapping has at least one IG tag, a known `security_function`
  (Govern/Identify/Protect/Detect/Respond/Recover), and a known
  `asset_type` (Devices/Software/Data/Users/Network/Applications/
  Documentation, where Documentation is the v8.1 Govern-function asset).
- Every mapping flagged `requires_human_review: true` per the fallback rule.
- All threat `normalized_category` values map to the §7 / §13.6 taxonomy.

VALIDATION PASSED.
