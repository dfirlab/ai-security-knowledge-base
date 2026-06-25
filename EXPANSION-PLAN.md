# Expansion Plan: Cross-Domain Security Frameworks

> **Status: PROPOSED — for review before execution.**
> This document extends [`ULTRAPLAN.md`](./ULTRAPLAN.md) (§1–§14). It broadens the
> knowledge base from its current AI/LLM/MCP/agentic focus into the general
> cybersecurity framework universe (adversary TTPs, software weaknesses, attack
> patterns, defensive countermeasures, control catalogs, and intrusion models),
> and — most importantly — threads every new source into the existing
> `normalized/` crosswalk so AI risks can be pivoted to real-world TTPs,
> weaknesses, controls, and detections for governance reference and purple-team
> planning.

---

## 0. Design Principles (unchanged from ULTRAPLAN)

1. **Grab from the published, authoritative source.** Prefer the official
   machine-readable distribution (STIX 2.1, OSCAL, CWE/CAPEC XML, NIST CPRT
   JSON, OWASP source repos). No scraping of secondary summaries when a
   primary artifact exists.
2. **Convert into the formats already used in this repo.** Every new source
   produces YAML + JSON pairs under the universal object schema (ULTRAPLAN §5),
   with `source_derived` strictly separated from `analyst_enrichment`, a
   `quality` block, stable IDs, and a per-folder `extraction_report.md`.
3. **Preserve official identifiers exactly.** `T1059.001`, `CWE-79`,
   `CAPEC-66`, `D3-NTA`, `AC-2(1)`, `GV.OC-01`, `CIS 4.7`. Never invent IDs.
4. **Never force a mapping.** Use the published native cross-references first;
   only add analyst mappings with `relationship: contextual` +
   `requires_human_review: true`.
5. **Pin and hash every source.** Record source version, retrieval timestamp,
   and SHA256 of the downloaded artifact in each `extraction_report.md` (as the
   existing eight sources already do).
6. **Adversarial validation is a build gate, not an afterthought.** Every phase
   ends with an independent red-team pass (see §7).

---

## 1. What Gets Added

| # | Framework | Role in KB | Published machine-readable source | Format | Latest (Jun 2026)* |
|---|-----------|-----------|-----------------------------------|--------|--------------------|
| A | **MITRE ATT&CK (Enterprise)** | Adversary TTP backbone | `github.com/mitre-attack/attack-stix-data` → `enterprise-attack/enterprise-attack.json` | STIX 2.1 JSON | v19.1 |
| B | **CWE** | Software/hardware weakness catalog | `cwe.mitre.org/data/downloads.html` (+ `/top25/`) | XML (zip) | v4.20 |
| C | **CAPEC** | Attack patterns; bridges ATT&CK↔CWE | `capec.mitre.org/data/xml/capec_latest.xml` | XML (+ STIX in `mitre/cti`) | v3.9 |
| D | **MITRE D3FEND** | Defensive countermeasures mapped to ATT&CK | `github.com/d3fend/d3fend-ontology` + `d3fend.mitre.org/resources/ontology/` | OWL/TTL/JSON-LD (+ CSV) | v1.0 GA · ontology v1.4.0 |
| E | **NIST CSF 2.0** | Governance function/category model | `csrc.nist.gov/projects/cprt` (CSF 2.0 dataset) | JSON + XLSX (CPRT) | 2.0 |
| F | **NIST SP 800-53 Rev 5** | Security & privacy control catalog | `github.com/usnistgov/oscal-content` → `nist.gov/SP800-53/rev5` | OSCAL JSON/XML/YAML | catalog v5.2.0 (oscal-content v1.5.0) |
| G | **CIS Controls v8.1 (base)** | Completes the CIS AI companions already in repo | CIS site (registration-gated) + public mapping workbooks | XLSX/PDF (gated) | v8.1 |
| H | **OWASP Top 10 (Web) 2021** | App-sec risk list; maps to CWE | `github.com/OWASP/Top10` | Markdown source | 2021 |
| I | **OWASP API Security Top 10 2023** | API risk list; maps to CWE | `github.com/OWASP/API-Security` | Markdown source | 2023 |
| J | **VERIS** | Incident taxonomy; bridges to ATT&CK (VCAF) | `github.com/vz-risk/veris` (`verisc.json`, `verisc-enum.json`) | JSON schema + enums | current |
| K | **Intrusion models** (Diamond Model, Lockheed Cyber Kill Chain, Unified Kill Chain) | Analytic lenses for IR/attribution | Primary papers / `unifiedkillchain.com` | PDF/HTML (analyst-authored objects) | n/a |

\* *Versions are current as of June 2026 and **must be re-confirmed and pinned
at extraction time**; ATT&CK/CWE/CAPEC ship new versions several times a year.
Object counts are deliberately omitted from this table and confirmed during
extraction to avoid stating stale figures.*

### Why these, and why this order
The selection turns the KB into a connected **attack → weakness → defense →
control → detection** graph. The high-value property is that **most of these
frameworks already cross-reference each other natively**, so the crosswalk is
largely *assembled from published mappings* rather than hand-authored:

- CWE entries list **Related Attack Patterns** (CAPEC) and **Observed Examples** (CVE).
- CAPEC entries list **Related Weaknesses** (CWE) and **Taxonomy Mappings** (ATT&CK).
- D3FEND publishes an official **ATT&CK Mitigations → D3FEND** table; D3FEND-technique ↔ ATT&CK-technique links are *inferred* through shared **digital artifacts** (exported as `d3fend-full-mappings`).
- OWASP Top 10 (Web 2021 / API 2023) categories enumerate **mapped CWEs**.
- NIST CSF 2.0 carries **Informative References (OLIR)** to 800-53 and other frameworks.
- VERIS↔ATT&CK is bridged by the published **VCAF**.
- MITRE **ATLAS** (already in repo) shares lineage with ATT&CK ("adapted from").

> ⚠ **Each of the above mapping claims is treated as a hypothesis to be verified
> against the live source during extraction, not asserted blindly** (see §7).

---

## 2. Folder Layout (additions)

New per-source folders follow the **exact** existing convention (YAML+JSON pairs
+ `extraction_report.md`):

```
ai-security-knowledge-base/
├── (existing 8 AI sources + normalized/) …
│
├── mitre-attack-enterprise/
│   ├── source_metadata.{yaml,json}
│   ├── tactics.{yaml,json}
│   ├── techniques.{yaml,json}            # techniques + sub-techniques
│   ├── mitigations.{yaml,json}           # course-of-action
│   ├── detections.{yaml,json}            # detection strategies (v18+) + data sources/components
│   ├── groups.{yaml,json}                # intrusion-set
│   ├── software.{yaml,json}              # malware + tool
│   ├── campaigns.{yaml,json}
│   ├── references.{yaml,json}
│   └── extraction_report.md
│
├── cwe/
│   ├── source_metadata · weaknesses · categories · views · top25 · references
│   └── extraction_report.md
│
├── capec/
│   ├── source_metadata · attack_patterns · categories · references
│   └── extraction_report.md
│
├── mitre-d3fend/
│   ├── source_metadata · defensive_techniques · digital_artifacts
│   ├── attack_mappings · references
│   └── extraction_report.md
│
├── nist-csf-2-0/
│   ├── source_metadata · functions · categories · subcategories
│   ├── implementation_examples · informative_references · references
│   └── extraction_report.md
│
├── nist-sp-800-53-r5/
│   ├── source_metadata · controls · control_enhancements · baselines · references
│   └── extraction_report.md
│
├── cis-controls-v8-1/
│   ├── source_metadata · controls · safeguards · mappings · references
│   └── extraction_report.md
│
├── owasp-web-top-10-2021/
│   ├── source_metadata · risks · mitigations · attack_scenarios · references
│   └── extraction_report.md
│
├── owasp-api-top-10-2023/
│   └── (same file set as owasp-web-top-10-2021)
│
├── veris/
│   ├── source_metadata · enumerations · attack_mapping (VCAF) · references
│   └── extraction_report.md
│
└── intrusion-analysis-models/
    ├── diamond-model.{yaml,json}
    ├── lockheed-cyber-kill-chain.{yaml,json}
    ├── unified-kill-chain.{yaml,json}
    └── extraction_report.md
```

---

## 3. Schema Mapping (native object → universal schema)

Each framework's native object type is projected onto the ULTRAPLAN §5 universal
schema. `source_derived` holds only what the published source says;
`analyst_enrichment` holds the normalized category, cross-framework relations,
and purple-team hooks.

**MITRE ATT&CK (STIX 2.1).** `attack-pattern` → technique/sub-technique object;
`x_mitre_tactics` / kill-chain-phases → tactic refs; `course-of-action` →
mitigation; `intrusion-set` → group; `malware`/`tool` → software; `campaign` →
campaign. Detection is modeled by `x-mitre-detection-strategy` objects (ATT&CK
v18+) that carry the `detects` relationship to techniques; `x-mitre-data-source`
/ `x-mitre-data-component` remain as referenced object types. STIX
`relationship` SROs (`uses`, `mitigates`, `detects`, `subtechnique-of`,
`attributed-to`) become typed links inside `analyst_enrichment` and the
normalized bridges. Preserve `external_id`
(`T####[.###]`), STIX `id`, `x_mitre_version`, deprecation/revocation flags.

**CWE (XML).** `<Weakness>` → weakness object (id `CWE-###`, abstraction,
structure, status); `<Category>`/`<View>` → category/view objects. Capture
`Related_Weaknesses`, `Related_Attack_Patterns` (CAPEC), `Observed_Examples`
(CVE), `Applicable_Platforms`, `Potential_Mitigations`, `Detection_Methods`,
`Mapping_Notes`. Mirror Top 25 as `top25` with year + rank.

**CAPEC (XML).** `<Attack_Pattern>` → attack_pattern (id `CAPEC-###`,
abstraction, likelihood, severity); capture `Related_Weaknesses` (CWE),
`Taxonomy_Mappings` (ATT&CK), `Execution_Flow`, `Prerequisites`, `Mitigations`.

**D3FEND (OWL).** Parse the ontology; emit `defensive_techniques` (id `D3-…`),
`digital_artifacts`, and `attack_mappings`. Two mapping sources: the officially
published **ATT&CK Mitigations → D3FEND Techniques** table, and the **inferred**
D3FEND-technique ↔ ATT&CK-technique links derived through shared digital
artifacts (`d3fend-full-mappings`). Inferred relations are flagged
`requires_human_review`.

**NIST CSF 2.0 (CPRT JSON).** `functions` (GV/ID/PR/DE/RS/RC) → categories
(`ID.AM`) → subcategories (`ID.AM-01`); attach `implementation_examples` and
`informative_references` (OLIR) verbatim.

**NIST SP 800-53 Rev 5 (OSCAL).** OSCAL `control` → control + nested
`control_enhancements` (id `AC-2`, `AC-2(1)`); `props`/`parts` →
statement/guidance/assessment; OSCAL `profile` baselines (low/moderate/high/
privacy) → `baselines`.

**CIS Controls v8.1.** `controls` (1–18) + `safeguards` (`x.y`) with
`implementation_group` (IG1/IG2/IG3), `security_function`, `asset_type`.
Reuse the safeguard metadata already extracted in the three CIS AI companion
folders; pull official CIS→(CSF/800-53) mapping workbooks for `mappings`.

**OWASP Web 2021 / API 2023 (Markdown).** One `risk` object per category
(`A01:2021`, `API1:2023`) with description, example attack scenarios,
prevention (`mitigations`), and the category's **mapped CWE list** captured in
`analyst_enrichment.related_cwe`.

**VERIS (JSON schema + enums).** `enumerations` object per VERIS axis (actor,
action, asset, attribute…); `attack_mapping` carries the published VCAF
VERIS↔ATT&CK relationships.

**Intrusion models (analyst-authored).** Diamond Model (4 core features +
meta-features), Lockheed Cyber Kill Chain (7 phases), Unified Kill Chain (18
phases). `source_derived` cites the primary paper; phase→ATT&CK-tactic
alignment lives in `analyst_enrichment` with `requires_human_review: true`.

---

## 4. Normalized Integration (the payload)

This is what makes the expansion worth doing. New and extended files in
`normalized/`:

**4.1 Extend `crosswalk_matrix.{yaml,json}`** — every row gains
`mitre_attack`, `cwe`, `capec`, `d3fend`, `nist_csf_2_0`, `nist_800_53`, and
(already present) `cis_v8_1` blocks, alongside the existing NIST-AI / OWASP /
ATLAS columns.

**4.2 New bridge files** (assembled primarily from native cross-references):

- `attack_atlas_bridge.{yaml,json}` — ATLAS technique ↔ ATT&CK technique
  (shared lineage / "adapted from").
- `cwe_capec_attack_chain.{yaml,json}` — the weakness→pattern→technique chain:
  `CWE → CAPEC (Related_Weaknesses) → ATT&CK (Taxonomy_Mappings)`.
- `owasp_cwe_mapping.{yaml,json}` — OWASP Web/API risk → CWE (official lists).
- `d3fend_attack_countermeasures.{yaml,json}` — ATT&CK → D3FEND defensive
  techniques (official ATT&CK-Mitigations→D3FEND table + inferred
  artifact-based technique links, the latter flagged for review).
- `control_framework_crosswalk.{yaml,json}` — CIS v8.1 ↔ NIST CSF 2.0 ↔
  800-53 (via CSF OLIR + CIS workbooks).
- `veris_attack_mapping.{yaml,json}` — VERIS action ↔ ATT&CK (VCAF).

**4.3 Extend `control_mapping.{yaml,json}`** — each control object gains
`mapped_attack`, `mapped_d3fend`, `mapped_cwe`, `mapped_800_53`, `mapped_csf`
blocks (analogous to the existing `mapped_atlas` / `mapped_cis_safeguards`).

**4.4 Extend `purple_team_test_catalog.{yaml,json}`** — each test gains:
`mapped_attack_techniques`, `cwe_exercised`, `capec_patterns`,
`d3fend_countermeasures`, and `expected_data_sources` (the ATT&CK data
components that should fire), so a test states both the offense and the exact
telemetry that proves detection.

**4.5 New synthesis artifact — `unified_attack_defense_chain.{yaml,json}`.**
The flagship output. For each normalized category (and each in-scope technique),
assemble the full chain an agent can reason over:

```
ATLAS / AI risk → ATT&CK technique → CAPEC pattern → CWE weakness
   → D3FEND countermeasure → CIS Safeguard / 800-53 control / CSF subcategory
   → ATT&CK data source/component (detection) → purple-team test id
```

This directly serves both stated use cases: governance docs agents reference,
and purple-team plan inference.

> Note on taxonomy scope: the existing 13-category `unified_risk_taxonomy` is
> **AI-risk-centric and stays as the AI layer.** General frameworks (ATT&CK,
> CWE) are far broader; rather than force all of ATT&CK into 13 AI buckets, we
> connect them through the native-mapping bridges above and add general
> categories **only where a genuine gap exists**, each flagged for review.

---

## 5. Build & Validation Pipeline

**5.1 Per-source builders.** Each new folder gets a `_build.py` (mirroring the
existing `normalized/_build.py`, `cis-controls-v8-1-mcp/_build.py`,
`owasp-agentic-top-10-2026/_build_supporting.py`) that:
ingests the pinned machine-readable artifact → emits YAML+JSON under the
universal schema → writes `extraction_report.md` with URL, version, SHA256,
retrieval timestamp, counts, and caveats.

**5.2 Shared library `build/`.** Schema models, ID validators (regex per
framework), a YAML↔JSON equivalence checker, and a **mapping resolver** that
verifies every cross-reference target resolves to a real object in the repo
(no dangling `T9999`, `CWE-99999`).

**5.3 Tooling.** `mitreattack-python` / `stix2` for ATT&CK; `lxml` for
CWE/CAPEC XML; an RDF lib (`rdflib`) for D3FEND OWL; plain JSON for OSCAL/CSF/
VERIS; a small Markdown parser for OWASP.

**5.4 Validation gates** (extend ULTRAPLAN §11):
- Official IDs preserved exactly; **zero invented IDs**.
- Every YAML file has an equivalent JSON file.
- Every cross-reference target resolves to an existing object.
- Per-source object counts equal the source release's counts (recorded in the
  report).
- `source_derived` vs `analyst_enrichment` separation holds.
- Provenance (version + SHA256 + timestamp) present for every source.
- Anything uncertain or gated → `requires_human_review: true` + `review_notes`.

**5.5 Provenance & licensing.** Record license per source in `source_metadata`
(MITRE ATT&CK/ATLAS/CAPEC/CWE/D3FEND under their MITRE terms; NIST CSF/800-53/
OSCAL public domain; OWASP CC-BY-SA; VERIS CC-BY-SA; CIS under its license).
Licensing matters because this repo is published.

---

## 6. Phased Roadmap

Phases are ordered by leverage and by how cleanly the source ingests
automatically (lower hallucination risk first).

**Phase 1 — Offensive & weakness backbone (high automation).**
MITRE ATT&CK Enterprise + CWE + CAPEC. Build `cwe_capec_attack_chain` and
`attack_atlas_bridge`. → Connects the existing ATLAS layer to real-world TTPs
and weaknesses.

**Phase 2 — Defensive & governance layer (high automation).**
MITRE D3FEND + NIST CSF 2.0 + NIST SP 800-53 r5 + CIS Controls v8.1 base.
Build `d3fend_attack_countermeasures` and `control_framework_crosswalk`. →
Completes attack→defense→control.

**Phase 3 — App-sec & incident models (mixed automation).**
OWASP Web Top 10 2021 + OWASP API Top 10 2023 (+ `owasp_cwe_mapping`) + VERIS
(+ VCAF) + intrusion models. → App-sec risks and IR/attribution lenses.

**Phase 4 — Synthesis & maintenance.**
Build `unified_attack_defense_chain`; extend `purple_team_test_catalog`,
`control_mapping`, and `crosswalk_matrix`; refresh `README.md`; add a refresh
runbook (ATT&CK/CWE/CAPEC re-pin cadence).

Every phase ends with the §7 adversarial pass before merge.

---

## 7. Adversarial Validation (required, every phase)

No claim, mapping, or count is trusted until an **independent** check tries to
break it.

1. **Source/version/format red-team.** A subagent independently re-derives each
   source's canonical URL, current version, and format from the official site,
   and must *try to prove the plan wrong*. Discrepancies are logged, not
   smoothed over.
2. **Mapping falsification.** For a sample of generated cross-references, a
   subagent fetches the *source object* and confirms the relationship actually
   exists in the published data (e.g., does CWE-79 really list CAPEC-63? does
   D3-… really map to T1059?). Unconfirmable links → `requires_human_review`.
3. **ID & equivalence audit.** Automated: regex ID validity, YAML↔JSON
   equivalence, dangling-reference scan.
4. **Count reconciliation.** Extracted counts vs the source release's published
   counts; any delta explained in the `extraction_report.md`.

Findings are recorded in a per-phase `validation_report.md`. This operationalizes
the project's existing "requires_human_review" discipline rather than bolting on
a one-time check.

---

## 8. Known Risks & Caveats

- **CIS v8.1 base is registration-gated** (same constraint already documented
  for the CIS-MCP guide). Plan: assemble from the safeguard metadata already in
  the three CIS AI companion folders + public CIS mapping workbooks; flag
  `requires_human_review` where the gated text can't be confirmed.
- **D3FEND is an OWL ontology**, not a flat table; conversion is lossy by
  design (we flatten to the universal schema) and some relationships are
  *inferred* — those are marked.
- **ATT&CK's detection model evolved**: as of v18+, the `detects` relationship
  originates from `x-mitre-detection-strategy` objects (not directly from data
  components). `x-mitre-data-source` / `x-mitre-data-component` persist. The
  `detections` file records which model version was extracted.
- **OWASP & intrusion models are prose/PDF**, so those carry more
  `analyst_enrichment` and review flags than the STIX/XML/OSCAL sources.
- **Counts and versions drift.** All are pinned at extraction; the refresh
  runbook (Phase 4) defines re-pin cadence.

---

## 9. Repository & GitHub Workflow

- The standalone working copy lives at `ai-security-knowledge-base/` (this
  folder).
- New content is built per §6 and committed in phase-sized commits
  (`feat(attack): add MITRE ATT&CK Enterprise v19.1`, etc.).
- A fresh `git clone` of `dfirlab/ai-security-knowledge-base` is used as the
  push base (the OneDrive-synced vault rejects git lockfiles; a non-synced
  working copy is used for git operations).
- Final push to `dfirlab/ai-security-knowledge-base` is performed with the
  maintainer's credentials (Claude prepares the commits/branch; the
  authenticated push is run by you or with a provided token).

---

## 10. Open Questions for Maintainer

1. ATT&CK **Mobile** and **ICS** domains too, or Enterprise only (current plan)?
2. Should `groups`/`software`/`campaigns` be full or trimmed to those with
   AI/cloud/identity relevance?
3. Is an automated **refresh schedule** (e.g., monthly ATT&CK/CWE/CAPEC re-pin)
   wanted, or manual re-runs?
4. Confirm push mechanism (provide a token/branch, or receive a bundle/PR)?

---

## 11. Validation Log

This plan's factual claims were independently red-teamed by three adversarial
subagents (instructed to *falsify*, citing only official primary sources) on
2026-06-25 — covering every source URL, format, version, and the native
cross-references the crosswalk depends on (CWE↔CAPEC, CAPEC↔ATT&CK, OWASP↔CWE,
D3FEND↔ATT&CK, CSF OLIR, VERIS VCAF, CIS 18/153, kill-chain phase counts,
Diamond Model features). Corrections found and already folded into this doc:

- **ATT&CK detection model** — `detects` now originates from
  `x-mitre-detection-strategy` (v18+), not data components. *(fixed §2, §3, §8)*
- **D3FEND version** — 1.0 was the GA milestone; the ontology is currently
  **v1.4.0**. *(fixed §1)*
- **D3FEND↔ATT&CK mapping** — the official published table is **ATT&CK
  Mitigations → D3FEND Techniques**; technique↔technique links are *inferred*
  via digital artifacts. *(fixed §1, §3, §4.2)*
- **800-53 release label** — there is no "r5.2.0"; the **oscal-content release
  is v1.5.0**, containing **SP 800-53 catalog v5.2.0**. *(fixed §1)*
- **Count note** — ATT&CK Enterprise v19 has ~222 techniques / ~475
  sub-techniques (an earlier "~600+ sub-techniques" assumption was too high);
  CWE ≈944 weaknesses, CAPEC ≈559 patterns. Counts are still pinned at
  extraction, not asserted in the source table.

Confirmed current versions (pin at extraction): ATT&CK Enterprise **v19.1**,
CWE **4.20**, CAPEC **3.9**, D3FEND ontology **v1.4.0**, NIST CSF **2.0**,
SP 800-53 catalog **v5.2.0** (oscal-content **v1.5.0**), CIS Controls **v8.1**
(18 Controls / 153 Safeguards), VERIS schema **1.4.x**. Gated/uncertain items
(CIS full text) remain flagged `requires_human_review`.
