# build/

Deterministic extraction scripts that convert each upstream machine-readable
source into this repo's universal YAML+JSON schema. They are reproduction
tooling (see EXPANSION-PLAN.md §5). Source artifacts are fetched separately
(git clone / official downloads); the scripts read them from a local working
path and write the per-source folders + `normalized/` bridges.

| Script | Builds | Upstream source |
|--------|--------|-----------------|
| `attack_build.py` | `mitre-attack-{enterprise,mobile,ics}/` | github.com/mitre-attack/attack-stix-data (STIX 2.1) |
| `capec_cwe_build.py` | `capec/`, `cwe/` | mitre/cti CAPEC 2.1 STIX; official CWE XML |
| `bridges_p1.py` | `normalized/cwe_capec_attack_chain`, `normalized/attack_atlas_bridge` | native cross-references in the extracted data |
| `validate.py` | (check) YAML↔JSON equivalence + ID regex | — |

All object IDs are preserved exactly from source; deprecated/revoked objects are
excluded; provenance (version + SHA256 + retrieval timestamp) is recorded in each
folder's `source_metadata` and `extraction_report.md`.
