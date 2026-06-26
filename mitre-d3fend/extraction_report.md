# MITRE D3FEND Extraction Report

- Source: github.com/d3fend/d3fend-ontology (src/ontology/d3fend-protege.ttl)
- Retrieved: 2026-06-26T01:27:03.262174+00:00
- SHA256: fea8aaebc740e65300199d7ef75a6eab4584521f71d4c699fab318088b103781

## Counts
- defensive_techniques: 271
- defensive_tactics: 0
- analytics_D3A: 194
- inferred_attack_mappings: 1024

## Notes
- defensive_techniques = subClassOf* d3f:DefensiveTechnique (271 in the d3fend-ontology master TTL; the published D3FEND site lists ~267, source repo is slightly ahead).
- defensive_tactics and D3A- analytics emitted separately (not mislabeled as techniques).
- IDs deduped + whitespace-stripped.
- D3FEND<->ATT&CK inferred via shared digital artifacts (techniques only); flagged requires_human_review.
