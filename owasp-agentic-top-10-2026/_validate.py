"""Validate YAML/JSON parse and equivalence for all paired files in this folder."""
import json
import sys
from pathlib import Path
import yaml

HERE = Path(__file__).parent
pairs = ["source_metadata", "risks", "mitigations", "attack_scenarios", "mappings", "references"]
errors = []

for name in pairs:
    y_path = HERE / f"{name}.yaml"
    j_path = HERE / f"{name}.json"
    try:
        y_obj = yaml.safe_load(y_path.read_text())
    except Exception as e:
        errors.append(f"{name}.yaml parse failed: {e}")
        continue
    try:
        j_obj = json.loads(j_path.read_text())
    except Exception as e:
        errors.append(f"{name}.json parse failed: {e}")
        continue
    # Compare as JSON to ignore tuple-vs-list and ordering differences
    y_canon = json.dumps(y_obj, sort_keys=True, ensure_ascii=False)
    j_canon = json.dumps(j_obj, sort_keys=True, ensure_ascii=False)
    if y_canon != j_canon:
        errors.append(f"{name}: YAML and JSON are not equivalent")
    else:
        print(f"OK  {name}: YAML and JSON match")

# Risk count check
risks_yaml = yaml.safe_load((HERE / "risks.yaml").read_text())
if len(risks_yaml.get("risks", [])) != 10:
    errors.append(f"risks.yaml does not contain 10 objects (has {len(risks_yaml.get('risks', []))})")
else:
    print(f"OK  risks.yaml has exactly 10 objects")

# IDs check
expected_ids = [f"ASI{n:02d}" for n in range(1, 11)]
actual_ids = [r["id"] for r in risks_yaml["risks"]]
if actual_ids != expected_ids:
    errors.append(f"risks.yaml ids mismatch: expected {expected_ids}, got {actual_ids}")
else:
    print("OK  risk IDs are ASI01..ASI10 in order")

# Required fields per risk
for r in risks_yaml["risks"]:
    rid = r["id"]
    for path in [["source", "document_id"], ["source", "url"], ["source", "version"], ["source", "publication_date"], ["source", "license"], ["taxonomy", "source_category_id"], ["taxonomy", "source_category_name"], ["taxonomy", "normalized_category"], ["source_derived", "summary"], ["source_derived", "description"], ["source_derived", "common_examples"], ["source_derived", "attack_scenarios"], ["source_derived", "mitigations"], ["source_derived", "references"], ["analyst_enrichment", "severity_estimate"], ["quality", "extraction_confidence"]]:
        x = r
        for k in path:
            x = x.get(k) if isinstance(x, dict) else None
            if x is None:
                errors.append(f"{rid} missing field {'.'.join(path)}")
                break

if errors:
    print("\nFAILURES:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
print("\nAll validation passed.")
