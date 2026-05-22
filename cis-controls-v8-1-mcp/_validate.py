#!/usr/bin/env python3
"""Validate YAML/JSON parse + equivalence for cis-controls-v8-1-mcp/."""
import json, yaml, sys
from pathlib import Path

OUT = Path("/home/dfir/workspace/artificial-intelligence/AI/govern/cis-controls-v8-1-mcp")
NAMES = [
    "source_metadata",
    "threats",
    "control_mappings",
    "safeguards",
    "implementation_guidance",
    "references",
]

errors = 0
for n in NAMES:
    j_path = OUT / f"{n}.json"
    y_path = OUT / f"{n}.yaml"
    try:
        j = json.loads(j_path.read_text())
    except Exception as e:
        print(f"FAIL JSON parse {n}: {e}")
        errors += 1
        continue
    try:
        y = yaml.safe_load(y_path.read_text())
    except Exception as e:
        print(f"FAIL YAML parse {n}: {e}")
        errors += 1
        continue
    if j != y:
        # try to surface a precise diff path
        def diff(a, b, path=""):
            if type(a) is not type(b):
                return f"{path}: type {type(a).__name__} vs {type(b).__name__}"
            if isinstance(a, dict):
                ka, kb = set(a.keys()), set(b.keys())
                if ka != kb:
                    return f"{path}: keys differ {ka ^ kb}"
                for k in a:
                    r = diff(a[k], b[k], f"{path}.{k}")
                    if r:
                        return r
                return None
            if isinstance(a, list):
                if len(a) != len(b):
                    return f"{path}: list len {len(a)} vs {len(b)}"
                for i, (x, y_) in enumerate(zip(a, b)):
                    r = diff(x, y_, f"{path}[{i}]")
                    if r:
                        return r
                return None
            if a != b:
                return f"{path}: {a!r} != {b!r}"
            return None
        d = diff(j, y)
        print(f"FAIL EQUIVALENCE {n}: {d}")
        errors += 1
        continue
    print(f"OK  {n}: parses + equivalent ({len(json.dumps(j))} chars)")

# Quality checks
print("\n--- Quality Gates ---")
mappings = json.loads((OUT / "control_mappings.json").read_text())["control_mappings"]
threats = json.loads((OUT / "threats.json").read_text())["threats"]
safeguards = json.loads((OUT / "safeguards.json").read_text())["safeguards"]
refs = json.loads((OUT / "references.json").read_text())["references"]

# Preserve official safeguard IDs
sg_pattern_ids = [s["safeguard_id"] for s in safeguards]
bad = [s for s in sg_pattern_ids if not s.replace(".", "").isdigit()]
print(f"Safeguard IDs format check: {'OK' if not bad else 'FAIL '+str(bad)}")

# Every mapping has IG tag
bad = [m["id"] for m in mappings if not m["cis_mappings"][0]["implementation_group"]]
print(f"Every mapping has IG tag: {'OK' if not bad else 'FAIL '+str(bad[:5])}")

# Every mapping has security_function and asset_type
funcs_allowed = {"Govern", "Identify", "Protect", "Detect", "Respond", "Recover"}
assets_allowed = {"Devices", "Software", "Data", "Users", "Network", "Applications", "Documentation"}
bad_func = [m["id"] for m in mappings if m["cis_mappings"][0]["security_function"] not in funcs_allowed]
bad_asset = [m["id"] for m in mappings if m["cis_mappings"][0]["asset_type"] not in assets_allowed]
print(f"security_function values: {'OK' if not bad_func else 'FAIL '+str(bad_func[:5])}")
print(f"asset_type values: {'OK' if not bad_asset else 'FAIL '+str(bad_asset[:5])}")

# Every mapping flagged requires_human_review
bad = [m["id"] for m in mappings if not m["quality"]["requires_human_review"]]
print(f"All mappings flagged requires_human_review: {'OK' if not bad else 'FAIL '+str(bad[:5])}")

# Normalized categories
expected_normcats = {
    "prompt-injection","sensitive-information-disclosure","supply-chain-risk",
    "tool-abuse","identity-and-access-risk","memory-and-context-risk",
    "governance-and-oversight","output-integrity-risk","resource-and-availability-risk",
}
bad = [t["id"] for t in threats if t["threat"]["normalized_category"] not in expected_normcats]
print(f"Threat normalized_category values: {'OK' if not bad else 'FAIL '+str(bad)}")

print(f"\nTotals: threats={len(threats)}, mappings={len(mappings)}, safeguards={len(safeguards)}, refs={len(refs)}")

if errors:
    print(f"\nVALIDATION FAILED: {errors} errors")
    sys.exit(1)
print("\nVALIDATION PASSED")
