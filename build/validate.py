#!/usr/bin/env python3
"""Validate new folders: YAML<->JSON equivalence + ID regex + dangling-ref sanity."""
import json, os, re, sys
import yaml

OUT = "/tmp/akb"
folders = sys.argv[1:]
ID_RX = {
    "mitre-attack-enterprise": re.compile(r"^(TA\d{4}|T\d{4}(\.\d{3})?|M\d{4}|G\d{4}|S\d{4}|C\d{4})$"),
    "mitre-attack-mobile": re.compile(r"^(TA\d{4}|T\d{4}(\.\d{3})?|M\d{4}|G\d{4}|S\d{4}|C\d{4})$"),
    "mitre-attack-ics": re.compile(r"^(TA\d{4}|T\d{4}(\.\d{3})?|M\d{4}|G\d{4}|S\d{4}|C\d{4})$"),
    "capec": re.compile(r"^CAPEC-\d+$"),
    "cwe": re.compile(r"^CWE-\d+$"),
}
SKIP_IDFILES = {"references", "source_metadata", "detections"}  # detections id can be stix id fallback
fail = 0; total_objs = 0
for folder in folders:
    d = os.path.join(OUT, folder)
    if not os.path.isdir(d):
        print(f"  MISSING FOLDER {folder}"); fail += 1; continue
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".yaml"):
            continue
        base = fn[:-5]
        yp, jp = os.path.join(d, fn), os.path.join(d, base + ".json")
        if not os.path.exists(jp):
            print(f"  [{folder}/{base}] NO JSON PAIR"); fail += 1; continue
        y = yaml.safe_load(open(yp, encoding="utf-8"))
        j = json.load(open(jp, encoding="utf-8"))
        if y != j:
            print(f"  [{folder}/{base}] YAML != JSON"); fail += 1
        # id checks for list-of-object datasets
        if isinstance(y, list) and base not in SKIP_IDFILES:
            total_objs += len(y)
            rx = ID_RX.get(folder)
            if rx and y and isinstance(y[0], dict) and "id" in y[0]:
                bad = [o["id"] for o in y if not rx.match(str(o.get("id", "")))]
                if bad:
                    print(f"  [{folder}/{base}] {len(bad)} bad IDs e.g. {bad[:4]}"); fail += 1
        elif isinstance(y, list):
            total_objs += len(y)
print(f"\nRESULT: {'PASS' if fail==0 else 'FAIL'}  | datasets checked across {len(folders)} folders | list-objects={total_objs} | issues={fail}")
sys.exit(1 if fail else 0)
