#!/usr/bin/env python3
"""Validate folders: YAML<->JSON equivalence + ID regex. Base dir from AKB_BASE env
or the repo root (parent of this build/ dir). Usage: validate.py [folder ...]"""
import json, os, re, sys
import yaml
BASE=os.environ.get("AKB_BASE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
folders=sys.argv[1:] or []
ID_RX={"mitre-attack-enterprise":r"^(TA\d{4}|T\d{4}(\.\d{3})?|M\d{4}|G\d{4}|S\d{4}|C\d{4})$",
 "mitre-attack-mobile":r"^(TA\d{4}|T\d{4}(\.\d{3})?|M\d{4}|G\d{4}|S\d{4}|C\d{4})$",
 "mitre-attack-ics":r"^(TA\d{4}|T\d{4}(\.\d{3})?|M\d{4}|G\d{4}|S\d{4}|C\d{4})$",
 "capec":r"^CAPEC-\d+$","cwe":r"^CWE-\d+$"}
SKIP={"references","source_metadata","detections","baselines"}
fail=0; total=0
for folder in folders:
    d=os.path.join(BASE,folder)
    if not os.path.isdir(d): print(f"  MISSING FOLDER {folder}"); fail+=1; continue
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".yaml"): continue
        base=fn[:-5]; yp=os.path.join(d,fn); jp=os.path.join(d,base+".json")
        if not os.path.exists(jp): print(f"  [{folder}/{base}] NO JSON PAIR"); fail+=1; continue
        y=yaml.safe_load(open(yp,encoding="utf-8")); j=json.load(open(jp,encoding="utf-8"))
        if y!=j: print(f"  [{folder}/{base}] YAML != JSON"); fail+=1
        if isinstance(y,list):
            total+=len(y)
            rx=ID_RX.get(folder)
            if rx and base not in SKIP and y and isinstance(y[0],dict) and "id" in y[0]:
                bad=[o["id"] for o in y if not re.match(rx,str(o.get("id","")))]
                if bad: print(f"  [{folder}/{base}] {len(bad)} bad IDs e.g. {bad[:4]}"); fail+=1
print(f"\nRESULT: {'PASS' if fail==0 else 'FAIL'} | folders={len(folders)} | list-objects={total} | issues={fail}")
sys.exit(1 if fail else 0)
