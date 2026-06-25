#!/usr/bin/env python3
"""Phase-1 normalized bridges assembled ONLY from native cross-references already
present in the extracted data (no new analyst mappings):
  - normalized/cwe_capec_attack_chain : CWE <-> CAPEC <-> ATT&CK
  - normalized/attack_atlas_bridge    : MITRE ATLAS <-> ATT&CK (ATLAS attck_reference)
"""
import json, os, datetime
import yaml

OUT = "/tmp/akb"
NOW = datetime.datetime.now(datetime.timezone.utc).isoformat()

def load_json(p): return json.load(open(os.path.join(OUT, p), encoding="utf-8"))
def load_yaml(p): return yaml.safe_load(open(os.path.join(OUT, p), encoding="utf-8"))
def emit(name, data):
    with open(os.path.join(OUT, "normalized", name + ".yaml"), "w", encoding="utf-8") as f:
        yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True, default_flow_style=False, width=4096)
    with open(os.path.join(OUT, "normalized", name + ".json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2); f.write("\n")

# ---- ATT&CK technique id -> (name, domain) across all domains ----
attack = {}
for dom in ("enterprise", "mobile", "ics"):
    for t in load_json(f"mitre-attack-{dom}/techniques.json"):
        attack[t["id"]] = {"name": t["attack"]["technique_name"], "domain": dom}

# ---- CWE id -> name ----
cwe = {w["id"]: w["cwe"]["name"] for w in load_json("cwe/weaknesses.json")}

# ---- CAPEC ----
capec = load_json("capec/attack_patterns.json")

def res_attack(tid):
    a = attack.get(tid)
    return {"id": tid, "name": a["name"] if a else None, "domain": a["domain"] if a else None, "resolved": a is not None}

chains = []
for p in capec:
    atks = [res_attack(a["id"]) for a in p["source_derived"]["related_attack_techniques"]]
    cwes = [{"cwe_id": c, "name": cwe.get(c), "resolved": c in cwe} for c in p["source_derived"]["related_weaknesses_cwe"]]
    if not atks and not cwes:
        continue
    chains.append({"capec_id": p["id"], "capec_name": p["capec"]["name"],
                   "abstraction": p["capec"]["abstraction"], "typical_severity": p["capec"]["typical_severity"],
                   "weaknesses": cwes, "attack_techniques": atks})

# CWE -> ATT&CK index (via CAPEC)
cwe_to_attack = {}
for p in capec:
    atk_ids = [a["id"] for a in p["source_derived"]["related_attack_techniques"]]
    for c in p["source_derived"]["related_weaknesses_cwe"]:
        e = cwe_to_attack.setdefault(c, {"cwe_id": c, "cwe_name": cwe.get(c), "via_capec": set(), "attack_techniques": set()})
        e["via_capec"].add(p["id"]); e["attack_techniques"].update(atk_ids)
cwe_index = []
for c, e in sorted(cwe_to_attack.items(), key=lambda kv: int(kv[0].split("-")[1])):
    if not e["attack_techniques"]:
        continue
    cwe_index.append({"cwe_id": e["cwe_id"], "cwe_name": e["cwe_name"],
                      "via_capec": sorted(e["via_capec"]),
                      "attack_techniques": sorted(e["attack_techniques"])})

emit("cwe_capec_attack_chain", {
    "metadata": {"built_at_utc": NOW,
                 "description": "Weakness->pattern->technique chains built from CWE Related_Attack_Patterns, "
                                "CAPEC Related_Weaknesses, and CAPEC ATT&CK Taxonomy_Mappings. No analyst-invented links.",
                 "sources": ["CWE 4.14", "CAPEC 3.9", "MITRE ATT&CK v19.1 (enterprise/mobile/ics)"],
                 "counts": {"capec_chains": len(chains), "cwe_to_attack_rows": len(cwe_index)}},
    "chains": chains, "cwe_to_attack_index": cwe_index})

# ---- ATLAS <-> ATT&CK ----
maps = []
for fn, otype in (("mitre-atlas/techniques.yaml", "technique"), ("mitre-atlas/tactics.yaml", "tactic")):
    for o in load_yaml(fn):
        ref = o.get("atlas", {}).get("attck_reference") or {}
        aid = ref.get("id")
        if not aid:
            continue
        a = attack.get(aid)
        nm = o["atlas"].get("technique_name") or o["atlas"].get("tactic_name")
        maps.append({"atlas_id": o["id"], "atlas_name": nm, "object_type": otype,
                     "attack_id": aid, "attack_name": (a["name"] if a else None),
                     "attack_domain": (a["domain"] if a else "enterprise/unresolved"),
                     "relationship": "attack-alignment", "resolved_in_attack": a is not None,
                     "source": "ATLAS attck_reference"})
resolved = sum(1 for m in maps if m["resolved_in_attack"])
emit("attack_atlas_bridge", {
    "metadata": {"built_at_utc": NOW,
                 "description": "MITRE ATLAS technique/tactic to MITRE ATT&CK alignment from the ATLAS attck_reference field.",
                 "sources": ["MITRE ATLAS 5.6.0", "MITRE ATT&CK v19.1"],
                 "counts": {"mappings": len(maps), "resolved_in_attack": resolved, "unresolved": len(maps) - resolved}},
    "mappings": maps})

print(json.dumps({"cwe_capec_attack_chain": {"capec_chains": len(chains), "cwe_to_attack_rows": len(cwe_index)},
                  "attack_atlas_bridge": {"mappings": len(maps), "resolved": resolved}}, indent=2))
