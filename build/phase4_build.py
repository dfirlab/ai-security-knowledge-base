#!/usr/bin/env python3
"""Phase 4 synthesis:
 - normalized/unified_attack_defense_chain (NEW): ATLAS->ATT&CK->CAPEC->CWE->D3FEND->ATT&CK mitigations/detections->VERIS, per technique
 - extend crosswalk_matrix (mitre_attack + d3fend), control_mapping (mapped_attack + mapped_d3fend),
   purple_team_test_catalog (mapped_attack_techniques + d3fend_countermeasures) -- ADDITIVE only.
All ATT&CK links derive from the PUBLISHED ATLAS attck_reference; D3FEND links are the inferred-via-artifact set (flagged)."""
import json, os, re, datetime
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def L(p): return json.load(open(f"{OUT}/{p}"))
def emit(name,data):
    yaml.safe_dump(data,open(f"{OUT}/normalized/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/normalized/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/normalized/{name}.json",'a').write("\n")
def emit_both(folder,name,data):
    yaml.safe_dump(data,open(f"{OUT}/{folder}/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/{folder}/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/{folder}/{name}.json",'a').write("\n")

# ---- indexes ----
atlas2attack={}
for m in L("normalized/attack_atlas_bridge.json")["mappings"]:
    if m.get("attack_id"): atlas2attack.setdefault(m["atlas_id"],[]).append(m["attack_id"])
attack2atlas={}
for a,lst in atlas2attack.items():
    for t in lst: attack2atlas.setdefault(t,set()).add(a)
attack2d3=  {c["attack_id"]:c["d3fend_countermeasures"] for c in L("normalized/d3fend_attack_countermeasures.json")["countermeasures"]}
attack2capeccwe={}
for ch in L("normalized/cwe_capec_attack_chain.json")["chains"]:
    for a in ch["attack_techniques"]:
        if a.get("id"): attack2capeccwe.setdefault(a["id"],[]).append({"capec_id":ch["capec_id"],"cwes":[w["cwe_id"] for w in ch["weaknesses"]]})
attack2veris={}
for e in L("normalized/veris_attack_mapping.json")["mappings"]:
    attack2veris.setdefault(e["attack_id"],set()).add(e["veris_capability_id"])
ent={t["id"]:t for t in L("mitre-attack-enterprise/techniques.json")}
atlas_name={}
for m in L("normalized/attack_atlas_bridge.json")["mappings"]: atlas_name[m["atlas_id"]]=m["atlas_name"]

# ---- unified_attack_defense_chain ----
chains=[]
for tid,t in ent.items():
    atl=sorted(attack2atlas.get(tid,[]))
    cc=attack2capeccwe.get(tid,[])
    d3=attack2d3.get(tid,[])
    ve=sorted(attack2veris.get(tid,[]))
    if not (atl or cc or d3 or ve): continue
    chains.append({"attack_id":tid,"attack_name":t["attack"]["technique_name"],"tactics":t["attack"]["tactic_names"],
        "atlas":[{"atlas_id":a,"atlas_name":atlas_name.get(a)} for a in atl],
        "capec_cwe":cc,
        "d3fend_countermeasures":[{"d3fend_id":x["d3fend_id"],"name":x["d3fend_name"]} for x in d3],
        "attack_mitigations":[{"id":m["mitigation_id"],"name":m["title"]} for m in t["source_derived"]["mitigations"]],
        "attack_detections":[d["detector"] for d in t["source_derived"]["detections"]],
        "veris_capabilities":ve,
        "requires_human_review":bool(d3)})
chains.sort(key=lambda c:c["attack_id"])
emit("unified_attack_defense_chain",{"metadata":{"built_at_utc":NOW,
  "description":"Per ATT&CK technique: linked AI(ATLAS) risk, CAPEC pattern + CWE weakness, D3FEND countermeasure (inferred), ATT&CK mitigations + detections, and VERIS capability. Assembled from the normalized bridges; D3FEND links are inferred-via-artifact (requires_human_review). Authoritative ATT&CK->800-53/CIS control mapping (e.g., CTID Mappings Explorer) is a noted future add.",
  "sources":["ATLAS 5.6.0","ATT&CK v19.1","CAPEC 3.9","CWE 4.14","D3FEND","VERIS 1.4.1"],
  "counts":{"techniques_in_chain":len(chains),
            "with_atlas":sum(1 for c in chains if c['atlas']),"with_capec_cwe":sum(1 for c in chains if c['capec_cwe']),
            "with_d3fend":sum(1 for c in chains if c['d3fend_countermeasures']),"with_veris":sum(1 for c in chains if c['veris_capabilities'])}},
  "chains":chains})

# ---- helpers for additive enrichment ----
def atlas_ids_in(obj):
    return set(re.findall(r'AML\.T\d{4}(?:\.\d{3})?', json.dumps(obj)))
def attacks_for_atlas(aids):
    out=set()
    for a in aids: out.update(atlas2attack.get(a,[]))
    return sorted(out)
def insert_after(d, after_key, additions):
    nd={}
    for k,v in d.items():
        nd[k]=v
        if k==after_key:
            for ak,av in additions.items(): nd[ak]=av
    for ak,av in additions.items():
        if ak not in nd: nd[ak]=av
    return nd

# ---- crosswalk_matrix: add mitre_attack + d3fend per row ----
cw=L("normalized/crosswalk_matrix.json")
for row in cw["crosswalk"]:
    aids=atlas_ids_in(row.get("mitre_atlas",{}))
    atk=attacks_for_atlas(aids)
    d3=[]
    for a in atk: d3+= [x["d3fend_id"] for x in attack2d3.get(a,[])]
    newrow=insert_after(row,"mitre_atlas",{
        "mitre_attack":{"related_items":[{"technique_id":a,"name":ent.get(a,{}).get("attack",{}).get("technique_name")} for a in atk],"derivation":"via ATLAS attck_reference"},
        "d3fend":{"related_items":sorted(set(d3)),"derivation":"inferred via ATT&CK->D3FEND digital artifacts","requires_human_review":bool(d3)}})
    row.clear(); row.update(newrow)
emit("crosswalk_matrix",cw)

# ---- control_mapping: add mapped_attack + mapped_d3fend ----
cm=L("normalized/control_mapping.json")
for c in cm["controls"]:
    aids=atlas_ids_in(c.get("mapped_atlas",[]))
    atk=attacks_for_atlas(aids); d3=[]
    for a in atk: d3+=[x["d3fend_id"] for x in attack2d3.get(a,[])]
    newc=insert_after(c,"mapped_atlas",{
        "mapped_attack":[{"technique_id":a,"name":ent.get(a,{}).get("attack",{}).get("technique_name")} for a in atk],
        "mapped_d3fend":sorted(set(d3))})
    if d3: newc["requires_human_review"]=True
    c.clear(); c.update(newc)
emit("control_mapping",cm)

# ---- purple_team_test_catalog: add mapped_attack_techniques + d3fend_countermeasures ----
pt=L("normalized/purple_team_test_catalog.json")
key="purple_team_tests" if isinstance(pt,dict) else None
tests=pt[key] if key else pt
for t in tests:
    aids=atlas_ids_in(t.get("mapped_sources",[]))
    atk=attacks_for_atlas(aids); d3=[]
    for a in atk: d3+=[{"d3fend_id":x["d3fend_id"],"name":x["d3fend_name"]} for x in attack2d3.get(a,[])]
    add={"mapped_attack_techniques":[{"technique_id":a,"name":ent.get(a,{}).get("attack",{}).get("technique_name")} for a in atk],
         "d3fend_countermeasures":d3}
    nt=insert_after(t,"expected_defensive_signals",add)
    t.clear(); t.update(nt)
emit("purple_team_test_catalog", pt)

print(json.dumps({"unified_chain_techniques":len(chains),
   "crosswalk_rows_enriched":len(cw["crosswalk"]),"control_mapping_enriched":len(cm["controls"]),
   "purple_team_tests_enriched":len(tests)},indent=2))
