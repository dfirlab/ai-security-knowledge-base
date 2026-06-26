#!/usr/bin/env python3
"""Phase-2 normalized bridges:
 - normalized/d3fend_attack_countermeasures : ATT&CK technique -> D3FEND defensive techniques (inferred via shared digital artifacts; flagged)
 - normalized/control_framework_crosswalk   : CSF 2.0 backbone scaffold with 800-53/CIS slots (authoritative cross-maps require gated OLIR/CIS workbook -> flagged, not fabricated)
"""
import json, os, datetime
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def emit(name,data):
    yaml.safe_dump(data,open(f"{OUT}/normalized/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/normalized/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/normalized/{name}.json",'a').write("\n")

# ---- d3fend_attack_countermeasures (pivot inferred maps to ATT&CK-centric) ----
inferred=json.load(open("/tmp/build/_d3fend_attack_inferred.json"))
by_attack={}
for m in inferred:
    e=by_attack.setdefault(m['attack_id'],{"attack_id":m['attack_id'],"attack_name":m['attack_name'],"d3fend_countermeasures":[]})
    e["d3fend_countermeasures"].append({"d3fend_id":m['d3fend_id'],"d3fend_name":m['d3fend_name'],"shared_digital_artifacts":m['shared_digital_artifacts']})
cms=sorted(by_attack.values(), key=lambda x:x['attack_id'])
for c in cms: c["relationship"]="inferred-via-digital-artifact"; c["requires_human_review"]=True
emit("d3fend_attack_countermeasures",{
    "metadata":{"built_at_utc":NOW,
        "description":"ATT&CK technique -> D3FEND defensive techniques, inferred via D3FEND's shared-digital-artifact model. Every row requires_human_review; authoritative curated mappings are the official d3fend-full-mappings / ATT&CK-Mitigations->D3FEND exports.",
        "sources":["MITRE D3FEND (ontology TTL)","MITRE ATT&CK v19.1 Enterprise"],
        "counts":{"attack_techniques_with_countermeasures":len(cms),"total_inferred_pairs":len(inferred)}},
    "countermeasures":cms})

# ---- control_framework_crosswalk scaffold (CSF backbone) ----
csf=json.load(open(f"{OUT}/nist-csf-2-0/subcategories.json"))
n80=json.load(open(f"{OUT}/nist-sp-800-53-r5/controls.json"))
cis=json.load(open(f"{OUT}/cis-controls-v8-1/safeguards.json"))
rows=[]
for s in csf:
    rows.append({"csf_subcategory_id":s['id'],"csf_category_id":s['csf']['category_id'],"csf_function_id":s['csf']['function_id'],
                 "mapped_nist_800_53":[],"mapped_cis_v8_1":[],
                 "relationship":"unmapped","requires_human_review":True})
emit("control_framework_crosswalk",{
    "metadata":{"built_at_utc":NOW,
        "description":"Cross-walk scaffold keyed on NIST CSF 2.0 subcategories with empty 800-53 and CIS v8.1 mapping slots. Authoritative population requires the NIST CPRT/OLIR informative-reference export (CSF<->800-53) and the CIS Controls v8.1 mapping workbook (CIS<->CSF/800-53), both of which are gated/separate and were NOT fabricated.",
        "frameworks_indexed":{"nist_csf_2_0_subcategories":len(csf),"nist_800_53_controls":len(n80),"cis_v8_1_safeguards":len(cis)},
        "status":"scaffold-pending-authoritative-mappings"},
    "crosswalk":rows})
print(json.dumps({"d3fend_attack_countermeasures":{"attack_techniques":len(cms)},
                  "control_framework_crosswalk":{"csf_rows":len(rows)}},indent=2))
