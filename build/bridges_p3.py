#!/usr/bin/env python3
"""Phase-3 bridges: normalized/owasp_cwe_mapping and normalized/veris_attack_mapping."""
import json, os, datetime
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def emit(name,data):
    yaml.safe_dump(data,open(f"{OUT}/normalized/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/normalized/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/normalized/{name}.json",'a').write("\n")
cwe_names={w['id']:w['cwe']['name'] for w in json.load(open(f"{OUT}/cwe/weaknesses.json"))}
mappings=[]; cwe_to_owasp={}
for fam,fpath in [("web","owasp-web-top-10-2021"),("api","owasp-api-top-10-2023")]:
    for r in json.load(open(f"{OUT}/{fpath}/risks.json")):
        cwes=[{"cwe_id":c["cwe_id"],"name":c["name"] or cwe_names.get(c["cwe_id"]),"resolved_in_cwe":c["cwe_id"] in cwe_names} for c in r["source_derived"]["mapped_cwes"]]
        mappings.append({"owasp_id":r["id"],"owasp_name":r["taxonomy"]["source_category_name"],"framework":fam,"cwes":cwes})
        for c in cwes:
            cwe_to_owasp.setdefault(c["cwe_id"],{"cwe_id":c["cwe_id"],"cwe_name":cwe_names.get(c["cwe_id"]),"owasp":[]})["owasp"].append(r["id"])
emit("owasp_cwe_mapping",{"metadata":{"built_at_utc":NOW,"description":"OWASP Top 10 (Web 2021) and API Top 10 2023 risks mapped to CWE, from each risk's official mapped-CWE list.",
    "sources":["OWASP Top 10:2021","OWASP API Security Top 10 2023","CWE 4.14"],
    "counts":{"owasp_rows":len(mappings),"distinct_cwes":len(cwe_to_owasp)}},
    "mappings":mappings,"cwe_to_owasp_index":sorted(cwe_to_owasp.values(),key=lambda x:int(x["cwe_id"].split("-")[1]))})

# veris -> attack (resolve names against our ATT&CK enterprise set)
attack={}
for t in json.load(open(f"{OUT}/mitre-attack-enterprise/techniques.json")): attack[t['id']]=t['attack']['technique_name']
vrows=json.load(open(f"{OUT}/veris/attack_mapping.json"))
edges=[{"veris_capability_id":r["veris_capability_id"],"veris_group":r["veris_group"],"attack_id":r["attack_id"],
        "attack_name":r["attack_name"],"resolved_in_attack":(r["attack_id"] in attack or r["attack_id"].split('.')[0] in attack),
        "mapping_type":r["mapping_type"]} for r in vrows]
res=sum(1 for e in edges if e["resolved_in_attack"])
emit("veris_attack_mapping",{"metadata":{"built_at_utc":NOW,"description":"VERIS capability -> MITRE ATT&CK technique, from the official vz-risk/veris v1.4.1 -> ATT&CK v19.1 mapping.",
    "sources":["VERIS 1.4.1","MITRE ATT&CK v19.1 Enterprise"],"counts":{"edges":len(edges),"resolved_in_attack":res,"unresolved":len(edges)-res}},
    "mappings":edges})
print(json.dumps({"owasp_cwe_mapping":{"rows":len(mappings),"distinct_cwes":len(cwe_to_owasp)},"veris_attack_mapping":{"edges":len(edges),"resolved":res}},indent=2))
