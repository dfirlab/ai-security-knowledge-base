#!/usr/bin/env python3
"""Build VERIS: enumerations (verisc-enum.json) + VERIS<->ATT&CK v19.1 mapping (official CSV)."""
import json, csv, os, datetime, hashlib
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(p):
    h=hashlib.sha256(); h.update(open(p,'rb').read()); return h.hexdigest()
def emit(folder,name,data):
    os.makedirs(f"{OUT}/{folder}",exist_ok=True)
    yaml.safe_dump(data,open(f"{OUT}/{folder}/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/{folder}/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/{folder}/{name}.json",'a').write("\n")
LIC="CC BY-SA"
def srcblk(sec): return {"document_id":"VERIS","document_title":"Vocabulary for Event Recording and Incident Sharing (VERIS)","publisher":"VERIS Community / Verizon",
    "url":"https://github.com/vz-risk/veris","version":"1.4.1","publication_date":None,"license":LIC,"license_url":"https://github.com/vz-risk/veris/blob/master/LICENSE","page_start":None,"page_end":None,"section":sec}
enum=json.load(open('/tmp/src/verisc-enum.json'))
enums=[{"id":f"veris-{axis}","source":srcblk(f"enumeration/{axis}"),
        "veris":{"axis":axis,"object_type":"enumeration"},
        "source_derived":{"enumeration":val},
        "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}} for axis,val in enum.items()]
emit("veris","enumerations",enums)
rows=[]
with open('/tmp/src/veris_attack.csv',encoding='utf-8') as f:
    for r in csv.DictReader(f):
        if not r.get('attack_object_id'): continue
        rows.append({"veris_capability_id":r['capability_id'],"veris_group":r['capability_group'],
                     "veris_description":r['capability_description'],"mapping_type":r['mapping_type'],
                     "attack_id":r['attack_object_id'],"attack_name":r['attack_object_name'],"attack_version":r['attack_version']})
emit("veris","attack_mapping",rows)
counts={"enumeration_axes":len(enums),"attack_mapping_rows":len(rows),"distinct_attack_techniques":len({r['attack_id'] for r in rows})}
sm={"document_id":"VERIS","document_title":"Vocabulary for Event Recording and Incident Sharing (VERIS)","publisher":"VERIS Community / Verizon",
    "url":"https://github.com/vz-risk/veris","version":"1.4.1","license":LIC,"canonical_repository":"https://github.com/vz-risk/veris",
    "retrieval_url":"https://github.com/vz-risk/veris/blob/master/mappings/veris-1.4.1_attack-19.1-enterprise.csv","retrieval_timestamp_utc":NOW,
    "retrieval_sha256":sha('/tmp/src/veris_attack.csv'),"source_format":"json+csv","counts":counts,
    "extraction_notes":"VERIS enumerations from verisc-enum.json. VERIS<->ATT&CK mapping from the official vz-risk/veris mappings file veris-1.4.1_attack-19.1-enterprise.csv (matches ATT&CK v19.1 used elsewhere in this repo)."}
emit("veris","source_metadata",sm)
open(f"{OUT}/veris/extraction_report.md","w").write(f"# VERIS Extraction Report\n\n- Source: github.com/vz-risk/veris (verisc-enum.json + mappings/veris-1.4.1_attack-19.1-enterprise.csv)\n- Retrieved: {NOW}\n- SHA256(mapping): {sm['retrieval_sha256']}\n\n## Counts\n"+"".join(f"- {k}: {v}\n" for k,v in counts.items())+"\n## Notes\n- Official VERIS->ATT&CK v19.1 mapping used; VERIS capability ids preserved.\n")
print(json.dumps(counts,indent=2))
