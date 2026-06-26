#!/usr/bin/env python3
"""Assemble CIS Controls v8.1 BASE catalog (18 controls / 153 safeguards) from the
official v8.1 safeguard metadata embedded in the in-repo CIS AI LLM companion guide
extraction. Base fields only (AI-specific guidance dropped)."""
import yaml, json, os, datetime, hashlib
OUT="/tmp/akb2"; SRC=f"{OUT}/cis-controls-v8-1-ai-llm/safeguards.yaml"
NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def emit(folder,name,data):
    os.makedirs(f"{OUT}/{folder}",exist_ok=True)
    yaml.safe_dump(data,open(f"{OUT}/{folder}/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/{folder}/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/{folder}/{name}.json",'a').write("\n")
sg=yaml.safe_load(open(SRC))
LIC="CIS Controls v8.1 — © Center for Internet Security; used under CIS Controls Terms of Use"
def srcblk(sid): return {"document_id":"CIS-CONTROLS-V8-1","document_title":"CIS Critical Security Controls v8.1","publisher":"Center for Internet Security",
    "url":"https://www.cisecurity.org/controls/v8-1","version":"8.1","publication_date":None,"license":LIC,"license_url":"https://www.cisecurity.org/controls/v8-1","page_start":None,"page_end":None,"section":f"safeguard/{sid}"}
controls={}; safeguards=[]
for s in sg:
    cid=s['cis_control_id']; controls.setdefault(cid, s['cis_control_name'])
    safeguards.append({"id":f"CIS-V8.1-{s['safeguard_id']}","source":srcblk(s['safeguard_id']),
        "cis":{"safeguard_id":s['safeguard_id'],"safeguard_title":s['safeguard_title'],"cis_control_id":cid,"cis_control_name":s['cis_control_name'],
               "asset_type":s.get('asset_type'),"security_function":s.get('security_function'),"implementation_group":s.get('implementation_group',[]),"object_type":"safeguard"},
        "taxonomy":{"source_category_id":s['safeguard_id'],"source_category_name":s['safeguard_title'],"normalized_category":"","normalized_domain":["security-control","cis"],"related_frameworks":[]},
        "source_derived":{"description":s.get('description','')},
        "analyst_enrichment":{"mapped_attack":[],"mapped_csf":[],"mapped_800_53":[]},
        "quality":{"extraction_confidence":"high","requires_human_review":False,
                   "review_notes":"Base v8.1 safeguard metadata sourced via the CIS AI LLM Companion Guide extraction; re-pin to the official CIS Controls v8.1 workbook (registration-gated) to confirm verbatim text."}})
controls_list=[{"id":f"CIS-V8.1-C{cid}","cis":{"cis_control_id":cid,"cis_control_name":nm,"object_type":"control"},"source":srcblk(cid)} for cid,nm in sorted(controls.items())]
safeguards.sort(key=lambda s:(int(s['cis']['cis_control_id']), [int(x) for x in s['cis']['safeguard_id'].split('.')]))
emit("cis-controls-v8-1","controls",controls_list)
emit("cis-controls-v8-1","safeguards",safeguards)
counts={"controls":len(controls_list),"safeguards":len(safeguards),
        "IG1":sum(1 for s in safeguards if 'IG1' in s['cis']['implementation_group']),
        "IG2":sum(1 for s in safeguards if 'IG2' in s['cis']['implementation_group']),
        "IG3":sum(1 for s in safeguards if 'IG3' in s['cis']['implementation_group'])}
sm={"document_id":"CIS-CONTROLS-V8-1","document_title":"CIS Critical Security Controls v8.1","publisher":"Center for Internet Security",
    "url":"https://www.cisecurity.org/controls/v8-1","version":"8.1","license":LIC,
    "retrieval_url":"https://www.cisecurity.org/controls/v8-1 (full workbook registration-gated)","retrieval_timestamp_utc":NOW,"source_format":"assembled-from-companion-guide","counts":counts,
    "extraction_notes":"CIS v8.1 base catalog assembled from the official v8.1 safeguard metadata embedded in the CIS AI LLM Companion Guide extraction already in this repo (covers all 18 controls / 153 safeguards with official descriptions, asset type, security function, IG). The full CIS workbook download is registration-gated; re-pin recommended. AI-specific guidance lives in the cis-controls-v8-1-ai-* folders."}
emit("cis-controls-v8-1","source_metadata",sm)
open(f"{OUT}/cis-controls-v8-1/extraction_report.md","w").write(
    f"# CIS Controls v8.1 (base) Extraction Report\n\n- Source: official v8.1 safeguard metadata embedded in CIS AI LLM Companion Guide extraction (in-repo)\n- Version: 8.1\n- Retrieved: {NOW}\n\n## Counts\n"+
    "".join(f"- {k}: {v}\n" for k,v in counts.items())+"\n## Notes\n- 18 controls / 153 safeguards with official descriptions, asset type, security function, IG.\n- Full CIS workbook is registration-gated; flagged for verbatim re-pin.\n- Cross-framework mappings (to CSF/800-53/ATT&CK) left empty pending authoritative CIS mapping workbook.\n")
print(json.dumps(counts,indent=2))
