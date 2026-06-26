#!/usr/bin/env python3
"""Build OWASP Top 10 (Web) 2021 and OWASP API Security Top 10 2023 from the official
markdown sources (github.com/OWASP/Top10, github.com/OWASP/API-Security)."""
import os, re, json, datetime, hashlib, glob
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def emit(folder,name,data):
    os.makedirs(f"{OUT}/{folder}",exist_ok=True)
    yaml.safe_dump(data,open(f"{OUT}/{folder}/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/{folder}/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/{folder}/{name}.json",'a').write("\n")
def first_para(text, after=None):
    lines=text.split("\n"); start=0
    if after:
        for i,l in enumerate(lines):
            if after.lower() in l.lower() and l.strip().startswith("#"): start=i+1; break
    buf=[]
    for l in lines[start:]:
        s=l.strip()
        if not s:
            if buf: break
            continue
        if s.startswith("#") or s.startswith("|") or s.startswith("!["): 
            if buf: break
            continue
        buf.append(s)
    return " ".join(buf)
def cwes_from(text):
    out={}
    for m in re.finditer(r'CWE-(\d+)[:\s]+([^\]\[\(\)\n]+)', text):
        cid="CWE-"+m.group(1); nm=m.group(2).strip().rstrip('.')
        if cid not in out and len(nm)>2: out[cid]=nm
        elif cid not in out: out[cid]=""
    # also catch bare CWE-### with no name
    for m in re.finditer(r'CWE-(\d+)', text):
        out.setdefault("CWE-"+m.group(1),"")
    return [{"cwe_id":k,"name":v} for k,v in sorted(out.items(),key=lambda kv:int(kv[0].split('-')[1]))]

def build_web():
    folder="owasp-web-top-10-2021"; risks=[]
    for p in sorted(glob.glob("/tmp/src/owasp_md/web/A*_2021-*.md")):
        b=os.path.basename(p); m=re.match(r'A(\d+)_2021-(.+)\.md',b)
        if not m: continue
        num=int(m.group(1))
        if num==0 or num>10: continue
        rid=f"A{num:02d}:2021"; name=m.group(2).replace('_',' ')
        text=open(p,encoding='utf-8').read()
        # mapped CWEs: scope to the 'Mapped CWEs' section if present
        sec=text
        mm=re.search(r'#+\s*List of Mapped CWEs(.+?)(\n#+\s|\Z)', text, re.S|re.I)
        if mm: sec=mm.group(1)
        cwes=cwes_from(sec)
        risks.append({"id":rid,
            "source":{"document_id":"OWASP-TOP10-2021","document_title":"OWASP Top 10:2021","publisher":"OWASP",
                      "url":f"https://owasp.org/Top10/A{num:02d}_2021-{m.group(2)}/","version":"2021","publication_date":"2021-09-24",
                      "license":"CC BY-SA 4.0","license_url":"https://github.com/OWASP/Top10/blob/master/LICENSE.md","page_start":None,"page_end":None,"section":rid},
            "taxonomy":{"source_category_id":rid,"source_category_name":name,"normalized_category":"","normalized_domain":["application-security","web"],
                        "related_frameworks":[{"framework":"CWE","relationship":"mapped-cwe","id":c["cwe_id"]} for c in cwes]},
            "source_derived":{"summary":first_para(text,"Overview") or first_para(text),"description":first_para(text,"Description") or first_para(text,"Overview"),
                              "mapped_cwes":cwes,"references":[]},
            "analyst_enrichment":{"normalized_tags":[],"related_attack":[]},
            "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
    emit(folder,"risks",risks)
    sm={"document_id":"OWASP-TOP10-2021","document_title":"OWASP Top 10:2021","publisher":"OWASP","url":"https://owasp.org/Top10/",
        "version":"2021","license":"CC BY-SA 4.0","canonical_repository":"https://github.com/OWASP/Top10",
        "retrieval_timestamp_utc":NOW,"source_format":"markdown","counts":{"risks":len(risks),"total_mapped_cwes":sum(len(r['source_derived']['mapped_cwes']) for r in risks)},
        "extraction_notes":"From official OWASP/Top10 markdown (2021/docs/en). Mapped CWEs parsed from each category's 'List of Mapped CWEs' section."}
    emit(folder,"source_metadata",sm)
    open(f"{OUT}/{folder}/extraction_report.md","w").write(f"# OWASP Top 10:2021 Extraction Report\n\n- Source: github.com/OWASP/Top10 (2021/docs/en)\n- Retrieved: {NOW}\n\n## Counts\n- risks: {len(risks)}\n- total_mapped_cwes: {sm['counts']['total_mapped_cwes']}\n\n## Notes\n- IDs A01:2021..A10:2021; mapped CWEs from the official 'List of Mapped CWEs' section.\n")
    return sm['counts']

def build_api():
    folder="owasp-api-top-10-2023"; risks=[]
    order={'1':1,'2':2,'3':3,'4':4,'5':5,'6':6,'7':7,'8':8,'9':9,'a':10}
    for p in sorted(glob.glob("/tmp/src/owasp_md/api/0xa*.md")):
        b=os.path.basename(p); m=re.match(r'0xa([0-9a])-(.+)\.md',b)
        if not m: continue
        num=order[m.group(1)]; rid=f"API{num}:2023"; name=m.group(2).replace('-',' ').title()
        text=open(p,encoding='utf-8').read(); cwes=cwes_from(text)
        risks.append({"id":rid,
            "source":{"document_id":"OWASP-API-TOP10-2023","document_title":"OWASP API Security Top 10 2023","publisher":"OWASP",
                      "url":f"https://owasp.org/API-Security/editions/2023/en/0xa{m.group(1)}-{m.group(2)}/","version":"2023","publication_date":"2023-06-05",
                      "license":"CC BY-SA 4.0","license_url":"https://github.com/OWASP/API-Security/blob/master/LICENSE","page_start":None,"page_end":None,"section":rid},
            "taxonomy":{"source_category_id":rid,"source_category_name":name,"normalized_category":"","normalized_domain":["application-security","api"],
                        "related_frameworks":[{"framework":"CWE","relationship":"mapped-cwe","id":c["cwe_id"]} for c in cwes]},
            "source_derived":{"summary":first_para(text),"description":first_para(text),"mapped_cwes":cwes,"references":[]},
            "analyst_enrichment":{"normalized_tags":[],"related_attack":[]},
            "quality":{"extraction_confidence":"high","requires_human_review":bool(not cwes),"review_notes":"" if cwes else "source doc lists no CWEs for this category"}})
    emit(folder,"risks",risks)
    sm={"document_id":"OWASP-API-TOP10-2023","document_title":"OWASP API Security Top 10 2023","publisher":"OWASP","url":"https://owasp.org/API-Security/",
        "version":"2023","license":"CC BY-SA 4.0","canonical_repository":"https://github.com/OWASP/API-Security",
        "retrieval_timestamp_utc":NOW,"source_format":"markdown","counts":{"risks":len(risks),"total_mapped_cwes":sum(len(r['source_derived']['mapped_cwes']) for r in risks)},
        "extraction_notes":"From official OWASP/API-Security markdown (editions/2023/en). Mapped CWEs parsed from each risk doc; API6 lists none (flagged)."}
    emit(folder,"source_metadata",sm)
    open(f"{OUT}/{folder}/extraction_report.md","w").write(f"# OWASP API Security Top 10 2023 Extraction Report\n\n- Source: github.com/OWASP/API-Security (editions/2023/en)\n- Retrieved: {NOW}\n\n## Counts\n- risks: {len(risks)}\n- total_mapped_cwes: {sm['counts']['total_mapped_cwes']}\n\n## Notes\n- IDs API1:2023..API10:2023; mapped CWEs parsed from each doc.\n")
    return sm['counts']

if __name__=="__main__":
    print(json.dumps({"web":build_web(),"api":build_api()},indent=2))
