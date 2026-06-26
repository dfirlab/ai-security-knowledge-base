#!/usr/bin/env python3
"""OWASP Top 10 (Web) 2021 + API Security Top 10 2023 from official markdown.
Fixed: full CWE names resolved from the CWE catalog; authoritative API titles."""
import os, re, json, datetime, glob
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
CWE_NAMES={w['id']:w['cwe']['name'] for w in json.load(open(f"{OUT}/cwe/weaknesses.json"))}
API_TITLES={1:"Broken Object Level Authorization",2:"Broken Authentication",3:"Broken Object Property Level Authorization",
 4:"Unrestricted Resource Consumption",5:"Broken Function Level Authorization",6:"Unrestricted Access to Sensitive Business Flows",
 7:"Server-Side Request Forgery",8:"Security Misconfiguration",9:"Improper Inventory Management",10:"Unsafe Consumption of APIs"}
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
    ids={}
    for m in re.finditer(r'\[CWE-(\d+):?\s+([^\]\n]+?)\]', text):   # bracketed with name
        ids.setdefault("CWE-"+m.group(1), m.group(2).strip())
    for m in re.finditer(r'CWE-(\d+)', text):                       # bare fallback
        ids.setdefault("CWE-"+m.group(1), "")
    out=[]
    for cid in sorted(ids, key=lambda k:int(k.split('-')[1])):
        out.append({"cwe_id":cid, "name":CWE_NAMES.get(cid) or ids[cid]})   # prefer canonical CWE title
    return out
def risk_obj(rid,name,url,docid,doctitle,ver,date,domain,text,cwes,low_review=False):
    return {"id":rid,
      "source":{"document_id":docid,"document_title":doctitle,"publisher":"OWASP","url":url,"version":ver,"publication_date":date,
                "license":"CC BY-SA 4.0","license_url":"https://owasp.org/","page_start":None,"page_end":None,"section":rid},
      "taxonomy":{"source_category_id":rid,"source_category_name":name,"normalized_category":"","normalized_domain":["application-security", domain],
                  "related_frameworks":[{"framework":"CWE","relationship":"mapped-cwe","id":c["cwe_id"]} for c in cwes]},
      "source_derived":{"summary":first_para(text,"Overview") or first_para(text),"description":first_para(text,"Description") or first_para(text,"Overview"),
                        "mapped_cwes":cwes,"references":[]},
      "analyst_enrichment":{"normalized_tags":[],"related_attack":[]},
      "quality":{"extraction_confidence":"high","requires_human_review":low_review,"review_notes":"" if not low_review else "source doc lists no CWEs for this category"}}
def build_web():
    risks=[]
    for p in sorted(glob.glob("/tmp/src/owasp_md/web/A*_2021-*.md")):
        b=os.path.basename(p); m=re.match(r'A(\d+)_2021-(.+)\.md',b); num=int(m.group(1))
        if num==0 or num>10: continue
        text=open(p,encoding='utf-8').read()
        sec=text; mm=re.search(r'#+\s*List of Mapped CWEs(.+?)(\n#+\s|\Z)', text, re.S|re.I)
        if mm: sec=mm.group(1)
        risks.append(risk_obj(f"A{num:02d}:2021",m.group(2).replace('_',' '),
            f"https://owasp.org/Top10/A{num:02d}_2021-{m.group(2)}/","OWASP-TOP10-2021","OWASP Top 10:2021","2021","2021-09-24","web",text,cwes_from(sec)))
    emit("owasp-web-top-10-2021","risks",risks)
    c={"risks":len(risks),"total_mapped_cwes":sum(len(r['source_derived']['mapped_cwes']) for r in risks)}
    emit("owasp-web-top-10-2021","source_metadata",{"document_id":"OWASP-TOP10-2021","document_title":"OWASP Top 10:2021","publisher":"OWASP","url":"https://owasp.org/Top10/","version":"2021","license":"CC BY-SA 4.0","canonical_repository":"https://github.com/OWASP/Top10","retrieval_timestamp_utc":NOW,"source_format":"markdown","counts":c,"extraction_notes":"From OWASP/Top10 markdown (2021/docs/en). Mapped CWEs from each category's 'List of Mapped CWEs'; names resolved to canonical CWE titles."})
    open(f"{OUT}/owasp-web-top-10-2021/extraction_report.md","w").write(f"# OWASP Top 10:2021 Extraction Report\n\n- Source: github.com/OWASP/Top10 (2021/docs/en)\n- Retrieved: {NOW}\n\n## Counts\n- risks: {c['risks']}\n- total_mapped_cwes: {c['total_mapped_cwes']}\n\n## Notes\n- IDs A01:2021..A10:2021; CWE names resolved to canonical CWE titles.\n")
    return c
def build_api():
    risks=[]; order={'1':1,'2':2,'3':3,'4':4,'5':5,'6':6,'7':7,'8':8,'9':9,'a':10}
    for p in sorted(glob.glob("/tmp/src/owasp_md/api/0xa*.md")):
        b=os.path.basename(p); m=re.match(r'0xa([0-9a])-(.+)\.md',b); num=order[m.group(1)]
        text=open(p,encoding='utf-8').read(); cwes=cwes_from(text)
        risks.append(risk_obj(f"API{num}:2023",API_TITLES[num],
            f"https://owasp.org/API-Security/editions/2023/en/0xa{m.group(1)}-{m.group(2)}/","OWASP-API-TOP10-2023","OWASP API Security Top 10 2023","2023","2023-06-05","api",text,cwes,low_review=bool(not cwes)))
    emit("owasp-api-top-10-2023","risks",risks)
    c={"risks":len(risks),"total_mapped_cwes":sum(len(r['source_derived']['mapped_cwes']) for r in risks)}
    emit("owasp-api-top-10-2023","source_metadata",{"document_id":"OWASP-API-TOP10-2023","document_title":"OWASP API Security Top 10 2023","publisher":"OWASP","url":"https://owasp.org/API-Security/","version":"2023","license":"CC BY-SA 4.0","canonical_repository":"https://github.com/OWASP/API-Security","retrieval_timestamp_utc":NOW,"source_format":"markdown","counts":c,"extraction_notes":"From OWASP/API-Security markdown (editions/2023/en). Authoritative API titles; CWE names canonical; API6 lists none (flagged)."})
    open(f"{OUT}/owasp-api-top-10-2023/extraction_report.md","w").write(f"# OWASP API Security Top 10 2023 Extraction Report\n\n- Source: github.com/OWASP/API-Security (editions/2023/en)\n- Retrieved: {NOW}\n\n## Counts\n- risks: {c['risks']}\n- total_mapped_cwes: {c['total_mapped_cwes']}\n\n## Notes\n- IDs API1:2023..API10:2023 with official titles; CWE names canonical.\n")
    return c
if __name__=="__main__":
    print(json.dumps({"web":build_web(),"api":build_api()},indent=2))
