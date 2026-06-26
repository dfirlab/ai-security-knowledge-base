#!/usr/bin/env python3
"""Rebuild NIST CSF 2.0 from OSCAL, EXCLUDING withdrawn CSF 1.1 entries (status=withdrawn)."""
import json, os, hashlib, datetime
import yaml
OUT="/tmp/akb2"; path="/tmp/src/oscal/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json"
NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(p):
    h=hashlib.sha256(); h.update(open(p,'rb').read()); return h.hexdigest()
def emit(folder,name,data):
    os.makedirs(f"{OUT}/{folder}",exist_ok=True)
    yaml.safe_dump(data,open(f"{OUT}/{folder}/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/{folder}/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/{folder}/{name}.json",'a').write("\n")
def prose(part):
    out=[]
    if part.get('prose'): out.append(part['prose'])
    for p in part.get('parts',[]):
        s=prose(p)
        if s: out.append(s)
    return "\n".join(out)
def pn(c,nm): return [p for p in c.get('parts',[]) if p.get('name')==nm]
def wd(c): return any(p.get('name')=='status' and p.get('value')=='withdrawn' for p in c.get('props',[]))
LIC="NIST — U.S. Government Work (public domain)"
def srcblk(cid,kind): return {"document_id":"NIST-CSF-2-0","document_title":"NIST Cybersecurity Framework 2.0","publisher":"NIST",
    "url":"https://www.nist.gov/cyberframework","version":"2.0","publication_date":"2024-02-26","license":LIC,"license_url":"https://www.nist.gov/",
    "page_start":None,"page_end":None,"section":f"{kind}/{cid}"}
cat=json.load(open(path))['catalog']
functions=[]; categories=[]; subcategories=[]; excluded=0
for f in cat['groups']:
    fid=f['id']
    functions.append({"id":fid,"source":srcblk(fid,"function"),
        "csf":{"function_id":fid,"function_name":f['title'],"object_type":"function"},
        "source_derived":{"description":"\n".join(prose(p) for p in pn(f,'statement')) or f['title']},
        "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
    for c in f.get('controls',[]):
        if wd(c):
            excluded+=1; excluded+=len(c.get('controls',[])); continue
        cid=c['id']
        categories.append({"id":cid,"source":srcblk(cid,"category"),
            "csf":{"category_id":cid,"category_name":c['title'],"function_id":fid,"object_type":"category"},
            "source_derived":{"description":"\n".join(prose(p) for p in pn(c,'statement')) or c['title']},
            "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
        for s in c.get('controls',[]):
            if wd(s): excluded+=1; continue
            sid=s['id']; exs=[]
            for ep in pn(s,'example'):
                if ep.get('parts'):
                    for sub in ep['parts']:
                        t=prose(sub)
                        if t: exs.append(t)
                elif ep.get('prose'): exs.append(ep['prose'])
            subcategories.append({"id":sid.upper(),"source":srcblk(sid.upper(),"subcategory"),
                "csf":{"subcategory_id":sid.upper(),"category_id":cid,"function_id":fid,"object_type":"subcategory"},
                "taxonomy":{"source_category_id":sid.upper(),"source_category_name":c['title'],"normalized_category":"","normalized_domain":["governance","csf"],"related_frameworks":[]},
                "source_derived":{"statement":"\n".join(prose(p) for p in pn(s,'statement')),"implementation_examples":exs,"informative_references":[]},
                "analyst_enrichment":{"mapped_800_53":[],"mapped_cis":[]},
                "quality":{"extraction_confidence":"high","requires_human_review":False,
                           "review_notes":"OLIR Informative References (to 800-53 etc.) not in OSCAL catalog; populate from NIST CPRT/OLIR."}})
emit("nist-csf-2-0","functions",functions); emit("nist-csf-2-0","categories",categories); emit("nist-csf-2-0","subcategories",subcategories)
counts={"functions":len(functions),"categories":len(categories),"subcategories":len(subcategories),"excluded_withdrawn_csf_1_1":excluded}
sm={"document_id":"NIST-CSF-2-0","document_title":"NIST Cybersecurity Framework 2.0","publisher":"NIST","url":"https://www.nist.gov/cyberframework",
    "version":"2.0","license":LIC,"canonical_repository":"https://github.com/usnistgov/oscal-content",
    "retrieval_url":"https://github.com/usnistgov/oscal-content/blob/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json",
    "retrieval_timestamp_utc":NOW,"retrieval_sha256":sha(path),"retrieval_size_bytes":os.path.getsize(path),"source_format":"oscal-catalog-json","counts":counts,
    "extraction_notes":"From official NIST OSCAL CSF catalog. The catalog mixes CSF 1.1 + 2.0; entries marked status=withdrawn (CSF 1.1) are EXCLUDED so this reflects CSF 2.0 only (6 functions, 22 categories, 106 subcategories). OLIR Informative References are published separately (NIST CPRT) and are NOT in this catalog."}
emit("nist-csf-2-0","source_metadata",sm)
open(f"{OUT}/nist-csf-2-0/extraction_report.md","w").write(
    f"# NIST CSF 2.0 Extraction Report\n\n- Source: usnistgov/oscal-content (OSCAL JSON)\n- Version: 2.0 (withdrawn CSF 1.1 entries excluded)\n- Retrieved: {NOW}\n- SHA256: {sm['retrieval_sha256']}\n\n## Counts\n"+
    "".join(f"- {k}: {v}\n" for k,v in counts.items())+"\n## Notes\n- The OSCAL catalog includes legacy CSF 1.1 entries flagged status=withdrawn; these are excluded.\n- OLIR informative references (CSF->800-53) are not in OSCAL; flagged for population from NIST CPRT.\n")
print(json.dumps(counts,indent=2))
