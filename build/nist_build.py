#!/usr/bin/env python3
"""Build NIST SP 800-53 Rev 5 and NIST CSF 2.0 from official OSCAL JSON catalogs."""
import json, os, hashlib, datetime
import yaml
OUT="/tmp/akb2"; B="/tmp/src/oscal/nist.gov"
NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(p):
    h=hashlib.sha256(); h.update(open(p,'rb').read()); return h.hexdigest()
def yd(o,p):
    yaml.safe_dump(o,open(p,'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
def jd(o,p):
    json.dump(o,open(p,'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(p,'a').write("\n")
def emit(folder,name,data):
    os.makedirs(f"{OUT}/{folder}",exist_ok=True); yd(data,f"{OUT}/{folder}/{name}.yaml"); jd(data,f"{OUT}/{folder}/{name}.json")
def prose(part):
    out=[]
    if part.get('prose'): out.append(part['prose'])
    for p in part.get('parts',[]):
        sub=prose(p)
        if sub: out.append(sub)
    return "\n".join(out)
def part_named(ctrl,nm):
    return [p for p in ctrl.get('parts',[]) if p.get('name')==nm]
def label(ctrl):
    nz=[p['value'] for p in ctrl.get('props',[]) if p['name']=='label' and p.get('class')!='zero-padded']
    if nz: return nz[0]
    any_=[p['value'] for p in ctrl.get('props',[]) if p['name']=='label']
    return any_[0] if any_ else ctrl['id'].upper()

def build_80053():
    path=f"{B}/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
    cat=json.load(open(path))['catalog']; ver=cat['metadata'].get('version')
    LIC="NIST — U.S. Government Work (public domain)"
    def srcblk(cid,kind): return {"document_id":"NIST-SP-800-53-R5","document_title":"NIST SP 800-53 Rev 5 — Security and Privacy Controls",
        "publisher":"NIST","url":"https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final","version":ver,"publication_date":None,
        "license":LIC,"license_url":"https://www.nist.gov/","page_start":None,"page_end":None,"section":f"{kind}/{cid}"}
    def links(ctrl): return [{"rel":l.get('rel'),"href":l.get('href','').lstrip('#')} for l in ctrl.get('links',[]) if l.get('rel') in ('related','incorporated-into','moved-to')]
    controls=[]; enhancements=[]
    for fam in cat['groups']:
        fid=fam['id'].upper(); fname=fam['title']
        for c in fam.get('controls',[]):
            lab=label(c)
            controls.append({"id":lab,"source":srcblk(lab,"control"),
                 "control":{"control_id":lab,"oscal_id":c['id'],"title":c['title'],"family_id":fid,"family_name":fname,"object_type":"control"},
                 "taxonomy":{"source_category_id":lab,"source_category_name":c['title'],"normalized_category":"","normalized_domain":["security-control"],"related_frameworks":[]},
                 "source_derived":{"statement":"\n".join(prose(p) for p in part_named(c,'statement')),
                                   "guidance":"\n".join(prose(p) for p in part_named(c,'guidance')),"related_controls":links(c)},
                 "analyst_enrichment":{"mapped_attack":[],"mapped_csf":[]},
                 "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
            for e in c.get('controls',[]):
                elab=label(e)
                enhancements.append({"id":elab,"source":srcblk(elab,"enhancement"),
                    "control":{"enhancement_id":elab,"oscal_id":e['id'],"title":e['title'],"parent_control_id":lab,"family_id":fid,"object_type":"control-enhancement"},
                    "source_derived":{"statement":"\n".join(prose(p) for p in part_named(e,'statement')),
                                      "guidance":"\n".join(prose(p) for p in part_named(e,'guidance')),"related_controls":links(e)},
                    "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
    baselines={}
    for bl in ("LOW","MODERATE","HIGH","PRIVACY"):
        pf=f"{B}/SP800-53/rev5/json/NIST_SP-800-53_rev5_{bl}-baseline_profile.json"; ids=[]
        try:
            prof=json.load(open(pf))['profile']
            for imp in prof.get('imports',[]):
                for inc in imp.get('include-controls',[]): ids+=inc.get('with-ids',[])
        except Exception: ids=[]
        baselines[bl.lower()]=sorted({i.upper() for i in ids})
    emit("nist-sp-800-53-r5","controls",controls); emit("nist-sp-800-53-r5","control_enhancements",enhancements); emit("nist-sp-800-53-r5","baselines",baselines)
    counts={"families":len(cat['groups']),"controls":len(controls),"control_enhancements":len(enhancements),
            "baseline_low":len(baselines['low']),"baseline_moderate":len(baselines['moderate']),"baseline_high":len(baselines['high']),"baseline_privacy":len(baselines['privacy'])}
    sm={"document_id":"NIST-SP-800-53-R5","document_title":"NIST SP 800-53 Rev 5 — Security and Privacy Controls","publisher":"NIST",
        "url":"https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final","version":ver,"license":LIC,"canonical_repository":"https://github.com/usnistgov/oscal-content",
        "retrieval_url":"https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
        "retrieval_timestamp_utc":NOW,"retrieval_sha256":sha(path),"retrieval_size_bytes":os.path.getsize(path),"source_format":"oscal-catalog-json","counts":counts,
        "extraction_notes":"From official NIST OSCAL content. Control IDs AC-1 / AC-2(1); statements/guidance flattened from OSCAL parts; baselines from OSCAL profiles."}
    emit("nist-sp-800-53-r5","source_metadata",sm)
    open(f"{OUT}/nist-sp-800-53-r5/extraction_report.md","w").write(
        f"# NIST SP 800-53 Rev 5 Extraction Report\n\n- Source: usnistgov/oscal-content (OSCAL JSON)\n- Version: {ver}\n- Retrieved: {NOW}\n- SHA256: {sm['retrieval_sha256']}\n\n## Counts\n"+
        "".join(f"- {k}: {v}\n" for k,v in counts.items())+"\n## Notes\n- IDs AC-1 / AC-2(1) preserved; baselines from OSCAL profiles.\n- mapped_attack/mapped_csf empty for normalized crosswalk.\n")
    return counts

def build_csf():
    path=f"{B}/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json"
    cat=json.load(open(path))['catalog']; ver="2.0"
    LIC="NIST — U.S. Government Work (public domain)"
    def srcblk(cid,kind): return {"document_id":"NIST-CSF-2-0","document_title":"NIST Cybersecurity Framework 2.0","publisher":"NIST",
        "url":"https://www.nist.gov/cyberframework","version":ver,"publication_date":"2024-02-26","license":LIC,"license_url":"https://www.nist.gov/",
        "page_start":None,"page_end":None,"section":f"{kind}/{cid}"}
    functions=[]; categories=[]; subcategories=[]
    for f in cat['groups']:
        fid=f['id']; functions.append({"id":fid,"source":srcblk(fid,"function"),
            "csf":{"function_id":fid,"function_name":f['title'],"object_type":"function"},
            "source_derived":{"description":"\n".join(prose(p) for p in part_named(f,'statement')) or f['title']},
            "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
        for c in f.get('controls',[]):
            cid=c['id']; categories.append({"id":cid,"source":srcblk(cid,"category"),
                "csf":{"category_id":cid,"category_name":c['title'],"function_id":fid,"object_type":"category"},
                "source_derived":{"description":"\n".join(prose(p) for p in part_named(c,'statement')) or c['title']},
                "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
            for s in c.get('controls',[]):
                sid=s['id']; exs=[]
                for ep in part_named(s,'example'):
                    if ep.get('parts'):
                        for sub in ep['parts']:
                            t=prose(sub)
                            if t: exs.append(t)
                    elif ep.get('prose'): exs.append(ep['prose'])
                subcategories.append({"id":sid.upper(),"source":srcblk(sid.upper(),"subcategory"),
                    "csf":{"subcategory_id":sid.upper(),"category_id":cid,"function_id":fid,"object_type":"subcategory"},
                    "taxonomy":{"source_category_id":sid.upper(),"source_category_name":c['title'],"normalized_category":"","normalized_domain":["governance","csf"],"related_frameworks":[]},
                    "source_derived":{"statement":"\n".join(prose(p) for p in part_named(s,'statement')),"implementation_examples":exs,"informative_references":[]},
                    "analyst_enrichment":{"mapped_800_53":[],"mapped_cis":[]},
                    "quality":{"extraction_confidence":"high","requires_human_review":False,
                               "review_notes":"OLIR Informative References (to 800-53 etc.) not in OSCAL catalog; populate from NIST CPRT/OLIR."}})
    emit("nist-csf-2-0","functions",functions); emit("nist-csf-2-0","categories",categories); emit("nist-csf-2-0","subcategories",subcategories)
    counts={"functions":len(functions),"categories":len(categories),"subcategories":len(subcategories)}
    sm={"document_id":"NIST-CSF-2-0","document_title":"NIST Cybersecurity Framework 2.0","publisher":"NIST","url":"https://www.nist.gov/cyberframework",
        "version":ver,"license":LIC,"canonical_repository":"https://github.com/usnistgov/oscal-content",
        "retrieval_url":"https://github.com/usnistgov/oscal-content/blob/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json",
        "retrieval_timestamp_utc":NOW,"retrieval_sha256":sha(path),"retrieval_size_bytes":os.path.getsize(path),"source_format":"oscal-catalog-json","counts":counts,
        "extraction_notes":"From official NIST OSCAL CSF 2.0 catalog. Functions->Categories->Subcategories with statements + implementation examples. OLIR references published separately (NIST CPRT) and NOT in this catalog."}
    emit("nist-csf-2-0","source_metadata",sm)
    open(f"{OUT}/nist-csf-2-0/extraction_report.md","w").write(
        f"# NIST CSF 2.0 Extraction Report\n\n- Source: usnistgov/oscal-content (OSCAL JSON)\n- Version: {ver}\n- Retrieved: {NOW}\n- SHA256: {sm['retrieval_sha256']}\n\n## Counts\n"+
        "".join(f"- {k}: {v}\n" for k,v in counts.items())+"\n## Notes\n- IDs GV.OC-01 etc. preserved; implementation examples captured.\n- OLIR informative references NOT in OSCAL; flagged for population from NIST CPRT.\n")
    return counts

if __name__=="__main__":
    print(json.dumps({"nist_800_53":build_80053(),"nist_csf_2_0":build_csf()},indent=2))
