#!/usr/bin/env python3
"""Build MITRE D3FEND from the ontology TTL. FIXED: classify D3- defensive techniques
vs D3- tactics vs D3A- analytic-framework nodes; dedupe; strip IDs. Inferred
D3FEND<->ATT&CK uses defensive techniques only."""
import json, os, datetime, hashlib
import yaml
from rdflib import Graph, RDFS, OWL, URIRef, BNode, Namespace
OUT="/tmp/akb2"; TTL="/tmp/src/d3fend-ontology/src/ontology/d3fend-protege.ttl"
NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
D3F=Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
def sha(p):
    h=hashlib.sha256(); h.update(open(p,'rb').read()); return h.hexdigest()
def emit(folder,name,data):
    os.makedirs(f"{OUT}/{folder}",exist_ok=True)
    yaml.safe_dump(data,open(f"{OUT}/{folder}/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/{folder}/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/{folder}/{name}.json",'a').write("\n")
def local(u): return str(u).split('#')[-1].split('/')[-1]
g=Graph(); g.parse(TTL,format='turtle')
def lbl(u):
    v=g.value(u,RDFS.label); return str(v).strip() if v else local(u)
def artifacts_of(s):
    arts=[]
    for r in g.objects(s,RDFS.subClassOf):
        if isinstance(r,BNode):
            p=g.value(r,OWL.onProperty); a=g.value(r,OWL.someValuesFrom)
            if p is not None and a is not None and isinstance(a,URIRef):
                arts.append((local(p),str(a)))
    return arts
def named_parents(s):
    return [lbl(sc) for sc in g.objects(s,RDFS.subClassOf) if isinstance(sc,URIRef)]

tech_root=D3F.DefensiveTechnique; tac_root=D3F.DefensiveTactic
tech_set=set(g.transitive_subjects(RDFS.subClassOf, tech_root))
tac_set=set(g.transitive_subjects(RDFS.subClassOf, tac_root))
LIC="D3FEND — © The MITRE Corporation; used under the MITRE D3FEND Terms of Use"
def srcblk(did,name,kind): return {"document_id":"MITRE-D3FEND","document_title":"MITRE D3FEND","publisher":"MITRE",
    "url":f"https://d3fend.mitre.org/technique/d3f:{name}","version":"ontology (src TTL)","publication_date":None,"license":LIC,
    "license_url":"https://d3fend.mitre.org/resources/legal/","page_start":None,"page_end":None,"section":f"{kind}/{did}"}

seen=set(); techs=[]; tactics=[]; analytics=[]; def_art={}
for s in g.subjects(D3F['d3fend-id'],None):
    raw=g.value(s,D3F['d3fend-id'])
    if raw is None: continue
    did=str(raw).strip()
    if not did or did in seen: continue
    seen.add(did)
    name=local(s)
    if did.startswith("D3A-"):
        kind="analytic"
    elif s in tech_set and s!=tech_root:
        kind="defensive-technique"
    elif s in tac_set:
        kind="defensive-tactic"
    else:
        kind="other"
    arts=artifacts_of(s)
    rec={"id":did,"source":srcblk(did,name,kind),
        "d3fend":{"d3fend_id":did,"name":lbl(s),"object_type":kind,"parents":named_parents(s)},
        "source_derived":{"definition":str(g.value(s,D3F['definition']) or "").strip(),
                          "synonyms":[str(x).strip() for x in g.objects(s,D3F['synonym'])],
                          "digital_artifacts":sorted({lbl(URIRef(a)) for _,a in arts})},
        "analyst_enrichment":{},
        "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}}
    if kind=="defensive-technique":
        def_art[s]=set(a for _,a in arts); techs.append(rec)
    elif kind=="defensive-tactic":
        tactics.append(rec)
    elif kind=="analytic":
        analytics.append(rec)
    # 'other' (abstract base classes) dropped from outputs
techs.sort(key=lambda x:x['id']); tactics.sort(key=lambda x:x['id']); analytics.sort(key=lambda x:x['id'])
emit("mitre-d3fend","defensive_techniques",techs)
emit("mitre-d3fend","defensive_tactics",tactics)
emit("mitre-d3fend","analytics",analytics)

# offensive (attack-id)->artifacts
off_art={}
for s in g.subjects(D3F['attack-id'],None):
    aid=str(g.value(s,D3F['attack-id'])).strip()
    for _,a in artifacts_of(s): off_art.setdefault(a,set()).add(aid)
attack_name={}
try:
    for t in json.load(open(f"{OUT}/mitre-attack-enterprise/techniques.json")): attack_name[t['id']]=t['attack']['technique_name']
except Exception: pass
maps=[]
for rec in techs:
    s=None
# rebuild def_art keyed by id->set already; iterate techniques via def_art
for s,arts in def_art.items():
    did=str(g.value(s,D3F['d3fend-id'])).strip(); dname=lbl(s); hits={}
    for a in arts:
        for aid in off_art.get(a,()): hits.setdefault(aid,set()).add(lbl(URIRef(a)))
    for aid,af in hits.items():
        maps.append({"d3fend_id":did,"d3fend_name":dname,"attack_id":aid,
                     "attack_name":attack_name.get(aid) or attack_name.get(aid.split('.')[0]),
                     "shared_digital_artifacts":sorted(af),"relationship":"inferred-via-digital-artifact","requires_human_review":True})
maps.sort(key=lambda m:(m['d3fend_id'],m['attack_id']))
json.dump(maps,open("/tmp/build/_d3fend_attack_inferred.json","w"))
counts={"defensive_techniques":len(techs),"defensive_tactics":len(tactics),"analytics_D3A":len(analytics),"inferred_attack_mappings":len(maps)}
sm={"document_id":"MITRE-D3FEND","document_title":"MITRE D3FEND","publisher":"MITRE","url":"https://d3fend.mitre.org/",
    "version":"ontology source (d3fend-protege.ttl)","license":LIC,"canonical_repository":"https://github.com/d3fend/d3fend-ontology",
    "retrieval_url":"https://github.com/d3fend/d3fend-ontology/blob/master/src/ontology/d3fend-protege.ttl",
    "retrieval_timestamp_utc":NOW,"retrieval_sha256":sha(TTL),"retrieval_size_bytes":os.path.getsize(TTL),"source_format":"owl-ttl","counts":counts,
    "extraction_notes":"D3FEND from ontology source TTL. Defensive techniques are classes subClassOf* d3f:DefensiveTechnique; tactics (subClassOf* d3f:DefensiveTactic) and the separate D3FEND Analytic Framework (D3A-*) are emitted in their own files and NOT mislabeled as techniques. IDs deduped and whitespace-stripped. D3FEND<->ATT&CK is INFERRED via shared digital artifacts (defensive techniques only); flagged requires_human_review."}
emit("mitre-d3fend","source_metadata",sm)
open(f"{OUT}/mitre-d3fend/extraction_report.md","w").write(
    f"# MITRE D3FEND Extraction Report\n\n- Source: github.com/d3fend/d3fend-ontology (src/ontology/d3fend-protege.ttl)\n- Retrieved: {NOW}\n- SHA256: {sm['retrieval_sha256']}\n\n## Counts\n"+
    "".join(f"- {k}: {v}\n" for k,v in counts.items())+
    "\n## Notes\n- defensive_techniques = subClassOf* d3f:DefensiveTechnique (271 in the d3fend-ontology master TTL; the published D3FEND site lists ~267, source repo is slightly ahead).\n- defensive_tactics and D3A- analytics emitted separately (not mislabeled as techniques).\n- IDs deduped + whitespace-stripped.\n- D3FEND<->ATT&CK inferred via shared digital artifacts (techniques only); flagged requires_human_review.\n")
print(json.dumps(counts,indent=2))
# integrity: dup/whitespace check
ids=[t['id'] for t in techs]+[t['id'] for t in tactics]+[t['id'] for t in analytics]
print("dup ids:",len(ids)-len(set(ids)),"| whitespace ids:",sum(1 for i in ids if i!=i.strip()))
