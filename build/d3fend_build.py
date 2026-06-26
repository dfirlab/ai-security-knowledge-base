#!/usr/bin/env python3
"""Build MITRE D3FEND from the ontology TTL: defensive techniques (+ their digital
artifacts) and an inferred D3FEND<->ATT&CK mapping via shared digital artifacts
(D3FEND's own inference model), flagged requires_human_review."""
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
    v=g.value(u,RDFS.label); return str(v) if v else local(u)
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

# defensive techniques (subjects with d3fend-id)
def_subjects=[s for s in g.subjects(D3F['d3fend-id'],None)]
LIC="D3FEND — © The MITRE Corporation; used under the MITRE D3FEND Terms of Use"
def srcblk(did,name): return {"document_id":"MITRE-D3FEND","document_title":"MITRE D3FEND","publisher":"MITRE",
    "url":f"https://d3fend.mitre.org/technique/d3f:{name}","version":"ontology (src TTL)","publication_date":None,"license":LIC,
    "license_url":"https://d3fend.mitre.org/resources/legal/","page_start":None,"page_end":None,"section":f"technique/{did}"}
def_art={}; deftechs=[]
for s in def_subjects:
    did=str(g.value(s,D3F['d3fend-id'])); name=local(s); arts=artifacts_of(s)
    def_art[s]=set(a for _,a in arts)
    syn=[str(x) for x in g.objects(s,D3F['synonym'])]
    deftechs.append({"id":did,"source":srcblk(did,name),
        "d3fend":{"d3fend_id":did,"name":lbl(s),"object_type":local(g.value(s,RDFS.subClassOf) if False else s) and "defensive-technique","parents":named_parents(s)},
        "source_derived":{"definition":str(g.value(s,D3F['definition']) or ""),
                          "synonyms":syn,
                          "digital_artifacts":sorted({lbl(URIRef(a)) for _,a in arts})},
        "analyst_enrichment":{"counters_attack_inferred":[]},
        "quality":{"extraction_confidence":"high","requires_human_review":False,"review_notes":""}})
deftechs.sort(key=lambda x:x['id'])
emit("mitre-d3fend","defensive_techniques",deftechs)

# offensive (attack-id) -> artifacts
off_art={}
for s in g.subjects(D3F['attack-id'],None):
    aid=str(g.value(s,D3F['attack-id']))
    for _,a in artifacts_of(s):
        off_art.setdefault(a,set()).add(aid)

# ATT&CK id->name (enterprise)
attack_name={}
try:
    for t in json.load(open(f"{OUT}/mitre-attack-enterprise/techniques.json")):
        attack_name[t['id']]=t['attack']['technique_name']
except Exception: pass

# inferred D3FEND -> ATT&CK via shared artifact
maps=[]
for s in def_subjects:
    did=str(g.value(s,D3F['d3fend-id'])); dname=lbl(s)
    hits={}
    for a in def_art.get(s,()):
        for aid in off_art.get(a,()):
            hits.setdefault(aid,set()).add(lbl(URIRef(a)))
    for aid,arts in hits.items():
        base=aid.split('.')[0]
        maps.append({"d3fend_id":did,"d3fend_name":dname,"attack_id":aid,
                     "attack_name":attack_name.get(aid) or attack_name.get(base),
                     "shared_digital_artifacts":sorted(arts),
                     "relationship":"inferred-via-digital-artifact","requires_human_review":True})
maps.sort(key=lambda m:(m['d3fend_id'],m['attack_id']))
print("defensive_techniques:",len(deftechs),"| inferred D3->ATT&CK pairs:",len(maps),
      "| def_with_artifacts:",sum(1 for v in def_art.values() if v))

sm={"document_id":"MITRE-D3FEND","document_title":"MITRE D3FEND","publisher":"MITRE","url":"https://d3fend.mitre.org/",
    "version":"ontology source (d3fend-protege.ttl)","license":LIC,"canonical_repository":"https://github.com/d3fend/d3fend-ontology",
    "retrieval_url":"https://github.com/d3fend/d3fend-ontology/blob/master/src/ontology/d3fend-protege.ttl",
    "retrieval_timestamp_utc":NOW,"retrieval_sha256":sha(TTL),"retrieval_size_bytes":os.path.getsize(TTL),"source_format":"owl-ttl",
    "counts":{"defensive_techniques":len(deftechs),"inferred_attack_mappings":len(maps)},
    "extraction_notes":"D3FEND from the ontology source TTL. Defensive techniques + their digital artifacts are asserted. The D3FEND<->ATT&CK technique mapping is INFERRED via shared digital artifacts (D3FEND's own model: a defensive technique acts on an artifact that an ATT&CK technique produces/uses); every inferred row is flagged requires_human_review. The official curated export (d3fend-full-mappings) and the ATT&CK-Mitigations->D3FEND table are built artifacts not committed to the source repo; re-pin from d3fend.mitre.org when needed."}
emit("mitre-d3fend","source_metadata",sm)
open(f"{OUT}/mitre-d3fend/extraction_report.md","w").write(
    f"# MITRE D3FEND Extraction Report\n\n- Source: github.com/d3fend/d3fend-ontology (src/ontology/d3fend-protege.ttl)\n- Retrieved: {NOW}\n- SHA256: {sm['retrieval_sha256']}\n\n## Counts\n- defensive_techniques: {len(deftechs)}\n- inferred_attack_mappings: {len(maps)}\n\n## Notes\n- Defensive techniques + digital artifacts are asserted source data.\n- D3FEND<->ATT&CK is INFERRED via shared digital artifacts; all rows flagged requires_human_review.\n- Curated official mappings (d3fend-full-mappings, ATT&CK-Mitigations->D3FEND) are build artifacts not in the source repo.\n")
# stash maps for the normalized bridge step
json.dump(maps, open("/tmp/build/_d3fend_attack_inferred.json","w"))
