#!/usr/bin/env python3
"""Build CAPEC (from mitre/cti STIX 2.1) and CWE (from official MITRE XML, via the
cwe2 package redistribution of cwec_v4.14.xml) into the repo universal schema.
Deterministic; excludes Deprecated/Obsolete entries."""
import json, os, hashlib, datetime, re
import yaml
import lxml.etree as ET

OUT = "/tmp/akb"
RETRIEVED = datetime.datetime.now(datetime.timezone.utc).isoformat()
CAPEC_STIX = "/tmp/src/cti/capec/2.1/stix-capec.json"
CWE_XML = "/sessions/wonderful-focused-thompson/.local/lib/python3.10/site-packages/cwe2/database_v49/cwec_v4.14.xml"


def yaml_dump(o, p):
    with open(p, "w", encoding="utf-8") as f:
        yaml.safe_dump(o, f, sort_keys=False, allow_unicode=True, default_flow_style=False, width=4096)

def json_dump(o, p):
    with open(p, "w", encoding="utf-8") as f:
        json.dump(o, f, ensure_ascii=False, indent=2); f.write("\n")

def emit(folder, name, data):
    os.makedirs(os.path.join(OUT, folder), exist_ok=True)
    yaml_dump(data, os.path.join(OUT, folder, name + ".yaml"))
    json_dump(data, os.path.join(OUT, folder, name + ".json"))

def sha256(p):
    h = hashlib.sha256(); h.update(open(p, "rb").read()); return h.hexdigest()

def first_sentence(t):
    if not t: return ""
    t = t.strip().split("\n")[0]
    for s in (". ", "! ", "? "):
        if s in t: return t.split(s)[0].strip() + "."
    return t


# ============================ CAPEC ============================
def build_capec():
    objs = json.load(open(CAPEC_STIX, encoding="utf-8"))["objects"]
    by_id = {o["id"]: o for o in objs}
    aps = [o for o in objs if o["type"] == "attack-pattern"]

    def capec_id(o):
        for r in o.get("external_references", []):
            if r.get("source_name") == "capec" and r.get("external_id"):
                return r["external_id"], r.get("url", "")
        return None, ""

    # release version = max x_capec_version
    def vt(v):
        try: return tuple(int(x) for x in str(v).split("."))
        except Exception: return (0,)
    release = max((o.get("x_capec_version", "0") for o in aps), key=vt, default="0")

    # mitigations via relationships (course-of-action -> attack-pattern)
    coa = {o["id"]: o for o in objs if o["type"] == "course-of-action"}
    mit_for = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
            s, t = o.get("source_ref"), o.get("target_ref")
            if s in coa and t:
                c = coa[s]
                mit_for.setdefault(t, []).append(c.get("description", "") or c.get("name", ""))

    def refs_block(o):
        cwe, attack, wasc, owasp, biblio = [], [], [], [], []
        for r in o.get("external_references", []):
            sn = r.get("source_name"); eid = r.get("external_id", ""); url = r.get("url", "")
            if sn == "cwe": cwe.append(eid)
            elif sn == "ATTACK": attack.append({"id": eid if eid.startswith("T") else "T" + eid, "url": url})
            elif sn == "WASC": wasc.append({"id": eid, "url": url})
            elif sn == "OWASP Attacks": owasp.append({"name": r.get("description", ""), "url": url})
            elif sn in ("reference_from_CAPEC", "capec"): 
                if sn == "reference_from_CAPEC":
                    biblio.append({"source_name": sn, "description": r.get("description", ""), "url": url, "external_id": eid})
        return cwe, attack, wasc, owasp, biblio

    def reflist(o, key):
        out = []
        for sid in o.get(key, []):
            t = by_id.get(sid)
            if t:
                cid, _ = capec_id(t)
                if cid: out.append(cid)
        return out

    ACTIVE = lambda o: o.get("x_capec_status") not in ("Deprecated", "Obsolete")
    patterns = []
    for o in sorted([a for a in aps if ACTIVE(a)], key=lambda x: int((capec_id(x)[0] or "CAPEC-0").split("-")[1])):
        cid, url = capec_id(o)
        if not cid: continue
        cwe, attack, wasc, owasp, biblio = refs_block(o)
        cons = []
        for c in o.get("x_capec_consequences", []) if isinstance(o.get("x_capec_consequences"), list) else []:
            cons.append(c)
        patterns.append({
            "id": cid,
            "source": {"document_id": "CAPEC", "document_title": "Common Attack Pattern Enumeration and Classification",
                       "publisher": "MITRE", "url": url or f"https://capec.mitre.org/data/definitions/{cid.split('-')[1]}.html",
                       "version": release, "publication_date": None, "license": "CAPEC Terms of Use",
                       "license_url": "https://capec.mitre.org/about/termsofuse.html",
                       "page_start": None, "page_end": None, "section": cid},
            "capec": {"capec_id": cid, "name": o.get("name"), "abstraction": o.get("x_capec_abstraction"),
                      "status": o.get("x_capec_status"), "likelihood_of_attack": o.get("x_capec_likelihood_of_attack"),
                      "typical_severity": o.get("x_capec_typical_severity"), "domains": o.get("x_capec_domains", []),
                      "stix_id": o["id"], "pattern_version": o.get("x_capec_version")},
            "taxonomy": {"source_category_id": cid, "source_category_name": o.get("name"),
                         "normalized_category": "", "normalized_domain": ["attack-pattern"],
                         "related_frameworks": ([{"framework": "MITRE ATT&CK", "relationship": "taxonomy-mapping", "id": a["id"], "url": a["url"]} for a in attack]
                                                 + [{"framework": "CWE", "relationship": "related-weakness", "id": c} for c in cwe])},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""),
                               "prerequisites": o.get("x_capec_prerequisites", []), "skills_required": o.get("x_capec_skills_required", {}),
                               "resources_required": o.get("x_capec_resources_required", []), "consequences": cons,
                               "execution_flow": o.get("x_capec_execution_flow", ""), "example_instances": o.get("x_capec_example_instances", []),
                               "related_weaknesses_cwe": cwe, "related_attack_techniques": attack,
                               "child_of": reflist(o, "x_capec_child_of_refs"), "parent_of": reflist(o, "x_capec_parent_of_refs"),
                               "can_precede": reflist(o, "x_capec_can_precede_refs"),
                               "mitigations": mit_for.get(o["id"], []),
                               "other_taxonomies": {"WASC": wasc, "OWASP_Attacks": owasp},
                               "references": biblio},
            "analyst_enrichment": {"normalized_tags": [], "related_atlas": []},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    emit("capec", "attack_patterns", patterns)

    counts = {"attack_patterns_active": len(patterns),
              "attack_patterns_total_in_stix": len(aps),
              "with_cwe_mapping": sum(1 for p in patterns if p["source_derived"]["related_weaknesses_cwe"]),
              "with_attack_mapping": sum(1 for p in patterns if p["source_derived"]["related_attack_techniques"])}
    sm = {"document_id": "CAPEC", "document_title": "Common Attack Pattern Enumeration and Classification",
          "publisher": "MITRE", "url": "https://capec.mitre.org/", "version": release, "publication_date": None,
          "license": "CAPEC Terms of Use", "license_url": "https://capec.mitre.org/about/termsofuse.html",
          "canonical_repository": "https://github.com/mitre/cti",
          "retrieval_url": "https://github.com/mitre/cti/blob/master/capec/2.1/stix-capec.json",
          "retrieval_timestamp_utc": RETRIEVED, "retrieval_sha256": sha256(CAPEC_STIX),
          "retrieval_size_bytes": os.path.getsize(CAPEC_STIX), "source_format": "stix-2.1-json", "counts": counts,
          "extraction_notes": ("CAPEC from the official MITRE CTI STIX 2.1 bundle (capec/2.1/stix-capec.json). "
                               "Deprecated/Obsolete patterns excluded. CWE and ATT&CK mappings taken from "
                               "external_references (source_name 'cwe' and 'ATTACK'). CAPEC Views/Categories are "
                               "not present in the STIX bundle (they ship in the CAPEC XML distribution).")}
    emit("capec", "source_metadata", sm)
    with open(os.path.join(OUT, "capec", "extraction_report.md"), "w") as f:
        f.write("# CAPEC Extraction Report\n\n- Source: https://github.com/mitre/cti (capec/2.1/stix-capec.json)\n"
                f"- CAPEC version: {release}\n- Retrieved (UTC): {RETRIEVED}\n- SHA256: {sm['retrieval_sha256']}\n\n"
                "## Object counts\n" + "".join(f"- {k}: {v}\n" for k, v in counts.items()) +
                "\n## Notes\n- IDs preserved (CAPEC-###). CWE/ATT&CK mappings from external_references.\n"
                "- Deprecated/Obsolete excluded. Views/Categories ship only in the CAPEC XML, not STIX.\n")
    return {"capec": counts, "release": release}


# ============================ CWE ============================
def build_cwe():
    tree = ET.parse(CWE_XML); root = tree.getroot()
    NS = root.tag.split("}")[0].strip("{")
    catalog_version = root.attrib.get("Version", "")
    def q(tag): return f"{{{NS}}}{tag}"
    def txt(el):
        return re.sub(r"\s+", " ", "".join(el.itertext())).strip() if el is not None else ""

    LICENSE = "CWE Terms of Use"
    LICENSE_URL = "https://cwe.mitre.org/about/termsofuse.html"
    def src(cwe_id, kind):
        num = cwe_id.split("-")[1]
        url = (f"https://cwe.mitre.org/data/definitions/{num}.html")
        return {"document_id": "CWE", "document_title": "Common Weakness Enumeration", "publisher": "MITRE",
                "url": url, "version": catalog_version, "publication_date": None, "license": LICENSE,
                "license_url": LICENSE_URL, "page_start": None, "page_end": None, "section": cwe_id}

    Wnode = root.find(q("Weaknesses"))
    ACTIVE = lambda st: st not in ("Deprecated", "Obsolete")
    weaknesses = []
    for w in Wnode:
        st = w.attrib.get("Status", "")
        if not ACTIVE(st): continue
        cid = "CWE-" + w.attrib["ID"]
        desc = txt(w.find(q("Description")))
        ext = txt(w.find(q("Extended_Description")))
        rel = []
        rw = w.find(q("Related_Weaknesses"))
        if rw is not None:
            for r in rw:
                rel.append({"nature": r.attrib.get("Nature"), "cwe_id": "CWE-" + r.attrib.get("CWE_ID", ""), "view_id": r.attrib.get("View_ID")})
        caps = []
        rap = w.find(q("Related_Attack_Patterns"))
        if rap is not None:
            for r in rap:
                caps.append("CAPEC-" + r.attrib.get("CAPEC_ID", ""))
        cons = []
        cc = w.find(q("Common_Consequences"))
        if cc is not None:
            for c in cc:
                scopes = [txt(s) for s in c.findall(q("Scope"))]
                impacts = [txt(i) for i in c.findall(q("Impact"))]
                cons.append({"scope": scopes, "impact": impacts})
        mits = []
        pm = w.find(q("Potential_Mitigations"))
        if pm is not None:
            for m in pm:
                mits.append({"phase": [txt(p) for p in m.findall(q("Phase"))], "description": txt(m.find(q("Description")))})
        dets = []
        dm = w.find(q("Detection_Methods"))
        if dm is not None:
            for d in dm:
                dets.append({"method": txt(d.find(q("Method"))), "description": txt(d.find(q("Description")))})
        obs = []
        oe = w.find(q("Observed_Examples"))
        if oe is not None:
            for o in oe:
                obs.append({"reference": txt(o.find(q("Reference"))), "description": txt(o.find(q("Description"))), "link": txt(o.find(q("Link")))})
        plats = []
        ap = w.find(q("Applicable_Platforms"))
        if ap is not None:
            for p in ap:
                plats.append({"kind": ET.QName(p).localname, "name": p.attrib.get("Name", p.attrib.get("Class", "")), "prevalence": p.attrib.get("Prevalence", "")})
        weaknesses.append({
            "id": cid, "source": src(cid, "weakness"),
            "cwe": {"cwe_id": cid, "name": w.attrib.get("Name"), "abstraction": w.attrib.get("Abstraction"),
                    "structure": w.attrib.get("Structure"), "status": st},
            "taxonomy": {"source_category_id": cid, "source_category_name": w.attrib.get("Name"),
                         "normalized_category": "", "normalized_domain": ["weakness"],
                         "related_frameworks": [{"framework": "CAPEC", "relationship": "related-attack-pattern", "id": c} for c in caps]},
            "source_derived": {"summary": desc, "description": ext, "related_weaknesses": rel,
                               "applicable_platforms": plats, "common_consequences": cons, "detection_methods": dets,
                               "potential_mitigations": mits, "observed_examples": obs,
                               "related_attack_patterns_capec": caps, "mapping_notes": txt(w.find(q("Mapping_Notes")))},
            "analyst_enrichment": {"normalized_tags": []},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    emit("cwe", "weaknesses", weaknesses)

    # categories
    cats = []
    for c in root.find(q("Categories")):
        if c.attrib.get("Status") in ("Deprecated", "Obsolete"): continue
        cid = "CWE-" + c.attrib["ID"]
        members = []
        rel = c.find(q("Relationships"))
        if rel is not None:
            for m in rel:
                members.append("CWE-" + m.attrib.get("CWE_ID", ""))
        cats.append({"id": cid, "source": src(cid, "category"),
                     "cwe": {"category_id": cid, "name": c.attrib.get("Name"), "status": c.attrib.get("Status"), "object_type": "category"},
                     "source_derived": {"summary": txt(c.find(q("Summary"))), "members": members},
                     "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""}})
    emit("cwe", "categories", cats)

    # views (incl Top 25)
    views = []
    top25_views = []
    for v in root.find(q("Views")):
        vid = "CWE-" + v.attrib["ID"]
        members = []
        mem = v.find(q("Members"))
        if mem is not None:
            for m in mem:
                if "CWE_ID" in m.attrib:
                    members.append("CWE-" + m.attrib["CWE_ID"])
        rec = {"id": vid, "source": src(vid, "view"),
               "cwe": {"view_id": vid, "name": v.attrib.get("Name"), "type": v.attrib.get("Type"), "status": v.attrib.get("Status"), "object_type": "view"},
               "source_derived": {"objective": txt(v.find(q("Objective"))), "members": members},
               "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""}}
        views.append(rec)
        nm = v.attrib.get("Name", "")
        m = re.search(r"(\d{4}) CWE Top 25", nm)
        if m: top25_views.append((int(m.group(1)), rec))
    emit("cwe", "views", views)

    # top25 = latest year Top 25 view members
    top25 = []
    if top25_views:
        year, rec = max(top25_views, key=lambda x: x[0])
        for cwe_id in rec["source_derived"]["members"]:
            top25.append({"cwe_id": cwe_id, "top25_year": year, "view_id": rec["id"], "rank": None})
        note = (f"Members of the {year} CWE Top 25 (view {rec['id']}) as embedded in CWE {catalog_version}. "
                "Ordinal rank/score is published separately on cwe.mitre.org/top25 and is not in the core XML; "
                "rank left null (requires_human_review for ranked ordering). Newer Top 25 (e.g., 2024) requires a newer CWE release.")
    else:
        note = "No Top 25 view found."
    emit("cwe", "top25", {"top25": top25, "note": note})

    # references
    refs = []
    er = root.find(q("External_References"))
    if er is not None:
        for r in er:
            refs.append({"reference_id": r.attrib.get("Reference_ID"),
                         "author": [txt(a) for a in r.findall(q("Author"))],
                         "title": txt(r.find(q("Title"))), "url": txt(r.find(q("URL"))) or (r.find(q("URL")).text if r.find(q("URL")) is not None else "")})
    emit("cwe", "references", refs)

    counts = {"weaknesses_active": len(weaknesses), "categories": len(cats), "views": len(views),
              "top25_members": len(top25), "references": len(refs),
              "weaknesses_with_capec": sum(1 for w in weaknesses if w["source_derived"]["related_attack_patterns_capec"]),
              "weaknesses_with_cve_examples": sum(1 for w in weaknesses if w["source_derived"]["observed_examples"])}
    sm = {"document_id": "CWE", "document_title": "Common Weakness Enumeration", "publisher": "MITRE",
          "url": "https://cwe.mitre.org/", "version": catalog_version, "publication_date": None,
          "license": LICENSE, "license_url": LICENSE_URL,
          "retrieval_url": "https://cwe.mitre.org/data/downloads.html",
          "retrieval_timestamp_utc": RETRIEVED, "retrieval_sha256": sha256(CWE_XML),
          "retrieval_size_bytes": os.path.getsize(CWE_XML), "source_format": "cwe-xml",
          "source_provenance": "Official MITRE CWE XML (cwec_v4.14.xml) redistributed by the cwe2 PyPI package.",
          "counts": counts,
          "extraction_notes": ("CWE from official MITRE CWE XML, version %s. Deprecated/Obsolete excluded. "
                               "VERSION NOTE: bundled XML is v%s; latest published is 4.20 — re-pin to the official "
                               "cwec_v4.20 zip from cwe.mitre.org/data/downloads.html when available." % (catalog_version, catalog_version))}
    emit("cwe", "source_metadata", sm)
    with open(os.path.join(OUT, "cwe", "extraction_report.md"), "w") as f:
        f.write(f"# CWE Extraction Report\n\n- Source: official MITRE CWE XML (cwec_v{catalog_version}.xml via cwe2 package)\n"
                f"- CWE version: {catalog_version}  (re-pin to 4.20 recommended)\n- Retrieved (UTC): {RETRIEVED}\n"
                f"- SHA256: {sm['retrieval_sha256']}\n\n## Object counts\n" + "".join(f"- {k}: {v}\n" for k, v in counts.items()) +
                "\n## Notes\n- IDs preserved (CWE-###). Related_Attack_Patterns -> CAPEC; Observed_Examples -> CVE.\n"
                "- Top 25 extracted from the latest embedded Top 25 view; ordinal rank not in core XML.\n"
                "- Deprecated/Obsolete weaknesses excluded.\n")
    return {"cwe": counts, "version": catalog_version}


if __name__ == "__main__":
    r1 = build_capec()
    r2 = build_cwe()
    print(json.dumps({"capec": r1, "cwe": r2}, indent=2))
