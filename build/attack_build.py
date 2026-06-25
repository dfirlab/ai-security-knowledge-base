#!/usr/bin/env python3
"""Build MITRE ATT&CK (Enterprise/Mobile/ICS) from official STIX 2.1 bundles into
the repo universal YAML+JSON schema. Deterministic extraction; excludes
deprecated/revoked objects so counts match the current published matrix."""
import json, os, hashlib, datetime
import yaml

SRC = "/tmp/src/attack-stix-data"
OUT = "/tmp/akb"
RETRIEVED = datetime.datetime.now(datetime.timezone.utc).isoformat()
LICENSE = "MITRE ATT&CK Terms of Use"
LICENSE_URL = "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
CANON_REPO = "https://github.com/mitre-attack/attack-stix-data"

DOMAINS = {
    "enterprise": dict(path="enterprise-attack/enterprise-attack.json", folder="mitre-attack-enterprise",
                       title="MITRE ATT&CK for Enterprise", docid="MITRE-ATTACK-ENTERPRISE"),
    "mobile":     dict(path="mobile-attack/mobile-attack.json", folder="mitre-attack-mobile",
                       title="MITRE ATT&CK for Mobile", docid="MITRE-ATTACK-MOBILE"),
    "ics":        dict(path="ics-attack/ics-attack.json", folder="mitre-attack-ics",
                       title="MITRE ATT&CK for ICS", docid="MITRE-ATTACK-ICS"),
}
SRC_NAMES = {"mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def yaml_dump(obj, path):
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(obj, f, sort_keys=False, allow_unicode=True, default_flow_style=False, width=4096)


def json_dump(obj, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


def emit(folder, name, data):
    yaml_dump(data, os.path.join(OUT, folder, name + ".yaml"))
    json_dump(data, os.path.join(OUT, folder, name + ".json"))


def ext_id(o):
    for r in o.get("external_references", []):
        if r.get("source_name") in SRC_NAMES and r.get("external_id"):
            return r["external_id"], r.get("url", "")
    return None, ""


def live(o):
    return not (o.get("x_mitre_deprecated") or o.get("revoked"))


def refs_of(o):
    out = []
    for r in o.get("external_references", []):
        if r.get("source_name") in SRC_NAMES:
            continue
        if r.get("url") or r.get("description"):
            out.append({k: r.get(k, "") for k in ("source_name", "url", "description")})
    return out


def first_sentence(text):
    if not text:
        return ""
    t = text.strip().split("\n")[0]
    for sep in (". ", "! ", "? "):
        if sep in t:
            return t.split(sep)[0].strip() + "."
    return t


def build_domain(domain, meta):
    path = os.path.join(SRC, meta["path"])
    bundle = json.load(open(path, encoding="utf-8"))
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}

    version = None
    for o in objs:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
            break

    def src_block(o, kind):
        eid, url = ext_id(o)
        return {
            "document_id": meta["docid"], "document_title": meta["title"], "publisher": "MITRE",
            "url": url or (f"https://attack.mitre.org/{kind}/{eid}/" if eid else "https://attack.mitre.org/"),
            "version": version, "publication_date": None, "license": LICENSE, "license_url": LICENSE_URL,
            "page_start": None, "page_end": None, "section": f"{kind}/{eid}" if eid else kind,
        }

    tac_by_short = {o.get("x_mitre_shortname"): o for o in objs if o.get("type") == "x-mitre-tactic"}

    mitigates, detects, uses_by_tech, subtech_parent, uses_by_src, attributed = {}, {}, {}, {}, {}, {}
    for o in objs:
        if o.get("type") != "relationship" or not live(o):
            continue
        rt, s, t = o.get("relationship_type"), o.get("source_ref"), o.get("target_ref")
        desc = o.get("description", "")
        so, to = by_id.get(s), by_id.get(t)
        if (so is not None and not live(so)) or (to is not None and not live(to)):
            continue
        if rt == "mitigates" and so and to and to.get("type") == "attack-pattern":
            eid, _ = ext_id(so)
            mitigates.setdefault(t, []).append((eid, so.get("name", ""), desc))
        elif rt == "detects" and to and to.get("type") == "attack-pattern" and so:
            detects.setdefault(t, []).append((so.get("name", ""), so.get("type", ""), desc))
        elif rt == "uses" and to and to.get("type") == "attack-pattern" and so:
            seid, _ = ext_id(so)
            uses_by_tech.setdefault(t, []).append((seid, so.get("name", ""), so.get("type", ""), desc))
        elif rt == "uses" and so and to:
            teid, _ = ext_id(to)
            uses_by_src.setdefault(s, []).append((teid, to.get("name", ""), to.get("type", ""), desc))
        elif rt == "subtechnique-of" and so and to:
            subtech_parent[s] = t
        elif rt == "attributed-to" and so and to and so.get("type") == "campaign":
            attributed.setdefault(s, []).append(to.get("name", ""))

    def tactics_for(o):
        ids, names = [], []
        for ph in o.get("kill_chain_phases", []):
            if ph.get("kill_chain_name", "").startswith("mitre"):
                tac = tac_by_short.get(ph.get("phase_name"))
                if tac:
                    teid, _ = ext_id(tac)
                    ids.append(teid); names.append(tac.get("name"))
        return ids, names

    counts = {}

    tactics = []
    for o in sorted([x for x in objs if x.get("type") == "x-mitre-tactic" and live(x)], key=lambda x: (ext_id(x)[0] or "")):
        eid, url = ext_id(o)
        tactics.append({
            "id": eid, "source": src_block(o, "tactics"),
            "attack": {"domain": domain, "tactic_id": eid, "tactic_name": o.get("name"),
                       "shortname": o.get("x_mitre_shortname"), "object_type": "tactic", "stix_id": o["id"],
                       "created_date": o.get("created"), "modified_date": o.get("modified")},
            "taxonomy": {"source_category_id": eid, "source_category_name": o.get("name"),
                         "normalized_category": "", "normalized_domain": [f"{domain}-attack", "ttp"], "related_frameworks": []},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""), "references": refs_of(o)},
            "analyst_enrichment": {"normalized_tags": [], "related_atlas_techniques": []},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["tactics"] = len(tactics)

    techniques = []
    aps = [x for x in objs if x.get("type") == "attack-pattern" and live(x)]
    for o in sorted(aps, key=lambda x: (ext_id(x)[0] or "")):
        eid, url = ext_id(o)
        if not eid:
            continue
        tids, tnames = tactics_for(o)
        is_sub = bool(o.get("x_mitre_is_subtechnique", False))
        parent_eid = ""
        if is_sub and o["id"] in subtech_parent:
            p = by_id.get(subtech_parent[o["id"]])
            if p:
                parent_eid = ext_id(p)[0]
        pe = [{"actor_id": a, "actor_name": n, "actor_type": ty, "description": d} for (a, n, ty, d) in uses_by_tech.get(o["id"], [])]
        mit = [{"mitigation_id": m, "title": n, "description": d} for (m, n, d) in mitigates.get(o["id"], [])]
        det = [{"detector": n, "detector_type": ty, "description": d} for (n, ty, d) in detects.get(o["id"], [])]
        techniques.append({
            "id": eid, "source": src_block(o, "techniques"),
            "attack": {"domain": domain, "tactic_ids": tids, "tactic_names": tnames,
                       "technique_id": eid if not is_sub else eid.split(".")[0], "technique_name": o.get("name"),
                       "subtechnique_id": eid if is_sub else "", "is_subtechnique": is_sub, "parent_technique_id": parent_eid,
                       "platforms": o.get("x_mitre_platforms", []), "legacy_data_sources": o.get("x_mitre_data_sources", []),
                       "detection_text": o.get("x_mitre_detection", ""), "stix_id": o["id"], "attack_version": o.get("x_mitre_version"),
                       "created_date": o.get("created"), "modified_date": o.get("modified")},
            "taxonomy": {"source_category_id": eid, "source_category_name": o.get("name"),
                         "normalized_category": "", "normalized_domain": [f"{domain}-attack", "ttp"], "related_frameworks": []},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""),
                               "procedure_examples": pe, "mitigations": mit, "detections": det, "references": refs_of(o)},
            "analyst_enrichment": {"normalized_tags": [], "related_atlas_techniques": [], "related_capec": [], "related_cwe": []},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["techniques_total"] = len(techniques)
    counts["sub_techniques"] = sum(1 for t in techniques if t["attack"]["is_subtechnique"])
    counts["parent_techniques"] = counts["techniques_total"] - counts["sub_techniques"]

    mitigations = []
    for o in sorted([x for x in objs if x.get("type") == "course-of-action" and live(x)], key=lambda x: (ext_id(x)[0] or "")):
        eid, url = ext_id(o)
        if not eid:
            continue
        addresses = []
        for tsid, lst in mitigates.items():
            te = by_id.get(tsid)
            for (m, n, d) in lst:
                if m == eid and te:
                    teid, _ = ext_id(te)
                    addresses.append({"technique_id": teid, "technique_name": te.get("name"), "description": d})
        mitigations.append({
            "id": eid, "source": src_block(o, "mitigations"),
            "attack": {"domain": domain, "mitigation_id": eid, "mitigation_name": o.get("name"),
                       "object_type": "mitigation", "stix_id": o["id"], "version": o.get("x_mitre_version")},
            "taxonomy": {"source_category_id": eid, "source_category_name": o.get("name"),
                         "normalized_category": "", "normalized_domain": [f"{domain}-attack", "mitigation"], "related_frameworks": []},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""),
                               "addresses_techniques": addresses, "references": refs_of(o)},
            "analyst_enrichment": {"mapped_d3fend": []},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["mitigations"] = len(mitigations)

    detections = []
    det_types = ("x-mitre-data-component", "x-mitre-detection-strategy")
    for o in sorted([x for x in objs if x.get("type") in det_types and live(x)], key=lambda x: x.get("name", "")):
        eid, url = ext_id(o)
        ds_name = ""
        if o.get("type") == "x-mitre-data-component" and o.get("x_mitre_data_source_ref"):
            ds = by_id.get(o["x_mitre_data_source_ref"])
            ds_name = ds.get("name") if ds else ""
        det_for = []
        for tsid, lst in detects.items():
            te = by_id.get(tsid)
            for (n, ty, d) in lst:
                if n == o.get("name") and te:
                    teid, _ = ext_id(te)
                    det_for.append({"technique_id": teid, "technique_name": te.get("name"), "description": d})
        detections.append({
            "id": eid or o["id"], "source": src_block(o, "datasources"),
            "attack": {"domain": domain, "object_type": o.get("type"), "name": o.get("name"), "data_source": ds_name, "stix_id": o["id"]},
            "source_derived": {"description": o.get("description", ""), "detects_techniques": det_for, "references": refs_of(o)},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["detections"] = len(detections)

    def actor_uses(o):
        return [{"target_id": teid, "target_name": tn, "target_type": ty, "description": d} for (teid, tn, ty, d) in uses_by_src.get(o["id"], [])]

    groups = []
    for o in sorted([x for x in objs if x.get("type") == "intrusion-set" and live(x)], key=lambda x: (ext_id(x)[0] or "")):
        eid, url = ext_id(o)
        if not eid:
            continue
        groups.append({
            "id": eid, "source": src_block(o, "groups"),
            "attack": {"domain": domain, "group_id": eid, "group_name": o.get("name"), "aliases": o.get("aliases", []),
                       "object_type": "group", "stix_id": o["id"]},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""),
                               "uses": actor_uses(o), "references": refs_of(o)},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["groups"] = len(groups)

    software = []
    for o in sorted([x for x in objs if x.get("type") in ("malware", "tool") and live(x)], key=lambda x: (ext_id(x)[0] or "")):
        eid, url = ext_id(o)
        if not eid:
            continue
        software.append({
            "id": eid, "source": src_block(o, "software"),
            "attack": {"domain": domain, "software_id": eid, "software_name": o.get("name"), "software_type": o.get("type"),
                       "platforms": o.get("x_mitre_platforms", []), "aliases": o.get("x_mitre_aliases", []),
                       "object_type": "software", "stix_id": o["id"]},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""),
                               "uses": actor_uses(o), "references": refs_of(o)},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["software"] = len(software)

    campaigns = []
    for o in sorted([x for x in objs if x.get("type") == "campaign" and live(x)], key=lambda x: (ext_id(x)[0] or "")):
        eid, url = ext_id(o)
        if not eid:
            continue
        campaigns.append({
            "id": eid, "source": src_block(o, "campaigns"),
            "attack": {"domain": domain, "campaign_id": eid, "campaign_name": o.get("name"), "aliases": o.get("aliases", []),
                       "first_seen": o.get("first_seen"), "last_seen": o.get("last_seen"),
                       "attributed_to": attributed.get(o["id"], []), "object_type": "campaign", "stix_id": o["id"]},
            "source_derived": {"summary": first_sentence(o.get("description", "")), "description": o.get("description", ""),
                               "uses": actor_uses(o), "references": refs_of(o)},
            "quality": {"extraction_confidence": "high", "requires_human_review": False, "review_notes": ""},
        })
    counts["campaigns"] = len(campaigns)

    seen, references = set(), []
    for o in objs:
        if not live(o):
            continue
        for r in o.get("external_references", []):
            if r.get("source_name") in SRC_NAMES:
                continue
            u = r.get("url")
            if u and u not in seen:
                seen.add(u)
                references.append({"source_name": r.get("source_name", ""), "url": u, "description": r.get("description", "")})
    references.sort(key=lambda r: r["url"])
    counts["references"] = len(references)
    counts["excluded_deprecated_or_revoked"] = sum(1 for x in objs if x.get("type") in
        ("attack-pattern", "course-of-action", "intrusion-set", "malware", "tool", "campaign", "x-mitre-tactic") and not live(x))

    folder = meta["folder"]
    os.makedirs(os.path.join(OUT, folder), exist_ok=True)
    for nm, data in [("tactics", tactics), ("techniques", techniques), ("mitigations", mitigations),
                     ("detections", detections), ("groups", groups), ("software", software),
                     ("campaigns", campaigns), ("references", references)]:
        emit(folder, nm, data)

    sm = {"document_id": meta["docid"], "document_title": meta["title"], "publisher": "MITRE",
          "url": "https://attack.mitre.org/", "version": version, "domain": domain, "publication_date": None,
          "license": LICENSE, "license_url": LICENSE_URL, "canonical_repository": CANON_REPO,
          "retrieval_url": f"{CANON_REPO}/blob/master/{meta['path']}", "retrieval_timestamp_utc": RETRIEVED,
          "retrieval_sha256": sha256(path), "retrieval_size_bytes": os.path.getsize(path), "source_format": "stix-2.1-json",
          "counts": counts,
          "extraction_notes": ("Converted from the official MITRE ATT&CK STIX 2.1 bundle. Deprecated and revoked "
                               "objects are EXCLUDED so counts match the current published matrix. Detection is "
                               "represented via x-mitre-detection-strategy and/or x-mitre-data-component objects "
                               "carrying the STIX 'detects' relationship.")}
    emit(folder, "source_metadata", sm)

    rep = [f"# {meta['title']} Extraction Report", "",
           f"- Source: {CANON_REPO} ({meta['path']})", "- Source format: STIX 2.1 JSON bundle",
           f"- ATT&CK version (x-mitre-collection): {version}", f"- Retrieved at (UTC): {RETRIEVED}",
           f"- SHA256: {sm['retrieval_sha256']}", f"- Bytes: {sm['retrieval_size_bytes']}", "",
           "## Object counts (active only; deprecated/revoked excluded)"]
    for k, v in counts.items():
        rep.append(f"- {k}: {v}")
    rep += ["", "## Notes",
            "- IDs preserved exactly from STIX external_references (Txxxx[.xxx], Mxxxx, Gxxxx, Sxxxx, Cxxxx).",
            "- procedure_examples are STIX uses relationships; mitigations are mitigates; detections are detects.",
            "- Deprecated/revoked objects excluded (see excluded_deprecated_or_revoked).",
            "- analyst_enrichment left empty here; cross-framework bridges are built in normalized/.",
            "", "## Validation", "- YAML and JSON written for every dataset; equivalence checked separately."]
    with open(os.path.join(OUT, folder, "extraction_report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(rep) + "\n")
    return {"domain": domain, "version": version, "counts": counts}


if __name__ == "__main__":
    print(json.dumps([build_domain(d, m) for d, m in DOMAINS.items()], indent=2))
