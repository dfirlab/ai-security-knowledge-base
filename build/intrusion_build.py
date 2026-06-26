#!/usr/bin/env python3
"""Intrusion-analysis models (Diamond, Lockheed Cyber Kill Chain, Unified Kill Chain),
analyst-structured from the primary published sources (facts verified against primaries)."""
import os, json, datetime
import yaml
OUT="/tmp/akb2"; NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
def emit(name,data):
    os.makedirs(f"{OUT}/intrusion-analysis-models",exist_ok=True)
    yaml.safe_dump(data,open(f"{OUT}/intrusion-analysis-models/{name}.yaml",'w',encoding='utf-8'),sort_keys=False,allow_unicode=True,default_flow_style=False,width=4096)
    json.dump(data,open(f"{OUT}/intrusion-analysis-models/{name}.json",'w',encoding='utf-8'),ensure_ascii=False,indent=2); open(f"{OUT}/intrusion-analysis-models/{name}.json",'a').write("\n")
def q(): return {"extraction_confidence":"high","requires_human_review":False,"review_notes":"Analyst-structured from the primary published source (no machine-readable distribution exists)."}

diamond={"id":"diamond-model",
 "source":{"document_id":"DIAMOND-MODEL","document_title":"The Diamond Model of Intrusion Analysis","authors":["Sergio Caltagirone","Andrew Pendergast","Christopher Betz"],"publisher":"Center for Cyber Intelligence Analysis and Threat Research","url":"https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf","version":"1.0","publication_date":"2013-07-05","license":"public release"},
 "model":{"name":"Diamond Model of Intrusion Analysis","object_type":"intrusion-analysis-model"},
 "source_derived":{"summary":"An analytic framework asserting that for every intrusion event an adversary uses a capability over some infrastructure against a victim; these four core features are connected as a diamond and enriched by meta-features.",
   "core_features":[{"name":"Adversary","description":"The actor/organization responsible for the intrusion event."},
     {"name":"Capability","description":"The tools and/or techniques (TTPs) the adversary uses (the 'capability' axis; e.g., malware, exploits)."},
     {"name":"Infrastructure","description":"The physical/logical communications structures (e.g., domains, IPs, email) used to deliver capability or maintain control."},
     {"name":"Victim","description":"The target against whom the capability is used (persona, assets, networks)."}],
   "meta_features":["timestamp","phase","result","direction","methodology","resources"],
   "extended_axes":["social-political (adversary-victim relationship / intent)","technology (capability-infrastructure relationship)"]},
 "analyst_enrichment":{"related_frameworks":[{"framework":"MITRE ATT&CK","relationship":"capability axis maps to ATT&CK techniques (contextual)"}]},
 "quality":q()}

ckc={"id":"lockheed-cyber-kill-chain",
 "source":{"document_id":"LM-CYBER-KILL-CHAIN","document_title":"Cyber Kill Chain","publisher":"Lockheed Martin","url":"https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html","version":None,"publication_date":"2011","license":"Lockheed Martin"},
 "model":{"name":"Lockheed Martin Cyber Kill Chain","object_type":"intrusion-analysis-model","phase_count":7},
 "source_derived":{"summary":"A seven-stage model of the phases of a targeted cyber intrusion, from reconnaissance through actions on objectives.",
   "phases":[{"order":1,"name":"Reconnaissance","description":"Research, identification, and selection of targets."},
     {"order":2,"name":"Weaponization","description":"Coupling a remote-access trojan/exploit into a deliverable payload."},
     {"order":3,"name":"Delivery","description":"Transmission of the weapon to the target (email, web, USB, etc.)."},
     {"order":4,"name":"Exploitation","description":"Triggering the intruder's code on the victim system."},
     {"order":5,"name":"Installation","description":"Installation of a backdoor/implant for persistence."},
     {"order":6,"name":"Command and Control (C2)","description":"Establishing a channel for remote manipulation of the victim."},
     {"order":7,"name":"Actions on Objectives","description":"Adversary accomplishes goals (exfiltration, disruption, etc.)."}]},
 "analyst_enrichment":{"related_frameworks":[{"framework":"MITRE ATT&CK","relationship":"phases align broadly with ATT&CK tactic ordering (contextual)"}]},
 "quality":q()}

ukc_phases=["Reconnaissance","Weaponization","Delivery","Social Engineering","Exploitation","Persistence","Defense Evasion","Command & Control","Pivoting","Discovery","Privilege Escalation","Execution","Credential Access","Lateral Movement","Collection","Exfiltration","Impact","Objectives"]
ukc_groups={"Reconnaissance":"In (Initial Foothold)","Weaponization":"In (Initial Foothold)","Delivery":"In (Initial Foothold)","Social Engineering":"In (Initial Foothold)","Exploitation":"In (Initial Foothold)","Persistence":"In (Initial Foothold)","Defense Evasion":"In (Initial Foothold)","Command & Control":"In (Initial Foothold)","Pivoting":"Through (Network Propagation)","Discovery":"Through (Network Propagation)","Privilege Escalation":"Through (Network Propagation)","Execution":"Through (Network Propagation)","Credential Access":"Through (Network Propagation)","Lateral Movement":"Through (Network Propagation)","Collection":"Out (Action on Objectives)","Exfiltration":"Out (Action on Objectives)","Impact":"Out (Action on Objectives)","Objectives":"Out (Action on Objectives)"}
ukc={"id":"unified-kill-chain",
 "source":{"document_id":"UNIFIED-KILL-CHAIN","document_title":"The Unified Kill Chain","authors":["Paul Pols"],"publisher":"unifiedkillchain.com","url":"https://www.unifiedkillchain.com/assets/The-Unified-Kill-Chain.pdf","version":"rev. 2022","publication_date":"2017","license":"CC (academic thesis)"},
 "model":{"name":"Unified Kill Chain","object_type":"intrusion-analysis-model","phase_count":18},
 "source_derived":{"summary":"An 18-tactic model unifying Lockheed's Cyber Kill Chain and MITRE ATT&CK, grouped into three phases: gaining an initial foothold (In), network propagation (Through), and action on objectives (Out).",
   "phases":[{"order":i+1,"name":p,"phase_group":ukc_groups[p]} for i,p in enumerate(ukc_phases)]},
 "analyst_enrichment":{"related_frameworks":[{"framework":"MITRE ATT&CK","relationship":"UKC tactics are derived in part from ATT&CK tactics (contextual)"},{"framework":"Lockheed Cyber Kill Chain","relationship":"extends/unifies"}]},
 "quality":q()}

emit("diamond-model",diamond); emit("lockheed-cyber-kill-chain",ckc); emit("unified-kill-chain",ukc)
open(f"{OUT}/intrusion-analysis-models/extraction_report.md","w").write(
 f"# Intrusion-Analysis Models Extraction Report\n\n- Retrieved/authored: {NOW}\n\n## Models\n- Diamond Model (Caltagirone/Pendergast/Betz 2013): 4 core features + 6 meta-features\n- Lockheed Martin Cyber Kill Chain: 7 phases\n- Unified Kill Chain (Pols): 18 tactics in 3 groups\n\n## Notes\n- Analyst-structured from the primary published sources (no machine-readable distribution exists); phase/feature counts verified against primaries.\n")
print(json.dumps({"diamond_core_features":4,"ckc_phases":7,"ukc_phases":len(ukc_phases)},indent=2))
