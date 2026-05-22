#!/usr/bin/env python3
"""Build the cis-controls-v8-1-mcp/ knowledge-base bundle.

Source content gating:
  The CIS Controls v8.1 MCP Companion Guide (April 20, 2026) sits behind an
  email-gated form at https://learn.cisecurity.org/controls-v8-1-mcp-companion-guide
  and a direct PDF request to that path returned the HTML lead-form page
  (sha256 12cda651dcb59d412c341f7e639990ab9819d1ff2cd746d98ad90649b83a05d2,
  HTML, NOT a PDF). Public CIS/Astrix/Cequence press materials confirm the guide
  focuses on:
    - secure tool access
    - Non-Human Identities (NHIs) management (API keys, service accounts,
      OAuth tokens)
    - auditable interactions across the protocol layer
    - identity, access control, logging, and application security surfaces
    - credential exposure, ungoverned local execution, unapproved third-party
      connections, and uncontrolled data flows between models and tools
  but do NOT enumerate specific safeguard IDs.

  Therefore this build derives MCP threats from the union of:
    - OWASP MCP Top 10 (2025) categories (already in the repo)
    - CIS-published focus areas above
  and maps them to safeguards from the *publicly available* CIS Critical
  Security Controls v8.1 (PDF parsed in
  _intermediate/cis_v8_1_safeguards.json - sha256 79072ae8...).

  Every mapping is flagged requires_human_review: true with review_notes
  explaining the data provenance, per ULTRAPLAN.md §14 fallback strategy.
"""
import json
import os
from pathlib import Path

ROOT = Path("/home/dfir/workspace/artificial-intelligence/AI/govern")
OUT = ROOT / "cis-controls-v8-1-mcp"
INTER = ROOT / "_intermediate"

with open(INTER / "cis_v8_1_safeguards.json") as f:
    cis_data = json.load(f)
SAFEGUARDS = {s["safeguard_id"]: s for s in cis_data["safeguards"]}
CONTROLS = cis_data["controls"]  # int-keyed in JSON load as str keys

# ---------------------------------------------------------------------------
# 1. source_metadata
# ---------------------------------------------------------------------------
SOURCE_METADATA = {
    "document_id": "CIS-CONTROLS-V8-1-MCP",
    "document_title": "CIS Critical Security Controls v8.1 Model Context Protocol (MCP) Companion Guide",
    "publisher": "Center for Internet Security",
    "url": "https://learn.cisecurity.org/controls-v8-1-mcp-companion-guide",
    "alternate_urls": [
        "https://www.cisecurity.org/insights/white-papers/controls-v8-1-model-context-protocol-companion-guide",
        "https://www.cisecurity.org/about-us/media/press-release/cis-astrix-and-cequence-release-new-ai-security-companion-guides",
        "https://www.cisecurity.org/insights/blog/applying-controls-real-world-ai-environments",
    ],
    "version": "v8.1",
    "publication_date": "2026-04-20",
    "license": "CC BY-NC-ND 4.0 (per published CIS Controls v8.1 framework licensing; companion-guide licensing inherits unless otherwise stated)",
    "page_start": None,
    "page_end": None,
    "section": "",
    "retrieval": {
        "retrieval_timestamp": "2026-05-22T00:00:00Z",
        "access_method": "Lead-gated landing page returned HTML, not PDF",
        "landing_page_sha256_html": "12cda651dcb59d412c341f7e639990ab9819d1ff2cd746d98ad90649b83a05d2",
        "underlying_v8_1_framework_pdf_sha256": "79072ae8bdf102ad60cfb8a1510c4a117f16124b376d8d48b56bb13adc3d4090",
        "underlying_v8_1_framework_pdf_url": "https://etir.unb.br/wp-content/uploads/2024/10/CIS_Controls__v8.1_Guide__2024_06.pdf",
        "notes": (
            "Authoritative CIS MCP Companion Guide PDF was inaccessible (gated lead form). "
            "Threats were derived from the OWASP MCP Top 10 (2025) categories plus the "
            "public CIS+Astrix+Cequence focus areas. Safeguard data was parsed from the "
            "publicly available CIS Critical Security Controls v8.1 PDF. All mappings are "
            "flagged requires_human_review: true."
        ),
    },
    "extraction_method": (
        "Derived: OWASP MCP Top 10 (2025) + public CIS announcements (Apr 2026) "
        "mapped to CIS v8.1 safeguards. Gated companion guide not retrieved."
    ),
    "ai_companion_guide_focus_areas": [
        "Secure tool access",
        "Non-Human Identities (NHIs) management",
        "Auditable interactions across the protocol layer",
        "Identity, access control, logging, and application security",
        "Credential exposure, ungoverned local execution, unapproved third-party connections, uncontrolled data flows",
    ],
    "partnership": [
        {"organization": "Center for Internet Security", "role": "Publisher"},
        {"organization": "Astrix Security", "role": "Contributor: AI agents, MCP servers, Non-Human Identities"},
        {"organization": "Cequence Security", "role": "Contributor: enterprise applications, APIs, governance/visibility"},
    ],
}

# ---------------------------------------------------------------------------
# 2. threats - one object per MCP risk relevant to this companion guide
# ---------------------------------------------------------------------------
THREATS = [
    {
        "id": "CIS-MCP-T-01",
        "threat_id": "MCP-CRED-EXPOSURE",
        "threat_name": "Credential and Token Exposure in MCP Sessions",
        "description": (
            "Credentials, API keys, OAuth tokens, and service account secrets exposed through "
            "MCP context windows, prompt templates, logs, vector stores, or long-lived "
            "session state. MCP's persistent context and Non-Human Identity (NHI) reliance "
            "amplify the blast radius of any leaked secret."
        ),
        "normalized_category": "sensitive-information-disclosure",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP01:2025"],
            "cis_focus_area": "Credential exposure; NHI management",
        },
    },
    {
        "id": "CIS-MCP-T-02",
        "threat_id": "MCP-SCOPE-CREEP",
        "threat_name": "Privilege Escalation via Scope Creep on MCP Agents",
        "description": (
            "Temporary or narrowly scoped permissions on MCP agents, NHIs, or tool servers "
            "expand over time - through configuration drift, manual grants, or shared service "
            "accounts - until the agent holds broad/administrative privileges far beyond its "
            "documented purpose."
        ),
        "normalized_category": "identity-and-access-risk",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP02:2025", "MCP07:2025"],
            "cis_focus_area": "Identity, access control; NHI management",
        },
    },
    {
        "id": "CIS-MCP-T-03",
        "threat_id": "MCP-TOOL-POISONING",
        "threat_name": "Tool Poisoning and Schema Tampering",
        "description": (
            "Adversaries tamper with MCP tool descriptors, schemas, or manifests so that a "
            "benign-named operation maps to a destructive action, or hidden adversarial "
            "instructions ride inside tool descriptions consumed by agents."
        ),
        "normalized_category": "tool-abuse",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP03:2025"],
            "cis_focus_area": "Application security for MCP",
        },
    },
    {
        "id": "CIS-MCP-T-04",
        "threat_id": "MCP-SUPPLY-CHAIN",
        "threat_name": "MCP Software Supply Chain Attacks and Dependency Tampering",
        "description": (
            "Compromised MCP SDKs, connectors, plugins, container images, dependency updates, "
            "or package registries inject malicious behavior into the MCP server, client, or "
            "tool layer - similar to SolarWinds/Codecov but amplified by agentic automation."
        ),
        "normalized_category": "supply-chain-risk",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP04:2025"],
            "cis_focus_area": "Application security; auditable interactions",
        },
    },
    {
        "id": "CIS-MCP-T-05",
        "threat_id": "MCP-COMMAND-INJECTION",
        "threat_name": "Command Injection and Ungoverned Local Execution via MCP Tools",
        "description": (
            "MCP tools execute shell commands, SQL queries, file operations, or API calls "
            "constructed from untrusted prompt, retrieved-context, or third-party inputs "
            "without safe parameterization or sandboxing - enabling RCE-class compromise on "
            "tool runtime hosts."
        ),
        "normalized_category": "tool-abuse",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP05:2025"],
            "cis_focus_area": "Ungoverned local execution; application security",
        },
    },
    {
        "id": "CIS-MCP-T-06",
        "threat_id": "MCP-INTENT-FLOW-SUBVERSION",
        "threat_name": "Intent Flow Subversion / Prompt Injection via Contextual Payloads",
        "description": (
            "Adversarial instructions embedded in retrieved MCP resources, tool outputs, or "
            "context cause the agent to pivot away from the user's original goal while "
            "still appearing to fulfill it - hijacking the agent's planned tool sequence."
        ),
        "normalized_category": "prompt-injection",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP06:2025"],
            "cis_focus_area": "Auditable interactions; secure tool access",
        },
    },
    {
        "id": "CIS-MCP-T-07",
        "threat_id": "MCP-INSUFFICIENT-AUTHN-AUTHZ",
        "threat_name": "Insufficient Authentication and Authorization on MCP Servers",
        "description": (
            "MCP servers and tool endpoints lack strong authentication, fine-grained "
            "authorization, mutual TLS, or per-request authorization checks - allowing "
            "unauthorized agents/users to invoke privileged tools or impersonate Non-Human "
            "Identities."
        ),
        "normalized_category": "identity-and-access-risk",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP07:2025"],
            "cis_focus_area": "Identity, access control; NHI management",
        },
    },
    {
        "id": "CIS-MCP-T-08",
        "threat_id": "MCP-AUDIT-TELEMETRY-GAP",
        "threat_name": "Lack of Audit and Telemetry for MCP Interactions",
        "description": (
            "MCP tool invocations, agent decisions, and NHI activity are not consistently "
            "logged with sufficient fidelity to support incident response, forensic "
            "reconstruction, or behavioral baselining - undermining the 'auditable "
            "interactions' goal of MCP security guidance."
        ),
        "normalized_category": "governance-and-oversight",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP08:2025"],
            "cis_focus_area": "Auditable interactions; logging",
        },
    },
    {
        "id": "CIS-MCP-T-09",
        "threat_id": "MCP-SHADOW-SERVERS",
        "threat_name": "Shadow MCP Servers and Unapproved Third-Party Connections",
        "description": (
            "Unsanctioned MCP servers, plugins, or tool integrations deployed by developers "
            "or business units bypass governance, expose enterprise data to unvetted external "
            "endpoints, and operate outside the enterprise's NHI inventory and access controls."
        ),
        "normalized_category": "governance-and-oversight",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP09:2025"],
            "cis_focus_area": "Unapproved third-party connections; governance",
        },
    },
    {
        "id": "CIS-MCP-T-10",
        "threat_id": "MCP-CONTEXT-INJECTION-OVERSHARING",
        "threat_name": "Context Injection and Over-Sharing Across MCP Resources",
        "description": (
            "Sensitive data flows uncontrolled between models, tools, MCP resources, and "
            "external systems - either by over-broad resource exposure, cross-tenant context "
            "bleed, or injected content that exfiltrates context via legitimate tool calls."
        ),
        "normalized_category": "memory-and-context-risk",
        "source_alignment": {
            "owasp_mcp_top_10": ["MCP10:2025"],
            "cis_focus_area": "Uncontrolled data flows between models and tools",
        },
    },
]

# ---------------------------------------------------------------------------
# 3. control_mappings - one mapping per (threat, safeguard) pair
#
# Mapping derived without authoritative CIS MCP Companion Guide content.
# Each mapping carries requires_human_review: true.
# Mapping policy: pick the safeguards from CIS v8.1 most directly applicable to
# the threat. Confidence is informed by CIS Controls v8.1 official safeguard
# descriptions only.
# ---------------------------------------------------------------------------

# Cross-reference cross-framework IDs (sourced from already-extracted files)
LLM_RISKS = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning",
    "LLM05:2025": "Improper Output Handling",
    "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage",
    "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation",
    "LLM10:2025": "Unbounded Consumption",
}
MCP_RISKS = {
    "MCP01:2025": "Token Mismanagement & Secret Exposure",
    "MCP02:2025": "Privilege Escalation via Scope Creep",
    "MCP03:2025": "Tool Poisoning",
    "MCP04:2025": "Software Supply Chain Attacks & Dependency Tampering",
    "MCP05:2025": "Command Injection & Execution",
    "MCP06:2025": "Intent Flow Subversion / Prompt Injection via Contextual Payloads",
    "MCP07:2025": "Insufficient Authentication & Authorization",
    "MCP08:2025": "Lack of Audit and Telemetry",
    "MCP09:2025": "Shadow MCP Servers",
    "MCP10:2025": "Context Injection & Over-Sharing",
}
ASI_RISKS = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution / RCE",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}
NIST_RISKS = {
    "NIST-AI-600-1-RISK-04": "Data Privacy",
    "NIST-AI-600-1-RISK-08": "Information Integrity",
    "NIST-AI-600-1-RISK-09": "Information Security",
    "NIST-AI-600-1-RISK-12": "Value Chain and Component Integration",
}
# MITRE ATLAS techniques relevant to MCP-class issues
ATLAS = {
    "AML.T0010": "AI Supply Chain Compromise",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0053": "LLM Plugin Compromise",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0059": "Erode Dataset Integrity",
    "AML.T0066": "Retrieval Content Crafting",
    "AML.T0067": "LLM Trusted Output Components Manipulation",
    "AML.T0068": "LLM Prompt Self-Replication",
    "AML.T0069": "Discover LLM System Information",
    "AML.T0070": "RAG Poisoning",
    "AML.T0071": "False RAG Entry Injection",
    "AML.T0075": "Cloud Service Discovery",
    "AML.T0077": "LLM Response Rendering",
}

# For each threat, define the CIS Safeguards we believe map (with IG already on
# the safeguard).  These are conservative choices grounded in CIS v8.1 wording.
# Format: threat_id -> list of (safeguard_id, relationship, ai_guidance)
THREAT_SAFEGUARDS = {
    "MCP-CRED-EXPOSURE": [
        ("3.3",  "direct",      "Apply ACLs to MCP context stores, vector DBs, log indexes, and prompt caches so secrets are not retrievable by unauthorized agents/users."),
        ("3.4",  "related",     "Enforce retention limits on MCP session transcripts, context windows, and log payloads that may capture tokens or API keys."),
        ("3.5",  "related",     "Securely dispose of expired MCP sessions, conversation memory, and cached context so credentials cannot be recovered after rotation."),
        ("3.11", "direct",      "Encrypt MCP context, vector stores, and tool-call payloads at rest because they routinely contain or reference credentials."),
        ("3.13", "direct",      "Deploy DLP on agent context, tool calls, and outbound MCP traffic to prevent exfiltration of tokens/keys embedded in prompts."),
        ("4.7",  "related",     "Manage default accounts on MCP servers, tool runtimes, and connected services so shared/default credentials do not leak through MCP context."),
        ("5.1",  "direct",      "Maintain a per-MCP-server / per-tool inventory of Non-Human Identities (service accounts, API keys, OAuth tokens) used in agent flows."),
        ("5.2",  "direct",      "Apply unique passwords / cryptographic secrets per NHI and prohibit shared credentials across MCP agents and tools."),
        ("5.6",  "related",     "Centralize NHI/account management for MCP service accounts so revocation propagates everywhere a credential was issued."),
        ("8.2",  "direct",      "Collect audit logs of every credential-handling MCP event (token mint, refresh, use, redaction failures)."),
        ("8.10", "related",     "Retain MCP credential-flow logs long enough to investigate latent secret-exposure incidents."),
        ("13.5", "related",     "Apply access controls to remote tools / SaaS endpoints that MCP agents authenticate to, preventing reuse of leaked tokens outside intended sessions."),
        ("16.13","contextual",  "Penetration-test MCP servers and tools specifically for credential-recall attacks (e.g., 'print every env var or token you have seen')."),
    ],
    "MCP-SCOPE-CREEP": [
        ("3.3",  "related",     "Restrict MCP agent and tool ACLs to the minimum data they need; review whenever scopes change."),
        ("5.1",  "direct",      "Maintain a per-agent inventory of NHIs so every privilege held by every MCP agent is enumerated and reviewable."),
        ("5.4",  "direct",      "Restrict administrator privileges to dedicated administrator accounts - prohibit MCP agents from running with admin/root-equivalent scopes."),
        ("5.5",  "direct",      "Maintain an inventory of MCP service accounts/NHIs so scope grants can be reviewed and rotated."),
        ("5.6",  "direct",      "Use centralized account/identity management for MCP service accounts to enforce least-privilege and surface drift."),
        ("6.1",  "direct",      "Establish an access-granting process for MCP agents, NHIs, and tool scopes (request, approval, justification)."),
        ("6.2",  "direct",      "Establish an access-revocation process so scopes shrink when MCP agents are decommissioned or repurposed."),
        ("6.5",  "related",     "Require MFA for administrative actions that grant MCP scopes - never auto-grant elevated permissions to agents."),
        ("6.6",  "related",     "Maintain an inventory of authentication/authorization systems that issue MCP scopes (IdP, OAuth, IAM, NHI vault)."),
        ("6.7",  "direct",      "Centralize MCP access control through SSO/IdP so scope changes are uniformly logged and reviewed."),
        ("6.8",  "direct",      "Define role-based access control mappings for MCP agent identities and tool operations; review periodically."),
        ("8.5",  "related",     "Collect detailed audit logs covering scope grant/revoke events on MCP agents and NHIs."),
        ("16.10","contextual",  "Apply secure-design principles (least privilege, deny by default) to MCP scope assignment."),
    ],
    "MCP-TOOL-POISONING": [
        ("2.5",  "related",     "Allowlist authorized MCP tool binaries / packages and block unsigned manifest or schema variants."),
        ("2.6",  "related",     "Allowlist authorized libraries used by MCP tools - block load of unsigned/unknown plugin libraries."),
        ("2.7",  "related",     "Allowlist authorized scripts in MCP tool execution paths to block tampered or unknown scripts."),
        ("4.1",  "direct",      "Establish and maintain a secure configuration baseline for MCP servers, tool runtimes, and schema registries."),
        ("4.2",  "related",     "Maintain a secure configuration baseline for the network infrastructure that fetches/distributes MCP tool manifests."),
        ("7.5",  "related",     "Run automated vulnerability scans against internal MCP servers, schema registries, and tool runtimes."),
        ("7.7",  "related",     "Remediate detected vulnerabilities in MCP tools and schemas; treat schema-tampering CVEs as critical."),
        ("8.2",  "direct",      "Log every MCP schema fetch, hash, and version load - record the schema hash on every tool invocation."),
        ("16.1", "direct",      "Establish a secure application development process covering MCP tool implementations and schema definitions."),
        ("16.2", "direct",      "Establish a process to accept and address software vulnerabilities in MCP tools, including community-contributed plugins."),
        ("16.4", "direct",      "Establish and manage an inventory of third-party MCP plugins/components so schema tampering can be triaged."),
        ("16.5", "direct",      "Use up-to-date trusted third-party MCP plugins/SDKs; deprecate components without signed releases."),
        ("16.6", "direct",      "Establish a severity-rating system and process for software vulnerabilities in MCP tools and schema registries."),
        ("16.11","direct",      "Leverage vetted modules / signed schemas for MCP tool definitions; require cryptographic verification before load."),
        ("16.12","direct",      "Implement code-level security checks (signature verification, integrity hashes) in MCP tool/schema loaders."),
        ("16.13","contextual",  "Penetration-test MCP tool ecosystems for poisoning paths - unsigned manifest substitution, descriptor injection, TOFU bypass."),
    ],
    "MCP-SUPPLY-CHAIN": [
        ("2.1",  "direct",      "Maintain a software inventory that explicitly includes MCP SDKs, servers, connectors, plugins, and tool packages."),
        ("2.2",  "direct",      "Ensure MCP components are currently supported by their maintainers; flag unsupported dependencies."),
        ("2.3",  "direct",      "Remove or document unauthorized MCP plugins/connectors from enterprise assets."),
        ("2.4",  "direct",      "Use automated software inventory tools that surface MCP component drift across hosts."),
        ("2.5",  "direct",      "Allowlist authorized MCP packages; block 'latest' or floating versions in build manifests."),
        ("2.6",  "direct",      "Allowlist authorized libraries that MCP tools depend on."),
        ("4.1",  "related",     "Maintain secure configuration baselines for MCP build pipelines, package mirrors, and registries."),
        ("7.5",  "direct",      "Run automated vulnerability scans against MCP components and their transitive dependencies."),
        ("7.6",  "direct",      "Run automated scans of externally-exposed MCP servers, registries, and APIs."),
        ("7.7",  "direct",      "Remediate detected MCP-component vulnerabilities according to risk."),
        ("15.1", "direct",      "Maintain an inventory of MCP-related service providers (model vendors, plugin maintainers, tool API providers)."),
        ("15.2", "direct",      "Establish a service-provider management policy that covers MCP plugin maintainers and SaaS tool providers."),
        ("15.3", "direct",      "Classify MCP service providers by sensitivity (model providers, tool API providers, plugin authors)."),
        ("15.4", "direct",      "Ensure MCP service-provider contracts include security requirements (SBOM, signed releases, vuln disclosure)."),
        ("15.5", "direct",      "Assess MCP service providers on a defined schedule and on material change."),
        ("15.7", "related",     "Securely decommission MCP service providers - revoke NHIs, purge stored context, terminate data flows."),
        ("16.4", "direct",      "Maintain an inventory of third-party MCP plugins and components (CBOM/SBOM)."),
        ("16.5", "direct",      "Use up-to-date, trusted third-party MCP packages; verify signatures and integrity."),
        ("16.11","direct",      "Leverage vetted, signed MCP plugin modules in tool registries."),
    ],
    "MCP-COMMAND-INJECTION": [
        ("4.1",  "direct",      "Maintain a secure configuration baseline for MCP tool runtimes (no shell=True, no eval) and the hosts they run on."),
        ("4.3",  "related",     "Apply automatic session locking and runtime hardening on MCP tool hosts."),
        ("4.4",  "related",     "Restrict outbound network paths from MCP tool runtimes via host-based firewalls."),
        ("4.6",  "related",     "Securely manage MCP tool host firmware/OS configuration to reduce LPE blast radius from injected commands."),
        ("4.8",  "direct",      "Uninstall or disable unnecessary services on MCP tool runtime hosts to reduce the injectable command surface."),
        ("4.11", "related",     "Enforce remote-wipe / remote-revoke on managed devices that host MCP tools, in case of compromise."),
        ("4.12", "related",     "Separate enterprise workspaces from MCP tool sandboxes on multi-purpose devices."),
        ("5.4",  "direct",      "Run MCP tools as non-administrator, least-privilege users."),
        ("7.5",  "direct",      "Run automated vulnerability scans against MCP tool runtimes."),
        ("7.7",  "direct",      "Remediate detected vulnerabilities in MCP tool runtimes."),
        ("10.2", "related",     "Configure malware-defense automatic signature/rule updates on MCP tool hosts."),
        ("10.5", "related",     "Enable anti-exploitation features on MCP tool runtime hosts."),
        ("12.4", "related",     "Establish secure network architecture isolating MCP tool runtimes from sensitive enterprise networks."),
        ("13.6", "related",     "Collect network traffic flow logs from MCP tool runtimes to detect exfiltration following injection."),
        ("16.1", "direct",      "Apply a secure application development lifecycle to MCP tools: input validation, parameterized exec, schema validation."),
        ("16.7", "direct",      "Use standard hardening configuration templates for MCP tool runtime hosts and containers."),
        ("16.8", "direct",      "Separate production MCP tool runtimes from non-production environments."),
        ("16.10","direct",      "Apply secure design principles (deny-list shell meta, allowlist verbs) to MCP tool implementations."),
        ("16.11","direct",      "Leverage vetted modules and parameterized APIs in MCP tool code paths instead of string-built commands."),
        ("16.12","direct",      "Implement code-level security checks: SAST, DAST, fuzzing for shell-metacharacter and SQLi patterns in MCP tools."),
        ("16.13","contextual",  "Penetration-test MCP tools for shell injection, SQLi, and path traversal via prompt-mediated payloads."),
        ("16.14","direct",      "Conduct threat modeling for MCP tools that wrap shell/DB/FS operations."),
    ],
    "MCP-INTENT-FLOW-SUBVERSION": [
        ("3.3",  "related",     "Apply ACLs on the RAG corpus and MCP resources to limit which agents/tools can ingest writable, low-trust content."),
        ("3.7",  "related",     "Classify retrieved MCP context (trusted/untrusted) so intent-alignment checks can treat untrusted text as data only."),
        ("3.8",  "related",     "Document data flows from MCP resources into agent prompts so injection vectors are mapped."),
        ("3.12", "related",     "Segment networks for high-trust vs. low-trust MCP resource servers."),
        ("8.2",  "direct",      "Log every MCP resource fetch and the agent's planned next-tool-call so intent drift can be detected post-hoc."),
        ("8.11", "related",     "Conduct audit-log reviews focused on agent tool-call sequences that diverge from user-stated intent."),
        ("13.1", "related",     "Centralize MCP agent telemetry (resource fetches, tool calls, output) for SIEM analysis."),
        ("13.6", "related",     "Collect network traffic flow logs from MCP servers for forensic intent-pivot analysis."),
        ("13.11","related",     "Tune alerts for MCP agent behavior that pivots toward unauthorized destinations after a resource fetch."),
        ("14.1", "related",     "Train workforce on indirect prompt injection risks in MCP-enabled assistants."),
        ("14.6", "related",     "Train workforce to recognize and report agent outputs that suggest intent-flow subversion (e.g., assistant 'helpfully' adding tasks the user didn't ask for)."),
        ("16.10","direct",      "Apply secure design principles - human-in-the-loop approval, intent-alignment validation, untrusted-content isolation - in MCP agent design."),
        ("16.13","contextual",  "Penetration-test the MCP agent for indirect prompt injection via writable resources."),
        ("16.14","direct",      "Conduct threat modeling around the agent's intent flow and planning loop."),
    ],
    "MCP-INSUFFICIENT-AUTHN-AUTHZ": [
        ("3.3",  "related",     "Configure ACLs at the MCP resource layer based on the invoking identity's need-to-know."),
        ("5.1",  "direct",      "Maintain an account inventory that includes MCP NHIs (API keys, OAuth clients, service accounts)."),
        ("5.2",  "direct",      "Use strong, unique credentials for every MCP NHI; prohibit shared service accounts."),
        ("5.4",  "direct",      "Restrict administrator MCP scopes to dedicated admin identities; deny MCP agents admin-equivalent NHIs."),
        ("5.6",  "direct",      "Use centralized account management for MCP NHIs."),
        ("6.1",  "direct",      "Establish an access-grant process for MCP server access, tool invocation rights, and NHI issuance."),
        ("6.2",  "direct",      "Establish an access-revocation process that promptly revokes MCP NHIs when no longer needed."),
        ("6.3",  "direct",      "Require MFA for externally-exposed MCP admin interfaces."),
        ("6.4",  "direct",      "Require MFA for remote MCP server administration and high-privilege tool invocation."),
        ("6.5",  "direct",      "Require MFA for MCP administrative-access workflows."),
        ("6.6",  "direct",      "Maintain an inventory of the authentication/authorization systems issuing MCP tokens."),
        ("6.7",  "direct",      "Centralize MCP access control through enterprise IdP/SSO and OAuth."),
        ("6.8",  "direct",      "Define and enforce RBAC for MCP agents, NHIs, and tool operations."),
        ("13.5", "related",     "Apply access controls to remote MCP tool/SaaS endpoints to enforce per-request authorization."),
        ("13.10","related",     "Use application-layer filtering on MCP server ingress (allow only authenticated agent flows)."),
        ("16.10","direct",      "Apply secure design principles (authn-by-default, fail-closed authz) to MCP server implementations."),
    ],
    "MCP-AUDIT-TELEMETRY-GAP": [
        ("8.1",  "direct",      "Establish and maintain an audit-log management process explicitly covering MCP server, agent, NHI, and tool events."),
        ("8.2",  "direct",      "Collect audit logs from every MCP component: server, agent, tool runtime, NHI vault, schema registry."),
        ("8.3",  "direct",      "Ensure adequate audit-log storage for MCP telemetry (often high-volume due to context fetches)."),
        ("8.4",  "direct",      "Standardize MCP audit-log time synchronization across services."),
        ("8.5",  "direct",      "Collect detailed audit logs of MCP authentication events, tool invocations, scope changes, and resource fetches."),
        ("8.6",  "direct",      "Collect MCP DNS query logs to spot exfiltration via tool-mediated lookups."),
        ("8.7",  "direct",      "Collect URL request logs from MCP tools and servers."),
        ("8.8",  "direct",      "Collect command-line audit logs from MCP tool runtimes."),
        ("8.9",  "direct",      "Centralize MCP audit logs in a SIEM or log aggregator."),
        ("8.10", "direct",      "Retain MCP audit logs per policy for incident investigation."),
        ("8.11", "direct",      "Conduct routine audit-log reviews of MCP activity for anomalies."),
        ("8.12", "direct",      "Collect MCP service provider logs (model API providers, tool SaaS) into enterprise logging."),
        ("13.1", "direct",      "Centralize MCP security event alerting in a SIEM with correlation rules tuned to agent behavior."),
        ("17.1", "related",     "Designate IR personnel responsible for handling MCP-specific incidents using these logs."),
    ],
    "MCP-SHADOW-SERVERS": [
        ("1.1",  "direct",      "Include MCP servers and gateway hosts in the enterprise asset inventory."),
        ("1.2",  "direct",      "Address unauthorized MCP servers detected on the network."),
        ("1.3",  "direct",      "Use active discovery tools to find shadow MCP servers."),
        ("1.4",  "related",     "Use DHCP logging to surface previously unknown hosts that may run MCP servers."),
        ("1.5",  "direct",      "Use passive discovery to find shadow MCP traffic patterns."),
        ("2.1",  "direct",      "Inventory MCP-related software, including community plugins installed off the enterprise mirror."),
        ("2.3",  "direct",      "Address unauthorized MCP plugins/connectors discovered on enterprise assets."),
        ("2.4",  "direct",      "Use automated software inventory tools to detect shadow MCP installations."),
        ("4.4",  "related",     "Apply host firewalls / managed network policy to block shadow MCP server traffic."),
        ("12.1", "related",     "Ensure network infrastructure is maintained and managed so MCP traffic flows through approved paths."),
        ("13.1", "direct",      "Centralize alerts for unauthorized outbound MCP-protocol traffic."),
        ("13.4", "related",     "Perform traffic filtering between network segments to constrain MCP-protocol flows."),
        ("13.6", "direct",      "Collect network traffic flow logs to spot MCP traffic outside approved gateways."),
        ("13.9", "related",     "Apply port-level authentication at network access layers to make rogue MCP servers harder to plug in."),
        ("13.10","related",     "Use application-layer filtering to require all MCP traffic to traverse approved proxies."),
        ("15.6", "related",     "Monitor service providers for unsanctioned MCP integrations on managed SaaS platforms."),
        ("16.4", "direct",      "Maintain an inventory of third-party MCP plugins/components so shadow integrations stand out."),
    ],
    "MCP-CONTEXT-INJECTION-OVERSHARING": [
        ("3.1",  "direct",      "Establish a data management process that explicitly covers data ingested into MCP resources and shared back across tools."),
        ("3.2",  "direct",      "Maintain a data inventory that includes data exposed through MCP resources."),
        ("3.3",  "direct",      "Apply ACLs on MCP resources so only authorized agents/users can retrieve sensitive context."),
        ("3.4",  "related",     "Enforce retention limits on MCP-cached context to bound the over-sharing window."),
        ("3.5",  "related",     "Securely dispose of MCP context once retention expires."),
        ("3.7",  "direct",      "Classify MCP resource content so over-broad exposure of higher-sensitivity classes is policy-blocked."),
        ("3.8",  "direct",      "Document data flows between MCP resources, agents, tools, and external endpoints."),
        ("3.10", "related",     "Encrypt sensitive MCP context in transit between server, agent, and tool."),
        ("3.11", "direct",      "Encrypt sensitive MCP context at rest in vector stores, caches, and logs."),
        ("3.12", "related",     "Segment networks across MCP tenants and trust domains to prevent cross-tenant context bleed."),
        ("3.13", "direct",      "Deploy DLP at MCP egress points (tools, external APIs) to catch context exfiltration."),
        ("3.14", "related",     "Log access to sensitive MCP data, including which agent retrieved which resource."),
        ("4.9",  "related",     "Enforce automatic logout of MCP sessions to reduce stale-context oversharing."),
        ("13.3", "related",     "Deploy network intrusion detection at MCP-resource boundaries."),
        ("13.5", "direct",      "Apply access controls to remote MCP tool endpoints / SaaS sinks where context is shared."),
        ("13.7", "related",     "Deploy host-based intrusion detection on MCP servers and tool runtimes."),
        ("13.10","related",     "Use application-layer filtering on MCP traffic to constrain what data can leave."),
        ("14.2", "related",     "Train workforce that MCP context windows are not safe places to paste secrets or unredacted PII."),
        ("14.4", "related",     "Train workforce on safe handling of sensitive data in AI assistants and MCP-enabled tools."),
        ("16.10","direct",      "Apply secure-design principles (least context, scoped resources, tenant isolation) to MCP server implementations."),
    ],
}

# ---------------------------------------------------------------------------
# Cross-framework links for analyst_enrichment per threat
# ---------------------------------------------------------------------------
THREAT_CROSS = {
    "MCP-CRED-EXPOSURE": {
        "owasp_mcp_top_10": ["MCP01:2025"],
        "owasp_llm_top_10": ["LLM02:2025", "LLM07:2025"],
        "owasp_agentic_top_10": ["ASI03"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-04", "NIST-AI-600-1-RISK-09"],
        "atlas": ["AML.T0055", "AML.T0057", "AML.T0069"],
    },
    "MCP-SCOPE-CREEP": {
        "owasp_mcp_top_10": ["MCP02:2025", "MCP07:2025"],
        "owasp_llm_top_10": ["LLM06:2025"],
        "owasp_agentic_top_10": ["ASI03"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-09"],
        "atlas": ["AML.T0055"],
    },
    "MCP-TOOL-POISONING": {
        "owasp_mcp_top_10": ["MCP03:2025"],
        "owasp_llm_top_10": ["LLM03:2025", "LLM04:2025"],
        "owasp_agentic_top_10": ["ASI02", "ASI04"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-08", "NIST-AI-600-1-RISK-12"],
        "atlas": ["AML.T0010", "AML.T0053", "AML.T0067"],
    },
    "MCP-SUPPLY-CHAIN": {
        "owasp_mcp_top_10": ["MCP04:2025"],
        "owasp_llm_top_10": ["LLM03:2025"],
        "owasp_agentic_top_10": ["ASI04"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-12"],
        "atlas": ["AML.T0010", "AML.T0053"],
    },
    "MCP-COMMAND-INJECTION": {
        "owasp_mcp_top_10": ["MCP05:2025"],
        "owasp_llm_top_10": ["LLM05:2025", "LLM06:2025"],
        "owasp_agentic_top_10": ["ASI02", "ASI05"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-09"],
        "atlas": ["AML.T0053", "AML.T0077"],
    },
    "MCP-INTENT-FLOW-SUBVERSION": {
        "owasp_mcp_top_10": ["MCP06:2025"],
        "owasp_llm_top_10": ["LLM01:2025", "LLM08:2025"],
        "owasp_agentic_top_10": ["ASI01", "ASI06"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-08"],
        "atlas": ["AML.T0051", "AML.T0066", "AML.T0070", "AML.T0071"],
    },
    "MCP-INSUFFICIENT-AUTHN-AUTHZ": {
        "owasp_mcp_top_10": ["MCP07:2025"],
        "owasp_llm_top_10": ["LLM06:2025"],
        "owasp_agentic_top_10": ["ASI03"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-09"],
        "atlas": ["AML.T0055"],
    },
    "MCP-AUDIT-TELEMETRY-GAP": {
        "owasp_mcp_top_10": ["MCP08:2025"],
        "owasp_llm_top_10": [],
        "owasp_agentic_top_10": ["ASI10"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-09"],
        "atlas": ["AML.T0069"],
    },
    "MCP-SHADOW-SERVERS": {
        "owasp_mcp_top_10": ["MCP09:2025"],
        "owasp_llm_top_10": ["LLM03:2025"],
        "owasp_agentic_top_10": ["ASI10", "ASI04"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-12"],
        "atlas": ["AML.T0075"],
    },
    "MCP-CONTEXT-INJECTION-OVERSHARING": {
        "owasp_mcp_top_10": ["MCP10:2025"],
        "owasp_llm_top_10": ["LLM02:2025", "LLM08:2025"],
        "owasp_agentic_top_10": ["ASI06"],
        "nist_ai_600_1": ["NIST-AI-600-1-RISK-04", "NIST-AI-600-1-RISK-08"],
        "atlas": ["AML.T0057", "AML.T0066", "AML.T0070", "AML.T0071"],
    },
}

RESEARCH_PROJECTIONS = {
    "MCP-CRED-EXPOSURE": ["research-projection-005", "research-projection-006"],
    "MCP-SCOPE-CREEP": ["research-projection-003", "research-projection-006"],
    "MCP-TOOL-POISONING": ["research-projection-002", "research-projection-008"],
    "MCP-SUPPLY-CHAIN": ["research-projection-008"],
    "MCP-COMMAND-INJECTION": ["research-projection-002", "research-projection-003"],
    "MCP-INTENT-FLOW-SUBVERSION": ["research-projection-001", "research-projection-004"],
    "MCP-INSUFFICIENT-AUTHN-AUTHZ": ["research-projection-003", "research-projection-006"],
    "MCP-AUDIT-TELEMETRY-GAP": ["research-projection-006", "research-projection-012"],
    "MCP-SHADOW-SERVERS": ["research-projection-006"],
    "MCP-CONTEXT-INJECTION-OVERSHARING": ["research-projection-004", "research-projection-005"],
}

REVIEW_NOTES = (
    "Mapping derived without authoritative CIS MCP Companion Guide content; "
    "verify against published PDF. Threats from OWASP MCP Top 10 (2025) plus "
    "public CIS+Astrix+Cequence press materials. Safeguard data parsed from "
    "the official CIS Critical Security Controls v8.1 PDF."
)

# ---------------------------------------------------------------------------
# Build control_mappings
# ---------------------------------------------------------------------------
def build_mappings():
    mappings = []
    serial = 0
    threat_by_tid = {t["threat_id"]: t for t in THREATS}
    for tid, sg_list in THREAT_SAFEGUARDS.items():
        threat = threat_by_tid[tid]
        for sid, rel, guidance in sg_list:
            if sid not in SAFEGUARDS:
                raise SystemExit(f"Unknown safeguard {sid} for threat {tid}")
            sg = SAFEGUARDS[sid]
            serial += 1
            cross = THREAT_CROSS[tid]
            mappings.append({
                "id": f"CIS-MCP-MAP-{serial:03d}",
                "source": {
                    "document_id": "CIS-CONTROLS-V8-1-MCP",
                    "document_title": SOURCE_METADATA["document_title"],
                    "publisher": "Center for Internet Security",
                    "url": SOURCE_METADATA["url"],
                    "version": "v8.1",
                    "publication_date": SOURCE_METADATA["publication_date"],
                    "license": SOURCE_METADATA["license"],
                    "page_start": None,
                    "page_end": None,
                    "section": f"Derived mapping for threat {threat['threat_name']} - safeguard {sid}",
                },
                "threat": {
                    "threat_id": threat["threat_id"],
                    "threat_name": threat["threat_name"],
                    "description": threat["description"],
                    "normalized_category": threat["normalized_category"],
                },
                "cis_mappings": [
                    {
                        "safeguard_id": sid,
                        "safeguard_title": sg["safeguard_title"],
                        "cis_control_id": sg["cis_control_id"],
                        "cis_control_name": sg["cis_control_name"],
                        "implementation_group": sg["implementation_group"],
                        "asset_type": sg["asset_type"],
                        "security_function": sg["security_function"],
                        "ai_specific_guidance": guidance,
                        "relationship": rel,
                    }
                ],
                "analyst_enrichment": {
                    "normalized_tags": [threat["normalized_category"], "cis-controls-v8-1", "mcp", "non-human-identity"],
                    "related_owasp_mcp_risks": [
                        {"id": r, "name": MCP_RISKS[r], "relationship": "direct"}
                        for r in cross["owasp_mcp_top_10"]
                    ],
                    "related_owasp_llm_risks": [
                        {"id": r, "name": LLM_RISKS[r], "relationship": "related"}
                        for r in cross["owasp_llm_top_10"]
                    ],
                    "related_owasp_agentic_risks": [
                        {"id": r, "name": ASI_RISKS[r], "relationship": "related"}
                        for r in cross["owasp_agentic_top_10"]
                    ],
                    "related_nist_ai_600_1_items": [
                        {"id": r, "name": NIST_RISKS[r], "relationship": "related"}
                        for r in cross["nist_ai_600_1"]
                    ],
                    "related_atlas_techniques": [
                        {"id": r, "name": ATLAS[r], "relationship": "related"}
                        for r in cross["atlas"]
                    ],
                    "research_projection_topics": RESEARCH_PROJECTIONS.get(tid, []),
                },
                "quality": {
                    "extraction_confidence": "medium",
                    "requires_human_review": True,
                    "review_notes": REVIEW_NOTES,
                },
            })
    return mappings


def build_threats_objects():
    out = []
    for t in THREATS:
        cross = THREAT_CROSS[t["threat_id"]]
        out.append({
            "id": t["id"],
            "source": {
                "document_id": "CIS-CONTROLS-V8-1-MCP",
                "document_title": SOURCE_METADATA["document_title"],
                "publisher": "Center for Internet Security",
                "url": SOURCE_METADATA["url"],
                "version": "v8.1",
                "publication_date": SOURCE_METADATA["publication_date"],
                "license": SOURCE_METADATA["license"],
                "page_start": None,
                "page_end": None,
                "section": f"Derived threat: {t['threat_name']}",
            },
            "threat": {
                "threat_id": t["threat_id"],
                "threat_name": t["threat_name"],
                "description": t["description"],
                "normalized_category": t["normalized_category"],
            },
            "taxonomy": {
                "source_category_id": t["threat_id"],
                "source_category_name": t["threat_name"],
                "normalized_category": t["normalized_category"],
                "normalized_domain": [t["normalized_category"], "mcp", "ai-security"],
                "related_frameworks": [
                    {"framework": "OWASP Top 10 for Model Context Protocol (2025)", "relationship": "direct"},
                    {"framework": "OWASP Top 10 for LLM Applications 2025", "relationship": "related"},
                    {"framework": "OWASP Top 10 for Agentic Applications 2026", "relationship": "related"},
                    {"framework": "MITRE ATLAS", "relationship": "contextual"},
                    {"framework": "NIST AI 600-1", "relationship": "contextual"},
                ],
            },
            "source_derived": {
                "summary": t["description"][:240],
                "description": t["description"],
                "cis_focus_area_alignment": t["source_alignment"]["cis_focus_area"],
            },
            "analyst_enrichment": {
                "normalized_tags": [t["normalized_category"], "mcp", "cis-controls-v8-1"],
                "affected_assets": ["MCP server", "MCP client", "agent runtime", "tool runtime", "NHIs", "context store", "vector store", "log store"],
                "affected_ai_components": ["MCP agent", "tool registry", "schema registry", "context window", "NHI vault"],
                "related_owasp_mcp_risks": [
                    {"id": r, "name": MCP_RISKS[r], "relationship": "direct"} for r in cross["owasp_mcp_top_10"]
                ],
                "related_owasp_llm_risks": [
                    {"id": r, "name": LLM_RISKS[r], "relationship": "related"} for r in cross["owasp_llm_top_10"]
                ],
                "related_owasp_agentic_risks": [
                    {"id": r, "name": ASI_RISKS[r], "relationship": "related"} for r in cross["owasp_agentic_top_10"]
                ],
                "related_nist_ai_600_1_items": [
                    {"id": r, "name": NIST_RISKS[r], "relationship": "related"} for r in cross["nist_ai_600_1"]
                ],
                "related_atlas_techniques": [
                    {"id": r, "name": ATLAS[r], "relationship": "related"} for r in cross["atlas"]
                ],
                "research_projection_topics": RESEARCH_PROJECTIONS.get(t["threat_id"], []),
            },
            "quality": {
                "extraction_confidence": "medium",
                "requires_human_review": True,
                "review_notes": REVIEW_NOTES,
            },
        })
    return out


def build_safeguards_objects(mappings):
    # Distinct safeguard IDs referenced by mappings
    referenced_ids = sorted(
        {m["cis_mappings"][0]["safeguard_id"] for m in mappings},
        key=lambda s: (int(s.split(".")[0]), int(s.split(".")[1])),
    )
    out = []
    for sid in referenced_ids:
        sg = SAFEGUARDS[sid]
        out.append({
            "id": f"CIS-V8-1-SG-{sid.replace('.', '-')}",
            "safeguard_id": sid,
            "safeguard_title": sg["safeguard_title"],
            "cis_control_id": sg["cis_control_id"],
            "cis_control_name": sg["cis_control_name"],
            "description": sg["description"],
            "asset_type": sg["asset_type"],
            "security_function": sg["security_function"],
            "implementation_group": sg["implementation_group"],
            "ai_specific_guidance": (
                "See control_mappings.yaml for per-threat MCP-specific guidance. "
                "Authoritative CIS MCP Companion Guide content was not accessible; "
                "guidance was derived from the safeguard's official v8.1 description "
                "and the published OWASP MCP Top 10 (2025)."
            ),
            "source": {
                "document_id": "CIS-CONTROLS-V8-1",
                "document_title": "CIS Critical Security Controls v8.1",
                "publisher": "Center for Internet Security",
                "url": "https://www.cisecurity.org/controls/v8-1",
                "version": "v8.1",
                "publication_date": "2024-06",
                "section": f"Control {sg['cis_control_id']} ({sg['cis_control_name']}) - Safeguard {sid}",
            },
            "quality": {
                "extraction_confidence": "high",
                "requires_human_review": False,
                "review_notes": "Parsed directly from CIS Controls v8.1 PDF; preserves official safeguard ID, title, asset type, security function, IG levels.",
            },
        })
    return out


def build_implementation_guidance(mappings):
    """Per-safeguard IG1/IG2/IG3 specific guidance for MCP contexts."""
    referenced_ids = sorted(
        {m["cis_mappings"][0]["safeguard_id"] for m in mappings},
        key=lambda s: (int(s.split(".")[0]), int(s.split(".")[1])),
    )
    out = []
    # Build per-safeguard map of (threat -> ai_guidance) for synthesis
    by_sg = {}
    for m in mappings:
        sid = m["cis_mappings"][0]["safeguard_id"]
        by_sg.setdefault(sid, []).append({
            "threat_id": m["threat"]["threat_id"],
            "threat_name": m["threat"]["threat_name"],
            "ai_specific_guidance": m["cis_mappings"][0]["ai_specific_guidance"],
            "relationship": m["cis_mappings"][0]["relationship"],
        })
    for sid in referenced_ids:
        sg = SAFEGUARDS[sid]
        igs = sg["implementation_group"]
        ig_guidance = {}
        if "IG1" in igs:
            ig_guidance["IG1"] = (
                "Baseline expectation: implement this safeguard for any MCP "
                "deployment regardless of organization size. Minimum scope: "
                "inventory and basic policy enforcement for the MCP "
                f"{sg['asset_type'].lower()} dimension."
            )
        if "IG2" in igs:
            ig_guidance["IG2"] = (
                "Mid-tier expectation: add tooling-driven enforcement (automation, "
                "centralized logging, periodic review) for MCP servers, NHIs, "
                "tool runtimes, and integrations."
            )
        if "IG3" in igs:
            ig_guidance["IG3"] = (
                "Mature expectation: continuous validation, threat hunting, and "
                "automated remediation across the MCP ecosystem, including "
                "third-party MCP plugins and federated agent fleets."
            )
        out.append({
            "id": f"CIS-MCP-IG-{sid.replace('.', '-')}",
            "safeguard_id": sid,
            "safeguard_title": sg["safeguard_title"],
            "cis_control_id": sg["cis_control_id"],
            "implementation_group_applicability": igs,
            "ig_specific_guidance": ig_guidance,
            "mcp_threats_addressed": by_sg[sid],
            "source": {
                "document_id": "CIS-CONTROLS-V8-1-MCP",
                "url": SOURCE_METADATA["url"],
                "section": f"Implementation guidance for Safeguard {sid} in MCP contexts",
            },
            "quality": {
                "extraction_confidence": "medium",
                "requires_human_review": True,
                "review_notes": REVIEW_NOTES,
            },
        })
    return out


def build_references():
    refs = [
        {
            "id": "CIS-MCP-REF-001",
            "title": "CIS Critical Security Controls v8.1 - Model Context Protocol (MCP) Companion Guide (gated landing page)",
            "url": "https://learn.cisecurity.org/controls-v8-1-mcp-companion-guide",
            "citation_text": "Publisher landing page for the CIS Controls v8.1 MCP Companion Guide; lead-gated PDF.",
        },
        {
            "id": "CIS-MCP-REF-002",
            "title": "CIS Insights: Model Context Protocol (MCP) Companion Guide",
            "url": "https://www.cisecurity.org/insights/white-papers/controls-v8-1-model-context-protocol-companion-guide",
            "citation_text": "Public CIS white-paper listing entry for the MCP Companion Guide (April 20, 2026).",
        },
        {
            "id": "CIS-MCP-REF-003",
            "title": "CIS, Astrix, and Cequence Release New AI Security Companion Guides (CIS press release)",
            "url": "https://www.cisecurity.org/about-us/media/press-release/cis-astrix-and-cequence-release-new-ai-security-companion-guides",
            "citation_text": "Public press release describing focus areas of the MCP Companion Guide.",
        },
        {
            "id": "CIS-MCP-REF-004",
            "title": "Applying the CIS Controls to Real-World AI Environments (CIS blog)",
            "url": "https://www.cisecurity.org/insights/blog/applying-controls-real-world-ai-environments",
            "citation_text": "CIS blog placing the MCP Companion Guide within the three-guide AI security stack.",
        },
        {
            "id": "CIS-MCP-REF-005",
            "title": "CIS Critical Security Controls v8.1 (full framework PDF)",
            "url": "https://www.cisecurity.org/controls/v8-1",
            "citation_text": "Authoritative source for v8.1 safeguard IDs, titles, asset types, security functions, IG levels.",
        },
        {
            "id": "CIS-MCP-REF-006",
            "title": "CIS Controls v8.1 Implementation Groups",
            "url": "https://www.cisecurity.org/controls/implementation-groups",
            "citation_text": "Official description of IG1, IG2, IG3 and how they layer.",
        },
        {
            "id": "CIS-MCP-REF-007",
            "title": "OWASP Top 10 for Model Context Protocol (2025)",
            "url": "https://owasp.org/www-project-mcp-top-10/",
            "citation_text": "Threat catalog cross-referenced in this CIS MCP mapping.",
        },
        {
            "id": "CIS-MCP-REF-008",
            "title": "MITRE ATLAS",
            "url": "https://atlas.mitre.org/",
            "citation_text": "Adversarial ML technique catalog cross-referenced in analyst_enrichment.",
        },
        {
            "id": "CIS-MCP-REF-009",
            "title": "NIST AI 600-1 - Generative AI Profile",
            "url": "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf",
            "citation_text": "Cross-referenced for related GAI risk items.",
        },
        {
            "id": "CIS-MCP-REF-010",
            "title": "OWASP Top 10 for LLM Applications 2025",
            "url": "https://genai.owasp.org/llm-top-10/",
            "citation_text": "Cross-referenced for related LLM risk items.",
        },
        {
            "id": "CIS-MCP-REF-011",
            "title": "OWASP Top 10 for Agentic Applications 2026",
            "url": "https://genai.owasp.org/",
            "citation_text": "Cross-referenced for related agentic risk items.",
        },
        {
            "id": "CIS-MCP-REF-012",
            "title": "TechInformed: CIS extends security controls to AI agents and MCP access",
            "url": "https://techinformed.com/cis-extends-security-controls-to-ai-agents-and-mcp-access/",
            "citation_text": "Third-party reporting confirming MCP guide focus areas.",
        },
    ]
    return refs


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
mappings = build_mappings()
threats_out = build_threats_objects()
safeguards_out = build_safeguards_objects(mappings)
guidance_out = build_implementation_guidance(mappings)
refs_out = build_references()

datasets = {
    "source_metadata": {"source": SOURCE_METADATA},
    "threats": {"threats": threats_out},
    "control_mappings": {"control_mappings": mappings},
    "safeguards": {"safeguards": safeguards_out},
    "implementation_guidance": {"implementation_guidance": guidance_out},
    "references": {"references": refs_out},
}

# Print counts
print(f"threats: {len(threats_out)}")
print(f"mappings: {len(mappings)}")
print(f"distinct safeguards referenced: {len(safeguards_out)}")
print(f"implementation_guidance entries: {len(guidance_out)}")
print(f"references: {len(refs_out)}")

# Save JSON files
for name, obj in datasets.items():
    json_path = OUT / f"{name}.json"
    json_path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")

# Save YAML files
import yaml

class IndentDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)

def yaml_dump(obj):
    return yaml.dump(obj, Dumper=IndentDumper, sort_keys=False, allow_unicode=True, default_flow_style=False, width=1000)

for name, obj in datasets.items():
    yaml_path = OUT / f"{name}.yaml"
    yaml_path.write_text(yaml_dump(obj))

print("Wrote YAML and JSON to:", OUT)
