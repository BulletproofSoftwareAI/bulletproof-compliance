"""Write the OSCAL catalogs bulletproof-compliance authors itself (deterministic; run after editing).

    python tools/build_catalogs.py

SOC 2, ISO/IEC 27001 and SLSA text is not ours to copy. These catalogs carry the
framework's requirement identifiers with short summaries written for
this project; the normative text is in the source publication, which the
catalog's metadata names. NIST catalogs are vendored unchanged from
usnistgov/oscal-content instead (public domain, CC0).
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src" / "bpc" / "controls" / "catalogs" / "bpc"
NS = uuid.UUID("2c3f0b5e-6f1d-5a0e-9d3b-8e0f4c1a7b20")
MODIFIED = "2026-10-24T00:00:00.000000Z"

CATALOGS = {
    "aicpa-tsc-2017": {
        "title": "SOC 2 Trust Services Criteria: selected common criteria (identifiers and summaries)",
        "version": "2017 criteria, 2022 points of focus",
        "source": "AICPA, 2017 Trust Services Criteria for Security, Availability, Processing Integrity, "
                  "Confidentiality, and Privacy (with revised points of focus, 2022)",
        "rights": "Criterion identifiers refer to the AICPA Trust Services Criteria. The summaries are "
                  "bulletproof-compliance's own wording, not AICPA text; read the criteria themselves for audit work.",
        "groups": {
            "CC6": ("Logical and physical access controls", {
                "CC6.1": "Access to information assets is limited by access-control software, infrastructure and architecture.",
                "CC6.2": "People and systems are registered and authorised before they get credentials, and removed when access ends.",
                "CC6.3": "Access is granted, changed and removed by role and need, following least privilege.",
                "CC6.4": "Physical access to facilities and protected assets is restricted to authorised people.",
                "CC6.5": "Data and software are protected when assets are retired or disposed of.",
                "CC6.6": "Threats from outside the system boundary are guarded against.",
                "CC6.7": "Moving or sending information is restricted to authorised parties and protected in transit.",
                "CC6.8": "Unauthorised or malicious software is prevented or detected.",
            }),
            "CC7": ("System operations", {
                "CC7.1": "Configuration changes and newly found vulnerabilities are detected and monitored.",
                "CC7.2": "System components are monitored for anomalies that may indicate attacks or errors.",
                "CC7.3": "Security events are evaluated to decide whether they are incidents.",
                "CC7.4": "Identified incidents are handled through a defined response programme.",
                "CC7.5": "Recovery from incidents is planned and carried out.",
            }),
            "CC8": ("Change management", {
                "CC8.1": "Changes to infrastructure, data, software and procedures are authorised, tested, approved "
                         "and documented before they are put into operation.",
            }),
        },
    },
    "iso-27001-2022-a8": {
        "title": "ISO/IEC 27001:2022 Annex A 8.25 to 8.34: secure development controls (identifiers and summaries)",
        "version": "2022",
        "source": "ISO/IEC 27001:2022 Information security, cybersecurity and privacy protection: Information "
                  "security management systems: Requirements, Annex A",
        "rights": "Control identifiers refer to ISO/IEC 27001:2022 Annex A. The summaries are bulletproof-compliance's "
                  "own wording, not ISO text; the standard is available from ISO and national bodies.",
        "groups": {
            "A.8": ("Technological controls: secure development", {
                "A.8.25": "Rules for developing software and systems securely are set and followed across the lifecycle.",
                "A.8.26": "Security requirements are identified and agreed when applications are specified or acquired.",
                "A.8.27": "Engineering principles for secure systems are documented, kept current and applied.",
                "A.8.28": "Secure coding principles are applied when writing software.",
                "A.8.29": "Security testing is defined and carried out during development and before acceptance.",
                "A.8.30": "Outsourced development is directed, monitored and reviewed by the organisation.",
                "A.8.31": "Development, test and production environments are kept separate and protected.",
                "A.8.32": "Changes to information processing facilities and systems follow change management procedures.",
                "A.8.33": "Information used for testing is selected, protected and managed appropriately.",
                "A.8.34": "Audit tests against operational systems are planned and agreed to limit their impact.",
            }),
        },
    },
    "slsa-1.2": {
        "title": "SLSA v1.2 levels: Build and Source tracks (summaries)",
        "version": "1.2",
        "source": "Supply-chain Levels for Software Artifacts (SLSA) specification v1.2, https://slsa.dev/spec/v1.2/",
        "rights": "SLSA is a Linux Foundation project; the specification is published under an open licence that "
                  "requires attribution. These are bulletproof-compliance's own summaries of each level; the "
                  "specification is normative.",
        "groups": {
            "build": ("Build track", {
                "build-l1": "Provenance describing how the artifact was built exists and is distributed with it.",
                "build-l2": "Builds run on a hosted build platform that generates and signs the provenance itself.",
                "build-l3": "The build platform isolates builds from each other and keeps signing material out of "
                            "reach of the build steps.",
            }),
            "source": ("Source track", {
                "source-l1": "Source is kept in a version control system that identifies every revision.",
                "source-l2": "Branch history is continuous and retained, and the system issues provenance for revisions.",
                "source-l3": "The organisation's declared technical controls are enforced continuously on protected "
                             "branches, with evidence.",
                "source-l4": "Changes to protected branches need review and approval by a second trusted person.",
            }),
        },
    },
    "owasp-asvs-5.0": {
        "title": "OWASP ASVS 5.0.0 Level 2, chapter V15 Secure Coding and Architecture (identifiers and summaries)",
        "version": "5.0.0",
        "source": "OWASP Application Security Verification Standard 5.0.0 (release 2025-05-30, tag v5.0.0_release, "
                  "commit 5cf9b032440be53ce345ab3c130fda46ba1ce7a2), chapter V15, "
                  "https://github.com/OWASP/ASVS/blob/v5.0.0_release/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md",
        "rights": "Requirement identifiers refer to the OWASP ASVS 5.0.0, which OWASP publishes under CC BY-SA 4.0. "
                  "The summaries are bulletproof-compliance's own wording, not ASVS text; the standard is normative. "
                  "Only the Level 1 and Level 2 requirements of V15 are listed: V15 is the chapter about how software "
                  "is built and which components it uses. The other chapters verify the running application and "
                  "need an ASVS verification of it.",
        "groups": {
            "V15.1": ("Secure coding and architecture documentation", {
                "V15.1.1": "The documentation sets risk-based time frames for fixing vulnerable third-party components "
                          "and for updating libraries (Level 1).",
                "V15.1.2": "An inventory such as an SBOM lists every third-party library, and components come from "
                          "predefined, trusted and maintained repositories (Level 2).",
                "V15.1.3": "The documentation names the time- or resource-heavy functions and how availability is "
                          "protected from their overuse (Level 2).",
            }),
            "V15.2": ("Security architecture and dependencies", {
                "V15.2.1": "Every component is within its documented update and remediation time frame (Level 1).",
                "V15.2.2": "Defences protect availability against the resource-heavy functions the documentation "
                          "names (Level 2).",
                "V15.2.3": "Production contains only what the application needs to run: no test code, samples or "
                          "development features (Level 2).",
            }),
            "V15.3": ("Defensive coding", {
                "V15.3.1": "Responses return only the fields of a data object the caller needs (Level 1).",
                "V15.3.2": "Backend calls to external URLs follow redirects only where that is intended (Level 2).",
                "V15.3.3": "Mass assignment is prevented by limiting the fields each action may set (Level 2).",
                "V15.3.4": "Proxies and middleware pass the client's original address in trusted fields, and that "
                          "value is used for logging and security decisions (Level 2).",
                "V15.3.5": "Values are checked for type and compared strictly, so type juggling cannot change a "
                          "decision (Level 2).",
                "V15.3.6": "JavaScript is written so that prototype pollution is not possible (Level 2).",
                "V15.3.7": "HTTP parameter pollution is defended against (Level 2).",
            }),
        },
    },
    "iso-42001-2023": {
        "title": "ISO/IEC 42001:2023 Annex A: AI management system controls (identifiers and summaries)",
        "version": "2023",
        "source": "ISO/IEC 42001:2023 Information technology: Artificial intelligence: Management system, Annex A",
        "rights": "Control identifiers refer to ISO/IEC 42001:2023 Annex A. The summaries are bulletproof-compliance's "
                  "own wording, not ISO text; the standard is available from ISO and national bodies.",
        "groups": {
            "A.2": ("Policies related to AI", {
                "A.2.2": "The organisation documents a policy for developing or using AI systems.",
                "A.2.3": "The AI policy is aligned with the organisation's other policies.",
                "A.2.4": "The AI policy is reviewed at planned intervals and when things change.",
            }),
            "A.3": ("Internal organisation", {
                "A.3.2": "Roles and responsibilities for AI are defined and assigned.",
                "A.3.3": "People can report concerns about the organisation's AI systems through a defined process.",
            }),
            "A.4": ("Resources for AI systems", {
                "A.4.2": "The resources each AI system needs are identified and documented.",
                "A.4.3": "Data resources used by AI systems are documented.",
                "A.4.4": "Tooling resources used by AI systems are documented.",
                "A.4.5": "System and computing resources used by AI systems are documented.",
                "A.4.6": "The people and competences AI systems depend on are documented.",
            }),
            "A.5": ("Assessing impacts of AI systems", {
                "A.5.2": "A process exists for assessing the potential consequences of AI systems.",
                "A.5.3": "Impact assessments are documented and kept.",
                "A.5.4": "Impacts on individuals and groups of individuals are assessed.",
                "A.5.5": "Societal impacts of AI systems are assessed.",
            }),
            "A.6": ("AI system life cycle", {
                "A.6.1.2": "Objectives for developing AI systems responsibly are set and documented.",
                "A.6.1.3": "Processes for responsible AI system design and development are defined and followed.",
                "A.6.2.2": "Requirements for new AI systems, or changes to them, are specified.",
                "A.6.2.3": "AI system design and development is documented.",
                "A.6.2.4": "Verification and validation measures for AI systems are defined and carried out.",
                "A.6.2.5": "A deployment plan is documented and its requirements are met before deployment.",
                "A.6.2.6": "AI systems are operated and monitored as planned.",
                "A.6.2.7": "Technical documentation is kept for the people who need it.",
                "A.6.2.8": "The phases of the AI system life cycle at which event logs are recorded are decided.",
            }),
            "A.7": ("Data for AI systems", {
                "A.7.2": "Data management processes for developing and improving AI systems are defined.",
                "A.7.3": "How data for AI systems is acquired and selected is documented.",
                "A.7.4": "Data quality requirements are defined and data is checked against them.",
                "A.7.5": "The provenance of data used by AI systems is recorded.",
                "A.7.6": "Criteria for preparing data, and the methods used, are defined.",
            }),
            "A.8": ("Information for interested parties of AI systems", {
                "A.8.2": "Users get the documentation and information they need about the AI system.",
                "A.8.3": "Interested parties can report adverse impacts of the AI system.",
                "A.8.4": "A plan exists for telling users about incidents.",
                "A.8.5": "Obligations to report information about the AI system to interested parties are met.",
            }),
            "A.9": ("Use of AI systems", {
                "A.9.2": "Processes for using AI systems responsibly are defined.",
                "A.9.3": "Objectives for the responsible use of AI systems are set.",
                "A.9.4": "AI systems are used as intended and in line with their documentation.",
            }),
            "A.10": ("Third-party and customer relationships", {
                "A.10.2": "Responsibilities across the AI system life cycle are shared out between the organisation, "
                          "its partners, suppliers, customers and other third parties.",
                "A.10.3": "Suppliers' services, products and materials fit the organisation's responsible approach to AI.",
                "A.10.4": "Customers' expectations and needs are considered in the responsible approach to AI.",
            }),
        },
    },
    "eu-ai-act-2024": {
        "title": "EU Artificial Intelligence Act, Regulation (EU) 2024/1689: selected obligations (summaries)",
        "modified": "2026-12-22T00:00:00.000000Z",
        "version": "OJ L, 2024/1689, 12.7.2024, as amended by Regulation (EU) 2026/1744 (OJ L, 2026/1744, 24.7.2026)",
        "source": "Regulation (EU) 2024/1689 of the European Parliament and of the Council (Artificial Intelligence "
                  "Act), https://eur-lex.europa.eu/eli/reg/2024/1689/oj, amended by Regulation (EU) 2026/1744, "
                  "https://eur-lex.europa.eu/eli/reg/2026/1744/oj; checked on 2026-12-22",
        "rights": "Article numbers refer to Regulation (EU) 2024/1689. The summaries are bulletproof-compliance's own "
                  "wording and are not legal advice; the text published in the Official Journal is authoritative. "
                  "Most obligations apply only to providers or deployers of high-risk AI systems or providers of "
                  "general-purpose AI models.",
        "groups": {
            "general": ("General provisions and prohibited practices", {
                "Art.4": "Providers and deployers take measures to support the AI literacy of their staff and others "
                         "who operate or use AI systems for them; no set level per person is required.",
                "Art.5": "The AI practices the Act prohibits are banned; the article says for each one whether that "
                         "means placing the system on the market, putting it into service or using it, and under "
                         "which conditions.",
            }),
            "high-risk-requirements": ("Requirements for high-risk AI systems", {
                "Art.9": "A risk management system runs throughout the life cycle of a high-risk AI system.",
                "Art.10": "Training, validation and testing data meet data governance and quality criteria.",
                "Art.11": "Technical documentation is drawn up before the system is placed on the market or put into"
                          " service, and kept current.",
                "Art.12": "The system technically allows automatic recording of events (logs) over its lifetime.",
                "Art.13": "The system is transparent enough for deployers to interpret and use its output, with "
                          "instructions for use.",
                "Art.14": "The system is designed so that people can oversee it effectively while it is in use.",
                "Art.15": "The system achieves appropriate accuracy, robustness and cybersecurity.",
            }),
            "provider-obligations": ("Obligations of providers of high-risk AI systems", {
                "Art.16": "Providers meet the requirements for high-risk systems and their other obligations.",
                "Art.17": "Providers put a documented quality management system in place.",
                "Art.18": "Providers keep the required documentation available to authorities for ten years.",
                "Art.19": "Providers keep the logs their systems generate automatically, where under their control.",
                "Art.20": "Providers that consider or have reason to consider that a system does not conform "
                          "immediately take corrective action, such as correcting, withdrawing, disabling or "
                          "recalling it, and inform the parties concerned.",
                "Art.43": "High-risk systems go through the applicable conformity assessment procedure.",
                "Art.47": "Providers draw up an EU declaration of conformity for each high-risk system.",
                "Art.49": "Providers register themselves and their Annex III systems in the EU database before "
                          "placing them on the market or putting them into service, also systems they judge not "
                          "high-risk under Article 6(3); high-risk critical infrastructure systems are registered at"
                          " national level, and public authorities register their use of a system.",
                "Art.72": "Providers run a post-market monitoring system proportionate to the nature of the AI "
                          "technologies and the risks.",
                "Art.73": "Providers report serious incidents to the market surveillance authorities, or to the AI "
                          "Office where it alone is competent (Article 75).",
            }),
            "deployer-obligations": ("Obligations of deployers of high-risk AI systems", {
                "Art.26": "Deployers use high-risk systems according to their instructions, assign human oversight "
                          "and keep the logs under their control.",
                "Art.27": "Certain deployers assess the impact of high-risk systems on fundamental rights before use.",
            }),
            "transparency": ("Transparency obligations for certain AI systems", {
                "Art.50": "Providers build systems so that people know they interact with AI, and mark synthetic "
                          "content as artificially generated in a machine-readable way; deployers disclose deep "
                          "fakes and certain other uses. The article lists exceptions, such as obvious cases and "
                          "assistive standard editing.",
            }),
            "gpai": ("General-purpose AI models", {
                "Art.53": "Providers of general-purpose AI models keep technical documentation, inform downstream "
                          "providers, respect copyright and publish a training-content summary. The first two do not"
                          " bind models under a free and open-source licence whose parameters and information are "
                          "public, unless they have systemic risk.",
                "Art.55": "Providers of general-purpose AI models with systemic risk evaluate and mitigate that risk, "
                          "report serious incidents and ensure cybersecurity.",
            }),
        },
    },
    "nydfs-500-2023": {
        "title": "NYDFS Cybersecurity Regulation, 23 NYCRR Part 500 (as amended November 2023): sections (summaries)",
        "version": "Second Amendment, 1 November 2023",
        "source": "New York State Department of Financial Services, 23 NYCRR Part 500, Cybersecurity Requirements "
                  "for Financial Services Companies",
        "rights": "Section numbers refer to 23 NYCRR Part 500 (catalog ids prefix them with sec- because OSCAL ids "
                  "must start with a letter). The summaries are bulletproof-compliance's own wording and are not legal "
                  "advice; the regulation's text is authoritative.",
        "groups": {
            "part-500": ("Cybersecurity requirements", {
                "sec-500.2": "The covered entity maintains a cybersecurity program based on its risk assessment.",
                "sec-500.3": "Written cybersecurity policies, approved at least annually, cover the required areas.",
                "sec-500.4": "Governance: a CISO reports to the senior governing body, which oversees cybersecurity risk.",
                "sec-500.5": "Vulnerability management includes penetration testing, automated scans and timely remediation.",
                "sec-500.6": "Audit trails reconstruct material financial transactions and detect cybersecurity events.",
                "sec-500.7": "Access privileges are limited to need, privileged accounts are restricted, and access is "
                             "reviewed at least annually.",
                "sec-500.8": "In-house applications are developed securely and third-party applications are assessed.",
                "sec-500.9": "Risk assessments are carried out and reviewed at least annually and on material change.",
                "sec-500.10": "Qualified cybersecurity personnel and threat intelligence support the program.",
                "sec-500.11": "Policies cover the security of third-party service providers.",
                "sec-500.12": "Multi-factor authentication protects remote access and access to information systems.",
                "sec-500.13": "Information system assets are inventoried and data no longer needed is disposed of.",
                "sec-500.14": "Activity is monitored and staff receive cybersecurity awareness training at least annually.",
                "sec-500.15": "Nonpublic information is encrypted in transit and at rest.",
                "sec-500.16": "Incident response and business continuity plans exist and are tested.",
                "sec-500.17": "Cybersecurity incidents are notified to the superintendent, with annual certification "
                              "of compliance.",
            }),
        },
    },
    "sox-itgc": {
        "title": "IT general controls for SOX section 404 (bulletproof-compliance model)",
        "version": "2026.10",
        "source": "bulletproof-compliance's model of the IT general control domains commonly tested for internal "
                  "control over financial reporting (access, change, development, operations)",
        "rights": "This is bulletproof-compliance's own model, not a published standard: SOX, the SEC rules and PCAOB "
                  "AS 2201 do not number IT general controls. Auditors set the scope and the controls they test.",
        "groups": {
            "APD": ("Access to programs and data", {
                "APD-1": "Access is granted only on an approved request matching the person's role.",
                "APD-2": "Access is removed promptly when people leave or change role.",
                "APD-3": "Privileged access is limited to named people and its use is monitored.",
                "APD-4": "User access is reviewed periodically by someone accountable for it.",
                "APD-5": "Authentication settings (multi-factor, passwords) are enforced.",
            }),
            "PC": ("Program changes", {
                "PC-1": "Changes are requested and authorised before work starts.",
                "PC-2": "Changes are tested before they reach production.",
                "PC-3": "Changes are approved by someone other than the author before they are deployed.",
                "PC-4": "Developers cannot move their own changes into production unreviewed.",
                "PC-5": "Emergency changes are recorded and reviewed after the fact.",
            }),
            "PD": ("Program development", {
                "PD-1": "New systems and major projects are approved, tested and accepted before go-live, with data "
                        "conversion checked.",
            }),
            "CO": ("Computer operations", {
                "CO-1": "Scheduled jobs are monitored and failures are resolved.",
                "CO-2": "Backups run as scheduled and restores are tested.",
                "CO-3": "Incidents and problems are recorded, tracked and resolved.",
            }),
        },
    },
    "naic-668": {
        "title": "NAIC Insurance Data Security Model Law (#668): sections (summaries)",
        "version": "Model #668, 2017",
        "source": "National Association of Insurance Commissioners, Insurance Data Security Model Law (MO-668), "
                  "https://content.naic.org/sites/default/files/model-law-668.pdf",
        "rights": "Section numbers refer to NAIC Model #668 (catalog ids prefix them with sec- because OSCAL ids must "
                  "start with a letter); states adopt the model with their own changes. The summaries are "
                  "bulletproof-compliance's own wording and are not legal advice.",
        "groups": {
            "sec-4": ("Information security program", {
                "sec-4.A": "The licensee implements a written information security program suited to its size, "
                           "complexity and the sensitivity of the information it holds.",
                "sec-4.B": "The program protects nonpublic information and information systems and covers retention "
                           "and disposal.",
                "sec-4.C": "Risks to nonpublic information are identified and assessed, including from third parties.",
                "sec-4.D": "Safeguards are designed to manage the assessed risks, including access controls, secure "
                           "development, monitoring, testing and training.",
                "sec-4.E": "The board, or a committee, oversees the program and receives regular reports on it.",
                "sec-4.F": "Third-party service providers are overseen and required to protect information.",
                "sec-4.G": "The program is monitored and adjusted as technology, threats and the business change.",
                "sec-4.H": "A written incident response plan covers cybersecurity events.",
                "sec-4.I": "The licensee certifies compliance to the commissioner every year.",
            }),
            "sec-5-6": ("Cybersecurity events", {
                "sec-5": "A suspected cybersecurity event is investigated promptly and records are kept.",
                "sec-6": "The commissioner, and consumers where required, are notified of cybersecurity events.",
            }),
        },
    },
}


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(NS, "/".join(parts)))


def catalog(key: str, spec: dict) -> dict:
    groups = []
    for gid, (gtitle, reqs) in spec["groups"].items():
        groups.append({
            "id": gid.replace(".", "_"), "class": "group", "title": gtitle,
            "controls": [{"id": rid, "class": "requirement", "title": rid,
                          "parts": [{"id": f"{rid}_smt", "name": "statement", "prose": text}]}
                         for rid, text in reqs.items()],
        })
    return {"catalog": {
        "uuid": _uuid("catalog", key + ("/" + spec["modified"] if "modified" in spec else "")),
        "metadata": {
            "title": spec["title"], "last-modified": spec.get("modified", MODIFIED), "version": spec["version"],
            "oscal-version": "1.2.3",
            "props": [{"name": "keywords", "value": key}],
            "remarks": f"Source: {spec['source']}.\n\n{spec['rights']}",
        },
        "groups": groups,
    }}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for key, spec in CATALOGS.items():
        path = OUT / f"{key}.json"
        path.write_text(json.dumps(catalog(key, spec), indent=1, ensure_ascii=False) + "\n")
        print(f"wrote {path.relative_to(OUT.parents[4])}")


if __name__ == "__main__":
    main()
