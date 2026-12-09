# PSA excerpts

Every sentence this package quotes from the FBI's public service announcement "Cyber Actors Use Super Intelligence to Automate Attacks Against US Government and Private Sector", Alert Number I-120526-PSA, 5 December 2026: https://www.ic3.gov/PSA/2026/PSA261205. The PSA is a work of the U.S. Government. Quotes were compared with the published page on 8 December 2026, with whitespace folded.

`tests/test_docs.py` fails if a quote in `codes.py`, `posture.py` or `bundle.py` is not listed here. Read the PSA itself before relying on any of it; it also points to a 13 November FBI product on the ARTEX framework that this package does not quote.

## Finding codes

- `MP-UA-ARTEX`: "May include the word "artex" in: User Agents"
- `MP-UA-FRIENDLY`: "Network telemetry may contain anomalous User Agent strings with copied domain names and friendly keywords ("authorized", "security-scan" etc.)."
- `MP-UA-DOMAIN`: "Network telemetry may contain anomalous User Agent strings with copied domain names"
- `MP-UA-SWITCH`: "Threat actors using SI enhanced attack tools may modify or spoof User Agents after initial domain enumeration or reconnaissance."
- `MP-BURST`: "Rapid burst of network traffic"
- `MP-API-FANOUT`: "Querying multiple APIs in rapid succession"
- `MP-THINK-TIME`: "Common characteristics identifying agentic SI behavior include higher speed decisions, rapid modifications of failed requests, and use of newly discovered credentials."
- `MP-FAIL-MUTATE`: "high volumes of failed attempts with iterative, incremental changes"
- `MP-DUP-SUBAGENT`: "evidence of multiple sub-agents overwriting each other or generating duplicate requests"
- `MP-SEQ-ACCOUNTS`: "Quick (within seconds) creation of account names" (listed under ARTEX fingerprints; the separate item "Related naming patterns, which may also include sequential numerical markers across multiple names" is under file names)
- `MP-SEQ-LOOKUP`: "Alert on sequential lookups and unusually high numbers of records accessed per session."
- `MP-RECORDS-HIGH`: "Alert on sequential lookups and unusually high numbers of records accessed per session."
- `MP-STORAGE-PROBE`: "test object write/delete operations in cloud storage with sub-second timing"
- `MP-CLOUD-DRYRUN`: "cloud resource deployment validation dry-runs across multiple resource types"
- `MP-MASS-NOTIFY`: "mass notification/email broadcasts from compromised applications"
- `MP-SPRAY`: "Conduct password-spraying and credential-validation operations using proxy infrastructure"
- `MP-FRESH-CRED`: "Common characteristics identifying agentic SI behavior include higher speed decisions, rapid modifications of failed requests, and use of newly discovered credentials."
- `MP-IDP-CHANGE`: "Application or service principal credential additions"
- `MP-LLM-EGRESS`: "outbound connections to LLM API endpoints and self-hosted LLM gateway or reseller software (CLIProxyAPI, New API)"
- `MP-IOC-IP`: "The FBI recommends organizations investigate or vet IOCs prior to taking action, such as blocking IP addresses."

The `MP-UA-ARTEX` quote joins two lines of a bulleted list in the PSA: "May include the word "artex" in:" and "User Agents", with the example "artex-auth-pentest".

## Recommendations (`mpace posture`)

- `exposure-paths`: "Remediation includes eliminating exposures that sit directly on paths to critical systems and sensitive data, rather than simply working down generic severity lists."
- `automatic-containment`: "Core containment actions, like revoking compromised credentials and isolating affected systems, should be configured to execute automatically to mitigate an attack quickly."
- `short-lived-machine-credentials`: "Remediation includes eliminating permanent, open-ended machine credentials in favor of short-lived tokens with tight, task-specific permissions."
- `untrusted-input-cannot-act`: "Any internal system that reads untrusted external information must be architecturally barred from initiating payments, modifying records, or changing system settings without human validation."
- `automated-testing`: "instituting automated testing in network environments can help uncover logical privilege-escalation routes before automated adversaries can find and exploit them."
- `internet-asset-inventory`: "Inventory all internet-facing applications, including peripheral systems: partner and supplier portals, mobile application backends, employee-facing applications, sales-support systems, legacy services, third-party integrations, and applications created across different business units."
- `admin-interfaces-restricted`: "Restrict cloud administration consoles, network device management interfaces, application publishing interfaces, hypervisor management consoles, backup platforms, and other sensitive services to trusted networks, private connectivity, or dedicated administrative access paths."
- `no-basic-auth-deploy`: "Disable basic authentication for publishing and deployment where not required."
- `scm-network-restricted`: "Restrict source code management (SCM) access to approved management networks or deployment infrastructure."
- `public-ip-governance`: "Establish governance controls around public IP address allocation."
- `zero-trust-access`: "Move enterprise applications behind Zero Trust access solutions to eliminate direct external exposure where feasible."
- `least-privilege-consent`: "Apply least privilege principles to multi-tenant application permissions and consent grants."
- `service-principal-signins-split`: "Review successful and failed service principal sign-ins separately."
- `identity-audit-review`: "Review identity platform audit records for the following events:"
- `certificate-enrollment-approval`: "Require certificate manager or certificate authority approval for higher-risk enrollment scenarios."
- `high-impact-api-guardrails`: "Implement guardrails around high-impact business APIs: rate limits, recipient limits, transaction thresholds, and abuse controls appropriate to the function."
- `volume-baseline-alert`: "Alert when an application operates materially outside normal volume baseline."
- `sequential-lookup-alert`: "Alert on sequential lookups and unusually high numbers of records accessed per session."
- `server-side-authorization`: "Enforce server-side authorization checks for access to customer records."
- `minimal-response-fields`: "Limit responses to only the data fields required for the operation."
- `no-verbose-errors`: "Avoid returning detailed stack traces, compiler messages, database error messages, internal file paths, or framework version details to unauthenticated users."
- `continuous-secret-scanning`: "Implement continuous automated scanning of repositories, container images, build artifacts, and pipelines for exposed secrets."
- `evidence-preservation`: "Preserve available identity platform sign-in and audit records, audit system records, SIEM data, and previously configured application programming interface (API) telemetry."
- `no-delete-first`: "Do not delete enterprise application registrations as a first response action; preserve configuration data and evidence before making irreversible changes."

## Reporting headings (`mpace bundle`)

- Infrastructure Artifacts: "Source code or screenshots of suspected console interfaces and configuration files"
- Authentication and Access Logs: "user agent strings from suspicious authentication attempts; IP login information and associated timestamps"
- Application and API Activity: "evidence of sequential lookups or unusually high numbers of records accessed per session, as well as rate limit violations or volumetric anomalies in API calls"
- LLM and SI Infrastructure Indicators: "Provide evidence of outbound connections to LLM API endpoints and self-hosted LLM gateway or reseller software (CLIProxyAPI, New API)."
- Cloud and Container Activity: "cloud resource deployment validation dry-runs across multiple resource types, and test object write/delete operations in cloud storage with sub-second timing"
- Exploitation and Persistence Artifacts: "Include newly created accounts with suspicious naming patterns"
- Attack Characteristics: "Compressed bursts of activity; high volumes of failed attempts with iterative, incremental changes; evidence of multiple sub-agents overwriting each other or generating duplicate requests; mass notification/email broadcasts from compromised applications"
- Loss and Impact Information: "time from initial suspicious activity to detection"

## Other sentences used in the docs

- "Common characteristics identifying agentic SI behavior include higher speed decisions, rapid modifications of failed requests, and use of newly discovered credentials."
- "Since at least October 2026, malicious cyber actors have conducted SI-enabled campaigns targeting organizations globally across multiple critical infrastructure sectors, including government and law enforcement."
- "Quick (within seconds) creation of account names"
- "Related naming patterns, which may also include sequential numerical markers across multiple names"
- "The FBI recognizes that infrastructure used for malicious activity may be hosted on cloud or virtualized platforms where IP addresses can be dynamically or temporarily assigned."
- "particularly those operating internet-exposed applications, self-service portals, cloud infrastructure, and partner/supplier systems"
- "SI-enabled attacks also operate at greater speed, which is significantly faster than human enabled activity."
