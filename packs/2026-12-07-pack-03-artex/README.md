# Pack 03 — ARTEX and agentic offensive frameworks: detecting AI-driven intrusion behavior

- Pack date: 2026-12-07
- Intake lane: advisory-driven (this pack has no CVE; it is built from
  FBI and CISA advisories, not the KEV catalog)
- Family covered in this pack: agentic offensive frameworks (AOFs) —
  ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI
- Status: Sigma rules in test status. Validate in your environment
  before production use.

**Applies if you run:** internet-facing web applications, portals or
APIs, a Microsoft Entra ID / Azure tenant (especially with service
principals and application permissions in use), and servers whose
outbound traffic crosses a forward proxy or logged DNS resolver. If
you run none of those, skip this pack.

## Threat summary

ARTEX is an open-source, LLM-driven, autonomous penetration testing
framework written in Go, released on GitHub in July 2026 and driven
by an external large language model (Anthropic Claude, OpenAI GPT,
DeepSeek, GLM, Grok or Kimi, per operator configuration). The
original repository was taken down in October 2026 after abuse
reports; forks, mirrors and a commercial variant keep it in
circulation. CISA groups ARTEX with Cairn, PentAGI, HexStrike and
Cyber Strike AI as agentic offensive frameworks (AOFs).

The FBI reports malicious use since at least August 2026 against
financial services, government, technology, defense, semiconductor,
energy, healthcare, manufacturing, telecommunications and legal
targets, with some intrusions reaching privileged access in under
three hours. Documented campaigns include personal information
exfiltrated from South Korean financial institutions (about 67,000
individuals) and a supply-chain compromise of ConnectWise Cloud
Backup that produced sign-in attempts against more than 2,250
downstream tenants. More than 1,600 publicly exposed ARTEX console
instances were counted in early November 2026. A follow-on FBI PSA
(2026-12-05) widened the warning to the whole framework class, with
campaigns since at least October 2026 including government and law
enforcement targeting.

![How ARTEX intrusions work: an agent swarm probes the perimeter at machine speed, the observe-decide-act loop escalates to privileged access in under three hours, and observed impact includes credential theft, supply-chain pivots, and identity abuse](mechanism.png)

*The threat in one picture. This pack's rules watch the observable
edges of the scene: framework user-agent markers, directory-fuzzing
404 bursts, machine-speed auth probing, service-principal sign-ins
from unlisted networks, server egress to LLM APIs and webhook test
services, and cloud permission enumeration.*

There is no single vulnerability to patch. Initial access is mostly
misconfiguration and common web and identity weaknesses — unsigned
SAML assertions, XXE, anonymous file upload, SSRF, credentials
hardcoded in application JavaScript, missing API authentication,
injection flaws, weak admin credentials, stolen VPN configurations —
chained at machine speed. What makes these intrusions detectable is
that speed and the framework's operational needs: agents fuzz and
probe at volumes no human sustains, spray credentials across many
accounts, abuse service principals, map cloud permissions with
sub-second capability checks, and must reach an external LLM API (or
a self-hosted gateway/reseller) to operate. This pack detects those
behaviors.

## Why this family was selected

Scored under this repo's intake rubric (see `docs/intake-rubric.md`),
advisory lane: Detectability 2, Distinctiveness 2, Reach 2, Impact 2,
Momentum 2, Cluster leverage 2 — 12 of 12, build. The behaviors are
log-visible across web, identity, egress and cloud audit telemetry;
the targets (internet-facing portals and Azure / Microsoft 365
estates) are the core of the reference estate; and one pack covers
the whole AOF class rather than a single tool. The pack was built as
a special, off-cadence pack on the strength of two FBI products and
a CISA alert inside a month.

## Relationship to published rules

No published Sigma rule set for ARTEX or the AOF class was found as
of the pack date. These rules are written from the FBI's TTP and
indicator descriptions directly. Where a behavior in the advisories
is already covered by mature generic detections in most SIEMs (web
shell file creation, DCSync, Kerberoasting), this pack does not
duplicate it; it covers the framework-specific and velocity-based
signals that generic content does not: framework user-agent markers,
fuzzing and probing velocity, service principal sign-ins from
unfamiliar networks, server egress to LLM APIs and webhook test
services, and cloud permission enumeration tempo.

## Rules in this pack

Sigma is the source of truth. KQL (Microsoft Sentinel) and LEQL
(Rapid7 InsightIDR) versions are hand-checked conversions of the
same logic.

| # | Rule | Stage | Sigma file |
|---|---|---|---|
| 1 | Agentic Offensive Framework User-Agent Markers | Recon / attempt | `sigma/aof_user_agent_markers.yml` |
| 2 | Agentic Offensive Framework Directory Fuzzing Burst (correlation, with counting base rule) | Recon | `sigma/aof_directory_fuzzing_correlation.yml`, `sigma/aof_directory_fuzzing_base.yml` |
| 3 | Agentic Offensive Framework Authentication Probing Across Many Accounts (correlation, with counting base rule) | Credential access | `sigma/aof_auth_probing_correlation.yml`, `sigma/aof_auth_probing_base.yml` |
| 4 | Service Principal Sign-In From Unlisted Network | Initial access / persistence | `sigma/aof_service_principal_signin_new_network.yml` |
| 5 | Server Egress to LLM API Endpoints | Command and control | `sigma/aof_server_egress_llm_apis.yml` |
| 6 | Server Egress to Webhook Test Services | Exfiltration | `sigma/aof_webhook_exfiltration.yml` |
| 7 | Agentic Offensive Framework Cloud Permission Enumeration Burst (correlation, with counting base rule) | Discovery | `sigma/aof_cloud_permission_enumeration_correlation.yml`, `sigma/aof_cloud_permission_check_base.yml` |

ATT&CK mapping across the pack: T1595 / T1595.002 Active Scanning,
T1190 Exploit Public-Facing Application, T1110.001 / T1110.003
Brute Force (Password Guessing / Spraying), T1078.004 Valid Accounts:
Cloud Accounts, T1098.001 Account Manipulation, T1071.001 Web
Protocols, T1048.003 Exfiltration Over Unencrypted / Non-C2 Protocol,
T1526 Cloud Service Discovery, T1069.003 Cloud Groups.

Any single firing of Rules 1, 5 or 6 is an investigation trigger.
Rules 2, 3 and 7 firing means an automated process is working
against you at machine speed; Rule 4 firing means a workload
identity is authenticating from somewhere you have not listed.

## Validation

How these rules were tested, and what has not been tested yet:

- Layer 1, static validation: the ten Sigma rules parse as valid
  YAML and follow the Sigma field and condition structure. The KQL
  and LEQL conversions were syntax-reviewed and checked selection by
  selection against the Sigma originals. They have not been executed
  against a live Microsoft Sentinel or Rapid7 InsightIDR instance.
- Layer 2, synthetic log test: a 189-case synthetic test set ships
  in `tests/` — 122 web log cases, 28 sign-in cases, 16 egress cases
  and 23 Azure Activity cases, all fabricated with TEST-NET
  addresses, no exploit run. On 2026-12-07 the expected results were
  checked with a local matcher implementing each rule's logic field
  for field, including the three correlations' grouping and
  thresholds: 189 of 189 cases matched their expected result. Each
  correlation is tested exactly at its threshold (100, 10 and 10
  events) and just below it. That is a logic check; the set has not
  yet been run in a real Sentinel or InsightIDR test workspace.
  Details and the documented coverage limits are in `tests/README.md`.
- Known limits, stated plainly: the user-agent rule names ARTEX,
  PentAGI and HexStrike markers; Cairn and Cyber Strike AI user
  agents are not covered because the advisories publish no markers
  for them. The service principal rule ships with placeholder
  known-network ranges and is a tuning hunt until the deployer
  replaces them from tenant history.
- Graduation: a rule in this pack moves from `test` to `stable`
  only when the synthetic set passes in the target environment and
  the rule has run clean against real benign traffic for a tuning
  window of 7 to 30 days with no false positives. Until then, keep
  the rules in test status and treat every firing as an
  investigation trigger, not a confirmed compromise.

## Indicators

See `iocs.md`: 126 IP addresses and 1 domain from the two FBI
products (24 IPs and the domain from FLASH-20261113-001, 102 IPs
from PSA I-120526-PSA, no overlap between the lists), every one
rated low confidence and hunt-only, expiring 2027-01-06. The FBI's
own guidance is to vet these before any blocking: much of the
infrastructure is cloud, VPN or proxy egress where addresses are
reassigned. Do not block on that list alone.

## Deployment and tuning notes

- These frameworks have legitimate penetration-testing users. For
  every rule in this pack, the first triage question is whether the
  activity is an authorized test in scope. The false-positives
  sections say so, deliberately.
- Rule 4 (service principal) is the most tuning-heavy rule in the
  pack. Build its known-network list from at least 30 days of
  sign-in history per tenant before alerting on it.
- Rule 5 (LLM egress) is designed for server-segment egress only.
  Run against workstation segments it will fire on ordinary AI tool
  use; that is a deployment error, not a rule error.
- Rules 2, 3 and 7 thresholds are starting points. Shared egress
  (NAT, VPN concentrators, federation servers) aggregates unrelated
  users under one source and needs higher thresholds; measure your
  baseline first.
- Hunt window: the FBI recommends reviewing ConnectWise-related
  activity from at least 2026-10-01 and extending the service
  principal review earlier where logs allow. SI-enabled campaign
  activity is reported since at least October 2026, and ARTEX misuse
  since at least August 2026.

## Mitigation

There is no patch; the fixes are exposure and identity hygiene, per
the FBI recommendations: inventory and minimize internet-facing
applications (including partner portals and peripheral systems);
restrict administrative and deployment interfaces to trusted
networks; eliminate embedded secrets in application code and
configuration and rotate exposed credentials; replace permanent
machine credentials with short-lived, tightly scoped tokens; review
service principal sign-ins, credential additions and consent grants;
apply rate limits and abuse controls to high-impact APIs and
portals; and pre-configure containment (credential revocation,
account disablement) to run at machine speed, because human-paced
response loses to an agent that reaches privileged access in under
three hours. If Rules 5 or 6 have fired from a production server,
treat that host as compromised until cleared.

## Sources

- FBI FLASH-20261113-001, 2026-11-13: Threat Overview of ARTEX
  Autonomous Penetration Testing Framework (ic3.gov).
- FBI PSA I-120526-PSA, 2026-12-05: Cyber Actors Use Super
  Intelligence to Automate Attacks Against US Government and
  Private Sector (ic3.gov).
- CISA, 2026-11-30: agentic offensive framework class naming ARTEX,
  Cairn, PentAGI, HexStrike and Cyber Strike AI.
