# Pack 04 — NemesIIS: pre-auth RCE in classic ASP.NET on IIS (CVE-2026-142748)

- Pack date: 2026-12-09
- Intake lane: advisory-driven (scored and shortlisted on 2026-12-09
  before the KEV listing; CVE-2026-142748 was added to the CISA KEV
  catalog later the same day, 2026-12-09)
- Family covered in this pack: classic ASP.NET on IIS
- CVE: CVE-2026-142748 (CVSS v3.1 9.8)
- Status: Sigma rules in test status. Validate in your environment
  before production use.

**Applies if you run:** IIS servers hosting classic ASP.NET on .NET
Framework 3.5 or 4.6.2–4.8.1 — including Exchange Outlook Web App,
Remote Desktop Web Access, WSUS, SharePoint and Citrix StoreFront —
on Windows Server 2012 through 2025. If you run ASP.NET Core or
.NET 5+, or no IIS at all, skip this pack.

## Threat summary

On 2026-12-08, Microsoft released security updates for a critical
code-injection vulnerability in the ASP.NET dynamic compilation
pipeline, CVE-2026-142748, dubbed NemesIIS by its discoverers at
Searchlight Cyber (researcher Adam Kues, found with OpenAI's Daybreak
models; reported to Microsoft on 2026-12-02). A single crafted,
unauthenticated HTTP request makes the IIS worker process compile and
run attacker VB.NET code. Three chained logic flaws: legacy path
traversal into the Web Administration Tool's `default.aspx` in the
WinSxS store, a cookieless-session filter confusion, and code
injection through unescaped file names using Unicode curly quotes as
VB.NET string delimiters. Code runs with the privileges of the web
application — as SYSTEM on Exchange OWA, Network Service on WSUS,
the application pool identity elsewhere. A default IIS installation
with ASP.NET enabled is vulnerable.

![How NemesIIS works: a crafted path fools the request filter, ASP.NET compiles attacker VB.NET code inside w3wp.exe, and observed follow-on activity includes validation probes, zz_probe.txt, machine key theft, and Cobalt Strike](mechanism.png)

*The mechanism in one picture. This pack's rules watch the right-hand
side of the scene: w3wp.exe spawning the VB.NET compiler or a shell,
the observed validation and machine-key-harvest command lines, and
the zz_probe.txt writable-directory check.*

Exploitation began within hours. VulnCheck published proof-of-concept
material on 2026-12-08; Searchlight Cyber released its full technical
analysis on 2026-12-09 after GreyNoise recorded in-the-wild
exploitation. On 2026-12-09, Field Effect MDR detected near-identical
remote-code-execution validation commands at more than a dozen
unrelated organizations within three hours, already progressing to
an in-memory payload download. Previdian logged 126 exploitation
attempts from 16 unique source addresses against its sensors the same
day. As of the pack date, the campaign is still validation-heavy —
but Rapid7 reports observed exploitation at customer sites going
further, to ASP.NET machineKey theft for persistence after a patch
and Cobalt Strike deployment, and Bitdefender reports attempted
ransomware deployments (Mallox, running as SYSTEM) and cryptojacking
from 2026-12-09 08:44 UTC onward. The window between "someone is
testing whether your server is vulnerable" and "someone owns it" is
measured in hours, not weeks.

## Why detections for a patch-first threat

This is one well-understood flaw with one fix, and patching is the
center of gravity — once the .NET update is actually applied and the
server restarted, the hole is closed. This pack exists because
"patch it" has three holes in it this week, and detection is exactly
what covers them:

1. **The patch trap.** The .NET Framework update ships separately
   from the Windows cumulative update, and it needs a restart. A
   real share of IIS shops will *believe* they are patched when
   they are not. Detections firing — or an attempt succeeding — is
   how an MSSP finds out a client's "patched" Exchange is lying.
2. **The unpatchable tail.** Windows Server 2012 / 2012 R2 is
   vulnerable with no fix at all, and .NET Framework updates are
   famous for breaking line-of-business applications, so change
   control stalls them on exactly the legacy IIS boxes small MSSPs
   babysit. For those, detection plus compensating controls is not
   the backup plan; it is the only plan.
3. **Patching never answers "did they get in before we patched?"**
   Disclosure was 2026-12-08, mass exploitation started within
   hours, and the payload delivery observed on 2026-12-09 runs in
   memory, on disk nowhere. An organization that patches tonight
   has closed the door but learned nothing about whether someone
   walked through it yesterday. The rules in this pack are a
   retro-hunt over the 2026-12-08–09 exposure window. That value
   does not decay when the patch lands; it starts there.

## Affected and fixed versions

- Affected: .NET Framework 3.5 and 4.6.2–4.8.1, on Windows Server
  2012 through 2025 (and affected Windows 10/11 releases), wherever
  the application uses ASP.NET runtime compilation. ASP.NET Core
  and .NET 5+ are not affected.
- Fixed: the December 2026 .NET Framework security update, released
  2026-12-08. Per Windows Server release: 2016 — KB5134786 (3.5 and
  4.6.2–4.7.2) / KB5137295 (4.8); 2019 — KB5137290 (3.5 and
  4.6.2–4.7.2) / KB5137289 (3.5 and 4.8); 2022 — KB5137287 (3.5 and
  4.8) / KB5137284 (3.5 and 4.8.1); 2025 — KB5137282 (3.5 and 4.8.1).
  A restart is required, and the .NET update must be verified
  separately — the Windows cumulative update alone does not fix
  this vulnerability.
- No fix: Windows Server 2012 / 2012 R2. See Mitigation for the
  compensating controls.
- Sibling flaw, same Patch Tuesday: CVE-2026-145705 (iis2bleed,
  HTTP.sys information disclosure, CVSS 7.5) is fixed by the Windows
  cumulative update, not the .NET update. It is not covered by this
  pack's rules.

## Why this family was selected

Scored under this repo's intake rubric (see `docs/intake-rubric.md`),
advisory lane: Detectability 2, Distinctiveness 2, Reach 2, Impact 2,
Momentum 2, Cluster leverage 2 — 12 of 12, build. IIS with classic
ASP.NET is core reference-estate software (Exchange OWA, RD Web,
WSUS, SharePoint); the signal set spans process and file telemetry
with near-zero-baseline command lines; exploitation went from
disclosure to mass validation inside a day.

## Relationship to published rules

The URL-pattern layer for this CVE is already commoditized: Azure
WAF, Akamai and Cloudflare have published blocking rules, and
hunt queries for the request patterns exist. This pack deliberately
does **not** rebuild that layer — a slim pack, by design. What
nobody had published as of the pack date is a structured,
per-log-source Sigma pack with KQL **and** LEQL that treats the
post-exploitation chain as the signal: attempt → compilation →
execution correlated as one sequence, the four observed in-the-wild
command-line variants as fingerprints, and the writable-directory
probe as a staging marker — plus IOCs with confidence/TTL
discipline. The attempt layer is covered here only as hunt guidance
(see Deployment and tuning notes), not as rules, because for any
client behind a managed WAF that layer duplicates a control they
already have. Rapid7's InsightIDR library carries generic webshell
rules (webshell commands launched by a webserver, IIS spawning cmd
for reconnaissance) that would fire on the same behavior; this pack's
rules are NemesIIS-specific in their selections and chain, and carry
the test evidence those generic rules do not publish.

## Rules in this pack

Sigma is the source of truth. KQL (Microsoft Sentinel) and LEQL
(Rapid7 InsightIDR) versions are hand-checked conversions of the
same logic. This is a slim pack: post-exploitation chain and
retro-hunt only.

| # | Rule | Stage | Level | Sigma file |
|---|---|---|---|---|
| 1 | IIS Worker Process Spawns VB.NET Compiler | Compilation | Medium | `sigma/nemesiis_w3wp_spawns_vb_compiler.yml` |
| 2 | IIS Worker Process Spawns Shell, PowerShell or Recon Tool | Execution | High | `sigma/nemesiis_w3wp_spawns_shell_or_tool.yml` |
| 3 | NemesIIS Observed Validation and Staging Command Lines | Execution | High | `sigma/nemesiis_observed_validation_commands.yml` |
| 4 | NemesIIS Writable-Directory Probe File zz_probe.txt Created | Staging | High | `sigma/nemesiis_zz_probe_file_creation.yml` |
| 5 | NemesIIS Exploitation Chain — Compilation Followed by Shell or Tool (correlation) | Chain | Critical | `sigma/nemesiis_compilation_to_shell_correlation.yml` |

ATT&CK mapping across the pack: T1190 Exploit Public-Facing
Application (all rules), plus T1059.001 PowerShell and T1059.003
Windows Command Shell (Rules 2, 3, 5), T1027.010 Command
Obfuscation (Rule 3), T1070.004 File Deletion and T1083 File and
Directory Discovery (Rule 4), T1033 System Owner/User Discovery
(Rules 2, 3), T1105 Ingress Tool Transfer (Rule 3).

Rule 5 firing is a compromised host until cleared. Rule 2 or Rule 3
firing is an investigation trigger that should be treated as likely
exploitation until cleared. Rule 1 firing alone is a chain link and
a hunt pivot, not an incident — legitimate first-request compilation
of a VB.NET page does the same thing.

## Validation

How these rules were tested, and what has not been tested yet:

- Layer 1, static validation: the five Sigma rules parse as valid
  YAML and follow the Sigma field and condition structure. The KQL
  and LEQL conversions were syntax-reviewed and checked selection
  by selection against the Sigma originals. They have not been
  executed against a live Microsoft Sentinel or Rapid7 InsightIDR
  instance. Two conversion notes: KQL uses Defender tables
  (`DeviceProcessEvents` / `DeviceFileEvents`), so Sigma's full-path
  suffix matches become file-name matches; the KQL chain
  correlation is a self-join on real timestamps with ordering
  applied, so a pair 9 minutes apart fires and 11 minutes apart
  does not, with no fixed-bin caveat. LEQL cannot express the
  ordered temporal join, so its correlation file returns both chain
  links grouped per host over a 10-minute search window, with
  ordering confirmed from the underlying events (or the KQL
  version), and states that limit in the file.
- Layer 2, synthetic log test: a 33-case synthetic test set ships
  in `tests/` — 26 process-creation cases and 7 file-event cases,
  all fabricated with TEST-NET addresses, no exploit run. On
  2026-12-09 the expected results were checked with a local matcher
  implementing each rule's logic field for field (re-run after the
  Rule 3 machine key harvest selections were added): 33 of 33 cases
  matched their expected result, including the chain correlation's
  timing edges (compile-then-shell inside 10 minutes fires; 15
  minutes apart, wrong order, and different hosts stay silent) and
  the `zz_probe.txt` exact-filename anchor (`myzz_probe.txt` stays
  silent). That is a logic check; the set has not yet been run in a
  real Sentinel or InsightIDR test workspace. Details are in
  `tests/README.md`.
- Known limits, stated plainly: the compiler rule names `vbc.exe`
  only, by design — the exploit injects VB.NET. A variant compiling
  C# through `csc.exe` passes Rule 1 and the chain silently (Rule 2
  would still catch its shell). And the in-memory exploitation path
  produces no process or file telemetry at all: injected code can
  read application configuration, connection strings and the
  machineKey without spawning any child process, so silence in
  these logs does not clear a host that shows exploit attempts in
  its web or HTTPERR logs.
- Graduation: a rule in this pack moves from `test` to `stable`
  only when the synthetic set passes in the target environment and
  the rule has run clean against real benign traffic for a tuning
  window of 7 to 30 days with no false positives. Until then, keep
  the rules in test status and treat every firing as an
  investigation trigger, not a confirmed compromise.

## Indicators

See `iocs.md`: 14 scanner source IPs (10 published by Previdian, 4
by Defused Cyber), the payload IP 149.104.111.71 and its URL, and
the proof-of-concept user-agents and response markers — every one
rated low confidence and hunt-only, expiring 2026-12-23 (14-day
TTL). Do not block on that list alone.

## Deployment and tuning notes

- The chain (Rule 5) is the highest-fidelity signal in the pack
  and the one to alert on first. Its 10-minute window is a
  starting point: measure your normal compile-to-shell-out timing
  around deployments and pool recycles before tightening it.
- Rule 2 is deliberately behavioural and also fires on other IIS
  RCE and web shell activity — that durability is the point. But
  inventory your applications' legitimate shell-outs (report
  generators, document converters, health-check scripts) and
  exclude their specific child image and command line, not the
  parent: an exclusion for `w3wp.exe` as a whole would blind the
  rule on exactly the hosts it protects.
- Rule 1 fires benignly on VB.NET applications at first request
  after a pool recycle, deployment or IIS restart. Treat it as a
  chain link and a hunt pivot, not an incident by itself.
- Rule 3's command lines are fingerprints of the live campaign
  tooling and will age as tooling changes. Rules 1–2 are the
  durable layer; Rule 3 is the high-fidelity tripwire for the
  current wave. Authorized validation with the public PoC produces
  the same command lines — confirm whether the activity is an
  authorized test before treating it as an intrusion.
- Hunt window: review endpoint telemetry from 2026-12-08 onward
  for `w3wp.exe` starting `cmd.exe` or `powershell.exe`, and for
  the command patterns in `iocs.md`. For the attempt layer this
  pack does not rule on, search IIS W3C and HTTPERR logs for very
  long URLs made of a repeated character, `...` path segments, the
  encoded quotation marks `%e2%80%9c` / `%e2%80%9d`, and requests
  for `default.aspx` under WinSxS — 12 of 19 attempts in one
  tester's data appeared only in HTTPERR, because HTTP.sys blocked
  them before IIS logged anything. Search proxy, firewall and DNS
  logs for outbound connections from IIS servers to 149.104.111.71.
- If Rule 2, 3 or 5 has fired on a host, treat the host as
  compromised: isolate it, review the web root for new or changed
  `.aspx`, `.ashx` and `.config` files, review IIS modules and
  handlers, and rotate every secret the application pool could
  read — including connection strings, service account passwords
  and the ASP.NET machineKey. Rapid7 observed machineKey theft
  used to establish persistence after a patch, so patching alone
  does not clear a host that fired.

## Mitigation

Patch first: install the December 2026 .NET Framework security
update on every IIS server, starting with the internet-facing ones,
restart the server, and verify the .NET update itself is installed
— the Windows cumulative update alone does not fix this
vulnerability. For Windows Server 2012 / 2012 R2, which has no fix:
place a WAF rule for NemesIIS in front of the server (several
vendors have published one), remove internet access from IIS servers
that do not need it, restrict the affected web endpoints, and retire
or upgrade the server — none of these replaces the update where one
exists. Then hunt: patching closes the vulnerability, but it does
not remove a threat actor that already has access, and stolen
machineKeys survive a patch. The retro-hunt window is 2026-12-08
onward.

## Sources

- Microsoft Security Response Center, CVE-2026-142748 advisory
  (2026-12-08), and December 2026 .NET Framework security updates.
- Searchlight Cyber, NemesIIS research and full technical analysis
  (2026-12-08 / 2026-12-09).
- Field Effect, "Mass exploitation of NemesIIS (CVE-2026-142748)
  against IIS servers" (2026-12-09, updated 15:22 UTC).
- Previdian, "NemesIIS (CVE-2026-142748): What We Know So Far"
  (published 2026-12-08, updated 2026-12-09).
- The Hacker News, "Critical ASP.NET NemesIIS Flaw Draws
  Exploitation Attempts Just Hours After Disclosure" (2026-12-09).
- Rapid7, "NemesIIS (CVE-2026-142748)" (2026-12-09): observed
  exploitation, machineKey theft, Cobalt Strike deployment, and
  CISA KEV addition on 2026-12-09.
- Bitdefender, "Technical Advisory: NemesIIS Pre-Authentication RCE
  in IIS and ASP.NET Framework (CVE-2026-142748)" (2026-12-09):
  attempted ransomware deployments and cryptojacking.
- CISA Known Exploited Vulnerabilities catalog: CVE-2026-142748,
  added 2026-12-09.
