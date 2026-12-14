# Pack 05 — IIS path equivalence: Forms authentication bypass in IIS (CVE-2026-105519)

- Pack date: 2026-12-14
- Intake lane: weekly KEV intake (added to the CISA KEV catalog
  2026-12-10, federal remediation deadline 2026-12-13; scored 9/12
  and shortlisted 2026-12-14)
- Family covered in this pack: Microsoft IIS with ASP.NET Forms
  authentication
- CVE: CVE-2026-105519 (CVSS v3.1 8.1, Microsoft severity Critical,
  CWE-41 improper resolution of path equivalence)
- Status: Sigma rules in test status. Validate in your environment
  before production use.

**Applies if you run:** IIS on Windows Server 2016–2025 (or Windows
10/11) hosting an application that uses ASP.NET Forms authentication
together with a configuration-based access restriction — an
`<authorization>` rule in a `<location>` element, or a request
filtering rule protecting an endpoint. Both conditions are required;
a default IIS site without them does not meet the preconditions. If
you run no IIS, or no Forms-authentication application on it, skip
this pack.

## Threat summary

On 2026-12-10, Microsoft released an emergency out-of-band security
update for CVE-2026-105519, a path equivalence flaw in Internet
Information Services that was already being exploited in the wild.
CISA added it to the Known Exploited Vulnerabilities catalog the
same day, with a 2026-12-13 remediation deadline for federal
agencies. Microsoft reportedly found the flaw while investigating a
separate IIS vulnerability, two days after the NemesIIS disclosure
covered in Pack 04 — and the two flaws are cousins: both abuse the
ASP.NET cookieless session token in the URL path.

The mechanism is a disagreement inside the request pipeline. Two
parts of IIS resolve the requested path differently: the part that
applies the configuration-based access restriction evaluates one
path form, and the part that maps the request to a handler serves
another. A crafted path containing a cookieless-session-style
segment — `(<letter>(`, the shape of the `(S(<id>))` token ASP.NET
strips before handler mapping — followed later in the path by a
`..` segment, passes the access check in one form and reaches the
protected resource in the other. The attacker needs no account and
no user interaction; what they reach is whatever the protected
endpoint does: protected data, protected operations, denial of
service, or in the worst case a code path that runs attacker code.
Microsoft also warns that on classic ASP.NET servers, attackers may
steal ASP.NET machine keys and use them to keep access after the
update — the same persistence path Pack 04's machine key harvest
rule watches for.

The preconditions are why the CVSS attack complexity is High: the
application must use Forms authentication and a configuration-based
access restriction, and Microsoft notes those settings are
administrator-controlled and not present in every deployment.
Censys counted roughly 72,000 internet hosts presenting a
Forms-authentication-style login on 2026-12-10, out of about
2 million IIS hosts — an upper bound on the exposed population, not
a count of vulnerable servers. No public proof of concept had been
identified as of 2026-12-11, and Microsoft has published no network
indicators or file hashes for this CVE.

![How the path equivalence bypass works: the access restriction and the handler resolve the crafted path differently, so the protected endpoint answers an unauthenticated request](mechanism.svg)

*The mechanism in one picture: two readers of the same path
disagree, and the protected endpoint answers. The rules in this
pack watch for the crafted spelling (attempt), the anonymous
success answer (success), and repeated probing from one source.*

## Why detections for a patch-first threat

This is a slim pack, like Pack 04, and the scope was chosen by the
same three questions. Patching is the remedy; the detections exist
for the ways patching fails to be the whole story.

1. **The patch trap — yes, in three flavors.** The 2026-12-10
   out-of-band Windows update does not include the 2026-12-08 .NET
   Framework update that fixes NemesIIS (CVE-2026-142748). The
   2026-12-08 Patch Tuesday Windows update does not include this
   fix. And Microsoft states a server is not protected until the
   restart completes — an installed update with a pending restart
   leaves the old path handling in the running worker process. An
   estate can therefore believe itself patched against both IIS
   flaws of that week while being patched against neither, or only
   one. The attempt and success rules are how that belief gets
   checked against reality.
2. **The unpatchable tail — weak here, and stated as such.**
   Windows Server 2012 and 2012 R2 are not on the affected list,
   and every affected branch has a fix. The realistic tail is
   restart lag: production IIS servers whose change windows defer
   the reboot for days or weeks, running the vulnerable path
   handling with the update sitting installed-but-inert. For that
   tail, Microsoft's only documented interim control is an Azure
   WAF custom rule, which does nothing for servers not behind
   Azure Front Door or Application Gateway. These rules cover
   that gap from the log side.
3. **Pre-patch compromise — yes.** Exploitation was confirmed
   before the fix existed. Patching closes the hole; it does not
   answer whether a protected endpoint was reached in the days
   before 2026-12-10. The success rule run backwards over IIS
   logs — pattern, 2xx, anonymous — is the retro-hunt, and it
   should cover as much log history as the estate retains.

What this pack deliberately does not build: post-exploitation
rules. Once either IIS flaw of that week lands, the aftermath
telemetry is the same `w3wp.exe` behavior, and Pack 04 already
covers it — worker process spawning shells and recon tools, the
compilation-to-shell chain, and the machine key harvest
selections. Duplicating those rules here would add maintenance,
not coverage. Run Pack 04 alongside this pack.

## Affected and fixed versions

IIS on the following, below the fixed build, where the application
preconditions above hold. Install the out-of-band update for the
branch and restart; the update is cumulative and includes the
December 2026 Patch Tuesday fixes, but not the .NET Framework fix
for CVE-2026-142748, which must be installed separately.

| Branch | Fixed build | Update |
|---|---|---|
| Windows Server 2025 | 10.0.26100.34034 | KB5143580 (hotpatch KB5143588) |
| Windows Server 2022 | 10.0.20348.6019 | KB5143584 |
| Windows Server 2019 / Windows 10 1809 | 10.0.17763.9625 | KB5143582 |
| Windows Server 2016 / Windows 10 1607 | 10.0.14393.9784 | KB5143581 |
| Windows 10 21H2 / 22H2 | 10.0.19044.7943 / 10.0.19045.7943 | KB5143583 |
| Windows 11 24H2 / 25H2 / 26H2 | 10.0.26100.10251 and peers | KB5143579 (hotpatch KB5143587) |
| Windows 11 26H1 | 10.0.28000.3782 | KB5143578 |

Visual Studio installations bundling IIS Express are also affected;
update Visual Studio to the fixed release for its branch. Windows
Server 2012 and 2012 R2 are not on Microsoft's affected list as of
2026-12-10.

## Why this family was selected

Scored 9/12 in the 2026-12-14 weekly intake (Detectability 2,
Distinctiveness 1, Reach 2, Impact 2, Momentum 1, Cluster leverage
1), above the 8-point build threshold. The reasoning in one line:
an unauthenticated bypass of the login wall on the reference
estate's core web server, with a published request pattern that
IIS logs already record, a restart patch trap, and exploitation
that predates the fix — a detection can still change the outcome
for a typical small-MSSP client before patching finishes. Two 9.8
CVSS items in the same intake (F5 BIG-IP APM, Fortinet
FortiManager) were held at 7 and 6 because their telemetry does
not reach Sentinel or InsightIDR in most small estates; severity
alone does not build a pack here.

## Relationship to published rules

- **Microsoft's Azure WAF custom rule** is the source of the
  request pattern: a regex over the decoded, lowercased URI
  matching the cookieless-token segment and the `..` segment.
  This pack carries the same two ingredients into SIEM rules for
  estates not behind Azure WAF, adapted for the fact that IIS
  logs record the URI as received — hence the URL-encoded
  alternatives the WAF rule does not need. Microsoft states the
  WAF rule may not catch every variant; the same limit applies
  here and is stated in the Validation section.
- **Cloudflare's WAF rulesets** shipped a managed rule on
  2026-12-11. Same layer, same gap: it protects only what sits
  behind Cloudflare.
- **Microsoft Defender** lists endpoint detections for possible
  IIS compromise and web shells. That is the post-exploitation
  layer Pack 04 covers from the SIEM side; this pack does not
  duplicate it.
- **Blog Sigma rules** published since 2026-12-11 are mostly
  generic `w3wp.exe` spawn rules (Pack 04 Rule 2 territory) or an
  attempt rule hardcoded to the literal `/(X(` token, which
  misses every other letter the shape allows. No SigmaHQ or CISA
  detection rule for this CVE was found as of the pack date. The
  gap this pack fills: the general pattern, a success rule
  separated from the attempt rule, a probing correlation, KQL and
  LEQL conversions, and a published synthetic test set.

## Rules in this pack

| # | Rule | Stage | Level | Sigma file |
|---|---|---|---|---|
| 1 | IIS Path Equivalence Access Bypass Attempt | Attempt | High | `sigma/iis_path_equivalence_bypass_attempt.yml` |
| 2 | IIS Path Equivalence Bypass Likely Succeeded | Success | Critical | `sigma/iis_path_equivalence_bypass_success.yml` |
| 3 | IIS Path Equivalence Bypass Attempt Base | Counting base | Low | `sigma/iis_path_equivalence_attempt_base.yml` |
| 4 | IIS Path Equivalence Probing Burst From One Source | Probing | Medium | `sigma/iis_path_equivalence_probing_correlation.yml` |

Each Sigma rule ships with a KQL conversion for Microsoft Sentinel
(`kql/`) and a LEQL conversion for Rapid7 InsightIDR (`leql/`).
ATT&CK: T1190 (Exploit Public-Facing Application) for all rules,
T1036 (Masquerading) for the path-shape rules, T1595 (Active
Scanning) for the probing correlation.

## Validation

- Layer 1, static validation: all 4 Sigma files parse as valid
  YAML with the required Sigma structure. The KQL and LEQL
  conversions were syntax-reviewed selection by selection against
  the Sigma originals; they have not been executed against a live
  Sentinel or InsightIDR tenant.
- Layer 2, synthetic log test: a 26-case synthetic test set ships
  in `tests/` — fabricated IIS web-log cases with TEST-NET
  addresses, no exploit run. On 2026-12-14 the expected results
  were checked with a local matcher implementing each rule's logic
  field for field: 26 of 26 cases matched, including the
  attempt/success discrimination (404, 403 and 302 fire attempt
  only; 200 anonymous fires success; 200 authenticated does not),
  the encoded and backslash variants, the silent negatives
  (legitimate cookieless URL, plain `..` without the token, wrong
  ingredient order, pattern only in the query string), and the
  correlation edges (5-in-5 fires, 4-in-5, split-host and
  outside-window stay silent). That is a logic check; the set has
  not yet been run in a real Sentinel or InsightIDR test
  workspace. Details are in `tests/README.md`.
- Known limits, stated plainly: the pattern is the one Microsoft
  published, and Microsoft says it may miss existing and future
  variants — a variant that reaches the protected endpoint
  without this path shape passes all four rules silently.
  Double-encoded paths are not covered (recorded as case W15).
  And the success rule proves the protected resource answered an
  anonymous request, not what was served or taken; that
  determination is the reader's investigation, with Pack 04's
  rules over the same host and window.

## Indicators

None. Microsoft has published no network indicators or file hashes
for CVE-2026-105519, and no other source had published any as of
the pack date, so this pack ships no IOC file rather than invent
one. The detection pattern in the rules is the indicator; the
retro-hunt is over your own IIS logs.

## Deployment and tuning notes

- Start with the success rule. It is the only one that should page
  anyone on a single event, and its false-positive class is
  narrow: a public endpoint whose normal URLs combine a
  cookieless token with a `..` segment.
- Run the attempt rule as a hunt first. Estates with legitimate
  cookieless-session applications should baseline their normal
  URL shapes; the rule requires the `..` segment as well, which
  normal cookieless traffic does not produce, but custom rewrite
  rules can surprise you.
- The probing threshold (5 in 5 minutes per source and host) is a
  starting point. Shared egress — corporate NAT, a load balancer
  hiding the real source — aggregates many users into one
  `c-ip`; raise the threshold there, and allowlist authorized
  scanner sources rather than disabling the rule.
- Field mapping: the Sigma rules use W3C-style names (`c-uri`,
  `sc-status`, `cs-username`, `c-ip`, `ComputerName`). The KQL
  files map these to a `WebAccess_CL` custom table and name the
  `W3CIISLog` equivalents; the LEQL files name the InsightIDR
  fields and flag the two checks to verify in your tenant (IIS
  parsing varies by collection method, and the anonymous-user
  condition may need to become a missing-field check).
- Rules stay in `test` status until the synthetic set passes in
  your environment and the rules have run clean against real
  benign traffic for 7 to 30 days.

## Mitigation

1. **Install both updates and restart.** The 2026-12-10
   out-of-band Windows update for this CVE *and* the 2026-12-08
   .NET Framework update for NemesIIS (CVE-2026-142748), then
   restart — the server is not protected until the restart
   completes. Verify the build matches the fixed version for the
   branch, not just that an update is listed as installed.
2. **Retro-hunt before you close the ticket.** Run the success
   rule backwards over IIS logs as far back as they go;
   exploitation predates the 2026-12-10 fix. Any hit means
   identifying the served resource and running Pack 04's
   post-exploitation rules over the same host and window.
3. **Rotate machine keys if compromise is suspected** on classic
   ASP.NET servers, coordinated across the web farm — rotation
   logs users out, and it does not remove an attacker's access or
   replace the update.
4. **If the restart must wait,** restrict network access to the
   protected endpoints, and put the Azure WAF custom rule in
   blocking mode if the application sits behind Azure Front Door
   or Application Gateway. Microsoft lists no other interim
   control; these rules are the detection layer for that window,
   not a substitute for the update.

## Sources

- Microsoft Security Response Center, CVE-2026-105519 advisory and
  Azure WAF guidance:
  https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
- CISA Known Exploited Vulnerabilities catalog (added 2026-12-10):
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NVD, CVE-2026-105519: https://nvd.nist.gov/vuln/detail/CVE-2026-105519
- Ostorlab, "IIS Path Equivalence RCE, Exploited in the Wild
  (CVE-2026-105519)", 2026-12-11 — affected/fixed build table,
  WAF regex analysis, exposure counts:
  https://blog.ostorlab.co/iis-path-equivalence-rce-cve-2026-105519.html
- Cloudflare Radar Zero Wire, "Exploited Microsoft IIS flaw
  bypasses access restrictions in ASP.NET Forms authentication
  apps", 2026-12-10 — WAF rule timeline, Defender detections:
  https://radar.cloudflare.com/zero-wire/microsoft-iis-forms-authentication-bypass
