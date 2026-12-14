# Pack 01 — GeoServer WFS authorization bypass and XML injection chain

- Pack date: 2026-12-01
- Intake window: CISA KEV additions, 2026-11-25 to 2026-11-30 (catalog version 2026.11.30)
- Family covered in this pack: OSGeo GeoServer
- CVEs: CVE-2026-129243, CVE-2026-120705
- Status: Sigma rules in test status. Validate in your environment before production use.

**Applies if you run:** GeoServer 2.27.6 or earlier, 2.28.0 to 2.28.5, or
3.0.0 to 3.0.1, with the WFS service reachable, especially internet
facing or open to anonymous users. If you do not run GeoServer, skip
this pack.

## Threat summary

On 2026-11-27, CISA added two GeoServer vulnerabilities to the Known
Exploited Vulnerabilities catalog with a 2026-11-30 remediation due date.
Both are steps in a five-CVE chain that can reach unauthenticated remote
code execution, and both were reported exploited in the wild from
2026-11-25, the day the advisories were published. A public proof of
concept appeared within about 30 minutes of the advisories.

The two steps covered here are the front of the chain:

1. CVE-2026-129243 (incorrect authorization). The GeoServer OWS dispatcher
   resolves a `service` parameter with a prefix, for example
   `service=x/WFS`, to the real WFS service, but service security checks
   the unresolved value. No rule matches, so an unauthenticated caller can
   invoke operations restricted by service security. By default that
   includes the administrator-only WFS `CreateStoredQuery` and
   `DropStoredQuery` operations.
2. CVE-2026-120705 (XML injection). The built-in WFS stored query
   `GetFeatureById` interpolates the requested ID into an FES filter
   template with plain string replacement. An attacker can break out of
   the filter and inject XML, including XInclude elements, which is then
   parsed without the GeoServer entity resolver. A single unauthenticated
   request can read a local file readable by the GeoServer process or
   fetch an attacker-chosen URL, with the fetched text returned in an
   error response.

Captured in-the-wild probes created and invoked stored queries, targeting
GeoServer security files (`security/config.xml`, which holds the
remember-me key, and `security/usergroup/default/users.xml`, which holds
the administrator password digest), consistent with the later chain steps
that forge a remember-me cookie and reach code execution.

![How the GeoServer chain works: a slash-prefixed service parameter bypasses the role check, the dispatcher runs the admin stored-query operation anonymously, and GetFeatureById XInclude reads server files](mechanism.png)

*The chain in one picture. This pack's rules watch each step: the
service-slash bypass attempt, unauthenticated stored-query creation,
and the WFS XInclude file-read/SSRF pattern.*

## Affected and fixed versions

- GeoServer: affected 2.27.6 and earlier, 2.28.0 to 2.28.5, 3.0.0 to
  3.0.1. Fixed in 2.27.7, 2.28.6 and 3.0.2.
- GeoTools (for CVE-2026-120705): affected before 33.7, 34.0 to 34.5,
  35.0 to 35.1. Fixed in 33.7, 34.6 and 35.2.

## Why this family was selected

Scored with the intake rubric in `docs/intake-rubric.md` (0 to 2 per
criterion, detectability as a gate, build at 8 or higher).

| Criterion | CVE-2026-129243 | CVE-2026-120705 |
|---|---|---|
| Detectability (gate) | 2 | 2 |
| Distinctiveness | 2 | 2 |
| Reach | 1 | 1 |
| Impact | 2 | 1 |
| Momentum | 2 | 2 |
| Cluster leverage | 2 | 2 |
| Total | 11 — build | 10 — build |

CVE-2026-120705 impact is scored 1 on purpose: alone it is unauthenticated
file read and SSRF, not code execution. The chain context is what raises
the urgency, and it is stated as chain context rather than credited to
this CVE alone.

## Rules in this pack

Sigma is the source of truth. KQL (Microsoft Sentinel) and LEQL (Rapid7
InsightIDR) versions are hand-checked conversions of the same logic.

| # | Rule | Step | Sigma file |
|---|---|---|---|
| 1 | GeoServer Service Parameter Slash Authorization Bypass (CVE-2026-129243) | Get in | `sigma/geoserver_service_slash_auth_bypass_cve_2026_129243.yml` |
| 2 | GeoServer Unauthenticated Stored Query Creation (CVE-2026-129243 / CVE-2026-120705) | Set up | `sigma/geoserver_unauth_stored_query_creation.yml` |
| 3 | GeoServer WFS XInclude File Read or SSRF Attempt (CVE-2026-120705) | Steal | `sigma/geoserver_wfs_xinclude_file_read_cve_2026_120705.yml` |

ATT&CK mapping across the pack: T1190 Exploit Public-Facing Application
(all three rules), T1068 Exploitation for Privilege Escalation (rule 1,
author's mapping for an authorization bypass reaching admin-restricted
operations), T1005 Data from Local System and T1552.001 Credentials
Stored in Files (rule 3, for the observed file targets).

Any one rule firing is an investigation trigger. Rules 1, 2 and 3 firing
in sequence from the same source is near-certain exploitation.

## Validation

How these rules were tested, and what has not been tested yet:

- Layer 1, static validation: the three Sigma rules parse as valid
  YAML and follow the Sigma field and condition structure. The KQL
  and LEQL conversions were syntax-reviewed and checked selection by
  selection against the Sigma originals. They have not been executed
  against a live Microsoft Sentinel or Rapid7 InsightIDR instance.
- Layer 2, synthetic log test: a 19-case synthetic test set ships in
  `tests/` (fabricated log lines only, TEST-NET addresses, no exploit
  run). On 2026-12-02 the expected results were checked with a local
  matcher implementing the KQL rules' logic field for field: 19 of
  19 cases matched their expected result, with no cross-fires
  between rules. That is a logic check; the set has not yet been run
  in a real Sentinel or InsightIDR test workspace. Run instructions
  are in `tests/README.md`.
- Graduation: a rule in this pack moves from `test` to `stable` only
  when the synthetic set passes in the target environment and the
  rule has run clean against real benign traffic for a tuning window
  of 7 to 30 days with no false positives. Until then, keep the
  rules in test status and treat every firing as an investigation
  trigger, not a confirmed compromise.

## Indicators

No network indicators (IP addresses, domains) were published in the
vendor advisories or the researcher write-ups used for this pack, so this
pack ships no IOC list. Do not treat the following as blocklist entries.
They are detection patterns from the public proof of concept and the
captured probes, and both are trivially changed by an attacker:

- User agent `GeoServer-RCE-PoC` — confidence high for the public PoC,
  low as a general exploitation signal. No TTL applies; it is a pattern,
  not an indicator.
- Stored query IDs beginning `gssec` followed by hex characters —
  confidence medium. Same pattern caveat.

## Deployment and tuning notes

- Log source: web server, WAF or reverse proxy logs in front of
  GeoServer. The rules need the request URI, the query string and, for
  POST-based WFS traffic, the request body. If the body is not logged,
  rules 2 and 3 lose their POST path and only the query-string path
  remains.
- Rule 2's core path needs an authenticated-user field in the web log.
  Where a proxy strips it, deploy rule 2 on its probe path and correlate
  with rule 1.
- Hunt window: review GeoServer web logs from 2026-11-25 onward, the
  first reported exploitation date, not just from deployment.
- Also review the GeoServer data directory folders `wfs/query` and
  `workspaces/*/wfs/query` for stored queries you did not create,
  especially any created since 2026-11-23.

## Mitigation

1. Patch first. Upgrade GeoServer to 2.27.7, 2.28.6 or 3.0.2 (and
   GeoTools to 33.7, 34.6 or 35.2 where it is managed separately).
2. Until patched, block at a proxy any request whose `service` parameter
   contains a slash, in the query string or in the `service` attribute of
   an XML body (vendor-recommended mitigation for CVE-2026-129243).
3. Restrict or disable the WFS service for anonymous users using service
   security, or disable WFS if it is not required (vendor-recommended
   mitigation for CVE-2026-120705).
4. If exploitation is suspected, and especially if `security/config.xml`
   or `users.xml` may have been read, change administrator passwords and
   rotate the remember-me key, because those files feed the next steps
   of the chain.
5. Check for unexpected outbound HTTP requests from the GeoServer host,
   including toward cloud metadata addresses, as a sign the SSRF leg was
   used.

## Sources

- GeoServer security advisory GHSA-rv5g-g2r9-58rj (CVE-2026-129243)
- GeoServer security advisory GHSA-39mw-5chv-jh47 (CVE-2026-120705)
- CISA Known Exploited Vulnerabilities Catalog, additions of 2026-11-27
- NVD records for CVE-2026-129243 and CVE-2026-120705
- watchTowr in-the-wild reporting and researcher write-ups of the public
  proof of concept, as cited in the rule references

Detection content is advisory. Validate rules against your own GeoServer
traffic and versions before production use.
