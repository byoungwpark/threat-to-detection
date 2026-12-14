# Pack 02 — php2shell: unauthenticated RCE in the PHP engine (CVE-2026-109618, CVE-2026-109619)

- Pack date: 2026-12-02
- Intake window: retrospective — October 2026 (CISA alert 2026-10-21; KEV additions 2026-10-26)
- Family covered in this pack: PHP (all web SAPIs)
- CVEs: CVE-2026-109618, CVE-2026-109619
- Status: Sigma rules in test status. Validate in your environment before production use.

**Applies if you run:** PHP serving web requests at a version below
8.2.35, 8.3.36, 8.4.27 or 8.5.12 — including PHP bundled inside
other products such as CMS, appliance and panel software — on Apache
mod_php, PHP-FPM, php-cgi, FrankenPHP or LiteSpeed. If your PHP is at
or above the fixed version for its branch, or you do not run PHP,
skip this pack.

## Threat summary

On 2026-10-21, CISA issued an alert for two critical vulnerabilities
in the PHP engine itself, CVE-2026-109618 and CVE-2026-109619,
collectively reported as "php2shell." Both are memory safety flaws
(CVSS v4.0 9.2) that allow unauthenticated remote code execution in
any PHP installation serving web requests. Exploitation attempts
were reported before disclosure, from 2026-10-17, and both CVEs were
added to the Known Exploited Vulnerabilities catalog on 2026-10-26
with a 2026-10-29 federal remediation due date.

Public reporting describes an exploitation sequence built on
multipart requests carrying the session upload progress field
PHP_SESSION_UPLOAD_PROGRESS together with a malformed session
identifier, which first forces PHP workers to exhaust their memory
limit during request initialisation — visible as fatal errors naming
"Unknown on line 0" — before a follow-on request achieves code
execution inside the worker.

![How php2shell works: a crafted multipart upload carrying PHP_SESSION_UPLOAD_PROGRESS arms the PHP engine through memory exhaustion, and the worker spawns a shell](mechanism.png)

*The mechanism in one picture, staged as this pack's rules are:
attempt (multipart upload-progress request), arm (memory-exhaustion
error line), success (PHP worker spawns a shell), and repeated
attempts bursting into 500 errors.*

## Affected and fixed versions

- Affected: PHP 8.2 before 8.2.35, 8.3 before 8.3.36, 8.4 before
  8.4.27, 8.5 before 8.5.12, in any web SAPI. Apache mod_php carries
  the highest risk because PHP runs inside the web server process.
- Fixed: PHP 8.5.12, 8.4.27, 8.3.36 and 8.2.35, released 2026-10-21.
- PHP 7.4 to 8.1 have source-only backports; 7.3 and older have no
  official fix. Hundreds of products bundle PHP and inherit the
  exposure; the NCSC-NL php2shell tracker lists over 900 such
  products.

## Why this family was selected

Scored under this repo's intake rubric (see `docs/intake-rubric.md`):
Detectability 2, Distinctiveness 2, Reach 2, Impact 2, Momentum 2,
Cluster leverage 2 — 12 of 12, build. PHP is core reference-estate
software, the signal set spans web, error log and process telemetry,
and exploitation preceded disclosure.

## Relationship to CISA's published rules

CISA published a Sigma rule for these CVEs on 2026-10-23 and an
expanded revision on 2026-11-20. Both are a single unstructured
keyword search over raw log text: OR-ed keyword bundles mixing
request markers, error strings and a long IP list, with a
self-declared medium-high false positive rate. This pack does not
duplicate or reword those rules. It fills five gaps:

- Structure: field-based rules written per log source instead of one
  keyword bundle over unstructured text.
- Deployability: ready KQL (Sentinel) and LEQL (InsightIDR)
  conversions alongside the Sigma source of truth.
- Telemetry depth: a true parent-child process rule (PHP worker
  spawning a shell or tool) instead of keyword co-occurrence.
- IOC reliance: CISA's IP addresses are demoted to a separate
  hunt-only indicator file with low confidence and a 30-day TTL
  (`iocs.md`), because many sit on shared VPN and cloud egress
  infrastructure.
- Correlation: a burst rule for the repeated arming pattern (five or
  more POST requests answered 500 or 502 from one source in five
  minutes), which single-event rules cannot express.

## Rules in this pack

Sigma is the source of truth. KQL (Microsoft Sentinel) and LEQL
(Rapid7 InsightIDR) versions are hand-checked conversions of the
same logic.

| # | Rule | Stage | Sigma file |
|---|---|---|---|
| 1 | PHP2Shell Multipart Upload Progress Exploit Attempt | Attempt | `sigma/php2shell_multipart_upload_progress_exploit_attempt.yml` |
| 2 | PHP2Shell PHP Error Log Memory Exhaustion Arm | Arm | `sigma/php2shell_php_error_log_oom_arm.yml` |
| 3 | PHP Worker Process Spawns Shell or Download Tool | Success | `sigma/php2shell_php_worker_spawns_shell.yml` |
| 4 | PHP2Shell Burst of POST Server Errors From One Source (correlation, with counting base rule) | Arm (repeated) | `sigma/php2shell_burst_post_server_errors_correlation.yml`, `sigma/php2shell_base_post_server_error.yml` |

ATT&CK mapping across the pack: T1190 Exploit Public-Facing
Application (all rules), plus T1059.004 Unix Shell for Rule 3.

Any one of Rules 1 to 3 firing is an investigation trigger. Rule 2
or Rule 4 firing repeatedly, or Rule 3 firing at all, should be
treated as likely exploitation until cleared.

## Validation

How these rules were tested, and what has not been tested yet:

- Layer 1, static validation: the five Sigma rules parse as valid
  YAML and follow the Sigma field and condition structure. The KQL
  and LEQL conversions were syntax-reviewed and checked selection by
  selection against the Sigma originals. They have not been executed
  against a live Microsoft Sentinel or Rapid7 InsightIDR instance.
- Layer 2, synthetic log test: a 41-case synthetic test set ships in
  `tests/` — 23 web log cases, 6 PHP error log cases and 12 process
  creation cases, all fabricated with TEST-NET addresses, no exploit
  run. On 2026-12-02 the expected results were checked with a local
  matcher implementing each rule's logic field for field: 41 of 41
  cases matched their expected result, including the correlation
  rule's grouping by source and host. That is a logic check; the set
  has not yet been run in a real Sentinel or InsightIDR test
  workspace. Details are in `tests/README.md`.
- Graduation: a rule in this pack moves from `test` to `stable` only
  when the synthetic set passes in the target environment and the
  rule has run clean against real benign traffic for a tuning window
  of 7 to 30 days with no false positives. Until then, keep the
  rules in test status and treat every firing as an investigation
  trigger, not a confirmed compromise.

## Indicators

See `iocs.md`: 56 IP addresses from CISA's published rules, every
one rated low confidence and hunt-only, expiring 2027-01-01. Do not
block on that list alone; many addresses are shared cloud or VPN
egress points.

## Deployment and tuning notes

- Rule 1 needs request body and Cookie header logging (WAF or
  reverse proxy full logging). Without body logging it cannot fire;
  Rules 2 and 3 cover those environments.
- Rule 2 needs the PHP error log to actually reach your SIEM. PHP-FPM
  pool wrappers do not break the match; the three tokens survive
  them.
- Rule 3 is deliberately behavioural and also fires on other PHP
  RCE and web shell activity. Inventory your applications' legitimate
  shell-outs (mail, image and media processing, scheduled jobs) and
  extend the built-in filter with your approved command lines.
- Rule 4's threshold (5 in 5 minutes per source and host) is a
  starting point. Measure your normal per-source POST error rate
  first; shared egress such as corporate NAT needs a higher
  threshold, and a simultaneous burst from many sources usually
  means a bad deployment, not an attack.
- Hunt window: exploitation attempts were reported from 2026-10-17.
  If you run unpatched PHP, search web, error and process logs back
  to that date.

## Mitigation

Patch first: upgrade PHP to 8.5.12, 8.4.27, 8.3.36 or 8.2.35 or
later for your branch, including PHP bundled in third-party products.
For end-of-life branches (7.3 and older, no official fix), isolate
or replace the product, and restrict the affected web endpoints at
the WAF or reverse proxy where patching is impossible. If Rule 3
has fired on a host, treat the host as compromised: a PHP worker
executing a shell is code execution, not a probe.

## Sources

- CISA alert, 2026-10-21: Critical vulnerabilities in PHP require
  immediate patching (cisa.gov).
- CISA Known Exploited Vulnerabilities catalog: CVE-2026-109618 and
  CVE-2026-109619, added 2026-10-26.
- CISA Sigma rules CISA_SIGMA_261429 and CISA_SIGMA_261429_r2v1,
  cisagov/Detection_Rules repository.
- NVD entries for CVE-2026-109618 and CVE-2026-109619.
- NCSC-NL php2shell product tracker.
