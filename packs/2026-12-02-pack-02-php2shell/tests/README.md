# Pack 02 synthetic test set

Synthetic test cases for the Pack 02 (php2shell) rules. Every line is
fabricated: source addresses are from the TEST-NET ranges
(192.0.2.0/24, 198.51.100.0/24) reserved for documentation, and no
exploit was run against any system to produce them. The cases exist
so anyone can check that the rules fire on the attack patterns they
claim to catch and stay silent on look-alike legitimate traffic.

Three files, one per log source, because the pack's rules run on
three different telemetry types:

- `synthetic-web-logs.csv` — 23 cases for Rule 1 (multipart
  upload-progress exploit attempt) and for the Rule 4 counting base
  and burst correlation.
- `synthetic-php-error-logs.csv` — 6 cases for Rule 2 (PHP error log
  memory exhaustion arm).
- `synthetic-process-logs.csv` — 12 cases for Rule 3 (PHP worker
  spawns shell or tool).

## Columns

Web log columns use the same field names as the Sigma rules
(`cs-method`, `c-uri` split into `cs-uri-stem` and `cs-uri-query`,
`sc-status`, `cs-user-agent`, `cs-content-type`, `cs-cookie`,
`cs-body`), plus `TimeGenerated`, `ComputerName` and `c-ip` for the
correlation grouping. Error log cases carry a single `Message`
column; process cases carry `ParentImage`, `Image` and
`CommandLine`.

Each case states its expected result per rule:
`expected_rule1`, `expected_base` and `expected_correlation` in the
web file, `expected` in the other two. The correlation expectation
is a group property: the five burst cases W12 to W16 share one
source address and host inside five minutes, so the correlation
fires for that group; W21 to W23 are a second source with only
three errors, so it does not fire for them.

## Coverage highlights

- Rule 1 fires on each anomaly branch separately (null-byte session
  id, oversized session cookie, deep field nesting), on the scanner
  user agent, and on a public PoC body marker. It does not fire on a
  normal upload form that legitimately uses
  PHP_SESSION_UPLOAD_PROGRESS (W07), on a GET request (W09), or when
  the multipart gate fails (W10).
- Rule 2 fires on the canonical "in Unknown on line 0" fatal,
  including inside PHP-FPM wrapper text, and does not fire on a
  genuine application out-of-memory error naming a real script
  (E03), on the session decode warning alone (E04), or on "Unknown
  on line 42" (E05).
- Rule 3 fires for each SAPI parent family, the PHP CLI child
  branch, and the mod_php reverse-shell branch. It does not fire on
  the worker sending mail, converting an image, or processing media
  (P07 to P09), on a normal Apache CGI request (P10), or on a shell
  spawned by a non-PHP parent (P11). P12 documents a known filter
  trade-off: a shell whose command line contains "sendmail" is
  suppressed by the mail filter.

## Checking the set

Local logic check, run 2026-12-02: the expected results in all
three files were checked with a local matcher implementing each
Sigma rule's selections field for field, including the correlation
rule's grouping by source address and host over a five minute
window with a threshold of five. Result: 41 of 41 cases matched
their expected result (23 web, 6 error log, 12 process), with no
cross-fires. This is a logic check only. It is not a run in a real
Microsoft Sentinel or Rapid7 InsightIDR workspace; that run, in the
reader's own environment, is the next validation step, and the
rules stay in `test` status until it and a 7 to 30 day clean
window against real benign traffic have passed.
