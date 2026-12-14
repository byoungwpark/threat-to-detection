# Pack 05 synthetic test set

Fabricated IIS web-log cases for the CVE-2026-105519 path
equivalence rules. Every address is TEST-NET, every host and
session token is invented, and no exploit was run against any
system. Each case carries an expected FIRE or NO FIRE per rule;
the set is built so that a case fires only its intended rules.

## Files

- `synthetic-web-logs.csv` — 26 cases (W01 to W26) in W3C-style
  fields: `c-ip`, `cs-method`, `c-uri`, `sc-status`,
  `cs-username`, grouped by `ComputerName`.

## What the cases cover

- **Attempt vs success discrimination.** The same pattern with a
  404 or 403 (W01, W06) or a 302 redirect to login (W04) fires
  the attempt rule only; a 200 to an anonymous request (W02)
  fires the success rule as well; a 200 to an authenticated user
  (W05) does not.
- **Encoding variants.** Fully URL-encoded (W03), mixed
  plain/encoded dots (W14) and backslash separators (W08) all
  fire, because IIS W3C logs record the URI as received. A
  lowercase non-S token letter (W07) fires — the shape is any
  letter, not only the cookieless-session `S`.
- **Negatives that must stay silent.** A legitimate cookieless
  session URL with no `..` segment (W09), a `..` traversal shape
  with no token (W10), the two ingredients in the wrong order
  (W11), the pattern appearing only inside the query string
  (W13), and an ordinary page request (W12).
- **Probing correlation edges.** Five attempts from one source
  against one host inside five minutes (W16 to W20) fire the
  correlation; four (W21 to W24) stay silent; the same source
  against a different host inside the window (W25) is a separate
  group; the same source and host eleven minutes after the burst
  start (W26) is outside the window.

## Known limits of this set

- **Double encoding is not covered.** W15 records the expected
  silence for a double-encoded pattern (`%2528...%252e%252e`) as
  a documented limit of the rules, not as a claim that IIS is
  safe against it.
- **The correlation is tested on logic, not on a correlation
  engine.** Grouping by source and host, the five-minute window
  and the threshold are checked; how a given SIEM implements
  `event_count` correlation is a separate question the reader's
  own run has to answer. The KQL conversion's fixed-bin caveat
  is stated in that file.
- **Success means "the protected resource answered", not proof
  of compromise.** What the endpoint served still has to be
  identified by the reader; no synthetic case can decide that.

## Checking the set

Local logic check, run 2026-12-14: the expected results were
checked with a local matcher implementing each Sigma rule's
selections field for field, including the correlation's
grouping, window and threshold. Result: **26 of 26 cases matched
their expected result**, with no cross-fires beyond the intended
base-rule overlap (the base detection is identical to the
attempt rule by design).
This is a logic check only. It is not a run in a real Microsoft
Sentinel or Rapid7 InsightIDR workspace; that run, in the
reader's own environment, is the next validation step, and the
rules stay in `test` status until it and a 7 to 30 day clean
window against real benign traffic have passed.

## How to run

1. Load the CSV into a test workspace under the web-server log
   source, mapping the W3C field names to your schema.
2. Run each rule and compare against the expected columns.
3. Any mismatch is a finding: check the field mapping first,
   then the rule.
