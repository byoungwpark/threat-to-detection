# Pack 01 synthetic test set

Synthetic log lines for testing the three Pack 01 rules. Every row in
`synthetic-logs.csv` is a fabricated web access log event: no exploit
was run, no real system was touched, and every source address is a
documentation TEST-NET address (192.0.2.0/24, RFC 5737). The payload
strings are the detection patterns already published in this pack.

## Columns

The columns use the `WebAccess_CL` field names from the pack's KQL
conversions, plus three test-only columns:

- `case_id`, `expected_rule`, `expected` (FIRE or NO FIRE) and `notes`
  describe the test. Drop these four columns on ingestion if your
  table schema is strict.
- The remaining columns are the log fields the rules read:
  `TimeGenerated`, `c_ip_s`, `cs_method_s`, `c_uri_s`,
  `cs_uri_query_s`, `cs_body_s`, `cs_username_s`, `cs_user_agent_s`.

## Cases

- Rule 1, service slash authorization bypass (CVE-2026-129243):
  T01 to T07. Fires on a slash in the `service` value, plain,
  URL-encoded, or in an XML body attribute with either quote style.
  Does not fire on a normal service name, on a WMS request, or on a
  slash in a different parameter (T07 proves the match is anchored
  to `service=`).
- Rule 2, unauthenticated stored query creation: T08 to T12 and T19.
  Fires on CreateStoredQuery or DropStoredQuery with no
  authenticated user, the public proof of concept user agent, or a
  `gssec` stored query id. Does not fire for an authenticated
  administrator (T11) or a plain GetFeature (T12).
- Rule 3, WFS XInclude file read or SSRF (CVE-2026-120705):
  T13 to T18. Fires when GetFeatureById is invoked with an XInclude
  file or URL marker, including the GeoServer security files. Does
  not fire for a plain feature id (T16) or for an XInclude marker
  without GetFeatureById (T17).
- Chain check: T01, T08 and T18 share one source address inside ten
  minutes. All three rules firing in that sequence is the pattern
  the pack brief calls near-certain exploitation.

## How to run

1. Load `synthetic-logs.csv` into a Microsoft Sentinel test workspace
   as `WebAccess_CL` (or translate the field names to your web log
   schema using the mapping notes in the KQL file headers).
2. Run each of the three queries in `../kql/` over the test table.
3. Compare: every FIRE case must appear in its rule's results, and
   no NO FIRE case may appear in any rule's results.
4. The same set can be run against the Sigma rules with a local
   Sigma matcher, and against the LEQL conversions in an InsightIDR
   test log set, using the same expected results.

## Local verification at publication

Before this set was published, the expected results were checked
with a local matcher implementing the KQL rules' logic field for
field: 19 of 19 cases matched their expected result, with no
cross-fires between rules. That is a logic check, not a substitute
for running the set in a real Sentinel or InsightIDR test workspace.

## Graduation

A rule in this pack moves from `test` to `stable` only when this
set passes in the target environment and the rule has run clean
against real benign traffic for a tuning window of 7 to 30 days
with no false positives. Record the run, the date and the result
here when you execute it.
