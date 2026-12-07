# Pack 03 synthetic test set

Synthetic test cases for the Pack 03 (ARTEX / agentic offensive
frameworks) rules. Every line is fabricated: source addresses are
from the TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) reserved for documentation, identities and hostnames
are invented, and no exploit was run against any system to produce
them. The cases exist so anyone can check that the rules fire on the
attack patterns they claim to catch and stay silent on look-alike
legitimate traffic.

Four files, one per log source, because the pack's rules run on four
different telemetry types:

- `synthetic-web-logs.csv` — 122 cases for Rule 1 (AOF user-agent
  markers) and for the Rule 2 counting base and fuzzing-burst
  correlation.
- `synthetic-signin-logs.csv` — 28 cases for the Rule 3 counting
  base and authentication-probing correlation, and for Rule 4
  (service principal sign-in from an unlisted network).
- `synthetic-egress-logs.csv` — 16 cases for Rule 5 (server egress
  to LLM APIs) and Rule 6 (server egress to webhook test services).
- `synthetic-azure-activity-logs.csv` — 23 cases for the Rule 7
  counting base and cloud-permission-enumeration correlation.

## Columns

Columns use the same field names as the Sigma rules, plus
`case_id`, expected-result columns and `notes` (test-only columns —
drop them on ingestion if your table schema is strict).

- Web: `TimeGenerated`, `ComputerName`, `c_ip`, `cs_method`,
  `cs_uri_stem`, `sc_status`, `cs_User_Agent`, with
  `expected_ua`, `expected_404base` and
  `expected_fuzzing_correlation`.
- Sign-ins: `TimeGenerated`, `IPAddress`, `UserPrincipalName`,
  `ResultType`, `ServicePrincipalId`, with `expected_base`,
  `expected_probing_correlation` and `expected_service_principal`.
  `ResultType` 0 means success; any other value is a failure.
  `ServicePrincipalId` is empty except on service-principal cases.
- Egress: `TimeGenerated`, `ComputerName`, `src_ip`, `dst_host`,
  with `expected_llm` and `expected_webhook`.
- Azure Activity: `TimeGenerated`, `Caller`,
  `OperationNameValue`, `ResultType`, with `expected_base` and
  `expected_correlation`.

## Correlation expectations are group properties

As in Pack 02, a correlation expectation belongs to the whole group,
not to each row's prefix: the group fires when its threshold is
crossed inside the timespan, at the last row of the group.

- Fuzzing (B001–B100): 100 distinct 404 paths from one source
  (`192.0.2.50`, `web-01`) in 3 minutes 18 seconds — threshold 100
  in 5 minutes, crossed at B100.
- Authentication probing (A01–A10): 10 distinct accounts from one
  source (`198.51.100.10`) in 10 minutes — threshold 10 distinct
  accounts in 10 minutes, crossed at A10.
- Cloud enumeration (C01–C10): 10 capability checks from one caller
  in 10 minutes, mixed across deployment validation, blob write and
  blob delete — threshold 10 in 10 minutes, crossed at C10.

The sub-threshold groups sit just under their thresholds on
purpose: 4 × 404 (S01–S04), 9 distinct accounts (A11–A19) and
9 capability checks (C11–C19) all stay silent on their correlation.

## Coverage highlights

- Rule 1 fires on each UA branch separately (`artex`, `pentagi`,
  `hexstrike`, `security-scan`, `authorized-pentest`). It does not
  fire on a normal browser UA (W07), on `artex` appearing in the URI
  with a normal UA (W10 — the rule is anchored to the User-Agent
  field), or on the Cairn (W08) and Cyber Strike AI (W09) framework
  names: those two are **not in the Sigma selection**, which names
  only `pentagi` and `hexstrike` alongside `artex`. That is a
  documented gap in the rule, not a test error — the set proves the
  rule stays silent there.
- Rule 2 base fires on every single 404 (including W11, which also
  fires Rule 1 — a deliberate cross-fire check). The correlation
  fires only for the 100-event burst group. The repeated single
  broken link (R01–R04, same path 4 times) stays below threshold;
  note the Sigma correlation counts events, so separating true
  enumeration from one link requested repeatedly by distinct-path
  count is a refinement for the KQL conversion only, not something
  this Sigma test can prove.
- Rule 3 fires its correlation only on distinct-account counting:
  10 distinct accounts fire (A01–A10), 9 do not (A11–A19), and one
  user failing 3 times (A20–A22, distinct count 1) does not.
- Rule 4 fires only on a successful service-principal sign-in from
  an unlisted network (A24). It stays silent on the placeholder
  known networks 10.0.0.0/8 (A25) and 192.168.0.0/16 (A26), on a
  failed service-principal sign-in (A27 — which does fire the
  failed-sign-in base), and on a normal user success from an
  external IP (A28).
- Rule 5 fires on each listed LLM endpoint and on the `xcai.pro`
  reseller domain, including a subdomain ending in
  `api.anthropic.com` (E07). It does not fire when the endpoint
  string is not at the end of the host (E08), on
  `chat.openai.com` (E09), or on unrelated egress (E10). The
  server-segment deployment restriction is stated in the rule
  description, not encoded in its selection — there is no segment
  field in this file, so this set cannot test it.
- Rule 6 fires on `webhook.site` (including a rotating subdomain,
  E12), `requestbin.com` and `requestcatcher.com`, and stays silent
  on the suffix-anchoring negative (E15) and an internal webhook
  host (E16).
- Rule 7 base fires on each capability-check operation
  (deployment validation, blob write, blob delete) with
  `ResultType` Success, and stays silent on a failed check (C21),
  a different operation family (C22) and a blob read (C23).

## Checking the set

Local logic check, run 2026-12-07: the expected results in all four
files were checked with a local matcher implementing each Sigma
rule's selections field for field, including the three correlations'
grouping and timespans (fuzzing by source + host over 5 minutes,
probing by source over 10 minutes counting distinct accounts,
cloud enumeration by caller over 10 minutes). Result: **189 of 189
cases matched their expected result (122 web, 28 sign-ins, 16
egress, 23 Azure Activity), with no cross-fires** beyond the
intended W11 case, which fires both Rule 1 and the 404 base.
This is a logic check only. It is not a run in a real Microsoft
Sentinel or Rapid7 InsightIDR workspace; that run, in the reader's
own environment, is the next validation step, and the rules stay in
`test` status until it and a 7 to 30 day clean window against real
benign traffic have passed.

## How to run

1. Load each CSV into a test workspace under the log source it
   matches (web access, Entra ID sign-in, proxy/DNS egress, Azure
   Activity), translating field names to your schema using the
   mapping notes in the KQL file headers once the conversions exist.
2. Run each rule's query over its test table.
3. Compare: every FIRE case must appear in its rule's results, and
   no NO FIRE case may appear in any rule's results. For the three
   correlations, the whole group is the unit — the correlation
   fires when the threshold is crossed, at the last row of the
   group (B100, A10, C10).

## Graduation

A rule in this pack moves from `test` to `stable` only when this
set passes in the target environment and the rule has run clean
against real benign traffic for a tuning window of 7 to 30 days
with no false positives. Record the run, the date and the result
here when you execute it.
