# Pack 04 synthetic test set

Synthetic test cases for the Pack 04 (NemesIIS, CVE-2026-142748)
rules. Every line is fabricated: hostnames, paths and identities are
invented, and no exploit was run against any system to produce them.
The command lines in the Rule 3 cases reproduce the strings published
by Field Effect MDR from real victim telemetry on 2026-12-09 —
including the payload address in the download-cradle cases — because
matching those exact strings is the rule's job; the events around
them are invented. The cases exist so anyone can check that the
rules fire on the attack patterns they claim to catch and stay
silent on look-alike legitimate traffic.

Two files, one per log source, because this slim pack runs on two
telemetry types only:

- `synthetic-process-logs.csv` — 23 cases for Rule 1 (w3wp spawns
  VB.NET compiler), Rule 2 (w3wp spawns shell, PowerShell or recon
  tool), Rule 3 (observed validation and staging command lines) and
  the Rule 5 chain correlation.
- `synthetic-file-events.csv` — 7 cases for Rule 4 (zz_probe.txt
  file creation).

## Columns

Columns use the same field names as the Sigma rules, plus
`case_id`, expected-result columns and `notes` (test-only columns —
drop them on ingestion if your table schema is strict).

- Process: `TimeGenerated`, `ComputerName`, `ParentImage`, `Image`,
  `CommandLine`, with `expected_vbc`, `expected_shell`,
  `expected_observed` and `expected_chain`.
- File events: `TimeGenerated`, `ComputerName`, `Image`,
  `TargetFilename`, with `expected_zzprobe`.

## Correlation expectations are group properties

The chain correlation (Rule 5) is a `temporal_ordered` correlation:
it fires when a Rule 1 event (compilation) is followed by a Rule 2
event (shell or tool) on the same host within 10 minutes. As in the
earlier packs, the correlation expectation belongs to the pair, not
to a single row:

- Chain group (P03–P04): compile at 14:10, shell at 14:13 on
  `srv-web-03` — inside the window, in the right order; the chain
  fires at P04 and both rows carry the group expectation.
- Outside the window (P05–P06): the same pair 15 minutes apart on
  `srv-web-04` stays silent.
- Wrong order (P07–P08): shell at 14:40, compile at 14:43 on
  `srv-web-05` stays silent — `temporal_ordered` requires the
  compile first.
- Different hosts (P09–P10): compile on `srv-web-06`, shell two
  minutes later on `srv-web-07` stays silent — the correlation
  groups by `ComputerName`.

## Coverage highlights

- Rule 1 fires on w3wp spawning `vbc.exe` (P01, P03, P05, P08, P09)
  and stays silent on everything else — including `csc.exe` (P16).
  That silence is **by design and is a documented gap**: the exploit
  injects VB.NET, so the rule names the VB compiler only; a C#
  payload compiled through `csc.exe` is not covered by this rule.
- Rule 2 fires on each child class: `cmd.exe` (P02, P04, P06, P07,
  P10), `powershell.exe` (P13, P14), a recon tool spawned directly
  (P22 `whoami.exe`, P23 `net.exe`). It stays silent when the parent
  is not w3wp (P15, P17, P19), when w3wp is the child rather than
  the parent (P19), and when the child is not in the list (P21
  `conhost.exe`). P18 fires on purpose: a legacy application
  shelling out to a report generator is the known false-positive
  class named in the rule, and the case documents that the rule
  cannot tell it apart from an attacker — triage has to.
- Rule 3 fires on each observed variant separately: the arithmetic
  probe (P11), the `echo HG` marker probe (P12), encoded PowerShell
  under w3wp (P13), and the format-operator download cradle (P14).
  P15 repeats the cradle with an `explorer.exe` parent: the cradle
  selections are parent-agnostic, so Rule 3 fires while Rule 2
  stays silent — the one deliberate cross-check between the two
  rules in this file.
- Rule 4 fires on `zz_probe.txt` under a wwwroot path (F01, F07)
  and in `C:\Temp` (F02) — the selection is filename-only. It stays
  silent on `probe.txt` (F03), on `zz_production.txt` (F04), and on
  `myzz_probe.txt` (F05): the selection is endswith
  `\zz_probe.txt`, so a file name merely containing the string does
  not match.
- Rule 5 fires only for the P03–P04 pair, as detailed above. Every
  other compile or shell case in the file is paired with a chain
  negative on purpose: alone, before/after the window, in the wrong
  order, or on the wrong host.

## Honest limits of this test set

- **`csc.exe` is not covered.** The chain and compiler rules are
  VB-specific because the published exploit injects VB.NET. A
  variant that compiles C# would pass Rule 1 and the chain silently
  (Rule 2 would still catch its shell). The set documents this
  rather than papering over it (P16).
- **The in-memory path cannot be exercised at all.** Field Effect's
  reporting is explicit that injected code can read application
  configuration, connection strings and the machineKey *without
  spawning any child process*. That exploitation path produces no
  process-creation and no file events, so no case in this set can
  represent it — these two log sources are structurally blind to
  it. Silence in this telemetry does not clear a host that shows
  exploit attempts in its web or HTTPERR logs.
- **The chain is tested on logic, not on a correlation engine.**
  Grouping by host, event order and the 10-minute window are
  checked; how a given SIEM implements `temporal_ordered`
  correlation (and whether it implements it at all) is a separate
  question the reader's own run has to answer.

## Checking the set

Local logic check, run 2026-12-09 (re-run the same day after the
Rule 3 machine key harvest selections were added, cases P24 to
P26): the expected results in both files were checked with a
local matcher implementing each Sigma rule's selections field for
field, including the chain correlation's grouping, ordering and
10-minute window. Result:
**33 of 33 cases matched their expected result (26 process, 7 file
events)**, with no cross-fires beyond the intended P15 case, where
Rule 3 fires on a non-w3wp parent by design.
This is a logic check only. It is not a run in a real Microsoft
Sentinel or Rapid7 InsightIDR workspace; that run, in the reader's
own environment, is the next validation step, and the rules stay in
`test` status until it and a 7 to 30 day clean window against real
benign traffic have passed.

## How to run

1. Load each CSV into a test workspace under the log source it
   matches (Windows process creation, Windows file events),
   translating field names to your schema using the mapping notes
   in the KQL file headers once the conversions exist.
2. Run each rule's query over its test table.
3. Compare: every FIRE case must appear in its rule's results, and
   no NO FIRE case may appear in any rule's results. For the chain
   correlation, the pair is the unit — the correlation fires when
   the compile is followed by the shell inside 10 minutes, at the
   second row of the pair (P04).

## Graduation

A rule in this pack moves from `test` to `stable` only when this
set passes in the target environment and the rule has run clean
against real benign traffic for a tuning window of 7 to 30 days
with no false positives. Record the run, the date and the result
here when you execute it.
