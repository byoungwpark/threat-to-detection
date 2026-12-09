# Pack 04 indicators — NemesIIS (CVE-2026-142748)

Sources: Previdian, "NemesIIS (CVE-2026-142748): What We Know So Far"
(published 2026-12-08, updated 2026-12-09); The Hacker News,
"Critical ASP.NET NemesIIS Flaw Draws Exploitation Attempts Just Hours
After Disclosure" (2026-12-09), reporting Defused Cyber's observations;
Field Effect, "Mass exploitation of NemesIIS (CVE-2026-142748) against
IIS servers" (updated 2026-12-09, 15:22 UTC); Rapid7, "NemesIIS
(CVE-2026-142748): Critical Unauthenticated Remote Code Execution in
Microsoft .NET Framework" (2026-12-09) — the Rapid7 group at the end
of this file comes from confirmed customer compromises, not sensors.

## How to use this list — read first

Confidence is **low** for every indicator, deliberately. These are
opportunistic scanning addresses observed on 2026-12-09, the first
day of mass exploitation. Scanner infrastructure rotates in hours,
and Previdian itself notes that 6 of the 16 source addresses it saw
were not published — this list is the 10 it did publish, plus the 4
Defused Cyber published separately. The payload address is the one
destination observed delivering a payload in memory; it is not a
scanning address and it is not a blocklist entry on its own either.

- **Hunting and retro-search use only.** Use the list to search
  historical IIS, WAF, proxy and firewall logs for past contact, and
  to enrich triage when another rule in this pack fires.
- **Do not block on this list alone.** Blocking a scanner address
  will not stop an attacker who can rotate addresses in minutes, and
  shared egress can carry legitimate traffic.
- **TTL: 14 days from the pack date (2026-12-09); every indicator
  expires 2026-12-23.** After that date, revalidate against a current
  source before any continued use, or remove the list. The short TTL
  is deliberate: this is first-day scanning infrastructure.

## Indicators

### Scanner source IPs — Previdian honeypots (10)

Previdian observed 126 exploitation attempts from 16 unique source
IP addresses against its sensors on 2026-12-09 and published 10 of
them. The observed requests primarily attempted to verify code
execution by returning identifiable markers in HTTP responses; no
successful exploitation was confirmed on Previdian's decoy honeypots.

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| 192.236.152.52 | ipv4 | low | 2026-12-23 |
| 23.95.230.28 | ipv4 | low | 2026-12-23 |
| 188.253.112.109 | ipv4 | low | 2026-12-23 |
| 47.103.211.180 | ipv4 | low | 2026-12-23 |
| 69.48.229.121 | ipv4 | low | 2026-12-23 |
| 69.8.136.156 | ipv4 | low | 2026-12-23 |
| 92.118.204.235 | ipv4 | low | 2026-12-23 |
| 146.0.236.50 | ipv4 | low | 2026-12-23 |
| 43.167.217.64 | ipv4 | low | 2026-12-23 |
| 146.70.14.25 | ipv4 | low | 2026-12-23 |

### Scanner source IPs — Defused Cyber honeypots (4)

Defused Cyber observed exploitation attempts against its SharePoint
and Exchange honeypots on 2026-12-09. Most attempts reused the public
proofs of concept; some used alternative traversal forms.

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| 110.235.49.92 | ipv4 | low | 2026-12-23 |
| 138.19.117.245 | ipv4 | low | 2026-12-23 |
| 89.117.1.18 | ipv4 | low | 2026-12-23 |
| 153.56.255.240 | ipv4 | low | 2026-12-23 |

### Payload destination (1)

Field Effect MDR observed this address delivering a payload in memory
on 2026-12-09 (Variant D in the brief): PowerShell fetched
`http://149.104.111.71/x` and executed it with Invoke-Expression.
Nothing was written to disk by the command itself. Search proxy,
firewall and DNS logs for outbound connections from IIS servers to
this address; Field Effect recommends blocking it, but this pack
keeps it hunt-only with the rest of the list because a single
payload host is the fastest-rotating indicator of all.

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| 149.104.111.71 | ipv4 | low | 2026-12-23 |
| hxxp://149.104.111.71/x | url | low | 2026-12-23 |

### HTTP indicators — proof-of-concept user-agents and response markers

Observed by Previdian on 2026-12-09. These identify the public
proof-of-concept client and proof-of-execution attempts, including
authorized validation with the same tooling — their presence alone
does not establish successful compromise.

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| nemesiis-cve-2026-142748-poc | user-agent | low | 2026-12-23 |
| Nemesiis-Auditor/1.0 | user-agent | low | 2026-12-23 |
| NEMESIIS | response marker | low | 2026-12-23 |
| hackedhacked | response marker | low | 2026-12-23 |
| X-Marker | response header | low | 2026-12-23 |

### Rapid7 victim telemetry — source IPs, Cobalt Strike C2, loader hashes

Added 2026-12-09 from Rapid7's report of confirmed customer
compromises. This group differs from the scanner lists above: these
addresses and files were observed at real victims, including
ASP.NET machine key theft (harvested for persistence that survives
patching, via ViewState forgery) and Cobalt Strike deployment.
They are the strongest indicators in this file. The formal rating
stays low and hunt-only under this pack's discipline — one day of
telemetry, infrastructure rotates, and no address here should be
blocked without corroboration — but for retro-hunting the Dec 8–9
window, search for this group first.

Threat actor source IPs (16):

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| 38.107.226.234 | ipv4 | low | 2026-12-23 |
| 23.166.88.228 | ipv4 | low | 2026-12-23 |
| 68.168.29.23 | ipv4 | low | 2026-12-23 |
| 67.220.7.79 | ipv4 | low | 2026-12-23 |
| 23.166.88.28 | ipv4 | low | 2026-12-23 |
| 38.114.120.119 | ipv4 | low | 2026-12-23 |
| 38.91.106.108 | ipv4 | low | 2026-12-23 |
| 38.75.137.171 | ipv4 | low | 2026-12-23 |
| 68.168.29.21 | ipv4 | low | 2026-12-23 |
| 23.166.88.129 | ipv4 | low | 2026-12-23 |
| 169.197.142.15 | ipv4 | low | 2026-12-23 |
| 67.220.73.34 | ipv4 | low | 2026-12-23 |
| 38.143.66.60 | ipv4 | low | 2026-12-23 |
| 67.220.85.202 | ipv4 | low | 2026-12-23 |
| 68.164.5.119 | ipv4 | low | 2026-12-23 |
| 38.91.107.112 | ipv4 | low | 2026-12-23 |

Cobalt Strike (beacon 4.4): PowerShell on compromised hosts fetched
an obfuscated loader from `hxxp://38.33.137.165:30858/Wmdrb`; the
loader's second stage is a shellcode runner injecting the beacon
into `werfault.exe` (x64) or `svchost.exe -k wksvc` (x86). The
beacon talks to the same host on port 21053 — POST
`/Swagger/Define/ver2/v4.01/cloud/XLNZ7`, GET
`/Swagger/Display/ver2/v9.26/cloud/2A8GE`, user agent
`Mozilla/5.0 (Windows; U; Windows NT 5.1; fr; rv:1.9.2) Gecko/20100115 Firefox/3.6`.

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| 38.33.137.165 | ipv4 (C2, ports 21053 / 30858) | low | 2026-12-23 |
| hxxp://38.33.137.165:30858/Wmdrb | url (loader) | low | 2026-12-23 |
| 49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377 | sha256 (Wmdrb loader) | low | 2026-12-23 |
| 184c24db0ae29cc0411c4e69675a94f40c16c224 | sha1 (Wmdrb loader) | low | 2026-12-23 |
| 46c4c75c8187157b3ba1fdfa649a0ed0 | md5 (Wmdrb loader) | low | 2026-12-23 |
