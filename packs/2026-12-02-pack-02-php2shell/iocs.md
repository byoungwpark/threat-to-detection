# Pack 02 indicators — php2shell (CVE-2026-109618, CVE-2026-109619)

Source: CISA Sigma rules CISA_SIGMA_261429 (published 2026-10-23) and
CISA_SIGMA_261429_r2v1 (expanded revision, reported 2026-11-20), in
the cisagov/Detection_Rules repository. The list below is the union of
the IP addresses published in those two rules, deduplicated
(56 addresses).

## How to use this list — read first

Confidence is **low** for every address, deliberately. Many of these
addresses sit on shared infrastructure — cloud VPS ranges and VPN or
anonymizer egress points that also carry unrelated legitimate
traffic. CISA published them as detection keywords inside a hunt
rule, not as a blocklist, and this pack keeps that status:

- **Hunting and retro-search use only.** Use the list to search
  historical web, WAF and proxy logs for past contact, and to enrich
  triage when another rule in this pack fires.
- **Do not block on this list alone.** Blocking a shared egress
  address can cut off legitimate users and will not stop an attacker
  who can rotate addresses in minutes.
- **TTL: 30 days from the pack date (2026-12-02); every address
  expires 2027-01-01.** After that date, revalidate against a current
  source before any continued use, or remove the list.

## Indicators

| Indicator | Type | Confidence | Expires |
|---|---|---|---|
| 101.133.233.159 | ipv4 | low | 2027-01-01 |
| 103.114.163.188 | ipv4 | low | 2027-01-01 |
| 103.216.220.92 | ipv4 | low | 2027-01-01 |
| 104.248.145.184 | ipv4 | low | 2027-01-01 |
| 109.71.252.97 | ipv4 | low | 2027-01-01 |
| 117.55.202.115 | ipv4 | low | 2027-01-01 |
| 130.12.180.89 | ipv4 | low | 2027-01-01 |
| 130.94.67.235 | ipv4 | low | 2027-01-01 |
| 134.199.154.64 | ipv4 | low | 2027-01-01 |
| 134.209.159.64 | ipv4 | low | 2027-01-01 |
| 135.136.21.120 | ipv4 | low | 2027-01-01 |
| 143.246.223.124 | ipv4 | low | 2027-01-01 |
| 144.217.161.236 | ipv4 | low | 2027-01-01 |
| 147.182.234.126 | ipv4 | low | 2027-01-01 |
| 15.204.59.70 | ipv4 | low | 2027-01-01 |
| 152.42.245.8 | ipv4 | low | 2027-01-01 |
| 162.35.99.94 | ipv4 | low | 2027-01-01 |
| 169.58.138.154 | ipv4 | low | 2027-01-01 |
| 172.234.200.18 | ipv4 | low | 2027-01-01 |
| 176.124.32.170 | ipv4 | low | 2027-01-01 |
| 18.136.195.202 | ipv4 | low | 2027-01-01 |
| 18.225.170.231 | ipv4 | low | 2027-01-01 |
| 185.225.191.232 | ipv4 | low | 2027-01-01 |
| 185.242.106.140 | ipv4 | low | 2027-01-01 |
| 198.41.83.165 | ipv4 | low | 2027-01-01 |
| 198.41.83.174 | ipv4 | low | 2027-01-01 |
| 2.27.248.209 | ipv4 | low | 2027-01-01 |
| 2.59.133.151 | ipv4 | low | 2027-01-01 |
| 208.115.245.102 | ipv4 | low | 2027-01-01 |
| 208.115.245.98 | ipv4 | low | 2027-01-01 |
| 208.115.245.99 | ipv4 | low | 2027-01-01 |
| 221.14.159.134 | ipv4 | low | 2027-01-01 |
| 23.226.136.36 | ipv4 | low | 2027-01-01 |
| 23.27.25.75 | ipv4 | low | 2027-01-01 |
| 3.144.181.153 | ipv4 | low | 2027-01-01 |
| 31.223.184.166 | ipv4 | low | 2027-01-01 |
| 31.56.53.223 | ipv4 | low | 2027-01-01 |
| 34.146.20.31 | ipv4 | low | 2027-01-01 |
| 37.19.200.5 | ipv4 | low | 2027-01-01 |
| 38.60.136.217 | ipv4 | low | 2027-01-01 |
| 38.60.206.217 | ipv4 | low | 2027-01-01 |
| 45.198.224.169 | ipv4 | low | 2027-01-01 |
| 45.225.135.53 | ipv4 | low | 2027-01-01 |
| 45.39.190.176 | ipv4 | low | 2027-01-01 |
| 45.83.180.113 | ipv4 | low | 2027-01-01 |
| 49.43.128.164 | ipv4 | low | 2027-01-01 |
| 77.90.185.20 | ipv4 | low | 2027-01-01 |
| 78.17.70.38 | ipv4 | low | 2027-01-01 |
| 81.17.100.107 | ipv4 | low | 2027-01-01 |
| 85.11.167.243 | ipv4 | low | 2027-01-01 |
| 85.121.179.129 | ipv4 | low | 2027-01-01 |
| 91.90.123.25 | ipv4 | low | 2027-01-01 |
| 92.118.112.100 | ipv4 | low | 2027-01-01 |
| 95.217.98.37 | ipv4 | low | 2027-01-01 |
| 95.41.54.130 | ipv4 | low | 2027-01-01 |
| 96.126.130.81 | ipv4 | low | 2027-01-01 |
