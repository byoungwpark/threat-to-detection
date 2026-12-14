# threat-to-detection

Weekly threat-to-detection packs: actively exploited threats (CISA KEV) turned into validated detection content — Sigma rules with Microsoft Sentinel (KQL) and Rapid7 InsightIDR (LEQL) conversions, IOCs with confidence and TTL, and mitigation guidance.

## Packs

| Pack | Date | Threat | CVEs |
|---|---|---|---|
| [Pack 05 — IIS path equivalence](packs/2026-12-14-pack-05-path-equivalence/) | 2026-12-14 | Forms authentication bypass in IIS — attempt, success and probing rules (slim pack) | CVE-2026-105519 (CISA KEV) |
| [Pack 04 — NemesIIS](packs/2026-12-09-pack-04-nemesiis/) | 2026-12-09 | Pre-auth RCE in classic ASP.NET on IIS — post-exploitation chain and retro-hunt (slim pack) | CVE-2026-142748 (CISA KEV) |
| [Pack 03 — ARTEX / agentic offensive frameworks](packs/2026-12-07-pack-03-artex/) | 2026-12-07 | Detecting AI-driven intrusion behavior (ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI) | FBI FLASH-20261113-001, PSA I-120526-PSA (no CVE) |
| [Pack 02 — php2shell](packs/2026-12-02-pack-02-php2shell/) | 2026-12-02 | Unauthenticated RCE in the PHP engine | CVE-2026-109618, CVE-2026-109619 |
| [Pack 01 — GeoServer](packs/2026-12-01-pack-01-geoserver/) | 2026-12-01 | WFS authorization bypass and XML injection chain | CVE-2026-129243, CVE-2026-120705 |

## What each weekly pack contains

- **Threat brief** — what was added to the CISA KEV catalog this week, who it affects, and why it matters
- **Detection rules** — Sigma (YAML) as the source of truth, converted to KQL for Microsoft Sentinel and LEQL for Rapid7 InsightIDR
- **IOCs** — indicators with a confidence level and a TTL, so stale indicators do not linger in blocklists
- **Mitigation guidance** — patching and compensating controls for each threat

New packs are published weekly. Detection content is advisory — validate rules against your own log sources before deploying to production.

## How these packs are different

- **Selected, not scraped.** Every KEV addition is scored against a published [intake rubric](docs/intake-rubric.md) that asks whether a detection can change the outcome before patching finishes — not how severe the CVE sounds. What was rejected, and why, is part of the record.
- **Tested, with receipts.** Every pack ships a synthetic test set with expected results and a Validation section in its brief stating what was tested and what has not been tested yet. Rules stay marked `test` until they have earned `stable` in a real workspace.
- **Built to deploy, not just to read.** Rules are structured per log source, conversions state their field mapping, and IOCs carry a confidence level and an expiry — indicators on shared infrastructure are marked hunt-only rather than handed to you as a blocklist.
- **Made to fit your environment.** Each brief opens with the exact products and versions it applies to, and the included test set doubles as a localization check: run it in your workspace and it shows you what to adjust. No client data is ever needed — the packs are built entirely from public sources.

## About the author

**Byoungwook Park** — IT Security Analyst II (SOC / detection engineering), based in the US and working remotely.

- **GCDA** — GIAC Certified Detection Analyst (SANS SEC555), certified April 2026, score 87%, current through April 2030
- Production detection work on **Microsoft Sentinel (KQL)** and **Rapid7 InsightIDR (LEQL)**, with **Sigma** as the portable rule format and **MITRE ATT&CK** mapping throughout
- Detection tuning focus: measurable false-positive reduction without losing true-positive coverage
