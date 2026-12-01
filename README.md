# threat-to-detection

Weekly threat-to-detection packs: actively exploited threats (CISA KEV) turned into validated detection content — Sigma rules with Microsoft Sentinel (KQL) and Rapid7 InsightIDR (LEQL) conversions, IOCs with confidence and TTL, and mitigation guidance.

## What each weekly pack contains

- **Threat brief** — what was added to the CISA KEV catalog this week, who it affects, and why it matters
- **Detection rules** — Sigma (YAML) as the source of truth, converted to KQL for Microsoft Sentinel and LEQL for Rapid7 InsightIDR
- **IOCs** — indicators with a confidence level and a TTL, so stale indicators do not linger in blocklists
- **Mitigation guidance** — patching and compensating controls for each threat

New packs are published weekly. Detection content is advisory — validate rules against your own log sources before deploying to production.

## About the author

**Byoungwook Park** — IT Security Analyst II (SOC / detection engineering), based in the US and working remotely.

- **GCDA** — GIAC Certified Detection Analyst (SANS SEC555), certified April 2026, score 87%, current through April 2030
- Production detection work on **Microsoft Sentinel (KQL)** and **Rapid7 InsightIDR (LEQL)**, with **Sigma** as the portable rule format and **MITRE ATT&CK** mapping throughout
- Detection tuning focus: measurable false-positive reduction without losing true-positive coverage
