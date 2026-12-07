# Indicators — Pack 03: ARTEX / Agentic Offensive Frameworks

Sources: FBI FLASH-20261113-001 (2026-11-13) and FBI PSA I-120526-PSA (2026-12-05).

**Confidence: low for every indicator below. Hunt only — do not block on this list.**
The FBI's own guidance in both products is to investigate or vet these indicators before
taking action such as blocking: the infrastructure sits largely on cloud, VPN and proxy
services where addresses are dynamically assigned and may since have been reassigned to
benign services. Use these addresses to hunt your logs for the activity window
(October 2026 onward) and corroborate any hit with the behavioral rules in this pack
before treating it as malicious.

**TTL: 30 days from the pack date. Every indicator in this file expires 2027-01-06**
and must be revalidated against current reporting or removed after that date.

## Domains

| Indicator | Type | Context | Source | Confidence | Expires |
|---|---|---|---|---|---|
| xcai.pro | Domain | LLM API reseller used in the South Korea financial campaign; also a detection target of the server-egress rule in this pack | FBI FLASH-20261113-001 (CrowdStrike) | Low | 2027-01-06 |

## IP addresses — FBI FLASH-20261113-001 (24)

| Indicator | Context (as published) | Confidence | Expires |
|---|---|---|---|
| 38.244.50.120 | ARTEX host and open directory (South Korea financial campaign) | Low | 2027-01-06 |
| 144.172.64.60 | ConnectWise campaign; sign-ins and Graph API activity | Low | 2027-01-06 |
| 144.172.64.99 | ConnectWise campaign; sign-ins and Graph API activity | Low | 2027-01-06 |
| 144.172.64.128 | ConnectWise campaign; sign-ins and Graph API activity | Low | 2027-01-06 |
| 187.15.88.186 | Graph API access via compromised apps (transient VPN IP, Oct 15-16 2026) | Low | 2027-01-06 |
| 187.15.90.217 | Graph API access via compromised apps (transient VPN IP, Oct 15-16 2026) | Low | 2027-01-06 |
| 187.15.89.186 | Graph API access via compromised apps (transient VPN IP, Oct 15-16 2026) | Low | 2027-01-06 |
| 101.53.80.20 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 205.214.59.31 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 124.155.252.63 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 154.201.79.246 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 23.248.249.90 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 23.158.220.98 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 103.248.148.84 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 203.160.133.172 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 209.209.85.38 | Proxy IP (South Korea financial campaign) | Low | 2027-01-06 |
| 199.19.95.66 | WISP C2 node (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 199.19.95.67 | WISP C2 node (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 199.19.95.68 | WISP C2 node (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 91.92.240.238 | ARTEX server (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 85.11.168.45 | ARTEX server (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 178.16.54.129 | ARTEX server (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 31.77.229.35 | ARTEX server (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |
| 85.11.167.52 | C2 server (Storm-3358 campaign, active as of Nov 6 2026) | Low | 2027-01-06 |

## IP addresses — FBI PSA I-120526-PSA (102)

The PSA publishes these addresses without per-address context, as infrastructure
associated with SI-enabled attack activity since at least October 2026.

| Indicator | Confidence | Expires |
|---|---|---|
| 103.158.45.246 | Low | 2027-01-06 |
| 185.152.181.15 | Low | 2027-01-06 |
| 193.86.97.83 | Low | 2027-01-06 |
| 220.134.98.202 | Low | 2027-01-06 |
| 80.78.226.43 | Low | 2027-01-06 |
| 109.120.37.30 | Low | 2027-01-06 |
| 185.160.21.61 | Low | 2027-01-06 |
| 193.86.97.86 | Low | 2027-01-06 |
| 220.174.100.46 | Low | 2027-01-06 |
| 81.177.186.247 | Low | 2027-01-06 |
| 109.237.233.52 | Low | 2027-01-06 |
| 185.19.2.152 | Low | 2027-01-06 |
| 193.86.97.89 | Low | 2027-01-06 |
| 220.83.251.183 | Low | 2027-01-06 |
| 84.245.108.83 | Low | 2027-01-06 |
| 112.120.34.17 | Low | 2027-01-06 |
| 185.25.249.207 | Low | 2027-01-06 |
| 194.1.227.97 | Low | 2027-01-06 |
| 23.227.197.229 | Low | 2027-01-06 |
| 87.229.96.242 | Low | 2027-01-06 |
| 121.143.99.191 | Low | 2027-01-06 |
| 185.52.173.122 | Low | 2027-01-06 |
| 197.248.143.246 | Low | 2027-01-06 |
| 23.227.198.206 | Low | 2027-01-06 |
| 87.255.201.8 | Low | 2027-01-06 |
| 122.117.135.202 | Low | 2027-01-06 |
| 185.67.78.178 | Low | 2027-01-06 |
| 202.126.93.163 | Low | 2027-01-06 |
| 31.31.226.238 | Low | 2027-01-06 |
| 89.203.148.103 | Low | 2027-01-06 |
| 122.45.170.63 | Low | 2027-01-06 |
| 185.74.60.80 | Low | 2027-01-06 |
| 211.21.221.71 | Low | 2027-01-06 |
| 34.156.218.56 | Low | 2027-01-06 |
| 89.28.166.14 | Low | 2027-01-06 |
| 128.0.182.166 | Low | 2027-01-06 |
| 185.90.164.218 | Low | 2027-01-06 |
| 211.73.189.137 | Low | 2027-01-06 |
| 45.161.237.184 | Low | 2027-01-06 |
| 91.103.248.111 | Low | 2027-01-06 |
| 146.70.100.98 | Low | 2027-01-06 |
| 185.90.164.4 | Low | 2027-01-06 |
| 211.73.189.140 | Low | 2027-01-06 |
| 45.172.90.130 | Low | 2027-01-06 |
| 91.205.93.210 | Low | 2027-01-06 |
| 149.255.35.138 | Low | 2027-01-06 |
| 185.93.93.158 | Low | 2027-01-06 |
| 211.75.35.49 | Low | 2027-01-06 |
| 45.5.45.97 | Low | 2027-01-06 |
| 91.234.162.115 | Low | 2027-01-06 |
| 151.237.57.129 | Low | 2027-01-06 |
| 187.103.56.47 | Low | 2027-01-06 |
| 212.158.152.157 | Low | 2027-01-06 |
| 45.71.45.246 | Low | 2027-01-06 |
| 91.92.103.116 | Low | 2027-01-06 |
| 167.250.91.129 | Low | 2027-01-06 |
| 187.15.92.155 | Low | 2027-01-06 |
| 212.158.152.61 | Low | 2027-01-06 |
| 46.167.234.222 | Low | 2027-01-06 |
| 93.183.128.31 | Low | 2027-01-06 |
| 172.82.66.119 | Low | 2027-01-06 |
| 187.15.95.47 | Low | 2027-01-06 |
| 212.49.22.46 | Low | 2027-01-06 |
| 46.175.172.34 | Low | 2027-01-06 |
| 146.70.143.155 | Low | 2027-01-06 |
| 176.121.7.75 | Low | 2027-01-06 |
| 188.120.212.214 | Low | 2027-01-06 |
| 212.81.208.106 | Low | 2027-01-06 |
| 46.23.55.118 | Low | 2027-01-06 |
| 89.40.206.70 | Low | 2027-01-06 |
| 176.226.140.53 | Low | 2027-01-06 |
| 188.130.130.111 | Low | 2027-01-06 |
| 213.184.245.27 | Low | 2027-01-06 |
| 46.23.55.171 | Low | 2027-01-06 |
| 178.77.217.52 | Low | 2027-01-06 |
| 176.62.228.82 | Low | 2027-01-06 |
| 188.75.131.212 | Low | 2027-01-06 |
| 213.191.117.153 | Low | 2027-01-06 |
| 46.33.102.18 | Low | 2027-01-06 |
| 181.188.202.22 | Low | 2027-01-06 |
| 176.62.229.206 | Low | 2027-01-06 |
| 188.75.152.58 | Low | 2027-01-06 |
| 213.81.174.19 | Low | 2027-01-06 |
| 49.238.57.250 | Low | 2027-01-06 |
| 193.228.206.214 | Low | 2027-01-06 |
| 177.129.204.54 | Low | 2027-01-06 |
| 189.1.185.123 | Low | 2027-01-06 |
| 216.183.125.200 | Low | 2027-01-06 |
| 59.126.49.238 | Low | 2027-01-06 |
| 193.86.97.133 | Low | 2027-01-06 |
| 177.52.118.155 | Low | 2027-01-06 |
| 190.47.106.10 | Low | 2027-01-06 |
| 216.183.125.201 | Low | 2027-01-06 |
| 60.249.180.219 | Low | 2027-01-06 |
| 220.132.193.35 | Low | 2027-01-06 |
| 178.72.246.229 | Low | 2027-01-06 |
| 191.187.225.252 | Low | 2027-01-06 |
| 220.117.140.186 | Low | 2027-01-06 |
| 66.165.246.73 | Low | 2027-01-06 |
| 220.133.207.128 | Low | 2027-01-06 |
| 80.250.56.25 | Low | 2027-01-06 |
| 80.253.237.154 | Low | 2027-01-06 |

Total: 126 unique IP addresses across both products (no overlap between the two lists) plus 1 domain.
