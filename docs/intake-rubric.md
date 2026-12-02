# Intake rubric

How weekly CISA KEV additions are prioritized for detection packs in this repo.

## Principle

Do not prioritize by severity alone. Prioritize by whether a detection can
actually change the outcome for a typical small MSSP client before patching
finishes.

CVSS and the CISA due date get an item looked at. They do not get it into a
pack.

## Reference estate

Reach is scored against one fixed reference estate, so the score means the
same thing every week: a typical small MSSP client running Windows and
Microsoft 365, Microsoft Sentinel or Rapid7 InsightIDR, a common firewall
or VPN at the edge, and widely used business web applications, some of
them internet facing.

- A product in the core of that estate scores Reach 2.
- A product outside the core but run by a meaningful minority of such
  clients scores Reach 1.
- A product outside that world, such as a niche or OT product, scores
  Reach 0.

Per-client relevance is not part of this score. Whether a specific client
runs the product is a deployment question, answered by the "Applies if
you run" line in each pack brief.

## Gate

Detectability is a gate, not just a score. An item with a detectability
score of 0 is a patch bulletin item and never enters a pack, whatever its
total score.

## Scoring

Score each KEV addition from 0 to 2 on each criterion. Maximum 12.

| Criterion | 0 | 1 | 2 |
|---|---|---|---|
| Detectability | No reliable signal in commonly collected logs | Partial or generic signal | Clear signal in web, WAF, authentication, proxy, EDR process or DNS logs most clients collect |
| Distinctiveness | Pattern indistinguishable from legitimate use | Pattern needs correlation or tuning | Specific payload, endpoint, token shape or sequence that supports a high fidelity rule |
| Reach | Niche product few target clients run | Product some clients run | Widely deployed or internet facing product in small MSSP estates |
| Impact | Limited information disclosure | Authenticated compromise or partial control | Unauthenticated RCE, authentication bypass to administrator, or root on an edge or management system |
| Momentum | No extra exploitation signals | One signal, such as a short due date, public proof of concept or known ransomware use | Two or more signals, or exploitation before disclosure |
| Cluster leverage | Standalone item with unique telemetry | Shares some telemetry with others | One of several CVEs in the same product or component where one rule family covers the set |

## Thresholds

- 8 to 12: build into a pack.
- 5 to 7: hold for a later pack if telemetry or reporting improves.
- 0 to 4: drop, with the reason recorded in the intake notes.

Portfolio value is a tie breaker only, between near equal items. Prefer the
item that adds a new log source or ATT&CK technique to the repo over a near
duplicate pattern.

## Record keeping

Every intake publishes its scored table, including rejected items and the
one line reason for each score, so the prioritization is auditable week to
week.
