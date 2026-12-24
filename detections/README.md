# Detections

Rules with the reasoning attached. Every detection here follows
[`TEMPLATE.md`](TEMPLATE.md), because the parts people skip — baseline, false
positives, what it misses, how it was validated — are the parts that make a
rule worth reading.

| Detection | Technique | Validated |
|---|---|---|
| [LDAP Unsigned Bind to Domain Controller](ldap-unsigned-bind.md) | T1087.002, T1482 | Pentest + internal tooling run |
| [Admin Share Enumeration Sweep](admin-share-enumeration-sweep.md) | T1021.002 | Pentest |
| [Responder WPAD Proxy Poisoning](responder-wpad-proxy.md) | T1557.001, T1185 | Pentest, live Responder session |
| [VBScript Querying AI/LLM API Domains](vbscript-to-ai-api-domains.md) | T1071.001, T1027 | **Not yet — stated, not hidden** |

The last row is deliberate. A rule that has never fired is ambiguous by
construction: it could be precise and the behaviour absent, or it could be
broken. Both look identical from the outside, so that rule is labelled
`status: test` and says what test would resolve it. The argument is made at
length in [`../writeups/auditing-a-detection-estate.md`](../writeups/auditing-a-detection-estate.md).

## On "validated"

Each document states how the rule is known to fire. Where that evidence comes
from an authorized penetration test, the write-up says so and draws the
distinction explicitly:

> A rule that fired during a pentest is not the same as a rule that caught an
> adversary. Both are worth having. Only one is evidence about your adversaries.

Conflating the two is the most common dishonesty in detection reporting, and
keeping them apart costs nothing.

## Conventions

- One file per detection, named for the behaviour rather than the tool
- Sigma where sigma can express it; native syntax with the dialect named where
  it cannot — see [`../patterns/DAC_IN_PRACTICE.md`](../patterns/DAC_IN_PRACTICE.md)
- Every threshold and window justified in the document
- Blind spots stated, not implied

## What is not here

Rule inventories, coverage matrices, fire counts and alert volumes. Detection
logic is portable and safe to publish; a record of what fired and what stayed
silent is a map of where one organization can and cannot see.

Hostnames, accounts, internal addresses and environment-specific exclusion
lists are replaced with placeholders throughout.
