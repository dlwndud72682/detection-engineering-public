# Detections

Rules with the reasoning attached. Every detection here follows
[`TEMPLATE.md`](TEMPLATE.md), which exists because the parts people skip —
baseline, false positives, what it misses, how it was validated — are the parts
that make a rule worth reading.

Each document carries a **Validated** line stating how the rule is known to
fire: an external vendor penetration test, a red team exercise, an atomic test,
or an observed live incident. A rule nobody has ever seen fire is a hypothesis,
and it is labelled as one.

That distinction matters more than it sounds. A silent rule and a correct rule
look identical from the outside — the argument is made at length in
[`../writeups/auditing-a-detection-estate.md`](../writeups/auditing-a-detection-estate.md).

## Conventions

- One file per detection, named for the behaviour rather than the tool
  (`ldap-object-enumeration.md`, not `sharphound.md`)
- Logic in sigma where sigma can express it; native query with the dialect named
  where it cannot
- Every threshold and window justified in the document
- Blind spots stated, not implied

## What is not here

Rule inventories, coverage matrices, fire counts and alert volumes. Detection
logic is portable and safe to publish; a record of what fired and what stayed
silent is a map of where one organization can and cannot see.
