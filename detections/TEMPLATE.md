# <Detection name>

> One sentence: what behaviour this catches, and why that behaviour matters.

| | |
|---|---|
| **ATT&CK** | T####.### — Technique Name |
| **Tactic** | e.g. Credential Access |
| **Log source** | e.g. Windows Security 4769, EDR process telemetry, firewall traffic |
| **Rule type** | single-event · windowed correlation · stateful |
| **Status** | draft · tuned · production · retired |
| **Validated** | how, and when — see [Validation](#validation) |

---

## Hypothesis

What an adversary does, and why it shows up in this log source. State the
behaviour, not the tool. "An adversary enumerating AD objects over LDAP" ages
better than "SharpHound."

Then the part most rules skip: **why this behaviour is worth a rule in the first
place.** Where does it sit in the attack tree, and what does catching it cost
the adversary? If the honest answer is "it's cheap and everyone detects it,"
say so — that's still a reason to have the rule, just a different one.

## Logic

```yaml
# Sigma, or the native query with the dialect named.
# If this cannot be expressed in sigma, say which surface it needs
# and why — see patterns/DAC_PATTERN.md on Surface A vs Surface B.
```

**Thresholds and windows.** Name every number and justify it. A threshold with
no stated basis is a guess that will be copied forward forever.

## Baseline

What normal looks like, measured rather than assumed:

> e.g. *0 events in a 7-day fleet baseline.*
> e.g. *30-day observed peak is 14 per 10 minutes, from a domain controller.*

Put this line in the alert text too, not just here. A responder reading one fire
at 3 a.m. should be able to judge whether it matters without going back to the
data. This is the single highest-value habit in rule writing and it costs one
query.

## False positives

At least three, each specific enough to filter on. "Could be legitimate use"
gives a responder nothing.

| Source | Why it fires | How to tell it apart |
|---|---|---|
| | | |

If you cannot articulate three before shipping, the hypothesis isn't finished.
`Philosophy.md` argues the FP section is the most important field after the logic
itself; this table is that argument made concrete.

## What this misses

The section that separates a detection from a checkbox. Be specific:

- Evasions that defeat it outright
- Variants it will not see
- Telemetry it depends on that may not be present fleet-wide
- Behaviour that looks identical and is not malicious

A rule with no stated blind spots has not been thought about hard enough.

## Validation

How you know it fires — not that you hope it does.

- **Method** — red team exercise, external vendor penetration test, atomic test,
  manual reproduction, or observed live incident
- **Date** — when, so the result can go stale honestly
- **Result** — fired / did not fire / fired late / fired without the field the
  responder needed
- **What it revealed** — a threshold that was wrong, a missing field, a pivot
  that wasn't available

Distinguish **"a rule that fired during a pentest"** from **"a rule that caught
an adversary."** Both are worth having. Only one of them is evidence about your
adversaries, and conflating them is the most common dishonesty in detection
reporting.

## Response

What the responder should do first. Pivots that are actually available on the
alert, in order. If a field a responder needs is missing from the alert, say so
here and in the alert text — a known limitation with the next step attached is
very different from a tripwire.

## Retirement

The kill condition, written before the rule ships:

- Noisy and untunable → retire, with the FP pattern documented in the PR
- Silent for N days → re-examine the hypothesis; the threat is gone, the log
  source is missing, or the hypothesis was wrong, and all three need action
- Superseded by native vendor coverage → retire, link the replacement

---

<!--
Keep out of a public detection document:
  - real hostnames, usernames, internal IPs, device or tenant names
  - real fire counts, true-positive counts or alert volumes
  - which techniques your estate does not cover
Detection logic and reasoning are portable and safe to publish.
An inventory of what fired, and what didn't, is a map of where one
organization can and cannot see. Publish rules, not estates.
-->
