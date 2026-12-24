# threat-detection-engineering

Detection engineering treated as software — rules in version control, reviewed,
tested, and retired on purpose. Patterns, detections, system designs and
write-ups.

---

## The idea this repo keeps arriving at

I've built three fairly different things: a detection estate, an adaptive hunt
pipeline, and an AI security-analyst platform. Each one failed in the same
place.

> **You cannot distinguish "nothing happened" from "I couldn't see."**

- Auditing a detection estate: a large fraction of correlation rules had never
  fired. A precise rule with no matching activity and a rule broken by a wrong
  field name produce *identical* data.
- Running the hunt pipeline: its first quality metric had to be deleted, because
  nearly every hunt returned a visibility gap, so the metric scored everything
  the same and ranked nothing.
- Building agent tooling over a SIEM: a search against a field that does not
  exist returns zero hits — not an error. The agent reports "no activity found,"
  the analyst closes the ticket, and the firewall saw forty thousand
  connections.

Three systems, three domains, one defect. It is the most expensive bug in
security tooling because it is invisible: a false negative delivered with
confidence costs more than an outage, and nothing in the output distinguishes it
from a correct answer.

Most of the work here is some form of refusing to let a silence pass as an
answer.

---

## Layout

```
Philosophy.md                            Six claims about the discipline, defended

patterns/
├── DAC_PATTERN.md                       Vendor-agnostic architecture for sigma → SIEM
├── DAC_IN_PRACTICE.md                   What it looks like actually running: repo
│                                        layout, CI workflows, the rule format
└── PORTING.md                           Adapting that pattern to a new vendor

detections/                              Rules, with the reasoning attached
├── README.md                            Conventions, and what is deliberately absent
├── TEMPLATE.md                          The shape every detection here follows
├── ldap-unsigned-bind.md                T1087.002 — pentest-validated
├── admin-share-enumeration-sweep.md     T1021.002 — pentest-validated
├── responder-wpad-proxy.md              T1557.001 — pentest-validated
└── vbscript-to-ai-api-domains.md        T1071.001 — not yet validated, and says so

writeups/
├── certutil-detection.md                Worked example: detecting a popular LOLBin
└── auditing-a-detection-estate.md       What 90 days of firing data actually tells you

systems/
└── marth.md                             Adaptive, intelligence-driven threat hunting
```

## Where to start

| You want | Read |
|---|---|
| The argument | [`Philosophy.md`](Philosophy.md) |
| The architecture | [`patterns/DAC_PATTERN.md`](patterns/DAC_PATTERN.md) |
| That architecture actually running | [`patterns/DAC_IN_PRACTICE.md`](patterns/DAC_IN_PRACTICE.md) |
| Real rules, with their blind spots | [`detections/`](detections/) |
| How I think about one detection | [`writeups/certutil-detection.md`](writeups/certutil-detection.md) |
| What an estate looks like under audit | [`writeups/auditing-a-detection-estate.md`](writeups/auditing-a-detection-estate.md) |
| A system design, start to finish | [`systems/marth.md`](systems/marth.md) |
| To port the pattern to a new SIEM | [`patterns/PORTING.md`](patterns/PORTING.md) |

## Three things worth your time

**[Marth](systems/marth.md)** — adaptive threat hunting. Replaced ten hardcoded
weekly hunts with 1–8 driven by the week's threat intelligence, filtered against
what the environment can actually see, executed across EDR, SIEM and asset
inventory, with a query cache that compounds week over week. Notable for what it
gets wrong on purpose: its first quality metric was deleted for failing to
discriminate, and the document says so rather than quietly shipping a number
that meant nothing.

**[detections/](detections/)** — four production rules written out in full:
hypothesis, logic, measured baseline, false positives, what each one misses, and
how it was validated. Three were proven by an external penetration test. The
fourth has never fired, and its write-up says so and names the test that would
resolve it — because a silent rule and a correct rule look identical from the
outside.

**[Auditing a detection estate](writeups/auditing-a-detection-estate.md)** —
what reading 90 days of firing data across a couple of hundred custom rules
actually teaches. Why a fire is not an incident, why your true-positive record is
probably a validation record, and why a silent rule is the most expensive thing
in a detection program.

## What this isn't

A sigma rule library — [SigmaHQ](https://github.com/SigmaHQ/sigma) exists and is
excellent. A SIEM tutorial — vendor docs cover that. A turnkey production system
— these are worked examples to learn from, not products to deploy unmodified.

What it is: documentation of how I think about the problem, with enough
specificity that the thinking isn't theoretical.

## On sourcing

Some documents here describe systems I built professionally, and are written to
be publishable: organizations, sectors, hosts, repository names, internal
codenames and identifiers are removed or generalized, and figures are
illustrative rather than real. Third-party product names are retained — the
designs are meaningless without them and they identify no one.

No employer's detection inventory, rule logic, coverage data or alert volumes
are published here. Where a document is a reconstruction rather than an export,
it says so in its own text.

## About

**Ju Young Lee** — threat detection engineer.

Some of the work this repo abstracts was built with AI assistance (Claude). The
thinking is mine; the implementation has been AI-paired throughout, and I think
the discipline is better off being honest about that than pretending otherwise.

## License

MIT — see [LICENSE](LICENSE).
