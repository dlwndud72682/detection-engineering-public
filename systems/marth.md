# Marth — Adaptive Threat Hunting

An intelligence-driven threat hunting pipeline: it reads the week's threat
intelligence, decides what is worth hunting *in this specific environment*, runs
the hunts across EDR, SIEM and asset inventory, and remembers what it learned.

---

## Summary

Marth replaced a static weekly hunt routine — ten hardcoded queries fired every
Monday regardless of what was happening in the world — with hunts that change
based on current intelligence.

Each week it ingests reporting from OpenCTI, CrowdStrike Intel and ad-hoc
sources, extracts MITRE ATT&CK techniques, then filters them against the
environment it actually defends: does this technique apply to our platform mix,
do we have log sources that would surface it, and is there already a deployed
detection covering it? Survivors are scored on environmental relevance,
detection-coverage gap, intel-source weight and recency, and the top one to
eight hypotheses — deliberately fewer than the ten they replaced — are
translated into native query languages and executed sequentially in a single
agent session.

Results come back structured: what was hunted, why this week, what was found,
what to do about it. The part that compounds is the cache: every technique gets
a file carrying its validated queries, false-positive exclusions and run
history, so each week starts from last week's tuning rather than from scratch,
and a repeat hunt must justify what is new before it can be selected again.

Marth is the orchestrator. It works alongside two other components: the
**Execution Layer**, an agent that runs the generated queries against the
security tooling, and the **Knowledge Base**, the institutional memory that
outlives any single hunt.

---

## Problem

The program Marth replaced ran ten static hunts every Monday. Each was a
hardcoded natural-language prompt. The hunts covered important techniques —
credential access, lateral movement, defense evasion — but they never changed
based on incoming intelligence, never learned from previous results, and
produced the same analysis week after week.

> This is barely above manual hunting. The queries function as fancy automated
> detection rules, not hypothesis-driven investigations. Analyst fatigue sets in
> from reading the same output, and there is no mechanism to retire hunts that
> produce only noise, or to surface hunts for newly relevant techniques.

One hunt did attempt to be adaptive — pulling threat reports and extracting
techniques from them — but the intel source lacked density and the hunt
frequently timed out without producing anything.

**The goal:** each week, produce 1–10 carefully crafted hunts driven by that
week's intelligence, run them sequentially, and deliver structured results that
are either actionable or explicitly document why they weren't.

That last clause is the important one. A hunt that finds nothing is only
worthless if it cannot say *why* it found nothing.

---

## Architecture

```
TI Ingestion ───▶ Hypothesis Generation ───▶ Execution
     ▲                                           │
     │                                           ▼
  Feedback ◀──── Documentation ◀──────────── Analysis

┌──────────────┐   ┌────────────────┐   ┌─────────────────────────────┐
│ OpenCTI      │   │ Marth          │   │ Execution Layer             │
│ CS Intel     │   │ (orchestration)│   │ (EDR, SIEM, asset inventory,│
│ Ad-hoc       │   │                │   │  threat intel — as tools)   │
└──────────────┘   └────────────────┘   └─────────────────────────────┘

Storage:
├── Marth repo: plans/, templates/     (operational data)
└── Knowledge Base: findings, FPs, baselines, query cache
                                       (institutional memory)
```

The split between those two stores is deliberate and is covered under
[Documentation & Feedback](#stage-5-documentation--feedback).

---

## Stage 1: Intelligence ingestion

Marth pulls intelligence from the last 5–7 days:

- **OpenCTI** — sector ISAC reports, national CERT advisories, AlienVault,
  community feeds
- **CrowdStrike Intel** — actor profiles, campaign reports, IOC feeds
- **Ad-hoc reports** — blog posts, DFIR write-ups, vendor advisories, supplied
  by URL or pasted text

From each report it extracts MITRE ATT&CK technique IDs, IOCs and behavioural
patterns.

> **Intel diversity is a design constraint, not a nice-to-have.**
> Sector-specific intelligence matters, but adversaries attack without knowing
> or caring what sector the target is in. The blend has to include both
> sector-specific reporting and general threat activity — ransomware crews,
> initial access brokers, commodity malware. Sector-specific intel earns a
> priority bump in scoring; it does not get to be the only input.

---

## Stage 2: Filtering and prioritization

Extracted techniques are filtered and then scored. Filtering is binary. Scoring
is composite. Keeping them separate matters: a technique you cannot see is not a
low-priority hunt, it is not a hunt at all.

**Filtering — in or out:**

- Does this technique apply to our OS and platform mix? (asset inventory)
- Do we have log sources that would surface it? (SIEM event coverage, EDR event
  types)

**Scoring — composite:**

| Signal | Reasoning |
|---|---|
| **Environmental relevance** | Technique applies to assets we actually have, weighted by asset criticality. |
| **Detection coverage gap** | No deployed detection rule covers this technique. Hunts for uncovered techniques earn their keep; hunting what you already detect is a test, not a hunt. |
| **TI source weight** | Sector-specific reporting on sector-specific infrastructure scores above a generic advisory. Multiple independent reports on the same technique amplify the score. |
| **Recency and velocity** | A technique appearing in three reports this week after months of silence is a signal in itself. |
| **Historical hunt yield** | *(Phase 2, unbuilt.)* Past hunts that produced actionable findings for a technique boost its score. |

**Output:** 1–8 ranked hypotheses, each stated in natural language.

Fewer is the point. The cap came down from a fixed ten on the explicit reasoning
that **a focused hunt that gets read beats ten that get skimmed.** Analyst
attention is the scarce resource the whole pipeline is budgeting, and treating
it that way is the single decision that most changed the program's output
quality.

---

## Stage 3: Query generation and execution

For each hypothesis Marth generates tool-specific queries:

- **CrowdStrike CQL** — EDR event searches
- **OpenSearch DSL** — SIEM (firewall logs via OCSF fields, Windows event logs)
- **Sigma** — the portable archival format stored in the query cache, not
  executed directly

If a cached query already exists for the technique, Marth loads it instead of
regenerating. Cached queries arrive with their FP exclusions, tuning history and
prior results attached.

Hunts execute **sequentially**, one at a time, through the Execution Layer.
Cross-source correlation happens *within* each hunt — endpoint telemetry, SIEM
logs and asset inventory are queried in a single session, so the agent can pivot
between them rather than returning three disconnected result sets.

> **On query languages.** The hypothesis layer stays natural language. The
> execution layer translates to native syntax. Sigma is what gets *stored*, not
> what gets *run*. If the SIEM stack changes, the hunt library survives the
> migration. Most hunt programs store the native query and lose the library with
> the vendor.

---

## Stage 4: Analysis and results

Each hunt produces structured output in four fixed sections:

1. **What was hunted** — the hypothesis, the technique ID, the intel that
   triggered it
2. **Why it was hunted this week** — the specific reports and the scoring
   rationale
3. **What was found** — categorised as true positive (action required), false
   positive (new or known), clean (no results), or **visibility gap** (the
   query could not be answered with the telemetry available)
4. **Recommended actions** — promote to detection, update the Knowledge Base,
   update the query cache, revise or retire the hunt, or escalate

Results carry structured pivot fields — hostnames, IPs, accounts, hashes,
timestamps — so a finding is immediately investigable rather than a prose
summary someone has to re-derive.

The fourth result category is the one that distinguishes this from a reporting
tool. "Clean" and "visibility gap" look identical in most hunt output. Keeping
them apart is what makes a null result informative.

---

## Stage 5: Documentation and feedback

**Marth repo — operational data.** Each hunt plan persists as `plans/YYYY-WNN.md`:
intel intake, filtering rationale, hypotheses, queries, results.

**Knowledge Base — institutional knowledge.** New FP patterns are promoted as
standalone pages through a PR workflow. Baseline changes, detection gaps and
novel findings are documented. The query cache lives here too, one file per
technique.

The split is the useful part: **the Knowledge Base gets the distilled wisdom,
Marth keeps the weekly paperwork.** A hunt plan from eleven weeks ago is
operational exhaust. The FP pattern it discovered is not, and it should not be
buried inside a dated file nobody will open again.

**Findings feed the next hunt, not just the next human.** Before a technique is
selected or hunted, its earlier findings are read back in. A prior `NEW_FP` is a
known-benign pattern not to re-raise. A prior `VISIBILITY_GAP` is what could not
be seen last time. A prior true positive names hosts to re-check.

---

## The query cache

One file per ATT&CK technique, rewritten in place after every run.

**Frontmatter:** `technique_id`, `technique_name`, `tactic`, `status`
(`draft` → `analyst-reviewed` → `production`), `created`, `last_run`,
`run_count`, `last_intel_sources`, `expires` (90 days after `last_run`).

**Body:** queries, behavioural baseline, known FPs with suppression logic,
visibility notes, and run history — date, intel source, verdict, confidence,
notes — for the last four runs.

**Reading.** A hunt fetches the exact file by path. These are the real files,
not summaries. The result is surfaced on the hunt card (`Cache: run 5, last
2026-11-02` or `Cache: none (first run)`), so a *failed* cache read is visible
rather than silently degrading into a first-run hunt.

**Writing.** A hunt reads the current file, edits it, and writes the complete
file back to the same path. It never writes a second file such as `-run3` or
`-correction`. One technique, one file, forever — otherwise the cache
accumulates variants and the next hunt has to guess which is current.

**The obvious failure mode is handled.** A compounding cache invites a query
that silently accumulates FP exclusions until it can no longer find anything.
Three things guard against it: entries expire 90 days after their last run, the
status ladder means nothing reaches `production` without a human, and the run
history keeps the last four verdicts with confidence so a drift toward "clean
every time" is visible on the page.

---

## Retirement, and the metric that failed

`Philosophy.md` argues retirement is the lifecycle state everyone skips. Marth
does not skip it — but the history here is more instructive than the design.

**Actionable Finding Rate was the first mechanism, and it was retired.** It
scored approximately 100 for every technique, because nearly every hunt came
back `VISIBILITY_GAP`. A metric that assigns every option the same score ranks
nothing. Deleting it was correct, and it was more useful than keeping it would
have been.

What ships instead is **not numeric**:

- A repeat hunt must justify what is new this week — a new campaign, product,
  CVE, IOC set or behaviour — and that justification is written into the hunt's
  `history` field.
- Cache entries expire 90 days after their last run.
- Status ladders from `draft` to `analyst-reviewed` to `production`.

Positive and negative signals are written down — *finding required analyst
action*, *hunt added net-new information*, versus *hunt produced only
previously-documented FPs*, *hunt returned zero results across multiple
consecutive runs*. They are prose for a human to apply. **Nothing scores them
yet.** Scored historical hunt yield remains Phase 2 and unbuilt.

Being precise about this matters more than claiming a feature: what ships today
is a justification requirement and an expiry date, not a score.

---

## Delivery

All output goes to a single Slack channel using Block Kit.

**Plan summary** — one message per week, posted before hunts begin. Intel intake
stats (X reports → Y techniques → Z after filtering → N hunts), the week's hunts
with priority and technique IDs, and a brief "why these hunts" narrative.

**Hunt results** — one message per hunt, each opening its own thread. The
message carries the verdict, key findings and recommended action; the thread
carries the full analysis, pivot fields and query details.

Analysts act inside the thread to approve a recommendation — promote a
detection, document an FP, escalate. The approval lands next to the evidence
that justifies it, which is the only place it is cheap to give.

---

## What changed

| Before | Marth |
|---|---|
| 10 hardcoded hunts every Monday | 1–8 intel-driven hunts, different each week |
| Same queries regardless of threat landscape | Queries shaped by that week's intelligence |
| All hunts fan out in parallel | Hunts run sequentially |
| Raw markdown analysis dump | Structured: what / why / found / actions |
| No query reuse | Query cache compounds across weeks |
| No FP tracking in the hunt | Known FPs loaded from cache, new ones written back |
| No retirement mechanism | Repeat hunts must justify what is new |
| Null results indistinguishable | `clean` separated from `visibility gap` |

---

## Three decisions worth stealing

**Sigma as the archival format, not the execution format.** Store the portable
description, execute the native translation. This is the same claim
`Philosophy.md` makes about sigma for detections, applied to hunts. The library
outlives the SIEM contract.

**Analyst attention as the budgeted resource.** Capping output at 1–8 and
defending *fewer* hunts is the opposite of how hunt programs usually justify
their existence. Volume is the easiest metric to move and the least correlated
with value.

**A null result that explains itself.** Separating `clean` from `visibility gap`
costs one enum value and changes what a hunt is worth. Without it, every empty
hunt is indistinguishable from every other empty hunt, and the program cannot
tell confidence from blindness.

---

## Known limitations

Stated plainly, because a design document that only lists strengths is marketing.

- **There is no quality metric.** Deliberately, after the first one was deleted
  for not discriminating. The signals exist as prose; nothing reads them.
- **Phase 2 is unbuilt.** Historical hunt yield scoring is specified and not
  implemented.
- **The visibility-gap flood is the real finding.** If nearly every hunt returns
  `VISIBILITY_GAP`, the pipeline is currently measuring telemetry coverage at
  least as much as it is hunting. That is useful information, but it is not what
  the system was built to produce.
- **Sequential execution bounds throughput.** Fine at 1–8 hunts a week; it would
  not survive a daily cadence without rework.

---

## What I would build next

The visibility-gap flood and the silent-rule problem in
[`auditing-a-detection-estate.md`](../writeups/auditing-a-detection-estate.md)
are the same problem: **you cannot distinguish "nothing happened" from "I
couldn't see."**

A detection validation harness closes both. Execute a known behaviour, then
check whether the telemetry captured it and whether the rule fired, and return a
three-state verdict — `FIRED`, `NO-FIRE` (telemetry present, rule broken),
`NO-TELEMETRY` (log source absent).

That output is exactly the input Marth's prioritizer is missing. A technique with
a confirmed `NO-TELEMETRY` verdict should not generate a hunt at all; it should
generate a logging ticket. A technique with `NO-FIRE` is a detection bug, and a
high-value hunt. Feeding real coverage data into Stage 2's filter is what would
let Actionable Finding Rate — or something like it — finally discriminate.

---

## Infrastructure

**Current:** a workflow-automation platform running in the internal
infrastructure VPC, calling the Execution Layer over HTTP with bearer auth. This
was the fastest path to a working system — the plumbing already existed.

**Migration target:** managed step-function orchestration with event-driven
triggers, once the feedback loop and conditional branching outgrow a visual
workflow builder. The migration is mechanical once the hunt logic is validated,
and doing it earlier would have been building infrastructure for a design that
had not been proven yet.

**Explicitly not in scope:** a standalone application, long-running containers,
or chained serverless functions. The compute requirement is a weekly batch job,
not a persistent service.

---

## Prior art

Informed by Rapid7's published work on automated threat hunting pipelines, which
implements a linear TI-to-hunt-plan flow with a query cache. Marth extends that
model in four ways:

- **Environment awareness** — prioritization reads actual asset inventory and
  detection coverage, so a technique that does not apply is filtered before it
  is ranked
- **A feedback loop** — hunt results influence future hypothesis generation;
  Rapid7's pipeline is strictly linear
- **Cross-source correlation** — EDR, SIEM and asset inventory are queried in one
  session rather than as separate steps
- **Institutional memory** — operational data (plans) is separated from
  institutional knowledge (findings, FPs, baselines), so the durable output is
  not buried in dated files

---

## Repository shape

```
marth/
├── CLAUDE.md                        Hunt methodology, rules, constraints
├── README.md
├── plans/                           Weekly hunt plans (one per week)
│   ├── 2026-W38.md
│   └── ...
├── docs/                            Workflow definition and specs
└── templates/
    ├── hunt-plan.md
    ├── cache-entry.md
    └── hunt-finding.md              Knowledge Base contribution template
```

The query cache lives in the Knowledge Base rather than here, for the reason
given in [Stage 5](#stage-5-documentation--feedback).

---

## A note on this document

Marth is a system I designed and ran at an employer. This document is a
reconstruction of its design, written from screenshots of the original README
because the source repository is on an internal host I cannot reach from here.
Where the capture was illegible, the surrounding argument has been completed
rather than invented — the design reasoning is mine either way, but nothing here
should be read as a verbatim quotation of the original.

It is anonymized on the same terms as the rest of this repository: the
organization, its sector, its internal hosts, repository names, channel IDs and
project codenames are removed or generalized. **"Marth" is a name chosen for
this public write-up**; it is not the system's internal codename, which appears
nowhere here.

Third-party product names (OpenCTI, CrowdStrike, Wazuh, Sigma, OpenSearch,
AlienVault, Slack) are retained — the design is meaningless without them, and
they identify no one.
