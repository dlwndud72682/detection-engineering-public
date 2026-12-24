# Detection-as-Code in Practice

`DAC_PATTERN.md` is the architecture. This is what it looks like when it is
actually running: the repository layout, the CI workflows, and the three design
decisions that mattered most once real rules started flowing through it.

One repository is the single source of truth for detections across two very
different platforms — an EDR with a sigma-compatible rule API, and a SIEM whose
rules are hand-written XML with a correlation engine of its own. Everything
below is from a working system; the organization, hosts and identifiers are
removed.

---

## Layout

```
detection-library/        # one repo, both platforms
├── .claude/
│   └── skills/                     Agent skills for authoring and triage
├── .github/
│   ├── scripts/
│   │   └── build_detection_library.py
│   └── workflows/
│       ├── validate.yml                 gate: schema, sigma parse, uniqueness
│       ├── build-detection-library.yml  generate the index
│       ├── deploy_to_cs.yml             ship to the EDR
│       └── sync-to-puppet.yml           ship to the SIEM via config management
├── detections-CS/
│   └── rules/
│       └── windows/                sigma YAML, one rule per file
├── detections-wazuh/
│   └── rules/
│       ├── custom-access_rules.xml
│       └── custom-security_rules.xml
├── hunts/                          hypothesis-driven hunt definitions
├── lessons/                        what an incident or a pentest taught us
├── scorecards/                     per-detection performance over time
├── detection-library.json          CI-generated index of every rule
├── backlog.md
└── README.md
```

Four top-level directories carry the weight:

**`detections-CS/`** — sigma, one rule per file, deployed as EDR correlation
rules. Portable in principle, and the format most of the industry can read.

**`detections-wazuh/`** — native XML. Not sigma, because sigma cannot express
what this engine does well (rule chaining via `if_sid`, frequency correlation
with `same_field`, suppression rules that reference a parent by id). Forcing it
into sigma would have produced worse detections. `Philosophy.md` argues sigma is
the default rather than the only hammer; this directory is where that argument
gets paid.

**`lessons/`** — the directory most detection repos don't have. When a pentest
or an incident teaches something, it lands here as prose rather than being lost
in a PR comment. The detections that came out of a given exercise link back to
the lesson that prompted them.

**`scorecards/`** — per-detection performance tracked over time, so a rule's
history is a file rather than a memory.

---

## The CI pipeline

Four workflows, in the order a change moves through them.

### `validate.yml` — the gate

Runs on every PR. The checks that actually catch things:

- **Sigma parses.** Not "is it YAML" — does the sigma library accept it. Most
  breakage is schema drift, not syntax.
- **Rule IDs are unique** across both platforms. Two rules with one id is a
  silent overwrite at deploy time.
- **XML is well-formed** and every `if_sid` / `if_matched_sid` resolves to a
  rule that exists. A chained rule whose parent was renamed is a rule that
  will never fire, and nothing at runtime will tell you.
- **Required metadata is present** — MITRE technique, level, description,
  false positives. An empty `falsepositives:` fails the build.

That last check is policy expressed as code. You cannot merge a detection here
without having thought about how it will be wrong.

### `build-detection-library.yml` → `detection-library.json`

A scheduled and post-merge job walks both rule directories and emits a single
JSON index: every rule, its platform, technique mapping, level, status and
file path. It is committed back by the CI bot.

This exists because *the rules are in two incompatible formats* and no human
should have to answer "what do we have for T1021.002?" by grepping two
directories with different syntaxes. The index is also what downstream
tooling — coverage reporting, hunt prioritization, the agent skills in
`.claude/` — reads instead of parsing rules itself.

**Generated, never hand-edited.** An index someone maintains by hand is an
index that is wrong.

### `deploy_to_cs.yml` and `sync-to-puppet.yml` — two platforms, two paths

The EDR has an API, so deployment is a direct push of compiled rules.

The SIEM does not take rules over an API in this environment — its rule files
are managed by configuration management, so the workflow syncs XML into the
config-management repo and lets that system own the rollout.

This asymmetry is the honest part. `PORTING.md` describes writing a backend per
vendor; in practice one vendor got an API client and the other got a file sync,
because that is what each platform actually supports. A pattern that only works
when every vendor behaves the same way is not a pattern.

---

## The rule format

Sigma, with a vendor extension for scheduling:

```yaml
title: WIN - ClickFix Campaign RunMRU MSHTA Execution
id: e1f7cdcc-499d-4df8-8ea4-2d0e03b5a7bf
status: test
description: >
    Detects the ClickFix campaign pattern in which PowerShell leverages the
    RunMRU registry key to launch mshta.exe, indicating potential malicious
    document-driven execution or user-assisted phishing activity.
    (Internal_Rule_Level: 11)
author: detection-engineering
date: 2026/10/01
x-cs-options:
    schedule: "5m"
    lookback: 10m
    execution: scheduled
tags:
    - attack.t1204.002
    - attack.t1218.005
logsource:
    category: process_creation
    product: windows
detection:
    selection_ps:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
    selection_mshta:
        CommandLine|contains:
            - 'mshta'
            - 'Start-Process mshta'
    selection_runmru:
        CommandLine|contains:
            - 'RunMRU'
            - 'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
    condition: selection_ps and selection_mshta and selection_runmru
level: high
```

Three things worth noting.

**`x-cs-options` is an `x-` prefixed extension, not a fork of sigma.** Schedule,
lookback and execution mode are deployment concerns the sigma spec does not
cover, and they live in a namespaced block that standard sigma tooling ignores.
The alternative — a parallel config file keyed by rule id — was rejected because
it goes stale the moment someone renames a rule.

**`lookback` exceeds `schedule` on purpose.** A 5-minute schedule with a
10-minute lookback double-covers every window. Events arriving late, or sitting
in a batch that lands after the window closes, are still seen. The cost is
duplicate alerts on the overlap; the alternative is silent gaps, and a silent
gap in a detection is indistinguishable from an absence of attacks.

**`status: test` is the real status of most rules.** Promotion to `stable`
happens when a rule has fired — correctly — against something. Most rules in
most estates have never been exercised, and labelling them `stable` on the day
they merge is the lie that makes `Philosophy.md`'s retirement problem so hard to
see.

---

## What CI cannot check

Every check above is structural. None of them answers the only question that
matters: **would this rule fire if the behaviour happened?**

A rule can parse, carry correct metadata, deploy cleanly, and be wired to a
field name the log source never populates. It will sit at zero fires forever and
look exactly like a precise rule guarding a quiet technique. This is the gap
described in [`../writeups/auditing-a-detection-estate.md`](../writeups/auditing-a-detection-estate.md),
and a validation pipeline is the obvious thing to put in `.github/workflows/`
next.
