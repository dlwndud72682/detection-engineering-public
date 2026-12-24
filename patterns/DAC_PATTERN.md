# Detection-as-Code Pattern: Sigma → Vendor SIEM

Reusable architecture for shipping detections from sigma (canonical YAML rule format) to a vendor SIEM. Abstracted from a real production pipeline at a previous employer so the pattern can be recreated in any new repo against any vendor.

This document is the recipe. The actual code that implements it lives alongside in `compile.py`, `deploy.py`, and workflow YAMLs.

---

## Core Idea

You write detection rules **once** in sigma. The pipeline handles getting them into a vendor SIEM. Two deploy paths exist because vendor SIEMs usually expose two different detection surfaces with different ergonomics.

**Sigma is the source of truth.** Compiled output is artifact, never edited by hand. Vendor rules created via API are managed by the pipeline — manual edits in the vendor UI get clobbered on next sync.

---

## The Two-Path Model

Most vendor SIEMs expose at least two detection surfaces:

- **Surface A** (e.g. NGSIEM Alert Rules, Splunk Saved Searches): scheduled queries, looser semantics, deploy via UI paste or unstable API
- **Surface B** (e.g. CrowdStrike Correlation Rules, Sentinel Analytics Rules): real-time / near-real-time behavioral detection, stable API, supports automated lifecycle

You want BOTH paths because:

- Some detections fit Surface A better (hunt queries, long lookbacks, exploratory)
- Some fit Surface B (high-confidence, automated response, low latency)
- Writing rules in sigma once and choosing destination per-rule is cleaner than maintaining two parallel rule formats

If you only ever deploy to one surface, kill the other path. Don't keep dead code around for "maybe someday."

---

## File Layout

```
<repo>/
├── .github/workflows/
│   ├── validate.yml          # PR gate: sigma check + sigma convert
│   ├── compile.yml           # Merge trigger for Path A (artifact compile)
│   └── deploy.yml            # Merge trigger for Path B (API sync)
├── rules/
│   ├── windows/
│   │   ├── process_creation/
│   │   ├── registry_event/
│   │   ├── network_connection/
│   │   └── file_event/
│   ├── macos/
│   ├── linux/
│   └── _shared/              # cross-platform or unusual sources
├── compiled/                 # Path A output. Auto-generated. Commit or gitignore.
├── scripts/
│   ├── compile.py            # Path A: sigma → vendor query files
│   └── deploy.py             # Path B: full API sync
├── pipelines/                # Optional: custom pysigma pipelines
│   └── vendor_overrides.yml
├── requirements.txt
├── README.md
└── .gitignore
```

**Why this structure:**

- Platform/category nesting makes browsing rules tractable as the repo grows past ~50 rules
- Compiled artifacts in a parallel `compiled/` tree mirror the rules tree, so an analyst can find the deployed query for any sigma rule by path
- Scripts isolated in `scripts/` keeps the repo readable for non-engineers (analysts, IR folks browsing detections)

---

## Rule Conventions

### Naming

Two viable conventions, pick one and enforce:

**Convention 1 — tactic-prefixed:** `<Tactic>_<OS>_<short_description>.yml`
- `Persistence_WIN_registry_asep_write.yml`
- `DefenseEvasion_WIN_amsi_bypass.yml`

**Convention 2 — category-prefixed:** `<category>_<os>_<verb>_<noun>.yml`
- `proc_creation_win_certutil_download_decode.yml`
- `network_lnx_dns_tunnel_suspect.yml`

Tactic-prefixed scans better at directory level. Category-prefixed aligns better with sigma's `logsource.category`. Pick based on whether reviewers think in MITRE tactics or in log sources first.

### Required sigma fields

```yaml
title: <human-readable, scannable in alert list>
id: <UUID, never change once published>
status: experimental | test | stable | deprecated
description: >
  Multi-line. What does this detect, why does it matter, what's
  the legitimate use of this behavior that creates false positives.
references:
  - https://attack.mitre.org/techniques/T....
  - <vendor advisory / blog / LOLBAS / GTFOBins / etc>
author: <human name OR system label>
date: YYYY/MM/DD
tags:
  - attack.<tactic>          # lowercase, e.g. attack.defense_evasion
  - attack.t<technique>      # lowercase, e.g. attack.t1140
logsource:
  product: windows | linux | macos | <vendor>
  category: process_creation | registry_event | network_connection | ...
detection:
  selection_<name>:
    <field>: <value>
  condition: <boolean expression of selections>
falsepositives:
  - <actionable description of FP source>
  - <include tuning hint where possible>
level: informational | low | medium | high | critical
```

### Tag handling — known parser limitation

Most converter implementations (including the one this pattern is derived from) extract **the first** matching tactic and **the first** matching technique. Multi-tactic rules will lose subsequent tags.

```yaml
tags:
  - attack.defense_evasion       # → tactic = defense_evasion
  - attack.t1140                 # → technique = T1140
  - attack.command_and_control   # silently dropped
  - attack.t1105                 # silently dropped
```

Three options:

1. **Accept it.** Document loudly. Reviewers learn to put the primary tactic first.
2. **Pick the most-specific.** Sort by sub-technique presence, longest tag, etc.
3. **Multi-value support.** Extend parser + vendor payload to send arrays. Most vendors accept array of tactics/techniques. Best option if vendor API supports it.

### Falsepositives section is load-bearing

Don't write `- Legitimate use of this tool`. Write `- PKI admins managing certificates (rare, they use MMC snap-in not CLI)`. The FP section is the tuning roadmap for the analyst getting paged at 3am. Give them something to filter on.

---

## Vendor Field Mapping

Every vendor maps sigma fields to its own schema. Document this in the repo README so rule writers don't have to read pysigma source code.

Example skeleton:

| Sigma field | Vendor field | Event type | Notes |
|---|---|---|---|
| Image | <vendor's process path field> | <event class> | |
| CommandLine | <vendor's commandline field> | <event class> | |
| ParentImage | <vendor's parent process field> | <event class> | sometimes only basename, not full path |
| User | <vendor's user field> | <event class> | check if domain prefix is included |
| TargetObject | <vendor's registry path field> | <event class> | registry-specific events only |

If field names in compiled output don't match what you expect, you need a **pysigma pipeline override**. Put it in `pipelines/vendor_overrides.yml` and reference in your scripts via `-p vendor_overrides.yml`.

---

## Path A — Compile and Commit

**What it does:** walks `rules/`, calls `sigma convert -t <target> -p <pipeline>` on each, writes `.<ext>` files into `compiled/` mirroring the source tree.

**When merged to main:** workflow runs compile, commits the `compiled/` tree back. Analyst manually pastes the query into vendor UI to create the detection.

**`compile.py` skeleton:**

```python
import subprocess, sys
from pathlib import Path

RULES_DIR = Path("rules")
OUTPUT_DIR = Path("compiled")
TARGET = "<sigma_target>"           # e.g. log_scale, esql, lucene
PIPELINE = "<sigma_pipeline>"        # e.g. crowdstrike_falcon

def compile_rule(rule_path):
    result = subprocess.run(
        ["sigma", "convert", "-t", TARGET, "-p", PIPELINE, str(rule_path)],
        capture_output=True, text=True,
    )
    return result.returncode == 0, result.stdout if result.returncode == 0 else result.stderr

def main():
    OUTPUT_DIR.mkdir(exist_ok=True)
    failed = []
    for rule_file in sorted(RULES_DIR.rglob("*.yml")):
        relative = rule_file.relative_to(RULES_DIR)
        output_file = OUTPUT_DIR / relative.with_suffix(".<ext>")
        output_file.parent.mkdir(parents=True, exist_ok=True)
        success, output = compile_rule(rule_file)
        if success:
            output_file.write_text(output)
        else:
            failed.append((rule_file, output))
    if failed:
        for f, err in failed:
            print(f"FAIL {f}: {err}", file=sys.stderr)
        sys.exit(1)
```

**`compile.yml` skeleton:**

```yaml
name: Compile Sigma Rules
on:
  push:
    branches: [main]
    paths:
      - 'rules/**'
      - 'scripts/compile.py'
      - 'requirements.txt'
jobs:
  compile:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.11' }
      - run: pip install -r requirements.txt
      - run: python3 scripts/compile.py
      - run: |
          git config user.name "github-actions[bot]"
          git config user.email "github-actions[bot]@users.noreply.github.com"
          git add compiled/
          git diff --staged --quiet || git commit -m "ci: compile sigma rules"
          git push
```

**Tradeoffs:**

- ✅ Compiled queries visible in git history (audit)
- ✅ Works for any vendor with no API (or with bad APIs)
- ✅ Human eyeballs in the deploy loop = fewer mass-incident mistakes
- ❌ Manual deploy step. Doesn't scale past ~30 active rules.
- ❌ No drift detection (analyst could edit in UI without anyone knowing)

---

## Path B — API Sync

**What it does:** walks `rules/`, compiles each to vendor query, computes content checksum, syncs to vendor API. Creates new rules, updates changed ones, deletes rules removed from repo.

This is the harder path but the right path long-term.

**Required components:**

1. **Auth.** OAuth2 client_credentials → bearer token (most vendors), or API key. Read from env vars only, never commit.
2. **Remote enumeration.** List all rules currently in the vendor SIEM. Build `{name: rule_object}` map.
3. **Local index.** `.rule_index.json` next to script: `{rule_id: {vendor_id, title, checksum, updated}}`. Source of truth for "what did we last deploy."
4. **Idempotency.** Compute sha256 of sigma file content. If checksum unchanged from index, skip API call entirely. This is critical at scale — without it, every CI run touches every rule.
5. **Reconciliation.** Rules in index but not in repo → DELETE from vendor. Without this you accumulate dead rules forever.
6. **Retry/backoff.** Vendor APIs rate-limit. Exponential backoff with jitter, honor `Retry-After` headers.
7. **Hard-fail on auth errors.** Mid-sync 401/403 → exit, don't half-deploy. Half-deploys are worse than no deploy because state diverges from intent.
8. **Duplicate rule_id detection.** Sigma rules have user-set UUIDs. Two rules with the same UUID will collide. Append a hash suffix and log loudly.

**Key API operations:**

- `GET /rules` (list IDs, paginate)
- `GET /rules/<id>` (get details, often supports batch IDs)
- `POST /rules` (create)
- `PATCH /rules/<id>` (update)
- `DELETE /rules/<id>` (delete)

**Payload structure** is vendor-specific, but typically wants:

- name, description, severity (mapped from sigma `level`), enabled flag
- the compiled query
- schedule / lookback / trigger semantics
- MITRE tactic + technique (mapped from sigma tags)
- notification channels (often empty — wire up downstream)

### The index file persistence question

You will be tempted to gitignore the index. Don't, or do it deliberately:

- **Committed to repo:** every CI run pushes a commit updating the index. Noisy git log but clean state and resumability.
- **GitHub Actions artifact / S3:** cleaner git history but adds infra. Best long-term.
- **Gitignored, fresh every run:** works if your sync logic has a remote-name fallback (`if title in remote: vendor_id = remote[title]["id"]`). Extra API calls per run but no state management. Acceptable for small repos.
- **Dual: commit AND upload artifact.** The right answer for production. Git history of what's deployed, plus the artifact catches runs that failed before the commit step. More plumbing in the workflow, but no state ever lost.

Pick deliberately. Default to dual if you have the budget for the extra workflow steps.

---

## Severity Mapping

Sigma uses string `level`. Vendors usually want integer severity. Standard mapping:

```python
SEVERITY_MAP = {
    "informational": 10,
    "low":           20,
    "medium":        30,
    "high":          50,
    "critical":      80,
}
```

Adjust for your vendor's scale (some use 0-100, some 1-5, some named). Default unmapped values to medium to avoid surprises.

---

## MITRE Tactic ID Mapping

Sigma tags use tactic names. Most vendors want tactic IDs. Maintain this map in code:

```python
TACTIC_ID_MAP = {
    "reconnaissance":       "TA0043",
    "resource_development": "TA0042",
    "initial_access":       "TA0001",
    "execution":            "TA0002",
    "persistence":          "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion":      "TA0005",
    "credential_access":    "TA0006",
    "discovery":            "TA0007",
    "lateral_movement":     "TA0008",
    "collection":           "TA0009",
    "command_and_control":  "TA0011",
    "exfiltration":         "TA0010",
    "impact":               "TA0040",
}
```

Both reconnaissance and resource_development are often missed in early versions of converters. Include them from day one.

---

## PR Gate (validate.yml)

Cheap, fast, runs on every PR. Catches syntax errors before review.

```yaml
name: Validate
on: pull_request
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.11' }
      - run: pip install -r requirements.txt
      - run: sigma check rules/
      - run: |
          # Verify each rule compiles to the target backend
          for f in $(find rules -name '*.yml'); do
            sigma convert -t <target> -p <pipeline> "$f" > /dev/null
          done
```

Don't merge if validate fails. Branch protection rule, not a soft suggestion.

---

## Detection Lifecycle (operational)

Every rule should have a documented kill condition before it ships:

- **Produces findings** → triage, document false positives, graduate to a tuned permanent rule (or a vendor-native behavioral rule with response action), retire the sigma version
- **No findings for 30 days** → evaluate: is hypothesis wrong, is log source missing, is the threat extinct?
- **Noisy with no tuning path** → retire, document why in the PR. Don't leave noisy rules running because nobody wants to delete them.

This belongs in the repo README, not just tribal knowledge.

---

## Common Pitfalls

1. **Compiling at PR time instead of merge time.** PR gate should `sigma check` + dry-run convert, not commit compiled output. Compile-and-commit on merge only.
2. **Forgetting the deletion case.** Path B sync that only creates/updates accumulates dead rules forever. Reconcile against the local index.
3. **Hardcoding schedule/lookback.** Some rules need 5-min cadence, some need 24-hour. Make it a per-rule sigma field (`custom.schedule: "@every 5m"`) and read it in the converter.
4. **Mid-sync auth failures.** If token expires mid-run, half the rules update and half don't. Either refresh proactively or hard-fail and rerun.
5. **No checksum, every run touches every rule.** At 200 rules and 10 deploys/day, that's 2000 API calls/day that could be zero.
6. **Letting analysts edit rules in vendor UI.** Path B sync will clobber their edits on next run. Either lock down UI edit permissions or accept that vendor UI is read-only for managed rules.
7. **No `dry-run` mode.** Always wire up a flag that prints what would change without making API calls. You'll need it the first time you deploy 50 rules at once.

---

## Bootstrap Recipe (zero to working pipeline)

In order:

1. Create repo, add `.gitignore` (Python defaults, .env, .rule_index.json or not depending on persistence choice)
2. `requirements.txt`: `sigma-cli`, `pysigma-backend-<vendor>` (verify with `sigma list targets`)
3. Write `README.md` with: which vendor surface, field mapping table, naming convention, kill conditions
4. Write `validate.yml` workflow (PR gate)
5. Write ONE test rule in `rules/<os>/<category>/`. Confirm `sigma check` passes locally and `sigma convert` produces clean output.
6. Write `compile.py` + `compile.yml` (Path A) — even if you only want Path B eventually, this is the cheap version to prove the pipeline works
7. Open a PR with the test rule. Confirm CI passes. Merge. Confirm compiled output appears.
8. Write `deploy.py` + `deploy.yml` (Path B) when ready. Hardest piece: get the API payload schema correct via dry-run first.
9. Add at least 3 more rules of different categories before declaring the pipeline production-ready. One rule isn't a stress test.
10. Document detection lifecycle policy in README. Without it the repo accumulates noise.

---

## What This Gives You

- Vendor-agnostic rule format (port to another SIEM = swap pysigma backend)
- Git history of every detection (who wrote what when, with PR review trail)
- Automated deploy with idempotency, deletion handling, drift reconciliation
- Cheap onboarding (a new engineer writes sigma, the pipeline handles the rest)
- Audit story (compliance loves "every detection was code-reviewed and version-controlled")

The actual implementation files (`compile.py`, `deploy.py`, workflow YAMLs, example rules) live alongside this document in the work-artifacts directory. This doc is the architectural recipe; those files are the proof it works.
