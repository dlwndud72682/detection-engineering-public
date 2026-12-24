# Philosophy

This is the long version of why this repo exists. Six claims, defended.

---

## Detection engineering is engineering

Most detection rules in this industry are configuration data inside vendor SIEMs. They were written by an analyst in a hurry, pasted into a UI, never reviewed by a second pair of eyes, never tested against the data they're supposed to catch, never versioned, never deleted when they go stale. They run for years. Some produce false positives that get muted instead of fixed. Some produce nothing and nobody notices.

This is not how we treat code. If you proposed managing your application's authentication logic by clicking through a vendor console with no source control, you'd be fired. But for detection rules — the thing that decides whether an actual incident gets surfaced — the bar is "did someone with console permissions click save."

The fix isn't novel. Same playbook as everything else: source files in git, peer review on PRs, CI gates for syntax and shape, automated deploy, observability on what's actually running. Detection engineers have been adopting this slowly. It's not exotic; it just hasn't been the norm.

The argument for adopting it isn't "code is better than UIs." It's that detection engineering is engineering, and engineering disciplines have known answers to these problems. We don't have to invent the answers. We have to stop pretending we're a different field.

---

## The lifecycle is the work

A detection rule has four states: birth, tuning, graduation, retirement. Most teams are good at birth. Most teams are bad at everything after.

**Birth** is writing the rule. Hypothesize a behavior, write the logic, ship to staging or production. This is the part that feels like detection engineering and it's maybe 20% of the work.

**Tuning** is what happens when the rule starts producing findings. Some are true positives. Many are false positives, and the false positives carry more information than the true positives — they tell you exactly which legitimate-use cases your hypothesis didn't anticipate. Tuning is rewriting the rule until its FPs are *predictable and bounded* rather than *random and noisy*.

**Graduation** is when a tuned hunt-grade rule becomes a permanent automated detection. In CrowdStrike terms, it's promotion from a scheduled correlation rule to a Custom IOA with real-time behavioral matching and an automated response. In Splunk terms, it might mean promoting from a search to an alert with notification routing. The pattern is the same: the rule has earned the right to act autonomously.

**Retirement** is the part everyone skips. The threat is gone, or the log source disappeared, or the hypothesis was wrong, or the vendor shipped native coverage that made yours redundant. The rule should die. Most rules don't.

Of the four states, retirement is the one I care most about. A detection program's health is measured less by how many rules it has than by how aggressively it deletes the ones that don't earn their cost.

---

## MITRE ATT&CK is an attacker decision tree, not a coverage matrix

MITRE ATT&CK gets used badly. People treat it as a checklist — "we cover X tactics, here's our coverage chart" — and that's mostly theater. The framework is more useful as an adversary's decision tree than as a coverage scorecard.

Adversaries don't pick techniques uniformly. They pick the cheapest path to their objective given current defenses. If credential dumping is blocked, they pivot to lateral movement via existing sessions. If lateral movement is monitored, they wait and persist. If persistence in obvious places is detected, they move to obscure registry hives or scheduled tasks at odd cadences. The interesting question isn't "what techniques do we cover?" It's "where in the attack tree do we force the adversary to choose worse options?"

This reframes detection priorities. The detections that matter aren't the ones that hit obvious behavior (powershell.exe with -enc, certutil downloading files, mimikatz process names). Those are valuable but cheap — adversaries have known about them for a decade and the easy path around them is the first thing in any reasonable playbook. The detections that *cost the adversary* are the ones that close off plausible alternative paths. File deletion preceding lateral movement. Registry persistence in unusual hives. Scheduled tasks created by non-administrative users. Network egress to recently-registered domains.

When I prioritize detection work, the question is "what's the cheapest path for an adversary in this environment, and which detections force them off it?" Not "what's our T-coverage percentage?"

T-coverage charts make for slide decks. Attack-tree thinking makes for detections that matter.

---

## Sigma is the right canonical format, until it isn't

Sigma is good at what it is: a portable, vendor-agnostic description of "look for this thing in this kind of log." Write one rule, compile to many backends, port between SIEMs by swapping the pysigma backend. For 70% of detection use cases — the ones that look like "match on log fields with these conditions" — sigma is the right starting point and the discipline of writing in sigma forces you to think about logsource explicitly.

Sigma is bad at:

- High-cardinality behavioral baselining ("alert when this user logs in from a new geography" — that's a state question across history, not a pattern match on a single event)
- ML and anomaly detection (sigma doesn't speak in distributions)
- Network-flow anomalies (sigma describes events, not aggregate stats)
- Stateful correlation across multiple log sources (sigma's correlation extension exists but is anemic compared to vendor-native tools)
- Custom log formats with no pysigma backend support

For those, you need different tools. CrowdStrike Custom IOAs for real-time behavioral. Splunk SPL or KQL for stateful correlation. Suricata for network. Custom Python detectors for anomaly work. The mistake is using sigma as your only hammer.

The right framing is: sigma is the *default*. Start there. Fall back to vendor-native or custom when sigma can't express the detection cleanly. Don't fight the format — sigma rules that contort themselves to express something it wasn't designed for are almost always worse than rewriting in the vendor's native language and admitting that this particular detection isn't portable.

---

## Deletion is harder than creation

Anyone can write a detection. The hard work is deletion.

Detections accumulate. Rules written for last year's threat keep running. Analysts mute findings instead of fixing the rule. The repo grows; the signal-to-noise ratio degrades. Three years in, half your detections are dead weight and nobody knows which half.

The fix is policy, enforced by code. Every rule has a kill condition before it ships:

If it produces findings — triage the findings, document the false positives, graduate the rule to a tuned production detection (or to a vendor-native behavioral detection with automated response), retire the sigma version. Don't leave hunt-grade rules running forever; either promote them or kill them.

If it produces nothing for 30 days — re-examine the hypothesis. The threat is gone, or the log source is missing, or the hypothesis was wrong from the start. All three outcomes require action.

If it's noisy and untunable — retire. Document why in the PR so the next person doesn't recreate it. There's no shame in killing a detection that didn't work.

This requires admitting that detections die. Some teams resist this because "what if we need it again?" Git history exists. Resurrection is free. Permanent ownership of stale detection logic is what's expensive.

---

## False positives are the tuning roadmap

The standard view: false positives are failures. The detection should be more precise.

The actual view: false positives are the most informative output of a detection. They are the difference between the hypothesis (this behavior indicates compromise) and reality (this behavior occurs in legitimate operations too). They tell you exactly which legitimate-use cases you didn't anticipate.

A high-fidelity detection isn't one that never fires false positives. It's one whose false positives are *predictable and bounded*. PKI administrators using certutil — predictable. SCCM or Intune deployment workflows triggering process creation in specific contexts — predictable. Random unrelated noise — not predictable, indicates the detection logic is wrong.

When I write a detection, the `falsepositives:` section in sigma is not a disclaimer. It's the most important field after the detection logic itself. If I can't articulate three plausible false positive sources before shipping, I haven't thought enough about the detection. The FP section also doubles as the tuning roadmap for the analyst getting paged at 3 a.m. — "PKI admins managing certificates (rare, they use MMC snap-in, not the CLI)" gives them something specific to filter on. "Could be legitimate use" gives them nothing.

The teams I've worked with that wrote detections well treated FPs as field research. Each false positive was data about how the environment actually operates. Some led to rule tweaks. Some led to adjustments in the environment itself (we found an SCCM deployment pattern that was indistinguishable from a malware staging pattern; the right fix was changing the deployment pattern). Most led to better documentation in the FP section.

The teams that wrote detections badly treated FPs as embarrassments. They muted findings, tuned for false-negative-at-any-cost, and ended up with detections that fired on nothing.

You can tell the difference in five minutes of reading their `falsepositives:` sections.

---

## What this repo is doing

This repo argues for treating detection as software. The pattern documents in `patterns/` are the architecture. `detections/` holds the rules themselves, with the reasoning attached. `systems/` is the same thinking applied at the scale of a program rather than a rule. The writeups are the per-detection and per-estate deep-dives — the thing that turns "here's a sigma rule" into "here's how I think about this category of attacker behavior."

None of this is novel. Detection-as-code as a concept has been kicked around for years. Sigma has existed since 2016. The pysigma backends are mature. What's still rare is the *combination*: the pattern made explicit, the implementation shown working, the writeups demonstrating taste, all in one place under one engineer's name.

That's what this repo is trying to be. It's a portfolio of how I work, not a list of things I've shipped.
