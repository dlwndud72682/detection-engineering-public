# Auditing a Detection Estate

Most detection programs can tell you how many rules they have. Almost none can
tell you which ones work.

I pulled 90 days of firing data across two platforms for a couple of hundred
custom rules and read every row. This is what that exercise teaches, written as
method rather than as inventory — the specific rule set belongs to an employer,
the findings don't. Figures below are illustrative and rounded to the shape of
what I found; the arithmetic is what matters, not the digits.

`Philosophy.md` argues that the lifecycle is the work and that retirement is the
state everyone skips. This is the evidence side of that argument: the audit you
have to run before you can retire anything honestly.

---

## What to pull

Four columns, per rule, over a window long enough to cover a quarter:

| Column | Why |
|---|---|
| Total fires | Cost. What analysts actually paid attention to. |
| Distinct hosts | Separates "one noisy box" from "fleet-wide behaviour". |
| Known true positives | Value. The only column that justifies the rule. |
| TP source | **The column everyone forgets.** Where the true positive came from. |

That last column is the one that turns a report into an argument, and I'll come
back to it.

---

## Finding 1: zero fires is ambiguous by construction

Roughly seven in ten of the correlation rules on one platform had never fired.
Not "fired rarely" — never, in 90 days.

That number means nothing on its own, because two completely different
situations produce it:

- The rule is precise and the behaviour genuinely did not occur.
- The rule is broken — wrong field name, wrong log source, a typo in a
  condition, telemetry that was never onboarded.

**Both look identical in the data.** A silent rule and a correct rule are
indistinguishable from the outside, and the cost of being wrong is asymmetric:
a broken rule is a hole you believe is covered.

This is the single most important thing the audit surfaced, and nothing in the
firing data can resolve it. Resolving it needs a different instrument
([see below](#what-this-audit-cannot-do)).

## Finding 2: your true-positive record is probably a validation record

Trace every known true positive back to its origin and the result is usually
uncomfortable. In my case nearly all of them came from a penetration test, a
red team exercise, or the internal offensive security team. Almost none came
from unprompted adversary activity.

That is not a failure. It proves the rules fire when the behaviour occurs,
which is worth knowing and more than most programs can demonstrate.

But it is a **validation record, not a threat-activity record**, and the two get
confused constantly. "Our detections caught 40 true positives this quarter"
sounds like you stopped 40 attacks. If 38 of them were your own red team, you've
measured your rules, not your adversaries. Say which one you've measured.

## Finding 3: a fire is not an incident

The single highest true-positive count in my data was tens of thousands of
fires from one rule — orders of magnitude above everything else in the table.

The rule was a correlation rule: *50+ failed SMB connections to unique internal
hosts in 5 minutes*. A correlation rule with a rolling window **re-fires for
every window in which the condition holds.** A sustained scan therefore produces
one fire per window, not one fire per incident.

That count was one pentest, amplified by a five-minute window.

The rule is correct. The number is not a measurement of anything. And it sat at
the top of the table making the estate look productive.

> **Rule of thumb:** before ranking anything by fire count, separate single-event
> rules from windowed correlation rules. They are different units. Putting them
> in one column is like adding distances to speeds.

## Finding 4: the noise is concentrated, which is good news

Two rules accounted for more fires than the entire rest of the estate combined —
one over a hundred thousand fires, another in the tens of thousands, both with
zero known true positives in 90 days.

Concentrated noise is the best possible shape for this problem. You are not
facing a diffuse tuning project across 200 rules; you are facing three
conversations. By the retirement criteria in `Philosophy.md` — noisy and
untunable, or producing nothing — these are the candidates, and the data makes
the case for you.

The discipline worth keeping: **retire with evidence, not vibes.** Before
deleting, mine the noise for its pattern, write down what you would stop seeing,
and put that in the PR. "Retired, 169k fires, 0 TPs, pattern was X, accepted
risk is Y" is a decision someone can revisit. "Retired, too noisy" is not.

## Finding 5: look for rules that detect your controls failing

The most interesting category in the estate wasn't detecting attacks at all. It
was detecting **preventive controls not working**:

- Malware detected but allowed through
- IPS signature matched but not blocked
- High-risk content that passed the web filter
- Traffic accepted from a geography that policy says is blocked

These fire when the firewall saw the thing and let it through anyway. That's a
**control-assurance layer sitting on top of the detection layer**, and most
programs never build one — because it requires admitting that the prevention you
bought has a bypass rate, and then measuring it.

If you have these, say so loudly in an audit. If you don't, they're cheap to add
and they catch a failure mode nothing else does.

## Finding 6: mirrored rules drift invisibly

A large block of the estate was one platform's rules restated on another — the
same detection intent, written twice, in two query languages, maintained by hand.

There are good reasons to do this: a single pane of glass, or correlating
endpoint detections against non-endpoint telemetry. Both are legitimate.

The problem is that **drift between two copies of one intent is invisible.**
Nothing fails when someone tunes the threshold on one side and not the other. A
future reader can't tell deliberate mirroring from accidental duplication.

Two things fix this cheaply: record *why* the mirror exists in both copies, and
build something that diffs intent across the pair. I haven't built the second
one. It's on the list.

## Finding 7: baselines belong in the alert text

A handful of rules carried their own baseline in the alert they produce:

> *"0 events in a 7-day fleet baseline"*

> *"30-day observed peak is 14 per 10 minutes, from a domain controller"*

This is the best habit in the whole ruleset. A responder reading a single fire
at 3 a.m. can judge whether it matters **without going back to the data**. It is
also the tuning evidence that `Philosophy.md` argues programs never keep — except
here it's kept in the one place nobody can lose it.

Same category: several mirrored rules carried a workaround in their own text —
*"hostname is not in the summary event; open the finding URL"*. A known telemetry
gap, documented where the responder will actually hit it, with the next step
attached. **That is the difference between a known limitation and a tripwire.**

It was manual in maybe five rules out of two hundred. Generating that line
automatically for every rule is the highest-value small project I found.

## Finding 8: not everything tagged `alert` is a detection

A block of rules at the end of the estate were application-availability alerts —
scheduler down, connection failed, module shut down. Tagged the same way,
sitting in the same ruleset, **competing for the same analyst attention as a
domain-wide credential dump.**

Whether that's wrong depends entirely on who answers the page. But a detection
backlog and an ops backlog have different owners, different urgency, and
different definitions of success. Mixing them should be a decision, not an
accident of which system was convenient.

## Finding 9: depth beats breadth, and the data shows which you have

Two areas accounted for roughly a quarter of the estate between them: the Active
Directory attack chain, and PowerShell script-block analysis. Both were built the
same way — single-event rules paired with correlation rules that count over a
window, MITRE technique IDs inline in the alert text, and the specific tooling
each rule expects named explicitly.

That's **threat-informed rule writing rather than technique-checkbox rule
writing**, and you can see the difference in an audit immediately. Checkbox
estates are wide and shallow: one rule per technique, no correlation, no named
tooling, no baselines. Threat-informed estates are lumpy — deep on the surfaces
that matter in that environment, absent elsewhere on purpose.

A coverage matrix scores the first one higher. The second one catches more.
This is the same argument `Philosophy.md` makes about ATT&CK being an attacker
decision tree rather than a scorecard, and an estate audit is where you can
finally see which kind you've built.

---

## What this audit cannot do

Everything above is derived from firing data, and firing data has one hard
limit: **it cannot tell you why a rule was silent.**

Finding 1 is therefore the finding that the audit raises and cannot close. Seven
in ten rules never fired, and the data offers no way to separate "precise rule,
absent behaviour" from "broken rule, invisible hole."

Closing it needs a different instrument — something that *causes* the behaviour
and checks whether the rule noticed. The verdict has to be three-state, not two:

```
FIRED           the rule works
NO-FIRE         telemetry is present, the rule is broken      → detection engineering
NO-TELEMETRY    the log source is absent, it never could fire → platform / logging
```

The third state is the one that matters, and it's the one a pass/fail harness
throws away. "Rule is broken" and "log source is missing" have different owners,
different fixes and different timelines. Today both of them look like silence.

That's the next thing I'm building, and this audit is why.

---

## The method, condensed

1. Pull fires, distinct hosts, known TPs and **TP source** over 90 days.
2. Split single-event rules from windowed correlation rules before ranking
   anything. They are different units.
3. Trace every TP to its origin. Expect a validation record; say so if that's
   what you have.
4. Sort by cost. The noise will be concentrated in a handful of rules — those are
   the retirement conversations.
5. Count the silent rules. That number is your uncertainty, not your precision.
6. Read the alert *text*, not just the logic. Baselines, documented gaps and
   named tooling are the signals of a mature rule.
7. Check what's tagged as a detection that isn't one.
8. Write down what you can't conclude. That's the spec for the next tool.

An estate audit is not a scorecard. It's the document that tells you what to
delete, what to fix, and what you were wrong to believe you had.
