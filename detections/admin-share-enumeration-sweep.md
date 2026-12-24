# Admin Share Enumeration Sweep

> One host touching `ADMIN$` or `C$` is administration. One host touching them
> across fifteen targets in ten minutes is a sweep.

| | |
|---|---|
| **ATT&CK** | T1021.002 — Remote Services: SMB/Windows Admin Shares |
| **Tactic** | Lateral Movement |
| **Log source** | Windows Security, network share access (EID 5140 family) |
| **Rule type** | Single-event base rule (level 6) + frequency correlation child (level 13) |
| **Status** | Production |
| **Validated** | External penetration test — see [Validation](#validation) |

---

## Hypothesis

Administrative shares are how a great deal of lateral movement actually
happens. CrackMapExec, Impacket's `psexec` and `smbexec`, and plain manual
`ADMIN$`/`C$` access all converge on the same SMB behaviour: connect to a
hidden administrative share on a remote host, usually to drop or execute
something.

The single access is unremarkable — administrators do this, backup software
does this, management tooling does this constantly. **The behaviour worth
detecting is the fan-out.** An operator looking for somewhere to land tries many
hosts in a short span, and that shape does not occur during normal
administration.

So the rule is built in two layers: a low-level base rule that records every
administrative share access without alerting, and a correlation rule that fires
only when one source produces enough of them fast enough to be a sweep.

This is the structure `Philosophy.md` describes as graduation — the base rule
is hunt-grade telemetry, the correlation rule is the production detection — and
keeping both means the sweep alert arrives with its own supporting events
already indexed.

## Logic

```xml
<group name="windows,lateral_movement,security,windows_event,">

  <!-- Base: any administrative share access. Telemetry, not an alert. -->
  <rule id="150710" level="6">
    <if_sid>67017</if_sid>
    <field name="win.eventdata.shareName" type="pcre2">\\\\.*\\(ADMIN\$|C\$)</field>
    <field name="win.eventdata.ipAddress" negate="yes"
           type="pcre2">^(::1$|127\.0\.0\.1$|fe80:)</field>
    <description>Admin share access ($(win.eventdata.shareName)) from
      $(win.eventdata.ipAddress) as $(win.eventdata.subjectUserName)</description>
    <group>lateral_movement,admin_share,</group>
    <mitre>
      <id>T1021.002</id>
    </mitre>
  </rule>

  <!-- Correlation: 15 accesses from one source IP in 10 minutes. -->
  <rule id="150711" level="13" frequency="15" timeframe="600">
    <if_matched_sid>150710</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>ATTACK: Admin share enumeration sweep -
      $(win.eventdata.ipAddress) accessed ADMIN$/C$ 15+ times in 10 minutes.
      Likely CrackMapExec or Impacket lateral movement</description>
    <group>lateral_movement,admin_share,attack,alert,</group>
    <mitre>
      <id>T1021.002</id>
    </mitre>
  </rule>

</group>
```

**On the threshold.** Fifteen accesses in ten minutes from a single source. The
base rule's own volume established that legitimate administration does not reach
this rate from one origin — backup and management tooling is steady and
distributed rather than bursty and concentrated. The threshold is a measured
number, not a guess, which is the standard `TEMPLATE.md` asks for.

**On `same_field`.** Correlation pivots on `win.eventdata.ipAddress`, which
makes the unit of detection *one source host sweeping many targets* rather than
*many sources touching one target*. The second shape is a different detection
and would need its own rule.

## The engineering detail worth keeping

Two things in this rule are shaped by the correlation engine rather than by the
threat, and both are the kind of thing that disappears from institutional
memory within a month if nobody writes it down.

**The localhost exclusion is load-bearing.** Without the negated field match on
`::1`, `127.0.0.1` and `fe80:`, the base rule generated roughly 14,000 events
against several hundred distinct targets — local processes accessing local
administrative shares, which is normal Windows behaviour and completely
uninteresting. That volume did not merely create noise: it would have tripped
the correlation threshold constantly, making the sweep alert worthless.

> An exclusion that prevents a correlation rule from self-triggering is not
> tuning. It is part of the detection logic, and it belongs in the same review.

**`different_field` was dropped because the engine cannot support it.** The
obvious refinement is to require that the 15 accesses hit *different targets* —
otherwise fifteen retries against one host look identical to a sweep across
fifteen. That is what `different_field` is for.

It does not work here. This correlation engine can only resolve
`win.eventdata.*` fields in `same_field` / `different_field`; it cannot resolve
`win.system.computer` or `agent.name`, which is where the target identity lives
for this event. The refinement was removed rather than left in place looking
correct and silently doing nothing.

That trade is stated rather than hidden: **the rule will fire on fifteen rapid
accesses to a single host.** In practice that shape is also worth looking at, so
the false positive is tolerable — but it is a known imprecision, not an
oversight.

## Baseline

The base rule (150710) fires continuously at low volume — administrative share
access is normal. The correlation rule (150711) fires only on burst behaviour
from a single source, and did not fire outside of authorized testing during the
measured window.

## False positives

| Source | Why it fires | How to tell it apart |
|---|---|---|
| Backup and imaging software | Touches `C$` across many hosts by design | Known service account, scheduled window, consistent source host |
| Patch and software deployment | Management platforms stage files over `ADMIN$` | Fixed origin server, correlates with a deployment job |
| Vulnerability scanners | Authenticated scans enumerate shares | Scheduled, known scanner source IP, breadth far exceeds 15 |
| Rapid retries to one host | A failing script hitting one target repeatedly | Single target — the `different_field` limitation above |

The first three are all *predictable and bounded*: fixed source, known account,
scheduled time. That is what a tunable false positive looks like, as against the
random noise that signals broken logic.

## What this misses

- **Slow sweeps.** An operator who paces access below 15 in 10 minutes never
  trips the correlation rule. The base rule still records it, so it is
  huntable, but nothing alerts.
- **Named shares.** Only `ADMIN$` and `C$` are matched. Lateral movement via
  other administrative or custom shares is out of scope.
- **Non-SMB lateral movement** — WinRM, WMI, RDP, scheduled tasks — entirely
  different telemetry.
- **Target diversity**, per the engine limitation above.
- **Credentials already trusted.** The rule sees the access, not whether the
  credential was stolen. A compromised backup account doing its normal job
  looks exactly like a backup account doing its normal job.

## Validation

**Method** — external penetration test.

**Result** — true positive confirmed. The testing team accessed 4,727
administrative shares across more than 50 hosts, and the correlation rule fired
as designed.

**What it revealed** — the localhost problem. The flood of local-share events
was discovered while reviewing why the base rule's volume was so much higher
than expected, and the exclusion was added before the rule was promoted. Without
the pentest providing a known-good signal to compare against, the noise would
have been much harder to recognize as noise.

> Again, explicitly: this rule is proven to fire against an authorized
> offensive team. That is evidence about the rule. It is not evidence that this
> technique has been used against the environment by anyone else.

## Response

1. The alert names the source IP. Establish what that host is and whether it has
   any business reaching administrative shares at all.
2. Pull the underlying 150710 events for that source over the window — they are
   already indexed, and they give you the full target list and the account used.
3. Check whether the targets form a pattern (a subnet, a role, a naming
   convention) or look indiscriminate. Indiscriminate suggests automated
   tooling; targeted suggests someone who already knows the environment.
4. Pivot to process telemetry on the source host. CrackMapExec and Impacket are
   usually visible there, and that is where the sweep stops being an inference.

## Retirement

- Retire if administrative share access is eliminated by policy — if `ADMIN$`
  and `C$` are unreachable by design, the base rule becomes a record of blocked
  attempts and should be re-levelled rather than kept as a lateral-movement
  alert.
- Revisit if the correlation engine gains working `different_field` support on
  these fields; the refinement should go back in.
- The threshold should be re-measured if the estate's administration tooling
  changes significantly. A number justified by a baseline needs the baseline
  re-run when the environment moves.
