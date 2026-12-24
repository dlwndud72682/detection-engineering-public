# VBScript Querying AI/LLM API Domains

> `wscript.exe` has no business talking to an LLM provider. This rule exists
> because malware started doing it.

| | |
|---|---|
| **ATT&CK** | T1071.001 — Application Layer Protocol: Web Protocols · T1027 — Obfuscated Files or Information |
| **Tactic** | Command and Control, Defense Evasion |
| **Log source** | DNS query telemetry, Windows |
| **Rule type** | Single-event, two-condition join |
| **Status** | Test |
| **Validated** | Not yet — see [Validation](#validation) |

---

## Hypothesis

A class of malware has started using commercial LLM APIs at runtime: to
generate or mutate its own code, to decide what to do next, or simply as a
command-and-control channel that looks like legitimate SaaS traffic.

The channel is genuinely hard to block. These are reputable, widely used,
TLS-protected domains that plenty of legitimate software talks to. Blocking
`api.openai.com` outright is not an option in most organizations, and the
traffic itself blends into a category that is growing every month.

So the detection does not look at the destination alone. It looks at **which
process is going there.**

`wscript.exe` and `cscript.exe` are the Windows Script Host. They exist to run
VBScript and JScript, overwhelmingly from legacy automation, installers and
login scripts. They are also a long-standing favourite of commodity malware,
because a `.vbs` file is unsigned, trivially obfuscated, and executes without
anything being compiled.

The combination is what matters:

> **A legacy scripting host making DNS queries to an LLM provider's API is a
> pairing with almost no legitimate explanation.**

Enterprise software that uses an AI API does so from a compiled binary, a
Python runtime, a browser, or a .NET application. It does not do so from
`wscript.exe`. The rule is the intersection of a process class that should be
boring and a destination class that is new.

This is the attack-tree reasoning `Philosophy.md` argues for, rather than
technique-checkbox coverage. It does not detect "C2" generically; it closes one
specific plausible path and costs the adversary the easiest version of it.

## Logic

```yaml
title: WIN - VBScript DNS Query to AI/LLM API Domains
id: 87bb4fec-db6e-4728-a8ad-f908c2142fb6
status: test
description: >
    Detects Windows Script Host (wscript.exe / cscript.exe) making DNS queries
    to commercial AI/LLM API domains. Legacy scripting hosts have no legitimate
    reason to contact LLM providers; this pairing is characteristic of malware
    using an LLM API for code generation, decision-making, or as a C2 channel
    that blends into normal SaaS traffic.
author: detection-engineering
date: 2025/11/19
x-cs-options:
    schedule: "5m"
    lookback: 10m
    execution: scheduled
tags:
    - attack.t1071.001
    - attack.t1027
logsource:
    category: dns_query
    product: windows
detection:
    # Detects VBScript execution hosts
    selection_process:
        Image|endswith:
            - '\wscript.exe'
            - '\cscript.exe'
    # Detects DNS queries to common AI/LLM API domains
    selection_domain:
        QueryName|endswith:
            - '.googleapis.com'    # Google APIs (Gemini)
            - '.openai.com'        # OpenAI
            - '.anthropic.com'     # Anthropic (Claude)
            - '.x.ai'              # xAI (Grok)
            - '.mistral.ai'        # Mistral
            - '.cohere.ai'         # Cohere
            - '.huggingface.co'    # Hugging Face
            - 'api.together.xyz'   # Together AI
            - 'api.replicate.com'  # Replicate
            - 'api.groq.com'       # Groq
            - 'api.perplexity.ai'  # Perplexity
    condition: selection_process and selection_domain
falsepositives:
    - Legitimate VBScript-based tools interacting with AI services.
level: high
```

**On `.googleapis.com`.** This is the weakest entry in the list by a wide
margin. It is the shared hostname for a very large number of Google services,
not just Gemini, so it is the most likely source of a false positive. It earns
its place only because the process-side condition is so restrictive — a
scripting host hitting *any* `googleapis.com` endpoint is worth a look
regardless of which service it is.

**On maintaining the list.** This is the rule's real cost. New providers appear
constantly, and a list of domains is a maintenance commitment that will quietly
rot. A provider added to the market and not to this list is a gap, and nothing
will tell you.

The structurally better version of this rule inverts the logic: alert on
`wscript.exe` or `cscript.exe` making *any* external DNS query to a domain
outside a known-good allowlist. That catches every LLM provider including the
ones that do not exist yet, and a great deal else besides. It is also a much
larger tuning project, which is why the narrow version shipped first.

> Shipping the narrow rule and writing down why the broad one is better is
> preferable to shipping nothing while designing the perfect version.

## Baseline

No measured baseline yet — this rule is `status: test`. Before promotion it
needs a fleet-wide query establishing how often Windows Script Host reaches any
of these domains during normal operation. The expectation is zero. That
expectation has not been verified, and the rule says so rather than implying
otherwise.

## False positives

| Source | Why it fires | How to tell it apart |
|---|---|---|
| In-house VBScript automation | A legacy internal tool genuinely wired to an AI API | Fixed script path, consistent host set, predictable schedule |
| Vendor software shipping `.vbs` wrappers | A wrapper invoking an AI-backed feature | Signed installer path, publisher identifiable on disk |
| `.googleapis.com` collisions | A script using any Google service, not Gemini | Resolve the specific endpoint; most are not AI APIs |
| Security tooling | A scanner or DLP agent probing AI endpoints | Known agent path and host coverage |

The honest assessment is that the FP list above is *reasoned*, not *observed*.
`Philosophy.md` argues that if you cannot name three plausible false-positive
sources before shipping you have not thought hard enough — but naming them is
not the same as measuring them, and the difference is marked here.

## What this misses

- **Any other execution host.** PowerShell, a compiled dropper, a Python
  runtime, a browser extension, `curl.exe`, or a scheduled task hitting the
  same APIs is invisible to this rule. This covers one process class.
- **Self-hosted and proxied models.** An adversary pointing at their own
  inference endpoint, or routing through a proxy or a Cloudflare Worker, never
  touches a listed domain.
- **Providers not on the list**, including every provider launched after this
  rule was written.
- **DNS that never happens.** Hardcoded IPs, DNS-over-HTTPS, or a cached
  resolution all bypass DNS query telemetry.
- **Intent.** The rule sees a name resolution. It does not see the prompt, the
  response, or whether anything was actually exfiltrated.

That list is long, and it should be read as scoping rather than as weakness.
The rule is a cheap, high-signal tripwire on one specific path — not coverage
of AI-assisted malware as a category.

## Validation

**Method** — none yet.

**Result** — the rule has never fired, in testing or in production.

This is the honest state, and it is exactly the condition described in
[`../writeups/auditing-a-detection-estate.md`](../writeups/auditing-a-detection-estate.md):
a silent rule is ambiguous by construction. Right now there is no way to tell
whether this rule is precise and the behaviour is absent, or whether it is
broken and would never fire at all.

**What would resolve it**: a controlled test — a `.vbs` script on a lab host
issuing a DNS query to one of the listed domains — confirming that the DNS
telemetry carries the parent process image, and that the join between the two
conditions works as written. That test has not been run. Until it is, this rule
is a hypothesis with a deployment, and it is labelled `status: test` for that
reason.

## Response

1. Retrieve the script. `wscript.exe` and `cscript.exe` run a file; the command
   line names it. The script contents are the investigation.
2. Determine whether the script is signed, vendor-supplied, or something that
   appeared recently in a user-writable directory.
3. Identify which API and which endpoint. An LLM completion endpoint is a very
   different finding from a Google Maps lookup over `googleapis.com`.
4. Look for the API key. A script calling a commercial LLM API carries a
   credential, and that credential is attributable — it belongs to someone's
   account, which is a strong lead.
5. Check the host for the delivery mechanism. Script Host execution is rarely
   the first step.

## Retirement

- Retire if Windows Script Host is disabled or restricted by policy fleet-wide.
  If `.vbs` cannot execute, this entire path closes and the rule is redundant.
- Replace, rather than extend, if the allowlist-inversion described above gets
  built. Maintaining a growing list of AI providers is a losing position over
  time.
- Re-examine at 90 days of silence per `Philosophy.md`'s kill condition — but
  only *after* the validation test above has been run. Retiring a rule for
  silence before confirming it can fire is how a working detection gets deleted
  and a broken one gets kept.
