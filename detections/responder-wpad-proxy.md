# Responder WPAD Proxy Poisoning

> No legitimate workstation runs an HTTP proxy. A workstation connecting to
> *another workstation* on port 3128 is a victim talking to its attacker.

| | |
|---|---|
| **ATT&CK** | T1557.001 — Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay · T1185 — Browser Session Hijacking |
| **Tactic** | Credential Access, Collection |
| **Log source** | EDR network telemetry (`NetworkConnectIP4`) |
| **Rule type** | Flat single-event — no aggregation |
| **Status** | Production |
| **Validated** | External penetration test, live Responder session — see [Validation](#validation) |

---

## Hypothesis

When Responder poisons WPAD (Web Proxy Auto-Discovery) queries, victim machines
accept the attacker's host as their HTTP proxy. Every subsequent web request
from those machines routes through the attacker on port 3128, which gives them
full adversary-in-the-middle: URL capture, content injection, and NTLM
authentication interception from proxy-authenticated requests.

Most detections for this attack target the *poisoning* — the LLMNR/NBT-NS
responses themselves. That is the right instinct and it is also noisy, because
name-resolution broadcast traffic is chaotic in any real network.

This rule targets the **consequence** instead. After successful poisoning, the
victim's traffic has to go somewhere, and where it goes is a workstation-range
IP on port 3128.

The environmental fact that makes this work: **no legitimate workstation runs
an HTTP proxy on 3128.** Corporate proxy infrastructure runs on known server
IPs. Once those are excluded, a workstation-to-workstation connection on 3128 is
immediately anomalous — which is why this needs no frequency threshold at all.
A single event is the detection.

That is the ideal shape for a detection: an environmental invariant doing the
work, rather than a threshold guessing at one.

## Logic

```yaml
title: WIN - Internal Host Connecting to WPAD Proxy on Workstation IP
id: 97dc05e5-196c-4569-805a-009eb77d0cf2
status: test
description: >
    Detects an internal host connecting to port 3128 (HTTP proxy) on another
    internal workstation-range IP. This is the behavioral signature of
    Responder's WPAD (Web Proxy Auto-Discovery) poisoning attack.

    When Responder poisons WPAD queries, victims configure the attacker's IP as
    their HTTP proxy. All subsequent web traffic routes through the attacker on
    port 3128, enabling full MitM - URL capture, content injection, and NTLM
    auth interception from proxy-authenticated requests.

    No legitimate workstation runs an HTTP proxy on port 3128. Corporate proxy
    infrastructure runs on known server IPs excluded below. A single event of a
    workstation connecting to another workstation on 3128 is immediately
    anomalous - no frequency threshold needed.

    NOTE: This is a FLAT rule - no aggregation. The EDR handles flat
    correlation rules reliably; frequency-based CRs are unreliable.
author: detection-engineering
date: 2026/10/01
x-cs-options:
    schedule: "5m"
    lookback: 10m
    execution: scheduled
tags:
    - attack.credential_access
    - attack.t1557.001
    - attack.collection
    - attack.t1185
logsource:
    product: windows
    service: crowdstrike
detection:
    selection:
        '#event_simpleName': 'NetworkConnectIP4'
        RemotePort: '3128'
    filter_internal:
        RemoteAddressIP4|startswith: '10.'
    filter_proxy_server_ips:
        RemoteAddressIP4:
            # Known corporate proxy and server infrastructure.
            # Replace with your own; this list is environment-specific.
            - '<proxy-ip-1>'
            - '<proxy-ip-2>'
            - '<proxy-ip-3>'
    condition: selection and filter_internal and not filter_proxy_server_ips
falsepositives:
    - Internal HTTP proxy server running on port 3128 (Squid, etc.)
    - Add legitimate proxy IPs to filter_proxy_server_ips if found
level: high
```

**On the flat-rule note.** The inline comment records a platform constraint
learned the hard way: frequency-based correlation rules on this EDR did not
behave reliably, so detections that can be expressed flat are written flat.
That is the kind of knowledge that is obvious to whoever hit the problem and
invisible to everyone else — `DAC_IN_PRACTICE.md` argues it belongs in the rule,
not in someone's memory.

Here it costs nothing, because the environmental invariant means no aggregation
was needed anyway.

**On the exclusion list.** The server IP list is the only environment-specific
part of this rule and it is the part that must be maintained. A new proxy host
that nobody adds to the list produces a steady false positive; a decommissioned
host left in the list produces a blind spot exactly where an attacker would
most like one.

## Baseline

Zero events outside of authorized testing. The exclusion list reduces normal
traffic on 3128 to nothing, which is what allows a single event to justify a
`high` level.

## False positives

| Source | Why it fires | How to tell it apart |
|---|---|---|
| An unlisted internal proxy | Squid or similar on a host not in the exclusion list | Steady traffic from many clients to one destination — the inverse of the attack shape |
| A developer running a local proxy | Debugging tools (Burp, mitmproxy, Charles) bound on 3128 | Single source and destination, often the same host or one workstation |
| Container or VM networking | A host-local proxy reachable on a routable address | Destination resolves to an address belonging to the source host |

The distinguishing shape is fan-in versus fan-out. A real proxy has many
clients and is stable over time. A Responder session has many *victims*
appearing suddenly, all pointed at a machine that was not a proxy an hour ago.

> **Status note.** At the time of writing, the false-positive set is
> `UNVALIDATED` — the rule has confirmed true positives but has not yet run long
> enough to establish that no legitimate internal proxy exists on 3128. That is
> recorded in the rule rather than assumed away.

## What this misses

- **Proxies on other ports.** 3128 is Squid's default and Responder's default.
  An operator who changes the port defeats this rule entirely, and doing so
  costs them one flag.
- **The poisoning itself.** This rule sees victims *after* they have been
  poisoned. It does not see the LLMNR/NBT-NS responses, so it cannot catch an
  attempt that nobody fell for.
- **Server-to-server.** The rule is scoped to internal addresses generally, but
  the invariant it leans on is about workstations. A compromised server running
  a proxy is a different problem.
- **WPAD via DHCP or DNS.** Poisoning that arrives through a different channel
  but still results in proxy traffic on 3128 would be caught; poisoning that
  routes elsewhere would not.
- **Encrypted payloads.** The rule proves traffic is being proxied. It says
  nothing about what was captured, which is the question the responder actually
  needs answered.

## Validation

**Method** — external penetration test with an active Responder session.

**Result** — true positive confirmed. The testing team's host received port 3128
connections from **8 unique workstations** during a single Responder session.
The rule fired on each.

**What it revealed** — that the attack succeeds quickly and broadly. Eight
machines were poisoned in one session, which is a useful number to have when
arguing for LLMNR/NBT-NS being disabled at the network level. The detection is
the fallback; the fix is turning off the protocol that makes the attack
possible.

> This is a rule proven to fire against an authorized offensive team during a
> scheduled exercise. It is validation evidence, not an incident.

## Response

1. **Treat the destination IP as attacker-controlled.** That host is running a
   proxy it should not be running.
2. Identify every source that connected to it — those are poisoned victims, and
   their web traffic and NTLM credentials should be assumed captured.
3. Force credential rotation for accounts active on the victim hosts. NTLM
   interception is the point of this attack.
4. Isolate the destination host and look for Responder or an equivalent in
   process telemetry.
5. Afterwards: this attack depends on LLMNR/NBT-NS being enabled. The detection
   is worth keeping, but disabling those protocols is the actual remediation.

## Retirement

- Retire — or drop to telemetry — if LLMNR and NBT-NS are disabled fleet-wide
  and WPAD is explicitly configured. The attack stops working, and the rule
  becomes a record of failed attempts.
- Revisit the exclusion list on any proxy infrastructure change. A stale list
  is this rule's only real failure mode.
- Promote `status: test` to stable once the false-positive set moves from
  `UNVALIDATED` to measured.
