# LDAP Unsigned Bind to Domain Controller

> Catches AD reconnaissance tooling at the point where it authenticates, by
> matching on the *absence of LDAP signing* rather than on anything about the
> account doing it.

| | |
|---|---|
| **ATT&CK** | T1087.002 — Account Discovery: Domain Account · T1482 — Domain Trust Discovery |
| **Tactic** | Discovery, Credential Access |
| **Log source** | Windows Directory Service, EID 2889 (and 2887 / 2888 for posture) |
| **Rule type** | Single-event, with a suppression child and two telemetry siblings |
| **Status** | Production |
| **Validated** | Penetration test and internal tooling run — see [Validation](#validation) |

---

## Hypothesis

Almost everything that enumerates Active Directory has to bind to LDAP first.
BloodHound/SharpHound, `ldapsearch`, LDAPDomainDump, Certipy — they differ in
what they ask for, but they all open the same door.

The useful property is that **most of this tooling does not negotiate LDAP
signing.** Not because the authors are careless, but because signing is extra
work for no attacker benefit, and the default libraries don't do it unless
asked. Domain-joined Windows components, by contrast, negotiate signing as a
matter of course.

So the signal is not *who* is binding, or *what* they're asking for. It is that
the bind is unsigned.

This matters because it sits early in the attack tree. Enumeration precedes
almost everything — lateral movement, privilege escalation, targeting. Catching
the bind catches the adversary while they're still deciding what to do, which is
the cheapest moment to catch anyone.

### The axis correction

The first version of this rule split on **account name**: alert on anonymous
binds, treat authenticated binds as normal. That is the wrong axis, and it
produced exactly the blind spot you would expect.

An adversary with a valid credential — which, after the first phase of any real
intrusion, is the normal case — binds *authenticated* and *unsigned*. SharpHound's
default mode does precisely this. Splitting on the account meant the rule
covered the opening move and missed everything after it.

The behaviour is unsigned LDAP. The account is metadata.

## Logic

EID 2889 logs the data field as `IP:port, DOMAIN\user, type`, where `type=0`
means no signing and `type=1` means signing without sealing. Matching
`,\s*0\s*$` on the end of that field catches the unsigned case regardless of who
authenticated.

```xml
<group name="windows,windows_security,ldap,credential_access,">

  <!-- Unsigned bind (type=0) - anonymous OR authenticated -->
  <rule id="110029" level="12">
    <if_sid>100066</if_sid>
    <field name="win.eventdata.data" type="pcre2">,\s*0\s*$</field>
    <description>LDAP unsigned bind (type=0) to DC $(agent.name) -
      $(win.eventdata.data) - no signing negotiated (T1087.002)</description>
    <mitre><id>T1087.002</id><id>T1482</id></mitre>
    <group>windows,ldap,ad_recon,alert,windows_event,</group>
  </rule>

  <!-- Suppression: one known legacy management host -->
  <rule id="110032" level="0">
    <if_sid>110029</if_sid>
    <field name="win.eventdata.data" type="pcre2">legacy-admin-svc</field>
    <description>Suppressed: legacy-admin-svc unsigned LDAP bind
      (legacy admin tool, known host)</description>
    <group>windows,ldap,fp,</group>
  </rule>

  <!-- Safety net: anonymous bind that DOES negotiate signing -->
  <rule id="110028" level="12">
    <if_sid>100066</if_sid>
    <field name="win.eventdata.data" type="pcre2">ANONYMOUS LOGON</field>
    <field name="win.eventdata.data" negate="yes" type="pcre2">,\s*0\s*$</field>
    <description>LDAP null bind to DC $(agent.name) -
      anonymous auth with signing (T1087.002)</description>
    <mitre><id>T1087.002</id><id>T1482</id></mitre>
    <group>windows,ldap,ad_recon,alert,windows_event,</group>
  </rule>

</group>
```

Two companion rules carry no alert weight and exist only to make posture
visible:

```xml
<!-- EID 2887: the DC accepted an unsigned bind instead of rejecting it.
     Means LdapServerIntegrity is not set to RequireSign on this DC. -->
<rule id="110030" level="5">
  <if_sid>60009</if_sid>
  <field name="win.system.eventID">2887</field>
  <description>DC $(agent.name): Unsigned LDAP bind accepted -
    LdapServerIntegrity not enforcing signing</description>
  <group>windows,ldap,windows_event,telemetry,</group>
</rule>

<!-- EID 2888: bind without channel binding (seal not negotiated). -->
<rule id="110031" level="5">
  <if_sid>60009</if_sid>
  <field name="win.system.eventID">2888</field>
  <description>DC $(agent.name): LDAP bind without channel binding -
    client did not negotiate seal</description>
  <group>windows,ldap,windows_event,telemetry,</group>
</rule>
```

**On rule 110028.** It catches anonymous binds that *do* negotiate signing —
unusual, but possible with recon tools probing DC LDAP configuration. If no
`type=1` anonymous events ever occur in practice, this rule is a safety net
only, and it is documented as such rather than being quietly carried as
coverage.

**On 110030 and 110031.** These are not detections. 2887 firing means the DC
*accepted* a bind it could have rejected — `LdapServerIntegrity` is not set to
`RequireSign`. That is a hardening finding, routed as telemetry at level 5 so it
reaches the people who own DC configuration without paging a SOC analyst.
Roughly 5 and 3 events respectively over 30 days with no prior rule in place.

This is the control-assurance pattern: the detection tells you an adversary
tried something, and the telemetry rule tells you your control would not have
stopped them.

## Baseline

With the single suppression in place, zero events over the measured window.
Unsigned LDAP to a DC is not something this environment does during normal
operation — which is what makes a level-12 alert defensible on a single event
with no frequency threshold.

## False positives

| Source | Why it fires | How to tell it apart |
|---|---|---|
| Legacy management tooling | Older admin utilities bind unsigned because their LDAP library predates the default | Fixed source host and service account; suppressed by rule 110032 |
| Appliances and scanners | Vulnerability scanners and network appliances often use minimal LDAP clients | Consistent source IP, regular schedule, service-account naming |
| Linux/Unix integrations | `nslcd`, SSSD or custom scripts configured without TLS or signing | Non-Windows source, stable query pattern |

The suppression is deliberately narrow — it matches one account string, not a
subnet or a wildcard. A broad suppression on a rule like this is how a detection
quietly stops working.

## What this misses

- **Signed enumeration.** Tooling that negotiates signing is invisible here.
  SharpHound can be configured to do this, and a careful operator will.
- **LDAP over TLS (636).** Different event path; this rule does not cover it.
- **Enumeration that avoids LDAP entirely** — SAMR, ADWS, or reading a cached
  copy of the directory. SOAPHound in particular exists specifically to avoid
  the LDAP path that this rule watches.
- **Volume, not intent.** The rule says a bind was unsigned. It says nothing
  about whether the binder then pulled the whole directory or looked up one
  user.
- Rule 110028 may be covering a case that never occurs. It is cheap, but it is
  honestly a hypothesis rather than a detection.

## Validation

**Method** — external penetration test, plus a separately scheduled run of
BloodHound by an internal operator.

**Result** — 6 true positives from anonymous binds during the pentest, and 1
true positive from the authenticated BloodHound run. Zero false positives after
the single suppression was added.

That split is the whole argument for the axis correction. The 6 anonymous hits
would have been caught by the original account-based rule. **The authenticated
hit would not have been** — and the authenticated case is the one that
corresponds to a real adversary who already has a credential.

**What it revealed** — that the original rule's split was on the wrong field,
and that two DCs were not enforcing `LdapServerIntegrity`, which only became
visible once the 2887 telemetry rule existed.

> Worth stating plainly: these are rules that fired during authorized testing,
> not rules that caught an adversary. That is validation evidence — valuable,
> and more than most estates can produce — but it is evidence about the rules,
> not about the threat landscape.

## Response

1. Identify the source IP from the event data field; it is the first element.
2. Determine whether the account in the bind is expected to originate from that
   host at all. An authenticated unsigned bind from a workstation is far more
   interesting than one from a known management server.
3. Pivot on the source host for process telemetry around the bind — the
   enumeration tool itself is usually visible there.
4. If the bind is anonymous, check whether anonymous LDAP should be permitted on
   that DC at all; the answer is almost always no.

## Retirement

- If `LdapServerIntegrity` is set to `RequireSign` fleet-wide, unsigned binds
  will be rejected at the DC and this rule becomes a record of failed attempts
  rather than successful enumeration. Still worth keeping, but the level should
  drop.
- Rule 110028 should be retired if no `type=1` anonymous events are observed in
  a further 90 days. It is a hypothesis with a deadline.
- Rules 110030 and 110031 retire when the posture finding they describe is
  remediated.
