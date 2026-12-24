# Porting Methodology: Adapting the Pattern to a New SIEM

`DAC_PATTERN.md` is vendor-agnostic. This is the methodology for writing a new `BACKENDS_<vendor>.md` when you want to land that pattern on a SIEM that doesn't already have one.

Estimated effort: 2-4 days of focused work for a well-documented vendor. Longer if the vendor's API docs are poor or the pysigma backend doesn't exist.

---

## Order of investigation

Order matters. Don't write code until you've answered each of these in sequence.

### Step 1: Does a pysigma backend exist?

Check the [SigmaHQ org](https://github.com/SigmaHQ) for a `pysigma-backend-<vendor>` package. Install it and verify:

```bash
pip install pysigma-backend-<vendor>
sigma list targets
```

Your vendor should appear in the output. If it does, great — you're working with a maintained backend and the field mappings are someone else's problem until they're wrong.

If no backend exists, you have a much bigger project. Options: write the backend yourself (significant work, learn pysigma's plugin architecture), use the closest-matching backend and accept lossy translation, or fall back to the vendor's native rule language as canonical (giving up portability).

For Elastic, Splunk, Sentinel, QRadar, CrowdStrike, Datadog, Panther — backends exist. For smaller or newer vendors, check before committing to the pattern.

### Step 2: Authentication

Find the vendor's API authentication documentation. Answer:

- What auth model? OAuth2 client_credentials, static API key, session token from username/password, SAML, mTLS, something else?
- What's the token lifetime? Does it auto-renew?
- What scopes/permissions are needed for: list rules, read rules, create rules, update rules, delete rules?
- Multi-tenant model? Single credential across tenants, or tenant-specific?
- Is there a sandbox or free-tier instance you can test against?

Sketch the equivalent of `get_bearer_token()` for your vendor. Verify with curl before writing any Python.

### Step 3: Rule lifecycle endpoints

Find the API docs for the detection feature you're targeting. Vendor terminology varies wildly: "alert rules" (Sentinel), "saved searches" (Splunk, sort of), "correlation rules" (CrowdStrike, QRadar), "detection rules" (Elastic), "policies" (Datadog).

You need the equivalent of:

- LIST — get all rule IDs (note pagination model, max page size)
- GET — get rule details by ID (note whether batch retrieval is supported)
- POST — create rule
- PATCH or PUT — update rule
- DELETE — delete rule (note whether batch delete is supported)

Document rate limits and any quirks like "DELETE is per-ID, no batch."

### Step 4: Payload schema

This is the hardest part. The vendor wants a JSON structure (or YAML, occasionally) describing "create a rule." Reverse-engineer what fields it expects.

Required fields are usually obvious: rule name, query/logic, enabled flag. Where it gets weird:

- Schedule and lookback semantics (cron, ISO duration, interval syntax)
- Severity (different vendors use 0-100, 1-5, named enums)
- Notification routing (email, webhook, channel, ignored entirely)
- MITRE mapping (free text, structured enum, array, single value)
- Deduplication or suppression windows
- Response actions

If the docs are bad — and they often are — create a rule manually in the vendor UI, then GET it via the API. The response is the payload shape you need to construct on POST.

### Step 5: Field mapping verification

Run `sigma convert -t <target> -p <pipeline> some_rule.yml` and inspect the output. Verify:

- `Image` maps to the vendor's process-path field
- `CommandLine` maps correctly
- `ParentImage` or parent-process equivalent maps correctly (there's almost always a quirk here — full path vs basename, different field for shell vs binary)
- Registry events map (vendors differ wildly on registry schema)
- Network events map (some vendors have separate event types for inbound vs outbound)

Build the field mapping table for your BACKENDS doc. If any field is wrong, you need a custom pysigma pipeline override. Write the override YAML in `pipelines/` and reference with `-p <override>` in the converter.

### Step 6: Severity mapping

Define the dict mapping sigma's string levels to your vendor's representation. The CrowdStrike example:

```python
SEVERITY_MAP = {
    "informational": 10,
    "low":           20,
    "medium":        30,
    "high":          50,
    "critical":      80,
}
```

Other patterns: Elastic uses `low | medium | high | critical`. Sentinel uses `Informational | Low | Medium | High`. Splunk's a free-text label by default. Read your vendor's docs and pick the mapping that aligns with their notification routing defaults.

Default unmapped severity to medium. Never silently zero.

### Step 7: Tactic and technique mapping

The same `TACTIC_ID_MAP` dict from the CrowdStrike example works for most vendors. The question is *how* the vendor wants tactics represented:

- Free text field with the tactic name
- TA-number string ("TA0005")
- Enum from a fixed list
- Array of tactics (multi-tactic rules supported natively)
- Nested object with tactic + technique

Vendors that support arrays are dramatically easier — multi-tactic sigma rules don't lose data. Document the representation in your BACKENDS doc.

### Step 8: Schedule and lookback semantics

Vendor scheduling models:

- Cron expressions: `0 */1 * * *`
- Interval syntax: `@every 1h`
- ISO-8601 duration: `PT1H`
- Polling config: separate fields for interval, lookback, max_signals_per_run

Map your default schedule. Document how to customize per-rule (typically a custom sigma field like `custom.<vendor>.schedule` that the converter reads).

---

## Validating before going live

Before pointing the converter at a production tenant:

1. **Run end-to-end against a sandbox.** Most enterprise SIEMs offer a sandbox or free-tier instance. Use it.

2. **Verify one rule manually.** Convert one sigma rule, POST it via the API, then inspect in the vendor UI. Field mapping wrong? Custom pipeline override needed. Schedule wrong? Per-rule config needed.

3. **Implement a `--dry-run` flag.** The converter should be able to print what it would do (create N, update M, delete K) without making API calls. Use this for the first deploy.

4. **Pre-deploy validation gate.** `sigma check rules/` inside the deploy workflow before invoking the sync. Fail on high-severity issues. Belt and suspenders against deploying broken syntax.

5. **Concurrency control.** Never let two syncs race against the same tenant. The pattern doc covers this.

---

## Writing the BACKENDS doc

Write a backend document alongside the code. Fill in:

- Vendor profile table
- Authentication section (with code skeleton)
- API endpoints table
- Sigma → vendor field mapping table
- Payload schema annotated with gotchas
- Severity mapping
- Tactic/technique mapping with representation notes
- Schedule and lookback semantics
- Known quirks (every vendor has them)
- Provisioning checklist (how to bootstrap API access from scratch)

If you finish a BACKENDS doc and the "Known quirks" section is empty, you haven't tested deeply enough. Every vendor has quirks. Find them now, not in production.

---

## When the vendor doesn't cooperate

Some vendors will resist this workflow. The signs:

- API supports read but not write (or write but not delete)
- API exists but undocumented or changes between minor versions
- Rules require per-rule UI configuration that can't be set via API
- Rate limits too aggressive for full-tenant sync

When this happens, fall back to Path A (compile artifacts, paste manually) and document why in the BACKENDS doc. The pattern is still useful even when only half of it is automated. Manual deploy with version-controlled rules is still strictly better than UI-only rule management.

Don't force the pattern onto a vendor that's actively hostile to it. That way lies brittle hacks.
