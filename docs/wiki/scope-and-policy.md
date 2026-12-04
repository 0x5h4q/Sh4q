# Scope & Policy

Sh4q's core invariant is **scope before trust**. Two gates control everything:

- **Gate 1** — authorise the initial target before anything runs.
- **Gate 2** — validate each discovered destination (name, address, redirect) before it becomes a trusted, scan-owned asset.

Evidence is written **before** Gate 2 decides, unconditionally. That ordering is the point: evidence is the audit trail of everything observed, and the asset graph is only the subset that policy allowed. A Gate 2 refusal is a recorded outcome, not a failure.

## Gate 1 — authorise the target

Gate 1 checks the initial target against the configured scope. If denied, nothing runs and the scan exits with code 1:

```text
  Scope    DENIED - <reason>
  Scan did not run: target is not authorized.
```

Without a config file, Sh4q derives a narrow scope from the target: the target hostname and its subdomains are permitted on ports 80 and 443. Private and reserved addresses are denied by default.

With `--config`, Gate 1 uses that configuration's `scope` block (targets, exclusions, ports, private-address policy).

## Gate 2 — authorise each discovered destination

Gate 2 is applied to discovered names, resolved addresses, HTTP destinations, and redirects. A destination becomes a scan-owned asset only after the relevant scope checks pass:

1. The name/address is within configured scope targets.
2. It is not in the exclusions list.
3. Its address is public (private/reserved addresses denied by default unless `allow_private_addresses: true`).
4. Its port is authorised (`scope.ports` gates both authorisation and which origins the HTTP stage probes).
5. Redirects stay within scope — a redirect to an excluded or unrelated service is recorded as denied, not followed.

External tool output is **untrusted**. Sh4q retains the raw observation as evidence, but a hostname or destination becomes a trusted graph asset only after scope checks pass.

## What scope.ports does

`scope.ports` does two things:

1. It **authorises** destinations — a URL on an unauthorised port is recorded as refused and does not become an asset.
2. It decides which **origins** the HTTP stage probes — every authorised port is probed.

A port with an unambiguous scheme uses it (80 and 8080 over HTTP, 443 and 8443 over HTTPS). Any other port is probed over both HTTP and HTTPS, since guessing wrong would skip a service silently. An empty port list authorises every port, in which case the well-known pair (80/443) is probed rather than an unbounded sweep.

Virtual-host and directory discovery sweep a single origin rather than every authorised port, so a candidate list is not multiplied by the port count. They prefer HTTPS when authorised.

## Private and reserved addresses

Private or reserved address access is denied by default. Enabling `allow_private_addresses` is an explicit policy decision and should be limited to controlled test environments.

## Configuration example

```yaml
schema_version: 1

scope:
  targets:
    - "acme-bank.example"
  excluded:
    - "internal.acme-bank.example"
    - "payments.acme-bank.example"
  ports: [80, 443]
  allow_private_addresses: false

rate_limit:
  requests_per_second: 2
  max_concurrent: 3
  budget: 1000
```

`schema_version: 1` identifies the configuration contract. New files should declare it explicitly. Existing unversioned files are treated as legacy version 1; unsupported or malformed versions are rejected before any scan or network activity.

`logging` is not a configuration key. Earlier releases accepted a `logging.level` and `logging.structured` block that nothing read; the schema no longer defines it, and a file that still contains a `logging` block loads with that block ignored. Sh4q prints directly and imports no logging module, so there is no log level to set.

## Certificate-transparency sources

Which CT services a scan contacts is declared, not fixed:

```yaml
certificate_transparency:
  sources: ["certspotter", "crt.sh", "crt.name"]   # the default
```

Setting `sources: []` skips the stage entirely. That is worth doing when the target is already a subdomain: certificate transparency searches for subdomains *of the target*, so it hunts for sub-subdomains that rarely exist, while costing minutes and a disclosure to every configured service.

All three sources are default because provider failure is the normal case. The default set is disclosed before the scan runs (see the pre-scan third-party list), so the third party is never a surprise. Narrowing the list is the disclosure control in the other direction: each source is another party that learns which domain you are interested in, and narrowing it is your decision rather than a property of the code. An unknown name is rejected when the config loads, before any network activity.

## Why scope matters

Reconnaissance can leave your authorised target without you noticing:

1. **Permission** — written authorisation normally covers specific domains, addresses, ports, and dates. It does not automatically cover every service a target links to.
2. **Third parties** — contacting a payment processor, cloud service, or identity provider can create alerts or complaints for an organisation that never agreed to the test.
3. **Accountability** — a client or teammate may ask exactly what was contacted. A recorded scope decision, failure, and scan ID is stronger than reconstructing the answer from shell history.

Sh4q cannot grant legal permission. It provides technical guardrails and a record of its decisions; the operator must still confirm the engagement rules.

## Authorised-use boundary

Sh4q is for targets you own or are explicitly permitted to assess. See [Authorized Use](authorized-use.md) for the legal and ethical obligations, and [Threat Model](threat-model.md) for the security assumptions.


