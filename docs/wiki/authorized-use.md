# Authorized Use

Sh4q helps security learners and practitioners map domains they **own or are authorised to test**. Use it only for targets you own or are explicitly permitted to assess.

## Before you run a scan

1. **Confirm written authorisation.** Written authorisation normally covers specific domains, addresses, ports, and dates. It does not automatically cover every service a target links to.
2. **Confirm program scope and disclosure rules.** If you are testing under a bug-bounty program, verify the target's current program scope and disclosure rules before running or publishing a scan.
3. **Do not touch third parties unnecessarily.** Contacting a payment processor, cloud service, or identity provider can create alerts or complaints for an organisation that never agreed to the test. Sh4q's scope gates (Gate 1 and Gate 2) and redirect validation help you stay inside authorised boundaries, but the final decision is yours.
4. **Use a lab domain when learning.** If you are new to reconnaissance, start with a domain you own:

   ```bash
   sh4q scan lab.example
   ```

## What Sh4q provides

Sh4q provides **technical guardrails and a record of its decisions**:

- Gate 1 authorises the target before anything runs.
- Gate 2 validates each discovered destination before it becomes a trusted asset.
- Every observation is written to evidence before Gate 2 decides, so refusals are recorded outcomes, not silent failures.
- Every asset knows which tool or stage found it (provenance).
- Failures, stage timings, request metrics, and evidence counts are stored and reportable.

## What Sh4q does not provide

- **Legal permission.** Sh4q cannot grant authorisation. A recorded scope decision is not a substitute for written permission from the target owner.
- **A vulnerability scan.** Sh4q is discovery-only: DNS, HTTP, certificate-transparency, optional Subfinder, optional HTTPX, and bounded JavaScript/URL-history/virtual-host/directory discovery. It does not test for vulnerabilities or exploit anything.
- **Guaranteed completeness.** A scan is not proof that every asset was found. Results are bounded by configured limits.

## Responsibilities of the operator

| Responsibility | Why it matters |
|---|---|
| Confirm scope and dates | Authorisation covers specific targets, not everything a target links to |
| Respect disclosure rules | Publishing scan results may violate program policy |
| Review exports before sharing | The database and reports may contain sensitive target data |
| Treat refusals as expected | A Gate 2 `[x]` is policy working as designed, not a failure |
| Use mature tools for breadth | For maximum collection breadth or active testing, use specialist tools such as reconFTW alongside Sh4q |

## Sh4q's role

> Sh4q does not make specialist tools unnecessary. It makes the combined result easier to understand, safer to review, and easier to hand to someone else.

Use reconFTW or other specialist tools when maximum collection breadth is the goal. Use Sh4q when you need to understand what was contacted, why it was accepted, what failed, and which observations are supported by recorded data.

## Example boundary

Imagine a fictional bank gives you written permission to assess `*.acme-bank.example` and a specific public network range, while excluding `internal.acme-bank.example` and a payment processor. A typical workflow can produce names outside that boundary or follow a redirect to a third party. With Sh4q, place the approved targets and exclusions in a configuration file:

```yaml
schema_version: 1

scope:
  targets:
    - "acme-bank.example"
  excluded:
    - "internal.acme-bank.example"
    - "payments.acme-bank.example"
  ports: [80, 443]
```

Then run only the explicitly authorised workflow:

```bash
sh4q scan acme-bank.example --sub --httpx --config config/acme-bank.yaml
```

If a reviewer asks "what did the scan contact?", the scan ID, evidence index, failures, and request metrics provide an answer instead of a guess. This is an illustrative example only — use real targets only with written permission.

## Disclaimer

This is an illustrative example only; use real targets only with written permission. Sh4q is released under the MIT License and is provided as-is, without warranty. See the [LICENSE](https://github.com/Cyber-Freak999/Sh4q/blob/main/LICENSE) and [SECURITY policy](https://github.com/Cyber-Freak999/Sh4q/blob/main/SECURITY.md).


