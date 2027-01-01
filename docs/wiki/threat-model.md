# Threat Model

Sh4q is a policy-controlled reconnaissance and evidence tool. It is not a vulnerability scanner, exploitation framework, broad port scanner, or guaranteed-complete attack-surface platform. This document describes the trust boundaries and security assumptions of the v1 architecture.

## Trust assumptions

- The operator runs Sh4q on **their own machine**, against targets they own or are explicitly permitted to assess.
- The operator confirms the engagement rules (scope, dates, authorisation) before running a scan. Sh4q cannot grant legal permission.
- The local machine and its filesystem are trusted: the default database (`./sh4q-output/sh4q.db`) and reports are stored with `0o700`/`0o600` file semantics on the operator's own machine. Sh4q does not implement authentication or RBAC — there is no second operator to authorise.
- External tools (Subfinder, Katana, HTTPX, waybackurls) are operator-installed and operator-vetted. Their output is treated as **untrusted** until Sh4q validates it against scope.

## Trust boundaries

| Boundary | Control |
|---|---|
| Operator → target | Gate 1 authorises the initial target before anything runs |
| Discovered destination → asset | Gate 2 validates each discovered name, address, redirect before it becomes a trusted asset |
| External tool output → evidence | Raw output is retained as untrusted evidence; scope validation promotes it to the asset graph |
| Observation → report | Evidence is written before Gate 2 decides, so refusals are recorded outcomes, not silent drops |
| Scan data → export | Exports project the stored record; `--redact` masks secret-like query values and drops URL fragments in the exported file only |
| Scan data → operator machine | Database and reports may contain sensitive target data; must not be committed or shared without review |

## What Sh4q does not protect against

- **Legal exposure:** Sh4q records scope decisions, but the operator must confirm authorisation. A recorded refusal is not a defence.
- **Third-party retaliation:** contacting a payment processor, cloud service, or identity provider can create alerts or complaints for an organisation that never agreed to the test.
- **Incomplete coverage:** a scan is not proof that every asset was found. Results are bounded by configured limits (`max_names_resolved`, `max_hosts_probed`, `max_historical_urls`, rate limits, timeouts).
- **Shared/multi-operator deployment:** v1 is single-user. There is no operator authentication, no per-operator access control, and no read auditing. A shared deployment rewrites this threat model.

## Data handling

- Cookie **values are never recorded** — only cookie names and attributes — because a value is frequently a live session token and evidence is written to disk and included in exports.
- Technology matching is performed locally against responses already admitted by Sh4q. It does not create a second fingerprinting request.
- The disclosure ledger states how certainly Sh4q knows each third-party contact (`observed` vs `declared`). Declared rows are weaker evidence.
- Sigma detection rules are derived from measured stage rates and state what a defender could have seen; invisible stages (CT, Subfinder, URL history) get no rule because the target cannot log them.

See [Scope & Policy](scope-and-policy.md) for Gate 1 / Gate 2 behaviour, and [Known Limitations](limitations.md) for behaviours explicitly out of scope.


