# Reading Observations

Virtual-host and directory discovery do not report what exists. They report how a server's response to a probe **differed from a baseline**, and leave the judgement to the operator. JavaScript extraction is a bounded, pattern-based read of already-authorised responses — it does not execute scripts, follow references, or render pages.

Neither label is a security finding. Each is an observation for the operator to judge.

## Output markers

| Marker | Meaning |
|---|---|
| `[!]` | An observation worth review |
| `[+]` | An authorised asset was stored |
| `[x]` | Gate 2 refused a destination — expected policy behaviour, not a failure |
| `[-]` | A negative result, or an error |
| `[~]` | Progress |

## Virtual hosts

A virtual-host probe sends a different `Host:` header to the **same** address. The baseline is the response the server gives for the scan target's own name. Each candidate is then compared against it.

| Label | Terminal marker | Meaning |
|---|---|---|
| `default_vhost_match` | `[-] vhost ... same as the default host` | The server returned the same response as the baseline. It is not configured for this name and fell through to its default site. Not interesting. |
| `candidate_observation` | `[!] VHOST ... responds differently to this name` | The server answered this name differently, which is consistent with a separate virtual host being configured. Worth a look. |

`candidate_observation` is not proof. A different response can also come from an error page, a redirect, a load balancer, or content that varies per request. Sh4q reports the difference it measured and stops there.

Virtual-host discovery requires `--vhosts <candidates-file>` or `--vhosts-from-scan SCAN_ID` (which implies the stage). It probes at most one request per second, is capped at 500 candidates, and draws on the same `rate_limit.budget` as every other stage.

## Directory paths

A directory probe requests a path and compares the response to two baselines: the site root, and a **randomly generated path that cannot exist**, which reveals what this particular server's "not found" looks like.

| Label | Terminal marker | Meaning |
|---|---|---|
| `not_found_match` | `[-] path ... matches this server's not-found response` | The response matched the not-found baseline, repeated the root page (a soft 404), or carried the same error status. The path is absent. |
| `candidate_observation` | `[!] PATH ... distinct response` | The response differed from both baselines. Something is there. |

The random-path baseline matters: comparing only against the site root would label every ordinary 404 as a candidate, because a 404 page never looks like a homepage.

A `not_found_match` stays in the evidence record — it is part of what was probed — but does not become a scan asset. That is why the evidence count and the asset count differ.

Directory discovery requires `--directories <wordlist-file>`. It probes at most one request per second, is capped at 200 candidates, and draws on the same `rate_limit.budget` as every other stage.

## JavaScript extraction

Extraction is a bounded, pattern-based read of already-authorised responses. It does not execute scripts, follow references, or render pages, and what it finds reflects that:

- References come from HTML and inline script text up to a byte ceiling, so a large page is sampled rather than read in full.
- A reference is lifted out of surrounding syntax, so trailing punctuation and JavaScript escapes are trimmed from it. One real scan produced 26 values carrying the escape from their own string literal.
- URL-shaped strings in a bundle are extracted whether or not they are endpoints. Minified libraries carry their own test vectors, and values like `http://a` or `https://a@b` are observations of text, not destinations.
- `secret_like_pattern` matches shapes, not secrets. A deliberately vulnerable application will produce planted matches, and a real one may produce none.
- Every reference is authorised before it becomes an asset. The listing marks which were refused.

List JavaScript observations:

```bash
sh4q results --latest --type javascript
```

Narrow the view to script files, endpoint references, or secret-like pattern indicators:

```bash
sh4q results --latest --type javascript --js-kind script_url
sh4q results --latest --type javascript --js-kind endpoint_reference
sh4q results --latest --type javascript --js-kind xhr_endpoint
sh4q results --latest --type javascript --js-kind secret_like_pattern
```

These are passive, unverified observations. Sh4q does not execute JavaScript, validate credentials, or automatically request extracted URLs.

Katana (runtime-loaded JavaScript and XHR discovery) requires `--katana` and is bounded: crawl depth, duration, response size, retries, and redirects. Only same-scope HTTP(S) URLs are retained, and Katana is not enabled by the `web` or `full` profiles.

## Stage statuses and partial results

`sh4q show` ends with a Stages table, and its STATUS column is the durable record of what each stage did:

| Status | Meaning |
|---|---|
| `completed` | The stage ran to the end and kept everything it found. |
| `truncated` | A bound cut it short. It kept what it had and recorded how much it never reached. |
| `retry_exhausted` | A stage reported a transient failure on every attempt. Results from attempts are kept. |
| `timeout_exhausted` | The stage deadline fired on every attempt, and the stage retries on timeout. |
| `timeout` | The deadline fired and this stage does not retry on timeout. |
| `error` | The stage raised. Generic exceptions are never retried. |
| `skipped` | Preflight refused to run the stage, usually a missing dependency. |
| `interrupted` | The scan was interrupted while this stage was running. Unfinished events stay recoverable. |
| `cleanup_error` | The stage finished, but releasing its resources failed. Results unaffected. |

Only `completed` means the whole stage. `truncated` and `retry_exhausted` both carry real results — a truncated stage is not a failed one, and reading its FINDINGS as zero would be wrong. What it does mean is that the stage did not see everything it was asked to, so absence from the results is not evidence of absence on the target.

Two stages do not preserve partial results, deliberately:

- `javascript-extraction` has a single awaitable step, so either it completes or there is nothing to keep.
- `httpx-fingerprint` is one external process bounded by its own shorter timeout, already reported as an adapter execution failure.

A stage cut off at its deadline keeps what it completed rather than discarding it. `discovered-dns`, `discovered-http`, `vhost-discovery`, `directory-discovery`, `http`, `ct`, and `javascript-bundles` all do this. `discovered-dns`, `discovered-http`, and `directory-discovery` additionally report how much they never got to: names never queried, hosts never contacted, candidates never probed.


