# alphaohm-checks

Passive security checks for a domain, in plain JavaScript with no dependencies:

- **Quick check:** email spoofing protection (SPF, DMARC, DKIM, MTA-STS), HTTPS and the http→https redirect, browser security headers, and DNS settings (CAA, DNSSEC). You get a 0–100 score, an A–F grade, and plain-English findings.
- **SPF checker:** follows `include:` and `redirect=` chains, counts DNS lookups against the limit of 10 (RFC 7208 §4.6.4), and flags dead includes, duplicate records and weak endings (`+all`, `?all`, no `all`).
- **DMARC:** builds a record from a few choices, parses and explains an existing one, and looks up a domain's published record.

This is the code behind the free tools at [alphaohm.io](https://alphaohm.io/tools/): the [free check](https://alphaohm.io/check/), the [SPF checker](https://alphaohm.io/tools/spf-checker/) and the [DMARC generator](https://alphaohm.io/tools/dmarc-generator/).

It runs anywhere with `fetch`: Node 20+, Deno, Bun, Cloudflare Workers, and browsers (for the DMARC builder and parser). DNS lookups go over DNS-over-HTTPS (Cloudflare's resolver by default).

## Use it from a terminal

```bash
npx github:alphaohmio/alphaohm-checks example.com          # quick check, score and grade
npx github:alphaohmio/alphaohm-checks --spf example.com    # SPF lookups and problems
npx github:alphaohmio/alphaohm-checks --dmarc example.com  # DMARC record explained
npx github:alphaohmio/alphaohm-checks --json example.com   # full result as JSON
```

```
alphaohm.io: A (97/100). Strong: nothing important to fix

  ✗ [low] Upgrade alphaohm.io's email signing key to 2048-bit
  ✓ Only approved companies may issue certificates for your domain (CAA)
  ✓ Domain's DNS is signed (DNSSEC)
  ✓ SPF record lists who is allowed to send your email
  ✓ DMARC tells receivers to reject fake email from your domain
  ...
```

## Use it in code

```js
import { quickCheck, analyzeSpf, buildDmarc, parseDmarc, dohResolver, pageFetcher } from "alphaohm-checks";

const dns = dohResolver();
const result = await quickCheck("example.com", { dns, http: pageFetcher() });
console.log(result.grade, result.score, result.top?.title);

const spf = await analyzeSpf("example.com", dns);
console.log(spf.lookups, spf.issues);

const { name, value } = buildDmarc({ domain: "example.com", p: "quarantine", rua: "dmarc@example.com" });
// name: "_dmarc.example.com", value: "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"

parseDmarc("v=DMARC1; p=none").issues;
// [{ level: "warning", text: "p=none only monitors: it doesn't block fake email. ..." }, ...]
```

### What `quickCheck` returns

| Field | Meaning |
|---|---|
| `score`, `grade`, `label` | 0–100, A–F, and a one-line summary |
| `findings` | `{ id, severity, confidence, category, title, why }`, most severe first. Severities: `critical`, `high`, `medium`, `low`, `info` |
| `top` | The most important finding that isn't `info`, or `null` |
| `passes` | `{ id, category, title }` for what's set up well |
| `categories` | Per area (`email`, `https`, `web`, `dns`): the worst severity, how many fixes and optional improvements, whether anything passed, and `unchecked`: `true` when the area couldn't be judged because the site blocked the checker or was down |

Unchecked areas cost no points, so say so when you show the grade.

It throws `UnknownDomain` when the name doesn't exist in DNS, and `CheckFailed` when lookups fail and the grade wouldn't be trustworthy.

### Scoring

The score starts at 100 and loses points for each finding: critical 40, high 20, medium 8, low 3, info 0. The penalty is weighted by confidence: confirmed ×1, likely ×0.8, possible ×0.5. Any confirmed or likely high finding caps the score at 74, and any critical one at 49. Grades: A 90+, B 80+, C 70+, D 60+, F below 60.

### Bring your own DNS or HTTP

`quickCheck` and the analyzers take plain functions, so you can swap in your own resolver or test with fakes:

- `dns(name, type)` → `{ status: "ok" | "noanswer" | "nxdomain" | "error", records: string[] }`. Types used: `A`, `AAAA`, `NS`, `MX`, `TXT`, `CAA`, `DS`. TXT strings come already joined; MX records look like `"10 mx.example.com"`.
- `http(url, { follow })` → `{ status, url, headers, location, text }` (lower-case header names), or `null` when the site can't be reached or its certificate is broken. Cloudflare Workers answer with status 525 or 526 for a broken certificate and 520 to 524 for an outage; `quickCheck` understands those too.

`dohResolver({ endpoint, budget, timeoutMs })` and `pageFetcher({ userAgent, budget, timeoutMs })` are the built-in ones. Pass one shared `new Budget(40)` to both when you run inside a Cloudflare Worker, which may make at most 50 subrequests on the free plan. A full quick check needs at most about 30.

## What it doesn't check

Certificate details such as the expiry date (a broken certificate shows up only as HTTPS not working), old TLS versions, forgotten subdomains, and software with known vulnerabilities. Those need a real scanner. The full [AlphaOhm report](https://alphaohm.io/) covers them.

## Be a good neighbour

Every check is passive: ordinary DNS lookups and one ordinary visit to each address, the same as any visitor or mail server makes. Still, check only domains you own or manage, or have permission to check.

## Develop

```bash
node --test        # no install step: there are no dependencies
```

Issues and pull requests are welcome. Security reports: security@alphaohm.io.

## License

MIT © AlphaOhm LLC
