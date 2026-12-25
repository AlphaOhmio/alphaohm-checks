#!/usr/bin/env node
// alphaohm-check: run the quick check, the SPF checker or the DMARC checker from a terminal.
import { analyzeDmarc, analyzeSpf, cleanDomain, dohResolver, orgDomain, pageFetcher, quickCheck, CheckFailed, UnknownDomain } from "../src/index.js";

const HELP = `Usage: alphaohm-check [--spf | --dmarc] [--json] <domain>

  (no option)  Quick check: email spoofing protection, HTTPS, browser security
               headers and DNS settings, with a score and an A-F grade
  --spf        Follow the SPF record's includes and count DNS lookups
  --dmarc      Read and explain the DMARC record
  --json       Print the full result as JSON

Only check domains you own or manage, or have permission to check.
Every check is passive: ordinary DNS lookups and page visits.`;

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("-")));
const domain = cleanDomain(args.find((a) => !a.startsWith("-")));
if (flags.has("-h") || flags.has("--help") || !domain) {
  console.log(HELP);
  process.exit(domain || flags.has("-h") || flags.has("--help") ? 0 : 2);
}
const json = flags.has("--json");
const dns = dohResolver();
const icon = { error: "✗", warning: "!", info: "·" };
const print = (issues) => { for (const i of issues) console.log(`  ${icon[i.level]} ${i.text}`); };

try {
  if (flags.has("--spf")) {
    const r = await analyzeSpf(domain, dns);
    if (json) console.log(JSON.stringify(r, null, 2));
    else {
      if (r.status === "error") throw new CheckFailed("DNS lookups failed");
      if (r.status === "nxdomain") throw new UnknownDomain(domain);
      if (r.record) console.log(`${r.record}\n\nDNS lookups: ${r.lookups}${r.lookupsCapped ? "+" : ""} of 10`);
      if (r.issues.length) print(r.issues);
      else console.log("  ✓ No problems found");
    }
  } else if (flags.has("--dmarc")) {
    const r = await analyzeDmarc(domain, dns, { orgDomain: orgDomain(domain) });
    if (json) console.log(JSON.stringify(r, null, 2));
    else {
      if (r.status === "error") throw new CheckFailed("DNS lookups failed");
      if (r.record) console.log(`${r.record}${r.from !== domain ? `\n(from ${r.from})` : ""}\n`);
      if (r.issues.length) print(r.issues);
      else console.log("  ✓ No problems found");
    }
  } else {
    const r = await quickCheck(domain, { dns, http: pageFetcher() });
    if (json) console.log(JSON.stringify(r, null, 2));
    else {
      console.log(`${domain}: ${r.grade} (${r.score}/100). ${r.label}\n`);
      for (const f of r.findings) console.log(`  ${f.severity === "info" ? "·" : "✗"} [${f.severity}] ${f.title}`);
      for (const p of r.passes) console.log(`  ✓ ${p.title}`);
      for (const c of r.categories) if (c.unchecked) console.log(`  ? ${c.name}: couldn't check, the site didn't show us its page`);
      console.log("\nNot checked here: certificate validity and expiry, old TLS versions, subdomains, software versions.");
    }
  }
} catch (err) {
  if (err instanceof UnknownDomain) console.error(`${domain} doesn't exist in DNS. Check the spelling.`);
  else if (err instanceof CheckFailed) console.error(`The check couldn't finish (${err.message}). Try again in a minute.`);
  else throw err;
  process.exit(1);
}
