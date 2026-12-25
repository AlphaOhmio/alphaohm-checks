// The AlphaOhm quick check: passive checks of a domain's email spoofing protection
// (SPF, DMARC, DKIM, MTA-STS), HTTPS, browser security headers and DNS settings (CAA, DNSSEC),
// with a 0-100 score and an A-F grade. The same checks, severities and scoring as the free
// check at https://alphaohm.io/check/.
//
// Everything here is passive: ordinary DNS lookups and ordinary page visits (one per address),
// the same as any visitor or mail server makes. It does not check certificate validity or
// expiry, old TLS versions, subdomains, or software versions.
//
// quickCheck(domain, { dns, http }): dns(name, type) and http(url, opts) come from net.js,
// or bring your own with the same shape (see the README).

import { parseTags } from "./dmarc.js";
import { OverBudget } from "./net.js";

export const SEV = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const PENALTY = { info: 0, low: 3, medium: 8, high: 20, critical: 40 };
const CONFIDENCE_WEIGHT = { confirmed: 1, likely: 0.8, possible: 0.5 };
const GRADES = [[90, "A"], [80, "B"], [70, "C"], [60, "D"], [0, "F"]];
export const LABELS = {
  A: "Strong: nothing important to fix",
  B: "Solid, with a few improvements available",
  C: "Needs attention: some important fixes",
  D: "Significant gaps to close",
  F: "Urgent fixes needed",
};
// Some findings never count for more than this severity.
const CAPS = {
  "web.missing_headers": "low",
  "email.mta_sts.missing": "info",
  "email.dkim.not_found": "info",
  "dns.caa_missing": "info",
  "dns.dnssec_off": "info",
};

export const CATEGORIES = [
  ["email", "Email spoofing protection"],
  ["https", "HTTPS"],
  ["web", "Website security settings"],
  ["dns", "DNS settings"],
];
export const NOT_CHECKED = [
  "Whether your HTTPS certificate is valid, when it expires, and old encryption versions",
  "Forgotten subdomains that someone else could take over",
  "Software versions with known vulnerabilities (WordPress, web servers)",
];

const PROVIDERS = [
  ["google.com", "Google Workspace"], ["googlemail.com", "Google Workspace"],
  ["mail.protection.outlook.com", "Microsoft 365"], ["outlook.com", "Microsoft 365"],
  ["zoho.", "Zoho Mail"], ["protonmail.ch", "Proton Mail"], ["secureserver.net", "GoDaddy"],
  ["emailsrvr.com", "Rackspace"], ["messagingengine.com", "Fastmail"], ["mimecast.com", "Mimecast"],
  ["pphosted.com", "Proofpoint"], ["icloud.com", "iCloud Mail"], ["titan.email", "Titan"],
  ["ionos.", "IONOS"], ["ovh.net", "OVH"],
];
const PROVIDER_SELECTORS = {
  "Google Workspace": ["google"],
  "Microsoft 365": ["selector1", "selector2"],
  "Zoho Mail": ["zoho", "zmail"],
  "Proton Mail": ["protonmail", "protonmail2"],
  "Fastmail": ["fm1", "fm2"],
};
// Fewer than the engine probes, to stay inside the subrequest budget.
const COMMON_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "dkim", "resend"];
const MAX_DKIM_PROBES = 8;
const MAX_SPF_LOOKUPS = 10;

const SECURITY_HEADERS = {
  "strict-transport-security": "Strict-Transport-Security (HSTS)",
  "content-security-policy": "Content-Security-Policy",
  "x-content-type-options": "X-Content-Type-Options",
  "x-frame-options": "X-Frame-Options",
  "referrer-policy": "Referrer-Policy",
};
const PLATFORMS = [
  ["Wix", (p) => "x-wix-request-id" in p.headers || p.text.includes("static.wixstatic.com")],
  ["Squarespace", (p) => (p.headers.server || "").toLowerCase().includes("squarespace") || p.text.includes("static1.squarespace.com")],
  ["Shopify", (p) => "x-shopid" in p.headers || p.text.includes("cdn.shopify.com")],
  ["Webflow", (p) => p.text.includes("data-wf-site")],
  ["GoDaddy Website Builder", (p) => p.text.includes("img1.wsimg.com")],
  ["Weebly", (p) => p.text.includes("weebly.com") && p.text.includes("editmysite")],
];

// Plain-English titles and explanations.
const TEXT = {
  "email.spf.missing": (d) => [`Add an SPF record so others can't easily send email as ${d}`,
    "SPF is a public list of the services allowed to send email for your domain. Without it, email providers have no way to tell real email from fakes."],
  "email.spf.multiple": (d) => [`Merge ${d}'s duplicate SPF records into one`,
    "A domain must have exactly one SPF record. With two or more, email providers treat SPF as broken and some will reject or junk your real email."],
  "email.spf.permissive": (d, p) => [`Tighten ${d}'s SPF record (it currently allows anyone)`,
    `Your SPF record ends in '${p.qualifier}', which tells email providers to accept mail from any server in the world as ${d}.`],
  "email.spf.no_all": (d) => [`Finish ${d}'s SPF record with an 'all' rule`,
    "Your SPF record lists your senders but never says what to do with everyone else, so unknown senders are treated as neutral instead of suspicious."],
  "email.spf.too_many_lookups": (d, p) => [`Simplify ${d}'s SPF record (too many lookups)`,
    `SPF allows at most 10 DNS lookups. Yours needs ${p.lookups}, so many email providers treat it as broken, which can send your real email to spam.`],
  "email.spf.ptr": (d) => [`Remove the outdated 'ptr' rule from ${d}'s SPF record`, "The 'ptr' rule is deprecated, slow, and ignored by some email providers."],
  "email.dmarc.missing": (d, p) => [`Stop scammers from sending email as ${d} (add DMARC)`, p.hasMail
    ? `Right now anyone can send email that appears to come from @${d}, for example a fake invoice to your customers. DMARC tells Gmail, Outlook and others to block or junk those fakes.`
    : "This domain doesn't send email, but scammers can still forge it. A strict DMARC record tells email providers to reject anything claiming to come from it."],
  "email.dmarc.multiple": (d) => [`Remove duplicate DMARC records for ${d}`, "There must be exactly one DMARC record. With several, email providers ignore DMARC entirely."],
  "email.dmarc.invalid": (d) => [`Fix ${d}'s DMARC record (it isn't valid)`, "Your DMARC record is missing a valid policy (p=none, quarantine or reject), so email providers ignore it."],
  "email.dmarc.monitor_only": (d) => [`Turn on DMARC protection for ${d} (it's only monitoring)`,
    "Your DMARC record is set to p=none, which only watches; it doesn't block fake email from your domain. The protection starts at p=quarantine."],
  "email.dmarc.partial": (d, p) => [`Apply DMARC to all of ${d}'s email (currently ${p.pct}%)`, `Your DMARC policy only applies to ${p.pct}% of failing email, so some fakes still get through.`],
  "email.dmarc.subdomain_none": (d) => [`Protect ${d}'s subdomains with DMARC too`, `Your DMARC record sets sp=none, so scammers can still send as, for example, billing.${d}.`],
  "email.dmarc.no_reports": (d) => [`Get DMARC reports for ${d} (optional)`, "Your DMARC record doesn't ask for reports, so you can't see who is sending email as your domain."],
  "email.dkim.not_found": (d) => [`Check that ${d}'s outgoing email is signed (DKIM)`,
    "We checked the usual places and didn't find a DKIM signing key, but it may be set up under a name we can't see from outside."],
  "email.dkim.weak_key": (d, p) => [`Upgrade ${d}'s email signing key to 2048-bit`, `Your DKIM key is ${p.bits}-bit. Keys under 2048 bits are considered weak.`],
  "email.mta_sts.missing": (d) => [`Require encrypted delivery for email sent to ${d} (optional)`, "MTA-STS makes other mail servers use encryption when delivering to you. It's an advanced, optional improvement."],
  "tls.https_failed": (d) => [`Make ${d} load securely over HTTPS`,
    "Your website opens over plain http, but not over https: either HTTPS isn't set up, or its certificate isn't valid. Browsers label the site 'Not secure' or show a full-page warning."],
  "tls.one_name_failed": (d, p) => [`Fix HTTPS on ${p.host}`, `https://${p.other} works, but https://${p.host} doesn't load securely, so visitors who type that address see a warning or nothing at all.`],
  "web.no_https_redirect": (d) => [`Send visitors to the secure version of ${d}`, `Your site works over https, but visitors who type ${d} land on the insecure http version.`],
  "web.missing_headers": (d, p) => [`Add browser security settings to ${p.host}`,
    `Your website doesn't send some standard settings that tell browsers to block common attacks (missing: ${p.missing.join(", ")}). ${p.platform ? `Your site runs on ${p.platform}, which controls these, so this is mostly informational.` : "It's a low-risk improvement."}`],
  "dns.caa_missing": (d) => [`Choose which companies may issue certificates for ${d} (optional)`, "A CAA record limits which certificate companies can issue certificates for your domain."],
  "dns.dnssec_off": (d) => [`Turn on DNSSEC for ${d} (optional)`, "DNSSEC signs your domain's DNS records so they can't be forged. Many registrars offer it as a single switch."],
};

export class CheckFailed extends Error {}
export class UnknownDomain extends Error {}

class Out {
  constructor(domain) {
    this.domain = domain;
    this.findings = [];
    this.passes = [];
    this.unchecked = new Set(); // categories that couldn't be judged this time
  }
  find(id, severity, category, params = {}, confidence = "confirmed") {
    const cap = CAPS[id];
    if (cap && SEV[severity] > SEV[cap]) severity = cap;
    const [title, why] = TEXT[id](this.domain, params);
    this.findings.push({ id, severity, confidence, category, title, why });
  }
  ok(id, category, title) {
    this.passes.push({ id, category, title });
  }
}

export function score(findings) {
  let total = 100;
  for (const f of findings) total -= PENALTY[f.severity] * CONFIDENCE_WEIGHT[f.confidence];
  let s = Math.max(0, Math.round(total));
  const strong = findings.filter((f) => f.confidence !== "possible");
  if (strong.some((f) => f.severity === "critical")) s = Math.min(s, 49);
  else if (strong.some((f) => f.severity === "high")) s = Math.min(s, 74);
  return s;
}

export const grade = (s) => GRADES.find(([t]) => s >= t)[1];

export function orgDomain(domain) {
  const labels = domain.split(".");
  const twoLevel = new Set(["co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "co.jp"]);
  if (labels.length >= 3 && twoLevel.has(labels.slice(-2).join("."))) return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}

const isSpf = (r) => { const t = r.trim().toLowerCase(); return t === "v=spf1" || t.startsWith("v=spf1 "); };
const detectProvider = (hosts) => {
  for (const h of hosts) for (const [needle, name] of PROVIDERS) if (h.includes(needle)) return name;
  return null;
};

/** Count DNS-querying SPF terms, following include/redirect. null if the lookup cap was reached first. */
export async function spfLookups(dns, record, state = { queries: 0, seen: new Set(), capped: false }, depth = 0) {
  let n = 0;
  for (const term of record.split(/\s+/).slice(1)) {
    const t = term.replace(/^[+\-~?]/, "").toLowerCase();
    let target = null;
    if (t.startsWith("include:")) { n += 1; target = t.slice(8); }
    else if (t.startsWith("redirect=")) { n += 1; target = t.slice(9); }
    else if (["a", "mx", "ptr"].includes(t) || /^(a[:/]|mx[:/]|ptr:|exists:)/.test(t)) n += 1;
    if (target && !target.includes("%") && depth < 10 && !state.seen.has(target)) {
      state.seen.add(target);
      if (state.queries >= MAX_SPF_LOOKUPS) { state.capped = true; continue; }
      state.queries += 1;
      const ans = await dns(target, "TXT");
      const sub = ans.status === "ok" ? ans.records.find(isSpf) : null;
      if (sub) n += (await spfLookups(dns, sub, state, depth + 1)) ?? 0;
    }
  }
  return depth === 0 && state.capped && n <= 10 ? null : n;
}

async function dkimBits(p) {
  try {
    const der = Uint8Array.from(atob(p.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey("spki", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
    return key.algorithm.modulusLength ?? null;
  } catch {
    return null; // not RSA (e.g. Ed25519) or unreadable: no size concern
  }
}

async function emailChecks(dns, out) {
  const d = out.domain;
  const [mx, txt, dmarc, sts] = await Promise.all([
    dns(d, "MX"), dns(d, "TXT"), dns(`_dmarc.${d}`, "TXT"), dns(`_mta-sts.${d}`, "TXT"),
  ]);
  if ([mx, txt, dmarc].some((a) => a.status === "error")) throw new CheckFailed("email lookups failed");
  const mxHosts = mx.records.map((r) => (r.includes(" ") ? r.split(" ").slice(1).join(" ") : r));
  const nullMx = mxHosts.length === 1 && (mxHosts[0] === "" || mxHosts[0] === ".");
  const hasMail = mxHosts.length > 0 && !nullMx;
  const provider = detectProvider(mxHosts);
  if (!hasMail) out.ok("email.no_mail", "email", "This domain doesn't receive email");

  // SPF
  const spfs = txt.records.filter(isSpf);
  if (!spfs.length) out.find("email.spf.missing", "medium", "email");
  else if (spfs.length > 1) out.find("email.spf.multiple", "medium", "email");
  else {
    const rec = spfs[0];
    let allQ = null, redirect = false, ptr = false, problem = false;
    for (const t of rec.split(/\s+/).slice(1)) {
      const q = "+-~?".includes(t[0]) ? t[0] : "+";
      const body = t.replace(/^[+\-~?]/, "").toLowerCase();
      if (body === "all") allQ = q;
      else if (body.startsWith("redirect=")) redirect = true;
      else if (body === "ptr" || body.startsWith("ptr:")) ptr = true;
    }
    if (allQ === "+") { out.find("email.spf.permissive", "high", "email", { qualifier: "+all" }); problem = true; }
    else if (allQ === "?") { out.find("email.spf.permissive", "medium", "email", { qualifier: "?all" }); problem = true; }
    else if (allQ === null && !redirect) { out.find("email.spf.no_all", "medium", "email"); problem = true; }
    if (ptr) out.find("email.spf.ptr", "low", "email");
    const lookups = await spfLookups(dns, rec);
    if (lookups !== null && lookups > 10) { out.find("email.spf.too_many_lookups", "medium", "email", { lookups }); problem = true; }
    if (!problem) out.ok("email.spf", "email", "SPF record lists who is allowed to send your email");
  }

  // DMARC (falls back to the organisational domain for a subdomain, as receivers do)
  let recs = dmarc.records.filter((r) => r.trim().toLowerCase().startsWith("v=dmarc1"));
  if (!recs.length && orgDomain(d) !== d) {
    const parent = await dns(`_dmarc.${orgDomain(d)}`, "TXT");
    recs = parent.records.filter((r) => r.trim().toLowerCase().startsWith("v=dmarc1"));
  }
  if (!recs.length) out.find("email.dmarc.missing", hasMail ? "high" : "medium", "email", { hasMail });
  else if (recs.length > 1) out.find("email.dmarc.multiple", "medium", "email");
  else {
    const tags = parseTags(recs[0]);
    const p = (tags.p || "").toLowerCase();
    if (!["none", "quarantine", "reject"].includes(p)) out.find("email.dmarc.invalid", "medium", "email");
    else {
      if (p === "none") out.find("email.dmarc.monitor_only", "medium", "email");
      else {
        out.ok("email.dmarc", "email", `DMARC tells receivers to ${p} fake email from your domain`);
        const pct = Number.parseInt(tags.pct ?? "100", 10);
        if (pct < 100) out.find("email.dmarc.partial", "low", "email", { pct });
        if ((tags.sp || "").toLowerCase() === "none") out.find("email.dmarc.subdomain_none", "low", "email");
      }
      if (!("rua" in tags) && hasMail) out.find("email.dmarc.no_reports", "info", "email");
    }
  }

  if (!hasMail) return;

  // DKIM: the provider's own selectors first, then common ones
  const selectors = [...new Set([...(PROVIDER_SELECTORS[provider] || []), ...COMMON_SELECTORS])].slice(0, MAX_DKIM_PROBES);
  const keys = await Promise.all(selectors.map(async (sel) => {
    const ans = await dns(`${sel}._domainkey.${d}`, "TXT");
    if (ans.status !== "ok") return null;
    const rec = ans.records.join("");
    const p = parseTags(rec).p;
    if (!rec.includes("p=") || !p) return null;
    return { sel, bits: await dkimBits(p) };
  }));
  const found = keys.filter(Boolean);
  if (!found.length) out.find("email.dkim.not_found", "info", "email", { provider }, "possible");
  else {
    const weak = found.filter((k) => k.bits !== null && k.bits < 2048);
    if (weak.length) {
      const bits = Math.min(...weak.map((k) => k.bits));
      out.find("email.dkim.weak_key", bits < 1024 ? "medium" : "low", "email", { bits });
    } else out.ok("email.dkim", "email", "Outgoing email is digitally signed (DKIM)");
  }

  if (sts.status === "ok" && sts.records.some((r) => r.toLowerCase().startsWith("v=stsv1"))) {
    out.ok("email.mta_sts", "email", "Incoming email requires encrypted delivery (MTA-STS)");
  } else out.find("email.mta_sts.missing", "info", "email");
}

// Inside a Cloudflare Worker, fetch doesn't throw when a site can't be reached: it answers with one of
// these codes. 525 and 526: the secure connection failed (expired, wrong or untrusted certificate).
// 530: the name has no address. The rest: the server is down or not answering on that port.
const BAD_TLS = new Set([525, 526]);
const DOWN = new Set([520, 521, 522, 523, 524, 527]);
const opened = (page) => Boolean(page) && !BAD_TLS.has(page.status) && !DOWN.has(page.status) && page.status !== 530;

const hostOf = (url) => new URL(url).host;

async function webChecks(dns, http, out) {
  const d = out.domain;
  const www = `www.${d}`;
  const secure = await Promise.all([http(`https://${d}/`), http(`https://${www}/`)]);
  const [apex, wwwPage] = secure.map((p) => (opened(p) ? p : null));
  let page = apex || wwwPage;

  if (!page) {
    // Redirects aren't followed: one to the broken https address still shows there is a website.
    let plain = null;
    for (const host of [d, www]) {
      const p = await http(`http://${host}/`, { follow: false });
      if (opened(p)) { plain = p; break; }
    }
    const badTls = secure.some((p) => p && BAD_TLS.has(p.status));
    const down = secure.some((p) => p && DOWN.has(p.status));
    // The server is down and http only points at https: an outage, which says nothing about HTTPS.
    if (!badTls && down && !(plain && plain.status < 300)) {
      out.unchecked.add("https").add("web");
      return { website: true };
    }
    if (!badTls && !plain) {
      out.ok("web.none", "https", "No public website found on this domain");
      return { website: false };
    }
    out.find("tls.https_failed", "high", "https");
    return { website: true };
  }

  // One name works over HTTPS and the other doesn't: only matters if the other name exists in DNS.
  if (!apex || !wwwPage) {
    const [host, other] = apex ? [www, d] : [d, www];
    const [a, aaaa] = await Promise.all([dns(host, "A"), dns(host, "AAAA")]);
    if (a.status === "ok" || aaaa.status === "ok") out.find("tls.one_name_failed", "medium", "https", { host, other });
  }
  out.ok("tls.https", "https", "Your website has HTTPS switched on");

  // http:// → https:// redirect, followed by hand (up to 5 hops) so the first hop is visible.
  let url = `http://${d}/`;
  let reached = null;
  for (let hop = 0; hop < 5; hop += 1) {
    const r = await http(url, { follow: false });
    if (!r) break;
    if (r.status >= 300 && r.status < 400 && r.location) {
      url = new URL(r.location, url).href;
      if (url.startsWith("https://")) { reached = "https"; break; }
      continue;
    }
    // Only a page that really loads counts. "Access denied" (a site blocking this checker) or a server
    // error says nothing about what visitors get, so then the redirect is left out of the result.
    if (r.status >= 200 && r.status < 300) reached = "http";
    break;
  }
  if (reached === "http") out.find("web.no_https_redirect", "medium", "https");
  else if (reached === "https") out.ok("web.https_redirect", "https", "Visitors are automatically sent to the secure (https) site");

  // "Access denied", a bot check or an error page isn't the site: its headers belong to the firewall
  // or the error handler, so they say nothing about what visitors get.
  if (page.status < 200 || page.status >= 300) {
    out.unchecked.add("web");
    return { website: true };
  }

  const platform = PLATFORMS.find(([, test]) => { try { return test(page); } catch { return false; } })?.[0] ?? null;
  const missing = Object.keys(SECURITY_HEADERS).filter((h) => !(h in page.headers));
  if (missing.includes("x-frame-options") && (page.headers["content-security-policy"] || "").includes("frame-ancestors")) {
    missing.splice(missing.indexOf("x-frame-options"), 1);
  }
  if (missing.length) {
    let sev = missing.includes("strict-transport-security") || missing.length >= 3 ? "low" : "info";
    if (platform) sev = "info";
    out.find("web.missing_headers", sev, "web", { host: hostOf(page.url), platform, missing: missing.map((h) => SECURITY_HEADERS[h]) });
  } else out.ok("web.headers", "web", "Website sends modern browser security settings");
  if (platform) out.ok("web.platform", "web", `Website runs on ${platform}, which handles server security updates`);
  return { website: true };
}

async function dnsChecks(dns, out) {
  const d = out.domain;
  const [caa, ds] = await Promise.all([dns(d, "CAA"), dns(d, "DS")]);
  if (caa.status === "ok") out.ok("dns.caa", "dns", "Only approved companies may issue certificates for your domain (CAA)");
  else if (caa.status !== "error") out.find("dns.caa_missing", "info", "dns");
  if (ds.status === "ok") out.ok("dns.dnssec", "dns", "Domain's DNS is signed (DNSSEC)");
  else if (ds.status !== "error") out.find("dns.dnssec_off", "info", "dns");
}

/** Run the quick checks. Throws CheckFailed if the result wouldn't be trustworthy. */
export async function quickCheck(domain, { dns, http }) {
  const out = new Out(domain);
  // A name that doesn't exist in DNS is a typo, not an F.
  const exists = await dns(domain, "NS");
  if (exists.status === "nxdomain") throw new UnknownDomain(domain);
  if (exists.status === "error") throw new CheckFailed("DNS lookups failed");
  try {
    await Promise.all([emailChecks(dns, out), webChecks(dns, http, out), dnsChecks(dns, out)]);
  } catch (err) {
    if (err instanceof OverBudget) throw new CheckFailed("too many lookups");
    throw err;
  }
  const findings = out.findings.sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.id.localeCompare(b.id));
  const s = score(findings);
  const g = grade(s);
  const issues = findings.filter((f) => f.severity !== "info");
  const categories = CATEGORIES.map(([key, name]) => {
    const own = findings.filter((f) => f.category === key);
    const fixes = own.filter((f) => f.severity !== "info").length;
    const worst = own.reduce((w, f) => (w === null || SEV[f.severity] > SEV[w] ? f.severity : w), null);
    const passed = out.passes.some((p) => p.category === key);
    return { key, name, worst, fixes, optional: own.length - fixes, passed, unchecked: out.unchecked.has(key) };
  });
  return { domain, score: s, grade: g, label: LABELS[g], top: issues[0] || null, issues: issues.length,
    optional: findings.length - issues.length, findings, passes: out.passes, categories };
}
