// DMARC records: build one from a few choices (the logic behind
// https://alphaohm.io/tools/dmarc-generator/), parse one, and check a domain's published record.
// No dependencies and no network access except analyzeDmarc's DNS lookups, so buildDmarc and
// parseDmarc also run in the browser.

const EMAIL = /^[^\s@<>()",;:]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const POLICIES = ["none", "quarantine", "reject"];
const SAYS = {
  none: "Monitoring only: email that fails is still delivered, and you get reports. The safe first step.",
  quarantine: "Email that fails goes to the spam folder.",
  reject: "Email that fails is blocked. The strongest protection; use it once the reports show all your real email passing.",
};

/** "https://www.Example.com/path" → "example.com". */
export function cleanDomain(input) {
  return String(input || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "").replace(/\.$/, "");
}

/**
 * buildDmarc({ domain, p, sp, pct, rua, strict }) → { name, value, notes }
 * p, sp: "none" | "quarantine" | "reject" (sp left out when equal to p). pct: 1-100, used only
 * with an enforcing policy. rua: an email address for aggregate reports. strict: adkim=s, aspf=s.
 * name is the DNS name to publish the TXT record at; notes explain the choices in plain English.
 */
export function buildDmarc({ domain = "", p = "none", sp = "", pct = 100, rua = "", strict = false } = {}) {
  if (!POLICIES.includes(p)) throw new TypeError(`p must be one of ${POLICIES.join(", ")}`);
  if (sp && !POLICIES.includes(sp)) throw new TypeError(`sp must be one of ${POLICIES.join(", ")}`);
  const d = cleanDomain(domain);
  rua = String(rua || "").trim();
  pct = Number(pct);
  const parts = ["v=DMARC1", `p=${p}`];
  if (sp && sp !== p) parts.push(`sp=${sp}`);
  if (p !== "none" && pct >= 1 && pct < 100) parts.push(`pct=${Math.round(pct)}`);
  if (rua && EMAIL.test(rua)) parts.push(`rua=mailto:${rua}`);
  if (strict) parts.push("adkim=s", "aspf=s");

  const notes = [SAYS[p]];
  if (!rua) notes.push("Without a report address you can't see who sends email as your domain. Adding one is strongly recommended.");
  else if (!EMAIL.test(rua)) notes.push("The report address doesn't look like an email address, so it's left out.");
  else if (DOMAIN.test(d) && !rua.toLowerCase().endsWith(`@${d}`)) {
    notes.push(`Reports go to another domain, so that domain needs a record allowing it: ${d}._report._dmarc.${rua.split("@")[1]} with the value v=DMARC1; (most report services set this up for you).`);
  }
  if (strict) notes.push("Strict alignment needs an exact domain match; it can make email from services that send on your behalf fail. Most businesses should leave it off.");
  return { name: DOMAIN.test(d) ? `_dmarc.${d}` : "_dmarc", value: parts.join("; "), notes };
}

/** "v=DMARC1; p=reject; rua=mailto:a@b" → { v: "DMARC1", p: "reject", rua: "mailto:a@b" } (keys lower-case). */
export function parseTags(record) {
  const tags = {};
  for (const part of String(record).split(";")) {
    const i = part.indexOf("=");
    if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return tags;
}

export const isDmarc = (r) => /^v\s*=\s*dmarc1\s*(;|$)/i.test(String(r).trim());

/**
 * parseDmarc(record) → { valid, tags, policy, subdomainPolicy, pct, reports, issues }
 * issues: [{ level: "error" | "warning" | "info", text }], in plain English.
 */
export function parseDmarc(record) {
  const issues = [];
  const tags = parseTags(record);
  if (!isDmarc(record)) {
    issues.push({ level: "error", text: "The record must start with v=DMARC1, or email providers ignore it." });
    return { valid: false, tags, issues };
  }
  const policy = (tags.p || "").toLowerCase();
  if (!POLICIES.includes(policy)) {
    issues.push({ level: "error", text: "The record has no valid policy (p=none, p=quarantine or p=reject), so email providers ignore it." });
    return { valid: false, tags, issues };
  }
  const subdomainPolicy = (tags.sp || policy).toLowerCase();
  const pct = Number.parseInt(tags.pct ?? "100", 10);
  const reports = (tags.rua || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (policy === "none") issues.push({ level: "warning", text: "p=none only monitors: it doesn't block fake email. The protection starts at p=quarantine." });
  else if (Number.isFinite(pct) && pct < 100) issues.push({ level: "warning", text: `The policy only applies to ${pct}% of failing email, so some fakes still get through.` });
  if (policy !== "none" && subdomainPolicy === "none") issues.push({ level: "warning", text: "sp=none leaves subdomains unprotected, so scammers can still send as, for example, billing.yourdomain." });
  if (!POLICIES.includes(subdomainPolicy)) issues.push({ level: "error", text: `sp=${tags.sp} isn't a valid policy; use none, quarantine or reject.` });
  if (!reports.length) issues.push({ level: "info", text: "No rua= report address, so you can't see who sends email as your domain." });
  else if (reports.some((r) => !r.toLowerCase().startsWith("mailto:"))) issues.push({ level: "error", text: "Report addresses must start with mailto:." });
  return { valid: true, tags, policy, subdomainPolicy, pct, reports, issues };
}

/**
 * analyzeDmarc(domain, dns) → { domain, status, record, ...parseDmarc(record) }
 * status: "ok" | "none" | "multiple" | "error". Looks up _dmarc.<domain>; for a subdomain with
 * no record of its own, pass the organisational domain as orgDomain to check its record too.
 */
export async function analyzeDmarc(domain, dns, { orgDomain = null } = {}) {
  let ans = await dns(`_dmarc.${domain}`, "TXT");
  if (ans.status === "error") return { domain, status: "error", issues: [] };
  let records = (ans.records || []).filter(isDmarc);
  let from = domain;
  if (!records.length && orgDomain && orgDomain !== domain) {
    ans = await dns(`_dmarc.${orgDomain}`, "TXT");
    if (ans.status === "error") return { domain, status: "error", issues: [] };
    records = (ans.records || []).filter(isDmarc);
    from = orgDomain;
  }
  if (!records.length) {
    return { domain, status: "none", issues: [{ level: "error", text: `${domain} has no DMARC record, so anyone can send email that appears to come from it.` }] };
  }
  if (records.length > 1) {
    return { domain, status: "multiple", records, issues: [{ level: "error", text: `There are ${records.length} DMARC records. There must be exactly one; with several, email providers ignore DMARC entirely.` }] };
  }
  return { domain, status: "ok", from, record: records[0], ...parseDmarc(records[0]) };
}
