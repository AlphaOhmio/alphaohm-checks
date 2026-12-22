// SPF record checker: reads a domain's SPF record, follows its include: and redirect= chain,
// counts DNS lookups against the limit of 10 (RFC 7208 §4.6.4) and explains what it finds.
// The same logic as https://alphaohm.io/tools/spf-checker/.

import { OverBudget } from "./net.js";

const MAX_INCLUDE_QUERIES = 20;
const LOOKUP_LIMIT = 10;
const VOID_LIMIT = 2;

const isSpf = (r) => { const t = r.trim().toLowerCase(); return t === "v=spf1" || t.startsWith("v=spf1 "); };

function termInfo(raw) {
  const qualifier = "+-~?".includes(raw[0]) ? raw[0] : "+";
  const body = raw.replace(/^[+\-~?]/, "");
  const lower = body.toLowerCase();
  const name = lower.split(/[:=/]/)[0];
  const target = /^(include:|redirect=|exists:)/.test(lower) ? body.slice(body.search(/[:=]/) + 1) : null;
  const counts = ["include", "redirect", "a", "mx", "ptr", "exists"].includes(name);
  return { text: raw, qualifier, name, target, counts };
}

/**
 * analyzeSpf(domain, dns) → { domain, status, record, records, lookups, voidLookups, issues, tree }
 * status: "ok" | "none" | "multiple" | "error". issues: [{ level: "error" | "warning", text }].
 */
export async function analyzeSpf(domain, dns) {
  const issues = [];
  const state = { queries: 0, lookups: 0, voids: 0, seen: new Set([domain.toLowerCase()]), capped: false };

  const top = await dns(domain, "TXT");
  if (top.status === "error") return { domain, status: "error", issues: [] };
  if (top.status === "nxdomain") return { domain, status: "nxdomain", issues: [] };
  const records = top.records.filter(isSpf);
  if (!records.length) {
    issues.push({ level: "error", text: `${domain} has no SPF record, so email providers can't tell which servers may send email as it.` });
    return { domain, status: "none", records, issues, lookups: 0, voidLookups: 0 };
  }
  if (records.length > 1) {
    issues.push({ level: "error", text: `${domain} has ${records.length} SPF records. A domain must have exactly one; with more, SPF fails for all its email. Merge them into one record.` });
    return { domain, status: "multiple", records, issues, lookups: 0, voidLookups: 0 };
  }

  async function walk(name, record, depth) {
    const node = { domain: name, record, terms: [] };
    for (const raw of record.split(/\s+/).slice(1).filter(Boolean)) {
      const t = termInfo(raw);
      if (t.counts) state.lookups += 1;
      const term = { ...t };
      if ((t.name === "include" || t.name === "redirect") && t.target && !t.target.includes("%")) {
        const target = t.target.toLowerCase().replace(/\.$/, "");
        if (state.seen.has(target) || depth >= 10) {
          term.note = "already counted above";
        } else if (state.queries >= MAX_INCLUDE_QUERIES) {
          state.capped = true;
          term.note = "not followed (too many lookups to check)";
        } else {
          state.seen.add(target);
          state.queries += 1;
          const ans = await dns(target, "TXT");
          const sub = ans.status === "ok" ? ans.records.filter(isSpf) : [];
          if (ans.status === "nxdomain" || ans.status === "noanswer") state.voids += 1;
          if (ans.status === "error") term.note = "lookup failed; try again";
          else if (sub.length !== 1) {
            term.note = sub.length ? "has more than one SPF record" : "has no SPF record";
            issues.push({ level: "error", text: `${t.text} points at ${target}, which ${term.note}. That makes SPF fail for all of ${domain}'s email (a "permerror").` });
          } else {
            term.child = await walk(target, sub[0], depth + 1);
          }
        }
      }
      node.terms.push(term);
    }
    return node;
  }

  let tree;
  try {
    tree = await walk(domain, records[0], 0);
  } catch (err) {
    if (err instanceof OverBudget) return { domain, status: "error", issues: [] };
    throw err;
  }

  const topTerms = tree.terms;
  const all = topTerms.find((t) => t.name === "all");
  const redirect = topTerms.some((t) => t.name === "redirect");
  if (all?.qualifier === "+") issues.push({ level: "error", text: "The record ends in +all, which tells email providers to accept email from any server in the world. Change it to ~all or -all." });
  else if (all?.qualifier === "?") issues.push({ level: "warning", text: "The record ends in ?all (neutral), which gives no protection against other senders. Change it to ~all or -all." });
  else if (!all && !redirect) issues.push({ level: "warning", text: "The record has no 'all' at the end, so senders it doesn't list are treated as neutral. Add ~all or -all." });
  if (topTerms.some((t) => t.name === "ptr")) issues.push({ level: "warning", text: "The 'ptr' rule is deprecated, slow and ignored by some providers. Remove it." });
  if (state.lookups > LOOKUP_LIMIT) {
    issues.push({ level: "error", text: `The record needs ${state.lookups} DNS lookups${state.capped ? " or more" : ""}; the limit is ${LOOKUP_LIMIT}. Past the limit, many providers treat SPF as failed, which can send your real email to spam. Remove services you no longer use, or ask your providers for a shorter include.` });
  }
  if (state.voids > VOID_LIMIT) issues.push({ level: "error", text: `${state.voids} includes point at names that don't exist; more than ${VOID_LIMIT} makes SPF fail.` });
  if (records[0].length > 450) issues.push({ level: "warning", text: `The record is ${records[0].length} characters long. Some DNS providers and receivers struggle with long records; consider removing unused includes.` });

  return { domain, status: "ok", record: records[0], records, lookups: state.lookups, lookupsCapped: state.capped,
    voidLookups: state.voids, issues, tree };
}
