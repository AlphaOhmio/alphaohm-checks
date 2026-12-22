// Network helpers built on fetch, so they run in Node 20+, Deno, Bun, browsers (DNS only)
// and Cloudflare Workers. Every outgoing request can go through a Budget: Workers on the free
// plan may make at most 50 subrequests per invocation (redirects a fetch follows count too).

export const USER_AGENT = "alphaohm-checks/0.1 (+https://github.com/alphaohmio/alphaohm-checks)";
export const DOH = "https://cloudflare-dns.com/dns-query";
const TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };
const BODY_LIMIT = 64 * 1024;

export class OverBudget extends Error {}

export class Budget {
  constructor(max = Infinity) {
    this.max = max;
    this.used = 0;
  }
  take() {
    if (this.used >= this.max) throw new OverBudget("subrequest budget used up");
    this.used += 1;
  }
}

/** TXT data from DNS-over-HTTPS JSON: one or more quoted strings, joined. */
export function txtValue(data) {
  const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(["\\])/g, "$1"));
  return parts.length ? parts.join("") : data;
}

/**
 * DNS lookups through a DNS-over-HTTPS JSON API (Cloudflare's by default; Google's
 * https://dns.google/resolve works too).
 * query(name, type) → { status: "ok" | "noanswer" | "nxdomain" | "error", records: string[] }
 */
export function dohResolver({ budget = new Budget(), fetchFn = fetch, timeoutMs = 6000, endpoint = DOH } = {}) {
  return async function query(name, type) {
    budget.take();
    try {
      const url = `${endpoint}?name=${encodeURIComponent(name)}&type=${type}`;
      const res = await fetchFn(url, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) return { status: "error", records: [] };
      const body = await res.json();
      if (body.Status === 3) return { status: "nxdomain", records: [] };
      if (body.Status !== 0) return { status: "error", records: [] };
      const records = (body.Answer || [])
        .filter((a) => a.type === TYPES[type])
        .map((a) => (type === "TXT" ? txtValue(a.data) : String(a.data).replace(/\.$/, "")));
      return { status: records.length ? "ok" : "noanswer", records };
    } catch (err) {
      if (err instanceof OverBudget) throw err;
      return { status: "error", records: [] };
    }
  };
}

/**
 * Ordinary page visits. get(url, { follow }) → { status, url, headers (lower-case keys), location, text }
 * or null when the site can't be reached (including an HTTPS certificate the runtime rejects).
 * Reads at most 64 KB of the page.
 */
export function pageFetcher({ budget = new Budget(), fetchFn = fetch, timeoutMs = 8000, userAgent = USER_AGENT } = {}) {
  return async function get(url, { follow = true } = {}) {
    budget.take();
    let res;
    try {
      res = await fetchFn(url, {
        redirect: follow ? "follow" : "manual",
        headers: { "User-Agent": userAgent, Accept: "text/html,*/*;q=0.8" },
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      if (err instanceof OverBudget) throw err;
      return null;
    }
    const headers = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    const text = follow ? await readSome(res) : (await res.body?.cancel(), "");
    return { status: res.status, url: res.url || url, headers, location: headers.location || null, text };
  };
}

async function readSome(res) {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (size < BODY_LIMIT) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.length;
    }
  } catch {
    // a page that stops halfway is still useful for what we read from it
  } finally {
    reader.cancel().catch(() => {});
  }
  const all = new Uint8Array(Math.min(size, BODY_LIMIT));
  let at = 0;
  for (const c of chunks) {
    const piece = c.subarray(0, all.length - at);
    all.set(piece, at);
    at += piece.length;
    if (at >= all.length) break;
  }
  return new TextDecoder().decode(all);
}
