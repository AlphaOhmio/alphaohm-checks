// Run: node --test
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { Budget, OverBudget, dohResolver, txtValue } from "../src/net.js";
import { CheckFailed, UnknownDomain, grade, quickCheck, score, spfLookups } from "../src/check.js";

const dkimKey = (bits) =>
  generateKeyPairSync("rsa", { modulusLength: bits }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
const KEY_1024 = dkimKey(1024);
const KEY_2048 = dkimKey(2048);

/** zone: { "name TYPE": [records] | "nxdomain" | "error" }. Anything else: no answer. */
function fakeDNS(zone, { nxdomainByDefault = false } = {}) {
  const asked = [];
  const dns = async (name, type) => {
    asked.push(`${name} ${type}`);
    const v = zone[`${name} ${type}`];
    if (v === "nxdomain" || v === "error") return { status: v, records: [] };
    if (v) return { status: "ok", records: v };
    return { status: nxdomainByDefault ? "nxdomain" : "noanswer", records: [] };
  };
  dns.asked = asked;
  return dns;
}

const SECURE_HEADERS = {
  "strict-transport-security": "max-age=31536000",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};

/** sites: { url: { status, headers, location, text } | null }. Unknown URLs: unreachable. */
function fakeHTTP(sites) {
  return async (url, { follow = true } = {}) => {
    let r = sites[url];
    if (!r) return null;
    if (follow) {
      for (let i = 0; i < 5 && r && r.location; i += 1) {
        url = new URL(r.location, url).href;
        r = sites[url];
      }
      if (!r) return null;
    }
    return { status: r.status ?? 200, url, headers: r.headers || {}, location: r.location || null, text: r.text || "" };
  };
}

const STRONG_ZONE = {
  "good.example NS": ["ns1.dns.example"],
  "good.example MX": ["10 aspmx.l.google.com"],
  "good.example TXT": ["v=spf1 include:_spf.google.com -all"],
  "_spf.google.com TXT": ["v=spf1 include:_netblocks.google.com ~all"],
  "_dmarc.good.example TXT": ["v=DMARC1; p=reject; rua=mailto:d@good.example"],
  "google._domainkey.good.example TXT": [`v=DKIM1; k=rsa; p=${KEY_2048}`],
  "_mta-sts.good.example TXT": ["v=STSv1; id=1"],
  "good.example CAA": ['0 issue "letsencrypt.org"'],
  "good.example DS": ["2371 13 2 ABCD"],
};
const STRONG_SITES = {
  "https://good.example/": { headers: SECURE_HEADERS },
  "https://www.good.example/": { status: 301, location: "https://good.example/" },
  "http://good.example/": { status: 301, location: "https://good.example/" },
};

test("a well set-up domain scores 100 (A) with nothing to fix", async () => {
  const r = await quickCheck("good.example", { dns: fakeDNS(STRONG_ZONE), http: fakeHTTP(STRONG_SITES) });
  assert.equal(r.score, 100);
  assert.equal(r.grade, "A");
  assert.equal(r.top, null);
  assert.equal(r.issues, 0);
  assert.deepEqual(r.findings, []);
  assert.ok(r.categories.every((c) => c.passed && c.fixes === 0));
});

test("a 1024-bit DKIM key is a low finding, as in the engine (alphaohm.io scores 97)", async () => {
  const zone = { ...STRONG_ZONE, "google._domainkey.good.example TXT": [`v=DKIM1; k=rsa; p=${KEY_1024}`] };
  const r = await quickCheck("good.example", { dns: fakeDNS(zone), http: fakeHTTP(STRONG_SITES) });
  assert.equal(r.score, 97);
  assert.equal(r.top.id, "email.dkim.weak_key");
  assert.equal(r.top.severity, "low");
});

test("a neglected domain gets the engine's penalties and caps", async () => {
  const zone = { "bad.example NS": ["ns"], "bad.example MX": ["10 mx.bad.example"] };
  const sites = { "http://bad.example/": { headers: { server: "Apache" } } };
  const r = await quickCheck("bad.example", { dns: fakeDNS(zone), http: fakeHTTP(sites) });
  const ids = r.findings.map((f) => f.id);
  assert.deepEqual(ids.slice(0, 2).sort(), ["email.dmarc.missing", "tls.https_failed"]);
  assert.ok(ids.includes("email.spf.missing"));
  assert.ok(ids.includes("email.dkim.not_found") && ids.includes("dns.caa_missing") && ids.includes("dns.dnssec_off"));
  // 100 − 20 (DMARC) − 20 (HTTPS) − 8 (SPF) = 52 → F; info findings cost nothing
  assert.equal(r.score, 52);
  assert.equal(r.grade, "F");
  assert.equal(r.top.severity, "high");
  assert.equal(r.issues, 3);
  const email = r.categories.find((c) => c.key === "email");
  assert.deepEqual([email.worst, email.fixes, email.optional], ["high", 2, 2]);
  assert.equal(r.categories.find((c) => c.key === "dns").worst, "info");
});

test("HTTPS that works on one name only, and no http→https redirect", async () => {
  const zone = { ...STRONG_ZONE, "www.good.example A": ["192.0.2.1"] };
  const sites = { "https://good.example/": { headers: SECURE_HEADERS }, "http://good.example/": { status: 200 } };
  const r = await quickCheck("good.example", { dns: fakeDNS(zone), http: fakeHTTP(sites) });
  assert.deepEqual(r.findings.map((f) => [f.id, f.severity]), [["tls.one_name_failed", "medium"], ["web.no_https_redirect", "medium"]]);
  assert.match(r.findings[0].title, /www\.good\.example/);
  assert.equal(r.score, 84);
});

test("missing security headers are capped at low, and info on a hosted platform", async () => {
  const bare = { ...STRONG_SITES, "https://good.example/": { headers: {} } };
  let r = await quickCheck("good.example", { dns: fakeDNS(STRONG_ZONE), http: fakeHTTP(bare) });
  assert.deepEqual(r.findings.map((f) => [f.id, f.severity]), [["web.missing_headers", "low"]]);
  const wix = { ...STRONG_SITES, "https://good.example/": { headers: { "x-wix-request-id": "1" } } };
  r = await quickCheck("good.example", { dns: fakeDNS(STRONG_ZONE), http: fakeHTTP(wix) });
  assert.deepEqual(r.findings.map((f) => [f.id, f.severity]), [["web.missing_headers", "info"]]);
  assert.match(r.findings[0].why, /Wix/);
});

test("DMARC p=none, +all SPF and a domain without email", async () => {
  let zone = { ...STRONG_ZONE, "_dmarc.good.example TXT": ["v=DMARC1; p=none"], "good.example TXT": ["v=spf1 +all"] };
  let r = await quickCheck("good.example", { dns: fakeDNS(zone), http: fakeHTTP(STRONG_SITES) });
  assert.deepEqual(r.findings.filter((f) => f.severity !== "info").map((f) => f.id),
    ["email.spf.permissive", "email.dmarc.monitor_only"]);
  zone = { "nomail.example NS": ["ns"], "nomail.example TXT": ["v=spf1 -all"] };
  r = await quickCheck("nomail.example", { dns: fakeDNS(zone), http: fakeHTTP({}) });
  assert.deepEqual(r.findings.map((f) => [f.id, f.severity]).filter(([, s]) => s !== "info"), [["email.dmarc.missing", "medium"]]);
  assert.ok(r.passes.some((p) => p.id === "email.no_mail") && r.passes.some((p) => p.id === "web.none"));
});

test("SPF lookups are counted through includes, and capped", async () => {
  const zone = { "a.example TXT": ["v=spf1 include:b.example mx a ~all"], "b.example TXT": ["v=spf1 a mx ptr ~all"] };
  assert.equal(await spfLookups(fakeDNS(zone), "v=spf1 include:a.example ~all"), 7); // include a, include b, mx, a, then a, mx, ptr
  const many = {};
  for (let i = 0; i < 15; i += 1) many[`i${i}.example TXT`] = [`v=spf1 include:i${i + 1}.example`];
  // a chain of includes: the 11th is counted but not followed, and 11 > 10 is already a finding
  assert.equal(await spfLookups(fakeDNS(many), "v=spf1 include:i0.example -all"), 11);
  const short = { "s.example TXT": ["v=spf1 ~all"] };
  const wide = `v=spf1 ${Array.from({ length: 11 }, () => "include:s.example").join(" ")}`;
  assert.equal(await spfLookups(fakeDNS(short), wide), 11);
  const capped = { ...many };
  for (let i = 0; i < 15; i += 1) capped[`i${i}.example TXT`] = ["v=spf1 a"];
  const record = `v=spf1 ${Array.from({ length: 12 }, (_, i) => `include:i${i}.example`).join(" ")} -all`;
  assert.ok((await spfLookups(fakeDNS(capped), record)) > 10);
});

test("a domain that doesn't exist, and DNS that fails, give no grade", async () => {
  await assert.rejects(quickCheck("typo.example", { dns: fakeDNS({}, { nxdomainByDefault: true }), http: fakeHTTP({}) }), UnknownDomain);
  const broken = { ...STRONG_ZONE, "good.example MX": "error" };
  await assert.rejects(quickCheck("good.example", { dns: fakeDNS(broken), http: fakeHTTP(STRONG_SITES) }), CheckFailed);
});

test("scoring matches the engine", () => {
  assert.equal(score([{ severity: "high", confidence: "confirmed" }]), 74);
  assert.equal(score([{ severity: "critical", confidence: "possible" }]), 80);
  assert.equal(score(Array(3).fill({ severity: "medium", confidence: "confirmed" })), 76);
  assert.deepEqual([90, 89, 80, 70, 60, 59].map(grade), ["A", "B", "B", "C", "D", "F"]);
});

test("DNS-over-HTTPS answers are parsed, and the budget is enforced", async () => {
  assert.equal(txtValue('"v=spf1 include:a" " -all"'), "v=spf1 include:a -all");
  assert.equal(txtValue('"say \\"hi\\""'), 'say "hi"');
  const fetchFn = async (url) => {
    const name = new URL(url).searchParams.get("name");
    const body = name === "gone.example" ? { Status: 3 }
      : { Status: 0, Answer: [{ type: 5, data: "alias.example." }, { type: 15, data: "10 mx.example." }] };
    return new Response(JSON.stringify(body));
  };
  const dns = dohResolver({ budget: new Budget(2), fetchFn });
  assert.deepEqual(await dns("x.example", "MX"), { status: "ok", records: ["10 mx.example"] });
  assert.deepEqual(await dns("gone.example", "MX"), { status: "nxdomain", records: [] });
  await assert.rejects(dns("x.example", "MX"), OverBudget);
});

test("a whole check needs at most 30 requests (a free Cloudflare Worker may make 50)", async () => {
  const budget = new Budget();
  const counted = (fn) => async (...a) => { budget.take(); return fn(...a); };
  await quickCheck("good.example", { dns: counted(fakeDNS(STRONG_ZONE)), http: counted(fakeHTTP(STRONG_SITES)) });
  assert.ok(budget.used <= 30, `used ${budget.used}`);
});


test("a site that blocks the checker over http isn't reported as missing the https redirect", async () => {
  const about = (r) => [...r.findings, ...(r.passes || [])].map((x) => x.id).filter((id) => /https_redirect/.test(id));
  const check = (plain) => quickCheck("good.example", { dns: fakeDNS(STRONG_ZONE), http: fakeHTTP({ ...STRONG_SITES, "http://good.example/": plain }) });
  for (const status of [401, 403, 404, 429, 500, 503]) assert.deepEqual(about(await check({ status })), [], String(status));
  assert.deepEqual(about(await check({ status: 200 })), ["web.no_https_redirect"]);
  // Redirected, but only to another http page that loads.
  const r = await quickCheck("good.example", { dns: fakeDNS(STRONG_ZONE), http: fakeHTTP({
    ...STRONG_SITES, "http://good.example/": { status: 301, location: "http://www.good.example/" }, "http://www.good.example/": {} }) });
  assert.deepEqual(about(r), ["web.no_https_redirect"]);
});

test("a broken certificate is reported, whether fetch throws or a Cloudflare Worker answers 525 or 526", async () => {
  const web = async (sites, zone = STRONG_ZONE) => {
    const r = await quickCheck("good.example", { dns: fakeDNS(zone), http: fakeHTTP(sites) });
    return [...r.findings, ...r.passes].map((x) => x.id).filter((id) => /^(tls|web)\./.test(id));
  };
  const [apex, www, plain] = ["https://good.example/", "https://www.good.example/", "http://good.example/"];
  const toHttps = { status: 301, location: apex };
  for (const status of [525, 526]) {
    assert.deepEqual(await web({ [apex]: { status }, [www]: { status }, [plain]: toHttps }), ["tls.https_failed"]);
    assert.deepEqual(await web({ [apex]: { status }, [www]: { status: 530 } }), ["tls.https_failed"]);
  }
  assert.deepEqual(await web({ [plain]: toHttps }), ["tls.https_failed"]); // elsewhere, fetch throws: null

  // Only www is broken.
  const zone = { ...STRONG_ZONE, "www.good.example A": ["192.0.2.1"] };
  const one = await web({ [apex]: { headers: SECURE_HEADERS }, [www]: { status: 526 }, [plain]: toHttps }, zone);
  assert.ok(one.includes("tls.one_name_failed") && !one.includes("tls.https_failed"));

  // No https at all, but the http page loads.
  assert.deepEqual(await web({ [apex]: { status: 521 }, [www]: { status: 530 }, [plain]: { status: 200 } }), ["tls.https_failed"]);
  // An outage says nothing about https, even if http still redirects.
  assert.deepEqual(await web({ [apex]: { status: 522 }, [www]: { status: 522 }, [plain]: toHttps }), []);
  assert.deepEqual(await web({ [apex]: { status: 522 }, [www]: { status: 522 }, [plain]: { status: 522 } }), []);
  // The names have no address: no website.
  assert.deepEqual(await web({ [apex]: { status: 530 }, [www]: { status: 530 }, [plain]: { status: 530 } }), ["web.none"]);
});

test("security headers aren't judged from an 'access denied' or error page", async () => {
  const run = (page) => quickCheck("good.example", { dns: fakeDNS(STRONG_ZONE), http: fakeHTTP({ ...STRONG_SITES, "https://good.example/": page }) });
  const web = (r) => r.categories.find((c) => c.key === "web");
  const about = (r) => [...r.findings, ...r.passes].filter((x) => x.category === "web").map((x) => x.id);
  for (const status of [401, 403, 429, 500, 503]) {
    for (const headers of [{}, SECURE_HEADERS]) { // neither blamed nor praised
      const r = await run({ status, headers });
      assert.deepEqual(about(r), [], String(status));
      assert.equal(web(r).unchecked, true);
      assert.ok(r.passes.some((p) => p.id === "tls.https"));
    }
  }
  const r = await run({ status: 200 });
  assert.deepEqual(about(r), ["web.missing_headers"]);
  assert.equal(web(r).unchecked, false);
});
