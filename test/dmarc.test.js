// Run: node --test
import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeDmarc, buildDmarc, cleanDomain, parseDmarc } from "../src/dmarc.js";

const fakeDNS = (zone) => async (name, type) => {
  const v = zone[`${name} ${type}`];
  if (v === "nxdomain" || v === "error") return { status: v, records: [] };
  return v ? { status: "ok", records: v } : { status: "noanswer", records: [] };
};

test("building a record: the safe default, then enforcement", () => {
  let r = buildDmarc({ domain: "https://www.Shop.example/about", rua: "dmarc@shop.example" });
  assert.equal(r.name, "_dmarc.shop.example");
  assert.equal(r.value, "v=DMARC1; p=none; rua=mailto:dmarc@shop.example");
  assert.match(r.notes[0], /Monitoring only/);
  r = buildDmarc({ domain: "shop.example", p: "quarantine", sp: "reject", pct: 50, strict: true });
  assert.equal(r.value, "v=DMARC1; p=quarantine; sp=reject; pct=50; adkim=s; aspf=s");
  assert.ok(r.notes.some((n) => /report address/.test(n)) && r.notes.some((n) => /Strict alignment/.test(n)));
  assert.equal(buildDmarc({ p: "reject", sp: "reject", pct: 100 }).value, "v=DMARC1; p=reject");
  assert.equal(buildDmarc({ p: "none", pct: 50 }).value, "v=DMARC1; p=none"); // pct only with enforcement
});

test("building a record: report addresses on another domain, and bad input", () => {
  const r = buildDmarc({ domain: "shop.example", rua: "x@reports.example" });
  assert.ok(r.notes.some((n) => n.includes("shop.example._report._dmarc.reports.example")));
  assert.equal(buildDmarc({ rua: "not an email" }).value, "v=DMARC1; p=none");
  assert.equal(buildDmarc({ domain: "nonsense" }).name, "_dmarc");
  assert.throws(() => buildDmarc({ p: "block" }), TypeError);
  assert.equal(cleanDomain(" HTTP://www.A.example./x "), "a.example");
});

test("parsing explains weak and broken records", () => {
  const ok = parseDmarc("v=DMARC1; p=reject; rua=mailto:d@a.example");
  assert.deepEqual([ok.valid, ok.policy, ok.subdomainPolicy, ok.pct, ok.issues], [true, "reject", "reject", 100, []]);
  assert.equal(parseDmarc("v=DMARC1; p=none").issues[0].level, "warning");
  const partial = parseDmarc("v=DMARC1; p=quarantine; pct=25; sp=none; rua=d@a.example");
  assert.deepEqual(partial.issues.map((i) => i.level), ["warning", "warning", "error"]);
  assert.equal(parseDmarc("v=DMARC1; rua=mailto:x@y.example").valid, false);
  assert.equal(parseDmarc("p=reject").valid, false);
});

test("checking a domain: found, inherited, missing, duplicated, failed", async () => {
  const zone = {
    "_dmarc.a.example TXT": ["v=DMARC1; p=reject; rua=mailto:d@a.example"],
    "_dmarc.two.example TXT": ["v=DMARC1; p=none", "v=DMARC1; p=reject"],
    "_dmarc.bad.example TXT": "error",
  };
  const dns = fakeDNS(zone);
  assert.equal((await analyzeDmarc("a.example", dns)).policy, "reject");
  const sub = await analyzeDmarc("mail.a.example", dns, { orgDomain: "a.example" });
  assert.deepEqual([sub.status, sub.from], ["ok", "a.example"]);
  assert.equal((await analyzeDmarc("none.example", dns)).status, "none");
  assert.equal((await analyzeDmarc("two.example", dns)).status, "multiple");
  assert.equal((await analyzeDmarc("bad.example", dns)).status, "error");
});
