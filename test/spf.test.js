// Run: node --test
import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeSpf } from "../src/spf.js";

function fakeDNS(zone) {
  return async (name, type) => {
    const v = zone[`${name} ${type}`];
    if (v === "nxdomain" || v === "error") return { status: v, records: [] };
    return v ? { status: "ok", records: v } : { status: "noanswer", records: [] };
  };
}

test("a normal record: includes followed, lookups counted", async () => {
  const r = await analyzeSpf("shop.example", fakeDNS({
    "shop.example TXT": ["google-site-verification=x", "v=spf1 include:_spf.google.com include:mail.zendesk.com mx ~all"],
    "_spf.google.com TXT": ["v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all"],
    "_netblocks.google.com TXT": ["v=spf1 ip4:1.2.3.0/24 ~all"],
    "_netblocks2.google.com TXT": ["v=spf1 ip6:2001:db8::/32 ~all"],
    "mail.zendesk.com TXT": ["v=spf1 a ~all"],
  }));
  assert.equal(r.status, "ok");
  assert.equal(r.lookups, 6); // top: 2 includes + mx; google: 2 includes; zendesk: a
  assert.deepEqual(r.issues, []);
  assert.equal(r.tree.terms[0].child.domain, "_spf.google.com");
});

test("too many lookups, a dead include and a weak ending are explained", async () => {
  const zone = { "big.example TXT": [`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:s${i}.example`).join(" ")} include:gone.example ?all`] };
  for (let i = 0; i < 11; i += 1) zone[`s${i}.example TXT`] = ["v=spf1 ip4:192.0.2.1 -all"];
  zone["gone.example TXT"] = "nxdomain";
  const r = await analyzeSpf("big.example", fakeDNS(zone));
  assert.equal(r.lookups, 12);
  const text = r.issues.map((i) => `${i.level}: ${i.text}`).join("\n");
  assert.match(text, /error: The record needs 12 DNS lookups/);
  assert.match(text, /error: include:gone\.example points at gone\.example, which has no SPF record/);
  assert.match(text, /warning: The record ends in \?all/);
});

test("no record, two records, +all and include loops", async () => {
  assert.equal((await analyzeSpf("none.example", fakeDNS({ "none.example TXT": ["hello"] }))).status, "none");
  assert.equal((await analyzeSpf("two.example", fakeDNS({ "two.example TXT": ["v=spf1 -all", "v=spf1 a -all"] }))).status, "multiple");
  const plus = await analyzeSpf("p.example", fakeDNS({ "p.example TXT": ["v=spf1 +all"] }));
  assert.match(plus.issues[0].text, /\+all/);
  const loop = await analyzeSpf("a.example", fakeDNS({ "a.example TXT": ["v=spf1 include:b.example -all"], "b.example TXT": ["v=spf1 include:a.example -all"] }));
  assert.equal(loop.status, "ok");
  assert.equal(loop.lookups, 2);
});

