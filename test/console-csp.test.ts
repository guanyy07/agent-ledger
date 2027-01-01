import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { consoleCsp, consoleHtml, serveConsole } from "../src/server.js";
import { LedgerStore } from "../src/store.js";

// CSP tightening: the console page must ship with no 'unsafe-inline'
// (script or style). The single inline <script>/<style> pair is
// authorised by a fresh per-response nonce; the former inline style
// attributes moved into CSS classes, so nothing needs style-src-attr.
// NOTE: header/body assertions only — not rendered in a real browser.

const nonceOf = (csp: string, directive: string): string => {
  const m = csp.match(new RegExp(`${directive} 'nonce-([A-Za-z0-9_-]+)'`));
  assert.ok(m, `${directive} carries a nonce in: ${csp}`);
  return m[1];
};

test("console CSP: header has no unsafe-inline/eval, nonce-only script+style", () => {
  const csp = consoleCsp("a".repeat(24));
  assert.ok(!csp.includes("unsafe-inline"), csp);
  assert.ok(!csp.includes("unsafe-eval"), csp);
  assert.equal(nonceOf(csp, "script-src"), "a".repeat(24));
  assert.equal(nonceOf(csp, "style-src"), "a".repeat(24));
  // script-src/style-src are exactly the nonce — nothing else allowed.
  for (const d of ["script-src", "style-src"]) {
    const value = csp.split(";").map((x) => x.trim())
      .find((x) => x.startsWith(d + " "))!;
    assert.equal(value, `${d} 'nonce-${"a".repeat(24)}'`);
  }
});

test("console CSP: page tags carry the nonce, no inline style attributes", () => {
  const nonce = "TestNonce_0123456789-ab";
  const html = consoleHtml(nonce);
  assert.equal(html.match(/<script[\s>]/g)!.length, 1, "exactly one script tag");
  assert.equal(html.match(/<style[\s>]/g)!.length, 1, "exactly one style tag");
  assert.ok(html.includes(`<script nonce="${nonce}">`));
  assert.ok(html.includes(`<style nonce="${nonce}">`));
  assert.ok(!/\sstyle\s*=/.test(html), "no style= attributes (would need unsafe-inline)");
  assert.equal(html.match(/<\/script>/g)!.length, 1);
  assert.equal(html.match(/<\/style>/g)!.length, 1);
  // Default: a fresh nonce per call, matching between the two tags.
  const a = consoleHtml(), b = consoleHtml();
  const na = a.match(/<script nonce="([^"]+)">/)![1];
  const nb = b.match(/<script nonce="([^"]+)">/)![1];
  assert.notEqual(na, nb, "default nonce differs per call");
  assert.ok(a.includes(`<style nonce="${na}">`), "style tag shares the script nonce");
  assert.ok(na.length >= 16);
});

test("console CSP: forged nonce cannot break out of tag or header", () => {
  const forged = [
    `x"><script>alert(1)</script>`,
    `${"a".repeat(20)}"`,
    `${"a".repeat(20)}'`,
    `${"a".repeat(20)} </style><script>alert(1)</script>`,
    `${"a".repeat(20)}; script-src 'unsafe-inline'`,
    `${"a".repeat(20)}\r\ncontent-security-policy: default-src *`,
    "short",
    "",
  ];
  for (const bad of forged) {
    assert.throws(() => consoleHtml(bad), TypeError, JSON.stringify(bad));
    assert.throws(() => consoleCsp(bad), TypeError, JSON.stringify(bad));
  }
});

test("console CSP: served page nonce matches header and rotates per response", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-csp-")));
  const server = await serveConsole(store, 0);
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  try {
    const seen = new Set<string>();
    for (let i = 0; i < 3; i++) {
      const res = await fetch(`${base}/`);
      assert.equal(res.status, 200);
      const csp = res.headers.get("content-security-policy")!;
      assert.ok(csp && !csp.includes("unsafe-inline"), csp);
      assert.equal(res.headers.get("cache-control"), "no-store");
      const body = await res.text();
      const scriptNonce = nonceOf(csp, "script-src");
      assert.equal(nonceOf(csp, "style-src"), scriptNonce);
      assert.ok(body.includes(`<script nonce="${scriptNonce}">`),
        "script tag nonce matches CSP header");
      assert.ok(body.includes(`<style nonce="${scriptNonce}">`),
        "style tag nonce matches CSP header");
      assert.ok(!seen.has(scriptNonce), "nonce must differ per response");
      seen.add(scriptNonce);
    }
  } finally {
    server.close();
  }
});
