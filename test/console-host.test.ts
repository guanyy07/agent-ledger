import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:http";
import { serveConsole } from "../src/server.js";
import { LedgerStore } from "../src/store.js";

// The console can grant require_approval tool calls, so "binds to
// 127.0.0.1" is not enough on its own:
//  - DNS rebinding: an attacker domain resolving to 127.0.0.1 makes the
//    browser treat the console as same-origin with that domain — it can
//    read /api/approvals (learning the random approval ids) and then
//    POST a grant. The Host header gives it away: it is the attacker's
//    domain, not a loopback name.
//  - Plain CSRF: any website can fire a simple (no-preflight) POST at
//    127.0.0.1 with a text/plain body the JSON parser still accepts.
//    The Origin header gives that away.
// Both used to succeed (reproduced: rebinding read + grant, CSRF grant).

interface RawResponse { status: number; body: string }

function raw(port: number, method: string, path: string,
  headers: Record<string, string>, body?: string): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: "127.0.0.1", port, path, method, agent: false,
        headers: { connection: "close", ...headers } },
      (res) => {
        let buf = "";
        res.on("data", (d) => { buf += d; });
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: buf }));
      });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

test("console: DNS-rebinding Host cannot read approvals or grant them", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-host-")));
  const run = store.createRun("host-check");
  store.createApproval({ id: "apr_rebind", runId: run.runId, tool: "delete_file", args: {}, reason: "test" });
  const server = await serveConsole(store, 0);
  const port = (server.address() as { port: number }).port;
  try {
    const read = await raw(port, "GET", "/api/approvals", { host: "evil.example" });
    assert.equal(read.status, 403, read.body);
    assert.ok(!read.body.includes("apr_rebind"), "approval ids must not leak to a rebound origin");

    const grant = await raw(port, "POST", "/api/approvals/apr_rebind",
      { host: "evil.example", origin: "http://evil.example", "content-type": "text/plain" },
      JSON.stringify({ granted: true }));
    assert.equal(grant.status, 403, grant.body);
    assert.equal(store.listApprovals()[0].status, "pending");

    // The page itself and run data are equally off-limits under a foreign Host.
    assert.equal((await raw(port, "GET", "/", { host: "evil.example" })).status, 403);
    assert.equal((await raw(port, "GET", "/api/runs", { host: "evil.example:4317" })).status, 403);
  } finally {
    server.close();
  }
});

test("console: cross-origin POST (CSRF) cannot grant an approval", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-host-")));
  const run = store.createRun("csrf-check");
  store.createApproval({ id: "apr_csrf", runId: run.runId, tool: "shell", args: {}, reason: "test" });
  const server = await serveConsole(store, 0);
  const port = (server.address() as { port: number }).port;
  try {
    const csrf = await raw(port, "POST", "/api/approvals/apr_csrf",
      { origin: "https://evil.example", "content-type": "text/plain" },
      JSON.stringify({ granted: true }));
    assert.equal(csrf.status, 403, csrf.body);
    assert.equal(store.listApprovals()[0].status, "pending");

    // A different local origin (another port) is still cross-origin.
    const otherPort = await raw(port, "POST", "/api/approvals/apr_csrf",
      { origin: `http://127.0.0.1:${port + 1}`, "content-type": "text/plain" },
      JSON.stringify({ granted: true }));
    assert.equal(otherPort.status, 403, otherPort.body);

    // Sec-Fetch-Site alone (no Origin) also marks a browser cross-site POST.
    const fetchSite = await raw(port, "POST", "/api/approvals/apr_csrf",
      { "sec-fetch-site": "cross-site", "content-type": "text/plain" },
      JSON.stringify({ granted: true }));
    assert.equal(fetchSite.status, 403, fetchSite.body);
    assert.equal(store.listApprovals()[0].status, "pending");
  } finally {
    server.close();
  }
});

test("console: loopback Hosts and same-origin/no-Origin POSTs still work", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-host-")));
  const run = store.createRun("legit-check");
  store.createApproval({ id: "apr_legit", runId: run.runId, tool: "write_file", args: {}, reason: "test" });
  store.createApproval({ id: "apr_curl", runId: run.runId, tool: "write_file", args: {}, reason: "test" });
  const server = await serveConsole(store, 0);
  const port = (server.address() as { port: number }).port;
  try {
    for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`, "LOCALHOST"]) {
      const res = await raw(port, "GET", "/api/approvals", { host });
      assert.equal(res.status, 200, `${host}: ${res.body}`);
    }
    // The console page's own fetch: same-origin Origin matching Host.
    const grant = await raw(port, "POST", "/api/approvals/apr_legit",
      { host: `localhost:${port}`, origin: `http://localhost:${port}`,
        "sec-fetch-site": "same-origin", "content-type": "application/json" },
      JSON.stringify({ granted: true }));
    assert.equal(grant.status, 200, grant.body);
    assert.equal(JSON.parse(grant.body).status, "granted");
    // Non-browser local clients (curl/CLI) send no Origin: still allowed.
    const curl = await raw(port, "POST", "/api/approvals/apr_curl",
      { "content-type": "application/json" }, JSON.stringify({ granted: false }));
    assert.equal(curl.status, 200, curl.body);
    assert.equal(JSON.parse(curl.body).status, "denied");
  } finally {
    server.close();
  }
});

test("console: explicitly allowed extra Host works, others still refused", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-host-")));
  store.createRun("proxy-check");
  const server = await serveConsole(store, 0, "127.0.0.1",
    { allowedHosts: ["console.example"] });
  const port = (server.address() as { port: number }).port;
  try {
    assert.equal((await raw(port, "GET", "/api/runs", { host: "console.example" })).status, 200);
    assert.equal((await raw(port, "GET", "/api/runs", { host: "other.example" })).status, 403);
  } finally {
    server.close();
  }
});
