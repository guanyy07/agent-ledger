import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { serveConsole } from "../src/server.js";
import { LedgerStore } from "../src/store.js";
import type { DoctorReport } from "../src/doctor.js";
import type { StatsReport } from "../src/stats.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-console-")));

async function withConsole<T>(store: LedgerStore, fn: (base: string) => Promise<T>): Promise<T> {
  const server = await serveConsole(store, 0);
  const port = (server.address() as { port: number }).port;
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    server.close();
  }
}

/** Snapshot every file under root (path -> sha256), to prove read-only. */
function snapshotTree(root: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      const p = join(dir, entry);
      if (statSync(p).isDirectory()) walk(p);
      else out.set(p, createHash("sha256").update(readFileSync(p)).digest("hex"));
    }
  };
  walk(root);
  return out;
}

test("console: GET /api/stats aggregates, window filters, bad bounds are 400", async () => {
  const store = fresh();
  const a = store.createRun("a");
  store.append(a.runId, "tool.call", { args: {} }, "read_file");
  store.append(a.runId, "tool.result", { result: { ok: true } }, "read_file");
  store.append(a.runId, "tool.call", { args: {} }, "shell_exec");
  store.append(a.runId, "tool.result",
    { result: { isError: true, error: "<script>alert(1)</script> boom" } }, "shell_exec");
  store.append(a.runId, "run.finished", { ok: true });
  const b = store.createRun("b");
  store.append(b.runId, "run.finished", { ok: true });

  await withConsole(store, async (base) => {
    const before = snapshotTree(store.root);
    const res = await fetch(`${base}/api/stats`);
    assert.equal(res.status, 200);
    const report = await res.json() as StatsReport;
    assert.equal(report.runs.total, 2);
    assert.equal(report.runs.byStatus.finished, 2);
    assert.equal(report.events.total, 8); // a: 6 events, b: 2
    const shell = report.tools.find((t) => t.tool === "shell_exec")!;
    assert.equal(shell.calls, 1);
    assert.equal(shell.failures, 1);
    assert.equal(shell.failureRate, 1);
    assert.equal(report.tools.find((t) => t.tool === "read_file")!.failureRate, 0);
    assert.equal(report.errors.total, 1);
    // JSON API returns the recorded message verbatim; escaping is the
    // UI layer's job (checked in the panel test below).
    assert.match(report.errors.top[0].message!, /<script>alert\(1\)<\/script> boom/);

    // Window bounds meta.createdAt inclusively.
    const inWindow = await (await fetch(
      `${base}/api/stats?since=2000-01-01&until=2999-01-01`)).json() as StatsReport;
    assert.equal(inWindow.runs.total, 2);
    const future = await (await fetch(
      `${base}/api/stats?since=2999-01-01`)).json() as StatsReport;
    assert.equal(future.runs.total, 0);
    assert.equal(future.coverage.excludedByWindow, 2);
    const past = await (await fetch(
      `${base}/api/stats?until=2000-01-01`)).json() as StatsReport;
    assert.equal(past.runs.total, 0);

    // Illegal bounds: 400 with a clear message, never 500.
    for (const [query, pattern] of [
      ["since=not-a-date", /since must be an ISO-8601 timestamp/],
      ["until=2027-13-99", /until must be an ISO-8601 timestamp/],
      ["since=", /since must be an ISO-8601 timestamp/],
      ["since=2999-01-01&until=2000-01-01", /since is after until/],
    ] as const) {
      const bad = await fetch(`${base}/api/stats?${query}`);
      assert.equal(bad.status, 400, query);
      assert.match((await bad.json() as { error: string }).error, pattern);
    }

    // Read-only: no write path, and the store is byte-identical after.
    assert.equal((await fetch(`${base}/api/stats`, { method: "POST" })).status, 404);
    assert.deepEqual(snapshotTree(store.root), before);
  });
});

test("console: GET /api/doctor reports healthy and unhealthy stores, read-only", async () => {
  const store = fresh();
  const good = store.createRun("good");
  store.append(good.runId, "note", { text: "good-0" });
  store.append(good.runId, "run.finished", { ok: true });

  await withConsole(store, async (base) => {
    const healthyRes = await fetch(`${base}/api/doctor`);
    assert.equal(healthyRes.status, 200);
    const healthy = await healthyRes.json() as DoctorReport;
    assert.equal(healthy.ok, true);
    assert.equal(healthy.summary.errors, 0);
    assert.equal(healthy.summary.warnings, 0, JSON.stringify(healthy.issues));
    assert.equal(healthy.summary.runs, 1);

    // Tamper with the log: still a 200 report, now ok:false with an
    // error-severity finding — and doctor repairs nothing.
    const eventsPath = join(store.root, "runs", good.runId, "events.jsonl");
    writeFileSync(eventsPath, readFileSync(eventsPath, "utf8").replace("good-0", "forged"));
    const before = snapshotTree(store.root);
    const sickRes = await fetch(`${base}/api/doctor`);
    assert.equal(sickRes.status, 200);
    const sick = await sickRes.json() as DoctorReport;
    assert.equal(sick.ok, false);
    assert.ok(sick.summary.errors >= 1);
    assert.ok(sick.issues.some((i) => i.severity === "error" && i.code === "chain-hash"));
    assert.equal((await fetch(`${base}/api/doctor`, { method: "POST" })).status, 404);
    assert.deepEqual(snapshotTree(store.root), before);
  });
});

test("console UI: stats/doctor panel present, data escaped, load failure shown", async () => {
  const store = fresh();
  await withConsole(store, async (base) => {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /id="health-panel"/);
    assert.match(html, /Store health &amp; stats/);
    assert.match(html, /api\("\/api\/stats"\)/);
    assert.match(html, /api\("\/api\/doctor"\)/);
    // Attacker-controllable text (tool names, error messages, doctor
    // findings) only reaches innerHTML through esc().
    assert.match(html, /esc\(t\.tool\)/);
    assert.match(html, /esc\(g\.message/);
    assert.match(html, /esc\(i\.message\)/);
    // Load failure is surfaced in the panel, not blank/fake data.
    assert.match(html, /failed to load stats\/doctor: /);
    // The esc() the panel relies on really neutralises markup.
    const escLine = html.match(/const esc=.*/)![0];
    const esc = new Function(`${escLine} return esc;`)() as (s: unknown) => string;
    assert.equal(
      esc('<img src=x onerror="pwn">'),
      "&lt;img src=x onerror=&quot;pwn&quot;&gt;");
    assert.equal(esc(null), "");
    // The emitted inline script must parse as JS — a template-literal
    // escaping slip (\\' vs \') once shipped a console whose whole
    // script was a SyntaxError in the browser.
    const script = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)![1];
    assert.doesNotThrow(() => new Function(script));
  });
});
