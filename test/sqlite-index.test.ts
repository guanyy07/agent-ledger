import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { LedgerIndex, sqliteAvailable } from "../src/sqlite-index.js";

// node:sqlite ships with Node >= 22.5; on Node 20 the index is unavailable
// by design and these tests skip (the JSONL store is covered elsewhere).
const skip = sqliteAvailable() ? false : "node:sqlite unavailable (Node < 22.5)";

function seeded() {
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-index-")));
  const a = s.createRun("nightly sync", { env: "prod" });
  s.append(a.runId, "tool.call", { args: { path: "notes.md" } }, "write_file");
  s.append(a.runId, "policy.decision", { decision: "allow" }, "write_file");
  s.append(a.runId, "run.finished", { ok: true });
  const b = s.createRun("100% coverage_check", { env: "dev" });
  s.append(b.runId, "tool.call", { args: { path: "README.md" } }, "read_file");
  return { s, a: a.runId, b: b.runId };
}

test("rebuild + query runs by status/label/tool/kind", { skip }, () => {
  const { s, a, b } = seeded();
  const idx = new LedgerIndex(s);
  const stats = idx.rebuild();
  assert.equal(stats.runs, 2);
  assert.equal(stats.events, 6);
  assert.deepEqual(idx.queryRuns({ status: "finished" }).map((r) => r.runId), [a]);
  assert.deepEqual(idx.queryRuns({ label: { key: "env", value: "dev" } }).map((r) => r.runId), [b]);
  assert.deepEqual(idx.queryRuns({ tool: "write_file" }).map((r) => r.runId), [a]);
  assert.deepEqual(idx.queryRuns({ kind: "policy.decision" }).map((r) => r.runId), [a]);
  assert.equal(idx.queryRuns({})[0].labels.env, "prod");
  idx.close();
});

test("query events by tool/text; LIKE wildcards and SQL are literal", { skip }, () => {
  const { s, a, b } = seeded();
  const idx = new LedgerIndex(s);
  idx.rebuild();
  assert.equal(idx.queryEvents({ tool: "read_file" }).length, 1);
  assert.equal(idx.queryEvents({ textContains: "notes.md" })[0].runId, a);
  // "%" and "_" in user input must not act as wildcards.
  assert.deepEqual(idx.queryRuns({ nameContains: "100%" }).map((r) => r.runId), [b]);
  assert.deepEqual(idx.queryRuns({ nameContains: "coverageXcheck" }), []);
  // Injection attempt matches nothing instead of everything.
  assert.deepEqual(idx.queryRuns({ nameContains: "' OR 1=1 --" }), []);
  assert.throws(() => idx.queryRuns({ label: { key: "x')--", value: "y" } }), /invalid label key/);
  idx.close();
});

test("stale index auto-refreshes on query; limit is clamped", { skip }, () => {
  const { s, b } = seeded();
  const idx = new LedgerIndex(s);
  idx.rebuild();
  assert.equal(idx.isStale(), false);
  s.append(b, "checkpoint", { label: "later" });
  assert.equal(idx.isStale(), true);
  assert.equal(idx.queryEvents({ kind: "checkpoint" }).length, 1); // auto-rebuilt
  assert.equal(idx.isStale(), false);
  assert.equal(idx.queryEvents({ limit: 2 }).length, 2);
  assert.equal(idx.queryEvents({ limit: 0 }).length, 1); // clamped to >= 1
  idx.close();
});

test("rebuild refuses a tampered run and keeps the previous index", { skip }, () => {
  const { s, a } = seeded();
  const idx = new LedgerIndex(s);
  idx.rebuild();
  const path = join(s.root, "runs", a, "events.jsonl");
  writeFileSync(path, readFileSync(path, "utf8").replace("notes.md", "evil.md"));
  assert.throws(() => idx.rebuild(), /unverified run/);
  // Previous index still serves the pre-tamper snapshot.
  const idx2 = new LedgerIndex(s, { autoRefresh: false });
  assert.equal(idx2.stats().runs, 2);
  assert.equal(idx2.queryEvents({ textContains: "notes.md" }).length, 1);
  idx.close();
  idx2.close();
});
