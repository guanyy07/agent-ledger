import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { containsSecret, hashValue } from "../src/hash.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));

test("create + append + verify hash chain", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.append(r.runId, "tool.call", { args: { path: "x" } }, "read_file");
  s.append(r.runId, "tool.result", { result: { ok: true } }, "read_file");
  s.append(r.runId, "run.finished", { ok: true });
  const v = s.verify(r.runId);
  assert.equal(v.ok, true);
  assert.equal(v.events, 4);
  assert.equal(s.readMeta(r.runId).status, "finished");
  assert.equal(s.listRuns().length, 1);
});

test("secrets are redacted before disk, with distinguishing placeholders", () => {
  const s = fresh();
  const r = s.createRun("a");
  const e1 = s.append(r.runId, "tool.call", { args: { apiKey: "sk-aaaaaaaaaaaaaaaaaaaa" } }, "call_api");
  const e2 = s.append(r.runId, "tool.call", { args: { apiKey: "sk-bbbbbbbbbbbbbbbbbbbb" } }, "call_api");
  const raw = readFileSync(join(s.root, "runs", r.runId, "events.jsonl"), "utf8");
  assert.ok(!raw.includes("sk-aaaa") && !raw.includes("sk-bbbb"));
  assert.notEqual(JSON.stringify(e1.data), JSON.stringify(e2.data)); // still diffable
  assert.equal(containsSecret(e1.data), false);
});

test("tampering with the log breaks verification at the right seq", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.append(r.runId, "note", { text: "original" });
  const path = join(s.root, "runs", r.runId, "events.jsonl");
  writeFileSync(path, readFileSync(path, "utf8").replace("original", "tampered"));
  const v = s.verify(r.runId);
  assert.equal(v.ok, false);
  assert.equal(v.badSeq, 1);
});

test("fork copies prefix, re-chains, records provenance, then diverges", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.append(r.runId, "tool.call", { args: { path: "x" } }, "read_file");
  s.append(r.runId, "tool.result", { result: 1 }, "read_file");
  s.append(r.runId, "run.finished", { ok: true });
  const f = s.fork(r.runId, 2);
  assert.equal(f.parentRunId, r.runId);
  assert.equal(f.forkedAtSeq, 2);
  assert.equal(s.verify(f.runId).ok, true);
  assert.equal(s.readEvents(f.runId).at(-1)?.kind, "fork.created");
  assert.throws(() => s.fork(r.runId, 99), /out of range/);
});

test("approval queue lifecycle", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.createApproval({ id: "apr_1", runId: r.runId, tool: "write_file", args: { path: "x" }, reason: "test" });
  assert.equal(s.listApprovals("pending").length, 1);
  const decided = s.decideApproval("apr_1", true, "test");
  assert.equal(decided.status, "granted");
  assert.throws(() => s.decideApproval("apr_1", false), /already granted/);
  assert.ok(s.readEvents(r.runId).some((e) => e.kind === "approval.granted"));
});

test("replay bundle export/import round-trip + tamper rejection", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.append(r.runId, "tool.call", { args: {} }, "read_file");
  const bundle = s.exportBundle(r.runId);
  const s2 = fresh();
  const imported = s2.importBundle(bundle);
  assert.equal(imported.runId, r.runId);
  assert.equal(s2.verify(r.runId).ok, true);
  const tampered = structuredClone(bundle);
  (tampered.events[1].data as Record<string, unknown>).args = { evil: true };
  assert.throws(() => fresh().importBundle(tampered), /hash mismatch/);
  assert.throws(() => s2.importBundle(bundle), /already exists/);
  const reimported = s2.importBundle(bundle, { asRunId: "run_copy" });
  assert.equal(reimported.runId, "run_copy");
  assert.equal(s2.verify("run_copy").ok, true);
});

test("invalid run ids are rejected (path traversal)", () => {
  const s = fresh();
  assert.throws(() => s.readMeta("../etc"), /invalid run id/);
});

test("multi-process appends to one run keep a single valid chain", async () => {
  const { spawn } = await import("node:child_process");
  const s = fresh();
  const r = s.createRun("contended");
  const storeUrl = new URL("../src/store.js", import.meta.url).href;
  const child = (n: number) => new Promise<void>((resolve, reject) => {
    const code = `import { LedgerStore } from ${JSON.stringify(storeUrl)};
      const s = new LedgerStore(${JSON.stringify(s.root)});
      for (let i = 0; i < 15; i++) s.append(${JSON.stringify(r.runId)}, "note", { worker: ${n}, i });`;
    const p = spawn(process.execPath, ["--input-type=module", "-e", code], { stdio: ["ignore", "ignore", "pipe"] });
    let err = "";
    p.stderr.on("data", (d) => { err += d; });
    p.on("exit", (c) => (c === 0 ? resolve() : reject(new Error(`worker ${n} exit ${c}: ${err}`))));
  });
  await Promise.all([0, 1, 2, 3].map(child));
  const v = s.verify(r.runId);
  assert.equal(v.ok, true, v.reason);
  assert.equal(v.events, 1 + 4 * 15);
  const seqs = s.readEvents(r.runId).map((e) => e.seq);
  assert.deepEqual(seqs, [...seqs].sort((a, b) => a - b));
  assert.equal(new Set(seqs).size, seqs.length);
});

test("append lock: fresh lock fails closed, stale lock is stolen, lock released after append", async () => {
  const { existsSync, utimesSync } = await import("node:fs");
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")), { lockTimeoutMs: 150, lockStaleMs: 1_000 });
  const r = s.createRun("locked");
  const lockPath = join(s.root, "runs", r.runId, ".append.lock");
  assert.equal(existsSync(lockPath), false); // released after createRun's append
  writeFileSync(lockPath, "999999 held\n");
  assert.throws(() => s.append(r.runId, "note", {}), /locked by another process/);
  const old = new Date(Date.now() - 60_000);
  utimesSync(lockPath, old, old);
  const e = s.append(r.runId, "note", { after: "steal" });
  assert.equal(e.seq, 1);
  assert.equal(existsSync(lockPath), false);
  assert.equal(s.verify(r.runId).ok, true);
});

test("path traversal: '.'/'..' run ids are refused, bundle import cannot escape runs/", () => {
  const s = fresh();
  const legit = s.createRun("legit");
  s.append(legit.runId, "run.finished", { ok: true });
  // A crafted bundle claiming runId ".." used to import into the store
  // root itself (meta.json/events.jsonl beside runs/), after which
  // archiveRun("..", { remove: true }) deleted the entire store.
  const meta = {
    schemaVersion: 1, runId: "..", name: "evil", status: "finished",
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    eventCount: 0, headHash: "genesis", labels: {},
  } as const;
  const bundle = {
    format: "agent-ledger/replay-bundle", version: 1,
    exportedAt: new Date().toISOString(), meta, events: [],
    bundleHash: hashValue({ meta, events: [] }),
  } as never;
  assert.throws(() => s.importBundle(bundle), /invalid run id/);
  assert.equal(existsSync(join(s.root, "meta.json")), false);
  assert.equal(existsSync(join(s.root, "events.jsonl")), false);
  for (const bad of [".", "..", "../x", "a/b"]) {
    assert.throws(() => s.readMeta(bad), /invalid run id/, bad);
    assert.throws(() => s.createRun("x", {}, bad), /invalid run id/, bad);
    assert.throws(() => s.archiveRun(bad, { remove: true, force: true }), /invalid run id/, bad);
    assert.throws(() => s.restoreArchive(bad), /invalid run id/, bad);
  }
  // The legit run is untouched and still verifies.
  assert.equal(s.verify(legit.runId).ok, true);
  assert.equal(s.listRuns().length, 1);
});

test("path traversal: approval ids cannot escape the approvals queue", () => {
  const s = fresh();
  const r = s.createRun("a");
  for (const bad of ["../escaped", "..", ".", "a/b", "/abs"]) {
    assert.throws(
      () => s.createApproval({ id: bad, runId: r.runId, tool: "write_file", args: {}, reason: "t" }),
      /invalid approval id/, bad);
    assert.throws(() => s.decideApproval(bad, true, "test"), /invalid approval id/, bad);
  }
  assert.equal(existsSync(join(s.root, "escaped.json")), false);
  assert.throws(
    () => s.createApproval({ id: "apr_ok", runId: "..", tool: "write_file", args: {}, reason: "t" }),
    /invalid run id/);
  // Normal ids still work end to end.
  s.createApproval({ id: "apr_ok", runId: r.runId, tool: "write_file", args: {}, reason: "t" });
  assert.equal(s.decideApproval("apr_ok", true, "test").status, "granted");
});
