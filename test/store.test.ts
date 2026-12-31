import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { containsSecret } from "../src/hash.js";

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
