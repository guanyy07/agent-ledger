import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-archive-")));

function finishedRun(s: LedgerStore): string {
  const r = s.createRun("old-run");
  s.append(r.runId, "tool.call", { args: { path: "x" } }, "read_file");
  s.append(r.runId, "run.finished", { ok: true });
  return r.runId;
}

test("archive + remove + restore round-trips a finished run", () => {
  const s = fresh();
  const id = finishedRun(s);
  const info = s.archiveRun(id, { remove: true });
  assert.equal(info.removed, true);
  assert.equal(info.eventCount, 3);
  assert.ok(existsSync(info.path));
  assert.equal(s.listRuns().length, 0);
  const listed = s.listArchives();
  assert.equal(listed.length, 1);
  assert.equal(listed[0].removed, true);
  const restored = s.restoreArchive(id);
  assert.equal(restored.runId, id);
  assert.equal(s.verify(id).ok, true);
  assert.equal(s.readEvents(id).length, 3);
});

test("archive refuses running runs and never overwrites an archive", () => {
  const s = fresh();
  const running = s.createRun("still-going");
  assert.throws(() => s.archiveRun(running.runId), /running run/);
  const forced = s.archiveRun(running.runId, { force: true });
  assert.equal(forced.removed, false); // live run kept without remove
  assert.equal(s.listRuns().length, 1);
  assert.throws(() => s.archiveRun(running.runId, { force: true }), /already exists/);
});

test("archive refuses a tampered run and keeps the live directory", () => {
  const s = fresh();
  const id = finishedRun(s);
  const path = join(s.root, "runs", id, "events.jsonl");
  writeFileSync(path, readFileSync(path, "utf8").replace("old-run", "tampered"));
  assert.throws(() => s.archiveRun(id, { remove: true }), /unverified/);
  assert.ok(existsSync(join(s.root, "runs", id, "meta.json")));
  assert.equal(s.listArchives().length, 0);
});
