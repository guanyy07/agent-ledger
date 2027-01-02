import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { ReplayEngine, ReplayMissError, pairToolCalls, resumePlan } from "../src/replay.js";
import { replayMatrix, matrixToMarkdown } from "../src/matrix.js";
import { captureGitSnapshot, verifyGitSnapshot, parseGitSnapshot } from "../src/snapshot.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));

/** Baseline-style run from [tool, args, result] steps, sequential. */
function runWith(store: LedgerStore, name: string, steps: Array<[string, Record<string, unknown>, unknown]>): string {
  const r = store.createRun(name);
  for (const [tool, args, result] of steps) {
    store.append(r.runId, "tool.call", { args }, tool);
    store.append(r.runId, "tool.result", { result }, tool);
  }
  store.append(r.runId, "run.finished", { ok: true });
  return r.runId;
}

test("fan-out: same-tool parallel calls pair by callId, results out of order", () => {
  const s = fresh();
  const r = s.createRun("parallel");
  s.append(r.runId, "tool.call", { args: { path: "a" }, callId: "c1", fanOutId: "turn-1" }, "read_file");
  s.append(r.runId, "tool.call", { args: { path: "b" }, callId: "c2", fanOutId: "turn-1" }, "read_file");
  s.append(r.runId, "tool.call", { args: { path: "c" }, callId: "c3", fanOutId: "turn-1" }, "read_file");
  // Results land in reverse completion order.
  s.append(r.runId, "tool.result", { result: "C", callId: "c3" }, "read_file");
  s.append(r.runId, "tool.result", { result: "A", callId: "c1" }, "read_file");
  s.append(r.runId, "tool.result", { result: "B", callId: "c2" }, "read_file");
  const events = s.readEvents(r.runId);
  const replay = new ReplayEngine(events);
  assert.equal(replay.callTool("read_file", { path: "a" }, { callId: "c1" }), "A");
  assert.throws(() => replay.callTool("read_file", { path: "b" }, { callId: "c3" }), ReplayMissError);
  const groups = replay.groups().filter((g) => g.parallel);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].id, "turn-1");
  assert.equal(groups[0].callSeqs.length, 3);
});

test("fan-out: without callIds, same-tool results pair FIFO (not last-wins)", () => {
  const s = fresh();
  const r = s.createRun("fifo");
  s.append(r.runId, "tool.call", { args: { path: "a" } }, "read_file");
  s.append(r.runId, "tool.call", { args: { path: "b" } }, "read_file");
  s.append(r.runId, "tool.result", { result: "first" }, "read_file");
  s.append(r.runId, "tool.result", { result: "second" }, "read_file");
  const pairing = pairToolCalls(s.readEvents(r.runId));
  assert.deepEqual(pairing.completed.map((c) => [c.args.path, c.result]),
    [["a", "first"], ["b", "second"]]);
  assert.equal(pairing.groups.filter((g) => g.parallel).length, 1); // inferred overlap
  const replay = new ReplayEngine(s.readEvents(r.runId));
  assert.equal(replay.callTool("read_file", { path: "b" }), "second");
});

test("fan-out: callFanOut is order-insensitive, counts duplicates, atomic on miss", () => {
  const s = fresh();
  const r = s.createRun("batch");
  for (const [path, result] of [["x", 1], ["x", 2], ["y", 3]] as const) {
    s.append(r.runId, "tool.call", { args: { path } }, "read_file");
    void result;
  }
  s.append(r.runId, "tool.result", { result: 1 }, "read_file");
  s.append(r.runId, "tool.result", { result: 2 }, "read_file");
  s.append(r.runId, "tool.result", { result: 3 }, "read_file");
  const replay = new ReplayEngine(s.readEvents(r.runId));
  // One member misses -> nothing consumed, retry of the good batch works.
  assert.throws(() => replay.callFanOut([
    { tool: "read_file", args: { path: "y" } },
    { tool: "read_file", args: { path: "nope" } },
  ]), ReplayMissError);
  assert.equal(replay.remaining, 3);
  // Permuted order, duplicate x calls matched as a multiset.
  assert.deepEqual(replay.callFanOut([
    { tool: "read_file", args: { path: "y" } },
    { tool: "read_file", args: { path: "x" } },
    { tool: "read_file", args: { path: "x" } },
  ]), [3, 1, 2]);
  assert.equal(replay.remaining, 0);
  assert.throws(() => replay.callFanOut([]), /at least one/);
  assert.throws(() => replay.callFanOut([
    { tool: "read_file", callId: "dup" }, { tool: "read_file", callId: "dup" },
  ]), /duplicate callId/);
});

test("fan-out: orphan results are reported, never served; duplicate callId fails closed", () => {
  const s = fresh();
  const r = s.createRun("orphan");
  s.append(r.runId, "tool.result", { result: "ghost" }, "read_file");
  const replay = new ReplayEngine(s.readEvents(r.runId));
  assert.equal(replay.remaining, 0);
  assert.equal(replay.orphanResults.length, 1);
  assert.throws(() => replay.callTool("read_file", {}), ReplayMissError);
  const plan = resumePlan(s.readEvents(r.runId));
  assert.equal(plan.orphanResults.length, 1);
  assert.ok(plan.advice.some((a) => a.includes("orphan")));

  const r2 = s.createRun("dup");
  s.append(r2.runId, "tool.call", { args: {}, callId: "same" }, "read_file");
  s.append(r2.runId, "tool.call", { args: {}, callId: "same" }, "read_file");
  assert.throws(() => pairToolCalls(s.readEvents(r2.runId)), /duplicate in-flight/);
});

test("resume plan: parallel group with a dangling member", () => {
  const s = fresh();
  const r = s.createRun("crash-mid-fanout");
  s.append(r.runId, "tool.call", { args: { path: "a" }, callId: "c1" }, "read_file");
  s.append(r.runId, "tool.call", { args: { path: "b" }, callId: "c2" }, "write_file");
  s.append(r.runId, "tool.result", { result: "A", callId: "c1" }, "read_file");
  const plan = resumePlan(s.readEvents(r.runId));
  assert.deepEqual(plan.completedToolCalls.map((c) => c.callId), ["c1"]);
  assert.deepEqual(plan.danglingToolCalls.map((c) => c.callId), ["c2"]);
  assert.equal(plan.parallelGroups.length, 1);
  assert.deepEqual(plan.parallelGroups[0].danglingSeqs, plan.danglingToolCalls.map((c) => c.seq));
});

test("matrix: baseline vs N variants, deterministic rank, markdown table", () => {
  const s = fresh();
  const base = runWith(s, "base", [["read_file", { path: "x" }, "1"], ["write_file", { path: "y", content: "v1" }, "ok"]]);
  const same = runWith(s, "same", [["read_file", { path: "x" }, "1"], ["write_file", { path: "y", content: "v1" }, "ok"]]);
  const warn = runWith(s, "warn", [["read_file", { path: "x" }, "CHANGED"], ["write_file", { path: "y", content: "v1" }, "ok"]]);
  const fatal = runWith(s, "fatal", [["read_file", { path: "x" }, "1"], ["write_file", { path: "y", content: "v2" }, "ok"]]);
  const matrix = replayMatrix(s.readEvents(base), [
    { label: "model-c", events: s.readEvents(fatal) },
    { label: "model-a", events: s.readEvents(same) },
    { label: "model-b", events: s.readEvents(warn) },
  ], { baselineLabel: "base" });
  assert.deepEqual(matrix.rows.map((r) => r.label), ["model-c", "model-a", "model-b"]); // input order kept
  assert.equal(matrix.best, "model-a");
  assert.equal(matrix.rows.find((r) => r.label === "model-a")?.rank, 1);
  assert.equal(matrix.rows.find((r) => r.label === "model-a")?.identical, true);
  assert.ok((matrix.rows.find((r) => r.label === "model-c")?.fatal ?? 0) >= 1);
  assert.equal(matrix.rows.find((r) => r.label === "model-c")?.firstFork?.tool, "write_file");
  assert.equal(matrix.rows.find((r) => r.label === "model-c")?.writeCalls, 1);
  assert.deepEqual(matrix.totals, { variants: 3, identical: 1, fatal: 1, warnOnly: 1 });
  const md = matrixToMarkdown(matrix);
  assert.match(md, /\| rank \| variant \|/);
  assert.match(md, /model-a/);
  assert.ok(md.indexOf("model-a") < md.indexOf("model-c")); // markdown is rank-ordered
});

test("matrix: empty/duplicate labels and empty inputs fail closed", () => {
  const s = fresh();
  const base = runWith(s, "base", [["read_file", { path: "x" }, "1"]]);
  const events = s.readEvents(base);
  assert.throws(() => replayMatrix([], [{ label: "a", events }]), /non-empty baseline/);
  assert.throws(() => replayMatrix(events, []), /at least one variant/);
  assert.throws(() => replayMatrix(events, [{ label: " ", events }]), /non-empty/);
  assert.throws(() => replayMatrix(events, [
    { label: "a", events }, { label: "a", events },
  ]), /duplicate/);
});

function gitRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), "aledger-git-"));
  const git = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8" });
  git("init", "-q");
  git("config", "user.email", "test@example.com");
  git("config", "user.name", "test");
  writeFileSync(join(dir, "tracked.txt"), "hello\n");
  git("add", ".");
  git("commit", "-qm", "init");
  return dir;
}

test("git snapshot: clean, dirty, untracked, and content changes hash differently", () => {
  const dir = gitRepo();
  const clean = captureGitSnapshot(dir);
  assert.equal(clean.dirty, false);
  assert.equal(clean.changedFiles, 0);
  assert.match(clean.head, /^[0-9a-f]{40}$/);
  assert.equal(verifyGitSnapshot(clean, dir).matches, true);

  writeFileSync(join(dir, "tracked.txt"), "hello v2\n");
  writeFileSync(join(dir, "new.txt"), "untracked\n");
  const dirty = captureGitSnapshot(dir);
  assert.equal(dirty.dirty, true);
  assert.equal(dirty.changedFiles, 2);
  assert.notEqual(dirty.dirtyHash, clean.dirtyHash);
  const check = verifyGitSnapshot(clean, dir);
  assert.equal(check.matches, false);
  assert.equal(check.headMatches, true);
  assert.equal(check.dirtyMatches, false);

  // Same status codes, different content -> different dirty hash.
  writeFileSync(join(dir, "new.txt"), "untracked v2\n");
  assert.notEqual(captureGitSnapshot(dir).dirtyHash, dirty.dirtyHash);
  // No paths or contents in the snapshot record.
  assert.ok(!JSON.stringify(dirty).includes("tracked.txt"));
});

test("git snapshot: staged (index) content is hashed, not just the worktree", () => {
  const dir = gitRepo();
  const git = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8" });
  // "MM": index and worktree both differ from HEAD. Changing only the
  // staged blob (same status code, same worktree bytes) must change the
  // hash — previously it verified as a match against the old snapshot.
  writeFileSync(join(dir, "tracked.txt"), "staged A\n");
  git("add", "tracked.txt");
  writeFileSync(join(dir, "tracked.txt"), "worktree\n");
  const stagedA = captureGitSnapshot(dir);
  writeFileSync(join(dir, "tracked.txt"), "staged B\n");
  git("add", "tracked.txt");
  writeFileSync(join(dir, "tracked.txt"), "worktree\n");
  const stagedB = captureGitSnapshot(dir);
  assert.notEqual(stagedB.dirtyHash, stagedA.dirtyHash);
  assert.equal(verifyGitSnapshot(stagedA, dir).matches, false);
  assert.equal(verifyGitSnapshot(stagedB, dir).matches, true);

  // Glob characters in a filename must not make the index lookup match a
  // different file: "a[1].txt" staged, then re-staged with other content.
  writeFileSync(join(dir, "a[1].txt"), "one\n");
  git("add", "a[1].txt");
  writeFileSync(join(dir, "a[1].txt"), "worktree\n");
  const globA = captureGitSnapshot(dir);
  writeFileSync(join(dir, "a[1].txt"), "two\n");
  git("add", "a[1].txt");
  writeFileSync(join(dir, "a[1].txt"), "worktree\n");
  assert.notEqual(captureGitSnapshot(dir).dirtyHash, globA.dirtyHash);
});

test("git snapshot: non-repo and malformed records fail closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "aledger-nogit-"));
  assert.throws(() => captureGitSnapshot(dir), /git .* failed/);
  assert.throws(() => parseGitSnapshot({ kind: "git", head: "nope" }), /invalid recorded/);
  assert.throws(() => parseGitSnapshot(null), /invalid recorded/);
});

test("checkpoint + fork: snapshot recorded, mismatch reported, required mismatch blocks fork", () => {
  const dir = gitRepo();
  const s = fresh();
  const r = s.createRun("snapshotted");
  s.append(r.runId, "tool.call", { args: { path: "tracked.txt" } }, "read_file");
  s.append(r.runId, "tool.result", { result: "hello" }, "read_file");
  const cp = s.checkpoint(r.runId, "before-write", { cwd: dir });
  assert.equal((cp.data.gitSnapshot as { dirty: boolean }).dirty, false);
  assert.equal(s.snapshotCheck(r.runId, dir).matches, true);

  // Matching fork with requirement succeeds and records the check.
  const okFork = s.fork(r.runId, cp.seq, undefined, { cwd: dir, requireSnapshotMatch: true });
  const forkEvent = s.readEvents(okFork.runId).at(-1);
  assert.equal((forkEvent?.data.gitSnapshotCheck as { status: string }).status, "match");

  // Dirty the tree: required fork is refused and creates nothing.
  writeFileSync(join(dir, "tracked.txt"), "changed after checkpoint\n");
  const runsBefore = s.listRuns().length;
  assert.throws(
    () => s.fork(r.runId, cp.seq, undefined, { cwd: dir, requireSnapshotMatch: true }),
    /refusing to fork/);
  assert.equal(s.listRuns().length, runsBefore);

  // Report-only fork succeeds and records the mismatch in fork.created.
  const reportFork = s.fork(r.runId, cp.seq, undefined, { cwd: dir });
  const reportEvent = s.readEvents(reportFork.runId).at(-1);
  assert.equal((reportEvent?.data.gitSnapshotCheck as { status: string }).status, "mismatch");
  assert.equal(s.verify(reportFork.runId).ok, true);

  // No recorded snapshot + requirement = fail closed; without cwd too.
  const plain = s.createRun("plain");
  assert.equal(s.snapshotCheck(plain.runId, dir).status, "no-recorded-snapshot");
  assert.throws(() => s.fork(plain.runId, 0, undefined, { cwd: dir, requireSnapshotMatch: true }), /refusing to fork/);
  assert.throws(() => s.fork(plain.runId, 0, undefined, { requireSnapshotMatch: true }), /requires cwd/);
});
