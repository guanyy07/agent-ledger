import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { captureGitSnapshot, materializeGitSnapshot } from "../src/snapshot.js";

function gitRepo(): { dir: string; git: (...args: string[]) => string } {
  const dir = mkdtempSync(join(tmpdir(), "aledger-mat-"));
  const git = (...args: string[]) =>
    execFileSync("git", ["-C", dir, ...args], { encoding: "utf8" });
  git("init", "-q");
  git("config", "user.email", "test@example.com");
  git("config", "user.name", "test");
  writeFileSync(join(dir, "tracked.txt"), "v1\n");
  git("add", ".");
  git("commit", "-qm", "v1");
  return { dir, git };
}

function fresh(): LedgerStore {
  return new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-store-")));
}

test("materialise: separate checkout at the recorded commit, live tree untouched", () => {
  const { dir, git } = gitRepo();
  const snap = captureGitSnapshot(dir);
  // Live tree moves on after the snapshot.
  writeFileSync(join(dir, "tracked.txt"), "v2\n");
  git("commit", "-qam", "v2");

  const target = join(mkdtempSync(join(tmpdir(), "aledger-wt-")), "fork-wt");
  const res = materializeGitSnapshot(snap, { repoDir: dir, targetDir: target });
  assert.equal(res.head, snap.head);
  assert.equal(res.recordedDirty, false);
  assert.deepEqual(res.warnings, []);
  assert.equal(readFileSync(join(target, "tracked.txt"), "utf8"), "v1\n");
  assert.equal(readFileSync(join(dir, "tracked.txt"), "utf8"), "v2\n");
  // Detached HEAD in the new checkout, verifiable independently.
  const head = execFileSync("git", ["-C", target, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  assert.equal(head, snap.head);
});

test("materialise: dirty snapshot warns that uncommitted changes are not restored", () => {
  const { dir } = gitRepo();
  writeFileSync(join(dir, "tracked.txt"), "dirty edit\n");
  const snap = captureGitSnapshot(dir);
  assert.equal(snap.dirty, true);
  const target = join(mkdtempSync(join(tmpdir(), "aledger-wt-")), "fork-wt");
  const res = materializeGitSnapshot(snap, { repoDir: dir, targetDir: target });
  assert.equal(res.recordedDirty, true);
  assert.match(res.warnings[0], /NOT restored/);
  assert.equal(readFileSync(join(target, "tracked.txt"), "utf8"), "v1\n");
});

test("materialise: refuses non-empty target, target inside live tree, missing commit", () => {
  const { dir } = gitRepo();
  const snap = captureGitSnapshot(dir);
  const busy = mkdtempSync(join(tmpdir(), "aledger-busy-"));
  writeFileSync(join(busy, "keep.txt"), "keep");
  assert.throws(
    () => materializeGitSnapshot(snap, { repoDir: dir, targetDir: busy }),
    /not an empty directory/,
  );
  assert.equal(readFileSync(join(busy, "keep.txt"), "utf8"), "keep");
  assert.throws(
    () => materializeGitSnapshot(snap, { repoDir: dir, targetDir: join(dir, "nested") }),
    /overlaps the live worktree/,
  );
  assert.ok(!existsSync(join(dir, "nested")));
  const ghost = { ...snap, head: "0".repeat(40) };
  const target = join(mkdtempSync(join(tmpdir(), "aledger-wt-")), "ghost");
  assert.throws(
    () => materializeGitSnapshot(ghost, { repoDir: dir, targetDir: target }),
    /not present/,
  );
  assert.ok(!existsSync(target));
});

test("fork --materialize: fork created with checkout; no snapshot fails closed", () => {
  const { dir, git } = gitRepo();
  const s = fresh();
  const r = s.createRun("materialised");
  s.checkpoint(r.runId, "cp", { cwd: dir });
  writeFileSync(join(dir, "tracked.txt"), "v2\n");
  git("commit", "-qam", "v2");

  const target = join(mkdtempSync(join(tmpdir(), "aledger-wt-")), "fork-wt");
  const child = s.fork(r.runId, undefined, undefined, { cwd: dir, materializeDir: target });
  assert.equal(readFileSync(join(target, "tracked.txt"), "utf8"), "v1\n");
  const events = s.readEvents(child.runId);
  const wt = events[events.length - 1].data.materializedWorktree as { path: string; head: string };
  assert.equal(wt.path, target);
  assert.match(wt.head, /^[0-9a-f]{40}$/);

  // No recorded snapshot: throws, and neither fork nor checkout is created.
  const bare = s.createRun("no-snapshot");
  const before = s.listRuns().length;
  const target2 = join(mkdtempSync(join(tmpdir(), "aledger-wt-")), "never");
  assert.throws(
    () => s.fork(bare.runId, undefined, undefined, { cwd: dir, materializeDir: target2 }),
    /no git snapshot/,
  );
  assert.equal(s.listRuns().length, before);
  assert.ok(!existsSync(target2));
  // materializeDir without cwd is also fail-closed.
  assert.throws(
    () => s.fork(r.runId, undefined, undefined, { materializeDir: target2 }),
    /requires cwd/,
  );
});

test("materializeSnapshot: standalone checkout from the recorded checkpoint", () => {
  const { dir } = gitRepo();
  const s = fresh();
  const r = s.createRun("standalone");
  const cp = s.checkpoint(r.runId, "cp", { cwd: dir });
  const target = join(mkdtempSync(join(tmpdir(), "aledger-wt-")), "wt");
  mkdirSync(join(target, ".."), { recursive: true });
  const res = s.materializeSnapshot(r.runId, dir, target);
  assert.equal(res.seq, cp.seq);
  assert.equal(readFileSync(join(target, "tracked.txt"), "utf8"), "v1\n");
});

test("materialise: symlinked parent into the live tree is refused, nothing created", () => {
  // The overlap check used to compare the lexical target against the
  // realpath'd repo root, so `link -> <repo>` + target `link/nested`
  // passed as "outside" and the checkout was created inside the live
  // worktree. A dangling link to a not-yet-created dir in the repo
  // must be refused the same way (realpath throws on it).
  const { dir } = gitRepo();
  const snap = captureGitSnapshot(dir);
  const holder = mkdtempSync(join(tmpdir(), "aledger-link-"));
  symlinkSync(dir, join(holder, "link-to-repo"));
  assert.throws(
    () => materializeGitSnapshot(snap, { repoDir: dir, targetDir: join(holder, "link-to-repo", "nested-wt") }),
    /overlaps the live worktree/,
  );
  assert.ok(!existsSync(join(dir, "nested-wt")), "no checkout inside the live tree");
  symlinkSync(join(dir, "ghost-dir"), join(holder, "dangling"));
  assert.throws(
    () => materializeGitSnapshot(snap, { repoDir: dir, targetDir: join(holder, "dangling", "wt") }),
    /overlaps the live worktree/,
  );
  assert.ok(!existsSync(join(dir, "ghost-dir")), "dangling link target not created");
});

test("materialise: symlinked parent outside the repo still works", () => {
  const { dir } = gitRepo();
  const snap = captureGitSnapshot(dir);
  const elsewhere = mkdtempSync(join(tmpdir(), "aledger-elsewhere-"));
  const holder = mkdtempSync(join(tmpdir(), "aledger-link-"));
  symlinkSync(elsewhere, join(holder, "link-out"));
  const target = join(holder, "link-out", "fork-wt");
  const res = materializeGitSnapshot(snap, { repoDir: dir, targetDir: target });
  assert.equal(res.head, snap.head);
  assert.equal(readFileSync(join(elsewhere, "fork-wt", "tracked.txt"), "utf8"), "v1\n");
});
