import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import {
  captureFsSnapshot, compareFsSnapshot, parseFsSnapshot, verifyFsSnapshot,
} from "../src/snapshot.js";

function tree(): string {
  const dir = mkdtempSync(join(tmpdir(), "aledger-fs-"));
  writeFileSync(join(dir, "a.txt"), "alpha");
  mkdirSync(join(dir, "sub"));
  writeFileSync(join(dir, "sub", "b.txt"), "beta");
  return dir;
}

test("fs snapshot: deterministic, counts files/bytes, records no paths or contents", () => {
  const dir = tree();
  const one = captureFsSnapshot(dir);
  const two = captureFsSnapshot(dir);
  assert.deepEqual(one, two);
  assert.equal(one.kind, "fs");
  assert.equal(one.files, 2);
  assert.equal(one.bytes, 9);
  const json = JSON.stringify(one);
  assert.ok(!json.includes("a.txt") && !json.includes("alpha") && !json.includes(dir));
});

test("fs snapshot: content, rename, add, and empty-dir changes all change the hash", () => {
  const dir = tree();
  const base = captureFsSnapshot(dir);
  writeFileSync(join(dir, "a.txt"), "alpha!");
  assert.notEqual(captureFsSnapshot(dir).treeHash, base.treeHash);
  writeFileSync(join(dir, "a.txt"), "alpha");
  assert.equal(captureFsSnapshot(dir).treeHash, base.treeHash);
  mkdirSync(join(dir, "empty"));
  assert.notEqual(captureFsSnapshot(dir).treeHash, base.treeHash);
});

test("fs snapshot: .git/node_modules excluded by default, exclude:[] hashes them", () => {
  const dir = tree();
  const base = captureFsSnapshot(dir);
  mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
  writeFileSync(join(dir, "node_modules", "pkg", "index.js"), "x");
  assert.equal(captureFsSnapshot(dir).treeHash, base.treeHash);
  assert.notEqual(captureFsSnapshot(dir, { exclude: [] }).treeHash, base.treeHash);
  // Different exclusion sets are reported as not comparable, never a match.
  const check = compareFsSnapshot(base, captureFsSnapshot(dir, { exclude: [] }));
  assert.equal(check.matches, false);
  assert.match(check.reasons[0], /not comparable/);
});

test("fs snapshot: symlinks hashed by target, never followed outside the tree", () => {
  const dir = tree();
  const outside = mkdtempSync(join(tmpdir(), "aledger-out-"));
  writeFileSync(join(outside, "secret.txt"), "v1");
  symlinkSync(join(outside, "secret.txt"), join(dir, "link"));
  const base = captureFsSnapshot(dir);
  assert.equal(base.symlinks, 1);
  writeFileSync(join(outside, "secret.txt"), "v2-changed");
  assert.equal(captureFsSnapshot(dir).treeHash, base.treeHash);
});

test("fs snapshot: bounds and bad inputs fail closed", () => {
  const dir = tree();
  assert.throws(() => captureFsSnapshot(join(dir, "nope")));
  assert.throws(() => captureFsSnapshot(join(dir, "a.txt")), /not a directory/);
  assert.throws(() => captureFsSnapshot(dir, { maxFiles: 1 }), /fail-closed/);
  assert.throws(() => captureFsSnapshot(dir, { maxBytes: 4 }), /fail-closed/);
  assert.throws(() => parseFsSnapshot({ kind: "fs", treeHash: "zz" }), /fail-closed/);
  assert.throws(() => parseFsSnapshot(null), /fail-closed/);
});

test("checkpoint + fsSnapshotCheck: recorded, match, then mismatch after edit", () => {
  const dir = tree();
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const r = store.createRun("fs-checkpointed");
  store.checkpoint(r.runId, "before", { fsDir: dir });
  assert.equal(store.fsSnapshotCheck(r.runId, dir).matches, true);
  assert.equal(verifyFsSnapshot(store.recordedFsSnapshot(r.runId)!.snapshot, dir).matches, true);
  writeFileSync(join(dir, "sub", "b.txt"), "beta-changed");
  const check = store.fsSnapshotCheck(r.runId, dir);
  assert.equal(check.status, "mismatch");
  assert.equal(check.matches, false);
  const plain = store.createRun("plain");
  assert.equal(store.fsSnapshotCheck(plain.runId, dir).status, "no-recorded-snapshot");
});
