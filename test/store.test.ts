import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore, eventHash } from "../src/store.js";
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

test("fork refuses a non-integer atSeq instead of minting an unverifiable child", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.append(r.runId, "note", { text: "hi" });
  // Reachable from the CLI (`fork <id> --at abc` -> Number("abc") is NaN,
  // `--at 1.5` is fractional) and the console POST body. 1.5 used to
  // create a child whose meta.forkedAtSeq failed verify() forever; NaN
  // slipped past the range check (all comparisons false), sliced an
  // empty prefix, and left a half-created orphan run behind.
  for (const at of [1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => s.fork(r.runId, at), /integer/);
  }
  assert.throws(
    () => s.fork(r.runId, "1" as unknown as number), /integer/);
  assert.equal(s.listRuns().length, 1, "no child run was created");
  assert.equal(s.verify(r.runId).ok, true);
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

test("bundle import: structurally invalid meta/events refused before writing, even with recomputed hashes", () => {
  // bundleHash is recomputed for every forgery below, so only shape
  // validation can catch them. Before the fix, a meta of just {runId}
  // imported and verified ok, then crashed `list` (status.padEnd) and
  // the console (labels); wrong-typed fields were stored verbatim.
  const src = fresh();
  const r = src.createRun("orig");
  src.append(r.runId, "note", { text: "hi" });
  const good = src.exportBundle(r.runId);
  // Re-chain events + fix meta head/count + bundleHash after a mutation,
  // so the forgery is internally consistent apart from the one defect.
  const rechain = (b: typeof good) => {
    let prev = "genesis";
    for (const e of b.events) {
      e.prevHash = prev;
      const { hash: _old, ...rest } = e;
      e.hash = eventHash(rest);
      prev = e.hash;
    }
    b.meta.eventCount = b.events.length;
    b.meta.headHash = prev;
    b.bundleHash = hashValue({ meta: b.meta, events: b.events });
    return b;
  };
  const forgeries: Array<[string, (b: typeof good) => void]> = [
    ["meta is only {runId}", (b) => { b.meta = { runId: r.runId } as never; }],
    ["labels is a string", (b) => { b.meta.labels = "nope" as never; }],
    ["label value is not a string", (b) => { b.meta.labels = { n: 1 } as never; }],
    ["status is unknown", (b) => { b.meta.status = "pwned" as never; }],
    ["createdAt is a number", (b) => { b.meta.createdAt = 123 as never; }],
    ["parentRunId traverses", (b) => { b.meta.parentRunId = "../etc"; }],
    ["forkedAtSeq is negative", (b) => { b.meta.forkedAtSeq = -3; }],
    ["schemaVersion from the future", (b) => { b.meta.schemaVersion = 2; }],
    ["event data is a string", (b) => { b.events[1].data = "nope" as never; rechain(b); }],
    ["event kind is unknown", (b) => { b.events[1].kind = "bogus.kind" as never; rechain(b); }],
    ["event ts is unparseable", (b) => { b.events[1].ts = "not-a-date"; rechain(b); }],
    ["event tool is not a string", (b) => { b.events[1].tool = 42 as never; rechain(b); }],
  ];
  for (const [label, mutate] of forgeries) {
    const forged = structuredClone(good);
    mutate(forged);
    if (!label.startsWith("event")) {
      forged.bundleHash = hashValue({ meta: forged.meta, events: forged.events });
    }
    const dst = fresh();
    assert.throws(() => dst.importBundle(forged), /refusing to import bundle/, label);
    assert.equal(existsSync(join(dst.root, "runs", r.runId)), false, label);
    assert.equal(dst.listRuns().length, 0, label);
  }
  // The unmutated bundle still imports, also under a new id.
  const dst = fresh();
  assert.equal(dst.importBundle(structuredClone(good)).runId, r.runId);
  assert.equal(dst.importBundle(structuredClone(good), { asRunId: "run_copy" }).runId, "run_copy");
  assert.equal(dst.verify("run_copy").ok, true);
});

test("bundle import: broken source chain refused (not laundered by re-chaining), id reusable after refusal", () => {
  const now = new Date().toISOString();
  const meta = {
    runId: "run_legacy", name: "legacy", status: "finished",
    createdAt: now, updatedAt: now, eventCount: 1, headHash: "", labels: {},
  };
  const note = {
    seq: 0, runId: "run_legacy", kind: "note", ts: now,
    data: { text: "hi" }, prevHash: "genesis", hash: "",
  };
  note.hash = eventHash((({ hash: _h, ...rest }) => rest)(note) as never);
  meta.headHash = note.hash;
  const bundleOf = (m: unknown, events: unknown) => ({
    format: "agent-ledger/replay-bundle", version: 1, exportedAt: now,
    meta: m, events, bundleHash: hashValue({ meta: m, events }),
  }) as never;

  const s = fresh();
  // Garbage hash/prevHash with a recomputed bundleHash used to import
  // fine: re-chaining overwrote the evidence and verify() said ok.
  const garbageHash = { ...note, hash: "deadbeef" };
  assert.throws(
    () => s.importBundle(bundleOf({ ...meta, headHash: "deadbeef" }, [garbageHash])),
    /hash chain broken at seq 0: hash mismatch/);
  const garbagePrev = { ...note, prevHash: "deadbeef" };
  garbagePrev.hash = eventHash((({ hash: _h, ...rest }) => rest)(garbagePrev) as never);
  assert.throws(
    () => s.importBundle(bundleOf({ ...meta, headHash: garbagePrev.hash }, [garbagePrev])),
    /hash chain broken at seq 0: prevHash mismatch/);
  // Seq gap: previously caught only by post-write verify, leaving a
  // half-imported run that blocked re-import under the same id.
  const gap = { ...note, seq: 5 };
  gap.hash = eventHash((({ hash: _h, ...rest }) => rest)(gap) as never);
  assert.throws(
    () => s.importBundle(bundleOf({ ...meta, headHash: gap.hash }, [gap])),
    /seq must be contiguous/);
  // Meta disagreeing with the log.
  assert.throws(
    () => s.importBundle(bundleOf({ ...meta, eventCount: 7 }, [note])),
    /eventCount 7 does not match/);
  assert.throws(
    () => s.importBundle(bundleOf({ ...meta, headHash: "deadbeef" }, [note])),
    /headHash does not match/);
  assert.equal(existsSync(join(s.root, "runs", "run_legacy")), false);
  assert.equal(s.listRuns().length, 0);
  // A legacy bundle (no schemaVersion, no redaction record) with a
  // sound chain still imports under the same id the refusals used.
  const imported = s.importBundle(bundleOf(meta, [note]));
  assert.equal(imported.runId, "run_legacy");
  assert.equal(s.verify("run_legacy").ok, true);
});

test("verify/fork: tampered or malformed parent is not laundered into a verified child", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.append(r.runId, "tool.call", { args: { path: "x" } }, "read_file");
  s.append(r.runId, "run.finished", { ok: true });
  const eventsPath = join(s.root, "runs", r.runId, "events.jsonl");
  // Tampered data, hash left stale: verify fails, and fork (which
  // re-chains the prefix under the child id) must refuse instead of
  // minting a clean child carrying the tampered payload.
  writeFileSync(eventsPath, readFileSync(eventsPath, "utf8").replace('"x"', '"TAMPERED"'));
  assert.equal(s.verify(r.runId).ok, false);
  assert.throws(() => s.fork(r.runId), /refusing to fork unverified run/);
  assert.equal(s.listRuns().length, 1, "no child created");

  // Re-chained but malformed (unknown kind, non-object data, bogus
  // status/labels): the chain is sound, so chain-only verify used to
  // say ok, export/sign/archive accepted it, and only bundle import
  // refused — after archive --remove had deleted the live copy.
  const s2 = fresh();
  const r2 = s2.createRun("b");
  s2.append(r2.runId, "note", { text: "hi" });
  s2.append(r2.runId, "run.finished", { ok: true });
  const dir2 = join(s2.root, "runs", r2.runId);
  const events = s2.readEvents(r2.runId) as unknown as Array<Record<string, unknown>>;
  events[1].kind = "evil.kind";
  events[1].data = "not-an-object";
  let prev = "genesis";
  for (const e of events) {
    e.prevHash = prev;
    const { hash: _h, ...rest } = e;
    e.hash = eventHash(rest as never);
    prev = e.hash as string;
  }
  writeFileSync(join(dir2, "events.jsonl"), events.map((e) => JSON.stringify(e)).join("\n") + "\n");
  const meta = s2.readMeta(r2.runId) as unknown as Record<string, unknown>;
  meta.headHash = prev;
  meta.status = "bogus-status";
  meta.labels = { n: 42 };
  writeFileSync(join(dir2, "meta.json"), JSON.stringify(meta, null, 2) + "\n");
  const v = s2.verify(r2.runId);
  assert.equal(v.ok, false);
  assert.match(v.reason ?? "", /meta\.status/);
  assert.throws(() => s2.fork(r2.runId), /refusing to fork unverified run/);
  assert.throws(() => s2.exportBundle(r2.runId), /refusing to export unverified run/);
  assert.throws(() => s2.archiveRun(r2.runId, { remove: true, force: true }), /unverified/);
  assert.equal(existsSync(dir2), true, "live run kept when archive refuses");
  assert.equal(s2.listRuns().length, 1, "no child created");

  // A null event line is a verdict, not a TypeError out of verify.
  const s3 = fresh();
  const r3 = s3.createRun("c");
  writeFileSync(join(s3.root, "runs", r3.runId, "events.jsonl"), "null\n");
  const v3 = s3.verify(r3.runId);
  assert.equal(v3.ok, false);
  assert.match(v3.reason ?? "", /events\[0\] is not an object/);
});

test("append/createRun: runtime shape validation refuses to poison a run", () => {
  const s = fresh();
  const r = s.createRun("a");
  const before = s.readMeta(r.runId).eventCount;
  assert.throws(() => s.append(r.runId, "evil.kind" as never, {}), /unknown event kind/);
  assert.throws(() => s.append(r.runId, "note", "nope" as never), /data is not an object/);
  assert.throws(() => s.append(r.runId, "note", {}, 42 as never), /tool is not a string/);
  assert.throws(() => s.createRun(42 as never), /name is not a string/);
  assert.throws(() => s.createRun("x", { n: 42 } as never), /labels is not an object of string values/);
  assert.equal(s.readMeta(r.runId).eventCount, before, "nothing appended");
  assert.equal(s.verify(r.runId).ok, true);
});
