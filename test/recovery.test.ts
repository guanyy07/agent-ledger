import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  appendFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { doctor } from "../src/doctor.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-recover-")));
const runDir = (s: LedgerStore, id: string) => join(s.root, "runs", id);
const eventsPath = (s: LedgerStore, id: string) => join(runDir(s, id), "events.jsonl");
const metaPath = (s: LedgerStore, id: string) => join(runDir(s, id), "meta.json");

function snapshotRun(s: LedgerStore, id: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of readdirSync(runDir(s, id)).sort()) {
    out[f] = readFileSync(join(runDir(s, id), f), "utf8");
  }
  return out;
}

/** Simulate a crash after the event line landed, before the meta rewrite. */
function rewindMeta(s: LedgerStore, id: string, keepEvents: number): void {
  const meta = JSON.parse(readFileSync(metaPath(s, id), "utf8"));
  const events = s.readEvents(id);
  meta.eventCount = keepEvents;
  meta.headHash = keepEvents === 0 ? "genesis" : events[keepEvents - 1].hash;
  meta.status = "running";
  writeFileSync(metaPath(s, id), JSON.stringify(meta, null, 2) + "\n");
}

test("recover: meta lag — append refuses to fork the chain, recover advances meta, append continues", () => {
  const s = fresh();
  const r = s.createRun("crash");
  s.append(r.runId, "tool.call", { args: { path: "x" } }, "read_file");
  s.append(r.runId, "tool.result", { result: { ok: true } }, "read_file");
  rewindMeta(s, r.runId, 1); // crash after seq 2 landed, meta still at seq 0

  assert.equal(s.verify(r.runId).ok, false);
  // The old behaviour appended a second seq 1 and forked the chain for good.
  assert.throws(() => s.append(r.runId, "note", { text: "continued" }),
    /diverge.*refusing to append.*recover/s);
  assert.deepEqual(s.readEvents(r.runId).map((e) => e.seq), [0, 1, 2]);

  const dry = s.recover(r.runId, { dryRun: true });
  assert.equal(dry.ok, true);
  assert.equal(dry.changed, false);
  assert.deepEqual(dry.actions.map((a) => a.kind), ["meta-advanced"]);
  assert.equal(s.readMeta(r.runId).eventCount, 1); // dry run wrote nothing

  const report = s.recover(r.runId);
  assert.equal(report.ok, true);
  assert.equal(report.changed, true);
  assert.equal(report.events, 3);
  assert.equal(s.readMeta(r.runId).eventCount, 3);
  assert.equal(s.verify(r.runId).ok, true);

  const next = s.append(r.runId, "note", { text: "continued" });
  assert.equal(next.seq, 3);
  assert.equal(s.verify(r.runId).ok, true);
});

test("recover: meta lag over a run.finished restores the recorded status", () => {
  const s = fresh();
  const r = s.createRun("crash-finish");
  s.append(r.runId, "note", { text: "work" });
  s.append(r.runId, "run.finished", { ok: false });
  rewindMeta(s, r.runId, 2); // run.finished landed, meta never saw it
  assert.equal(s.readMeta(r.runId).status, "running");

  const report = s.recover(r.runId);
  assert.equal(report.ok, true);
  assert.equal(report.metaAfter?.status, "failed");
  assert.equal(s.readMeta(r.runId).status, "failed");
  assert.equal(s.verify(r.runId).ok, true);
});

test("recover: torn final line is quarantined byte-for-byte, log truncated to the verified prefix", () => {
  const s = fresh();
  const r = s.createRun("torn");
  s.append(r.runId, "tool.call", { args: { path: "x" } }, "read_file");
  const torn = `{"seq":2,"runId":"${r.runId}","kind":"tool.resu`;
  appendFileSync(eventsPath(s, r.runId), torn); // crash mid-append

  assert.throws(() => s.append(r.runId, "note", {}), /diverge/);
  const before = snapshotRun(s, r.runId);
  const dry = s.recover(r.runId, { dryRun: true });
  assert.equal(dry.ok, true);
  assert.deepEqual(dry.actions.map((a) => a.kind), ["torn-tail-quarantined"]);
  assert.deepEqual(snapshotRun(s, r.runId), before); // dry run is byte-identical

  const report = s.recover(r.runId);
  assert.equal(report.ok, true);
  assert.equal(report.changed, true);
  assert.ok(report.quarantinePath && existsSync(report.quarantinePath));
  assert.equal(readFileSync(report.quarantinePath!, "utf8"), torn); // never silently dropped
  assert.equal(s.readEvents(r.runId).length, 2);
  assert.equal(s.verify(r.runId).ok, true);
  assert.equal(s.append(r.runId, "note", { text: "resumed" }).seq, 2);
  assert.equal(s.verify(r.runId).ok, true);
});

test("recover: torn tail on top of meta lag repairs both in one pass", () => {
  const s = fresh();
  const r = s.createRun("torn-and-lag");
  s.append(r.runId, "note", { text: "one" });
  s.append(r.runId, "note", { text: "two" });
  rewindMeta(s, r.runId, 2);
  appendFileSync(eventsPath(s, r.runId), `{"seq":3,"kind":"no`);

  const report = s.recover(r.runId);
  assert.equal(report.ok, true);
  assert.deepEqual(report.actions.map((a) => a.kind),
    ["torn-tail-quarantined", "meta-advanced"]);
  assert.equal(s.readMeta(r.runId).eventCount, 3);
  assert.equal(s.verify(r.runId).ok, true);
});

test("recover: valid final event without trailing newline gets it restored", () => {
  const s = fresh();
  const r = s.createRun("no-newline");
  s.append(r.runId, "note", { text: "tail" });
  const raw = readFileSync(eventsPath(s, r.runId), "utf8");
  writeFileSync(eventsPath(s, r.runId), raw.slice(0, -1)); // drop final \n

  assert.throws(() => s.append(r.runId, "note", {}), /diverge/);
  const report = s.recover(r.runId);
  assert.equal(report.ok, true);
  assert.deepEqual(report.actions.map((a) => a.kind), ["trailing-newline-added"]);
  assert.ok(readFileSync(eventsPath(s, r.runId), "utf8").endsWith("\n"));
  assert.equal(s.append(r.runId, "note", { text: "next" }).seq, 2);
  assert.equal(s.verify(r.runId).ok, true);
});

test("recover: healthy run is a no-op", () => {
  const s = fresh();
  const r = s.createRun("healthy");
  s.append(r.runId, "run.finished", { ok: true });
  const before = snapshotRun(s, r.runId);
  for (const dryRun of [true, false]) {
    const report = s.recover(r.runId, { dryRun });
    assert.equal(report.ok, true);
    assert.equal(report.changed, false);
    assert.deepEqual(report.actions, []);
  }
  assert.deepEqual(snapshotRun(s, r.runId), before);
});

test("recover: non-crash damage is refused with nothing changed", () => {
  const cases: [string, boolean, (s: LedgerStore, id: string) => void][] = [
    ["mid-log corrupt line", false, (s, id) => {
      const lines = readFileSync(eventsPath(s, id), "utf8").split("\n");
      lines[1] = "{corrupt";
      writeFileSync(eventsPath(s, id), lines.join("\n"));
    }],
    ["tampered event payload", false, (s, id) => {
      writeFileSync(eventsPath(s, id),
        readFileSync(eventsPath(s, id), "utf8").replace("original", "forged!!"));
    }],
    ["log truncated below meta (meta ahead)", true, (s, id) => {
      const lines = readFileSync(eventsPath(s, id), "utf8").trimEnd().split("\n");
      writeFileSync(eventsPath(s, id), lines.slice(0, -1).join("\n") + "\n");
    }],
    ["meta headHash points at another chain", true, (s, id) => {
      const meta = JSON.parse(readFileSync(metaPath(s, id), "utf8"));
      meta.headHash = "f".repeat(64);
      writeFileSync(metaPath(s, id), JSON.stringify(meta, null, 2) + "\n");
    }],
    ["newline-terminated corrupt final line (not crash-shaped)", true, (s, id) => {
      appendFileSync(eventsPath(s, id), "{corrupt\n");
    }],
  ];
  for (const [name, appendRefuses, damage] of cases) {
    const s = fresh();
    const r = s.createRun(name);
    s.append(r.runId, "note", { text: "original" });
    s.append(r.runId, "run.finished", { ok: true });
    damage(s, r.runId);
    const before = snapshotRun(s, r.runId);
    const report = s.recover(r.runId);
    assert.equal(report.ok, false, name);
    assert.equal(report.changed, false, name);
    assert.ok(report.reason, name);
    assert.deepEqual(snapshotRun(s, r.runId), before, `${name}: files untouched`);
    // Where the tail/meta diverge, append refuses rather than papering
    // over the damage. (Mid-log damage with an intact tail is verify/
    // doctor territory — the append guard checks tail agreement only,
    // so recording stays O(tail), not O(run).)
    if (appendRefuses) {
      assert.throws(() => s.append(r.runId, "note", {}), /diverge/, name);
    }
  }
});

test("append guard: a very large final event still appends (tail read expands)", () => {
  const s = fresh();
  const r = s.createRun("big-tail");
  s.append(r.runId, "llm.response", { body: "记".repeat(80_000) }); // >64KB, multibyte
  const next = s.append(r.runId, "note", { text: "after big" });
  assert.equal(next.seq, 2);
  assert.equal(s.verify(r.runId).ok, true);
});

test("doctor: meta/log mismatch findings point at recover --dry-run first", () => {
  const s = fresh();
  const r = s.createRun("doctor-hint");
  s.append(r.runId, "note", { text: "x" });
  rewindMeta(s, r.runId, 1);
  const report = doctor(s.root);
  const issue = report.issues.find((i) => i.runId === r.runId && i.code === "meta-count-mismatch");
  assert.ok(issue);
  assert.match(issue.suggestion!, /recover .* --dry-run/);
});

test("recover CLI: dry-run, apply, refused and usage exit codes", () => {
  const dir = mkdtempSync(join(tmpdir(), "aledger-recover-cli-"));
  const s = new LedgerStore(dir);
  const r = s.createRun("cli-crash");
  s.append(r.runId, "note", { text: "landed" });
  rewindMeta(s, r.runId, 1);
  const cli = new URL("../src/cli.js", import.meta.url).pathname;
  const env = { ...process.env, AGENT_LEDGER_HOME: dir };
  const run = (...argv: string[]) => spawnSync("node", [cli, ...argv], { env, encoding: "utf8" });

  const dry = run("recover", r.runId, "--dry-run");
  assert.equal(dry.status, 0, dry.stderr);
  assert.match(dry.stdout, /would repair/);
  assert.equal(new LedgerStore(dir).readMeta(r.runId).eventCount, 1);

  const applied = run("recover", r.runId, "--json");
  assert.equal(applied.status, 0, applied.stderr);
  const parsed = JSON.parse(applied.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.changed, true);
  assert.equal(run("verify", r.runId).status, 0);

  // Refused: truncate the log below meta — exit 1, nothing changed.
  const lines = readFileSync(eventsPath(s, r.runId), "utf8").trimEnd().split("\n");
  writeFileSync(eventsPath(s, r.runId), lines.slice(0, -1).join("\n") + "\n");
  const refused = run("recover", r.runId);
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /refused/);

  assert.equal(run("recover").status, 2);
  assert.equal(run("recover", r.runId, "--bogus").status, 2);
  assert.equal(run("recover", r.runId, "extra").status, 2);
});
