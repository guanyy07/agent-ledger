import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  statSync, utimesSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { doctor, doctorToMarkdown, doctorToText } from "../src/doctor.js";
import { loadViewStore, saveView, saveViewStore, viewsPath } from "../src/query.js";
import { LedgerIndex, sqliteAvailable } from "../src/sqlite-index.js";
import { LedgerStore } from "../src/store.js";

const skip = sqliteAvailable() ? false : "node:sqlite unavailable (Node < 22.5)";
const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-doctor-")));

function finishedRun(s: LedgerStore, name: string, notes = 1): string {
  const r = s.createRun(name);
  for (let i = 0; i < notes; i++) s.append(r.runId, "note", { text: `${name}-${i}` });
  s.append(r.runId, "run.finished", { ok: true });
  return r.runId;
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
  if (existsSync(root)) walk(root);
  return out;
}

test("doctor: healthy store — no errors/warnings, stats and largest run", { skip }, () => {
  const s = fresh();
  const small = finishedRun(s, "small", 1);
  const big = finishedRun(s, "big", 5);
  const idx = new LedgerIndex(s);
  idx.rebuild();
  idx.close();
  saveViewStore(viewsPath(s.root), saveView(loadViewStore(viewsPath(s.root)), "all-runs",
    { version: 1, target: "runs", all: true }).store);

  const report = doctor(s.root);
  assert.equal(report.ok, true);
  assert.equal(report.summary.errors, 0);
  assert.equal(report.summary.warnings, 0, JSON.stringify(report.issues));
  assert.equal(report.summary.runs, 2);
  assert.equal(report.summary.events, 3 + 7);
  assert.ok(report.summary.bytes > 0);
  assert.equal(report.summary.largestRun?.runId, big);
  assert.deepEqual(report.summary.byStatus, { finished: 2 });
  assert.equal(report.index.status, "fresh");
  assert.equal(report.index.runs, 2);
  assert.deepEqual(report.views, { present: true, path: viewsPath(s.root), ok: true, count: 1 });
  assert.ok(report.runs.every((r) => r.ok && r.finished && r.redaction === "profile"));
  assert.ok(report.runs.some((r) => r.runId === small));
  assert.match(doctorToText(report), /healthy/);
  assert.match(doctorToMarkdown(report), /agent-ledger doctor/);
});

test("doctor: tampered run is an error, other runs still scanned, nothing modified", () => {
  const s = fresh();
  const good = finishedRun(s, "good");
  const bad = finishedRun(s, "bad");
  const eventsPath = join(s.root, "runs", bad, "events.jsonl");
  writeFileSync(eventsPath, readFileSync(eventsPath, "utf8").replace("bad-0", "forged"));

  const before = snapshotTree(s.root);
  const report = doctor(s.root);
  assert.equal(report.ok, false);
  assert.equal(report.summary.runs, 2); // bad run did not stop the scan
  const badReport = report.runs.find((r) => r.runId === bad)!;
  const goodReport = report.runs.find((r) => r.runId === good)!;
  assert.equal(badReport.ok, false);
  assert.equal(goodReport.ok, true);
  const issue = report.issues.find((i) => i.runId === bad && i.severity === "error")!;
  assert.equal(issue.code, "chain-hash");
  assert.match(issue.suggestion!, /restore|import/);
  // Read-only: byte-identical tree, and no index/views files invented.
  assert.deepEqual(snapshotTree(s.root), before);
  assert.equal(existsSync(join(s.root, "index.sqlite")), false);
  assert.equal(report.index.status, "missing");
});

test("doctor: meta/log disagreement and redaction ref mismatch are errors", () => {
  const s = fresh();
  const a = finishedRun(s, "count");
  const metaPath = join(s.root, "runs", a, "meta.json");
  const meta = JSON.parse(readFileSync(metaPath, "utf8"));
  meta.eventCount += 1;
  writeFileSync(metaPath, JSON.stringify(meta, null, 2));
  let report = doctor(s.root);
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((i) => i.code === "meta-count-mismatch" && i.runId === a));

  const s2 = fresh();
  const b = finishedRun(s2, "redaction");
  const meta2Path = join(s2.root, "runs", b, "meta.json");
  const meta2 = JSON.parse(readFileSync(meta2Path, "utf8"));
  meta2.redaction.profile.name = "swapped-rules"; // fingerprint no longer matches
  writeFileSync(meta2Path, JSON.stringify(meta2, null, 2));
  report = doctor(s2.root);
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((i) => i.code === "redaction-mismatch" && i.runId === b));
  assert.equal(report.runs[0].redaction, "invalid");
});

test("doctor: stale index is a warning with a rebuild command, exit stays ok", { skip }, () => {
  const s = fresh();
  const a = finishedRun(s, "indexed");
  const idx = new LedgerIndex(s);
  idx.rebuild();
  idx.close();
  assert.equal(doctor(s.root).index.status, "fresh");

  finishedRun(s, "added-after-index");
  const before = snapshotTree(s.root);
  const report = doctor(s.root);
  assert.equal(report.ok, true); // stale index is drift, not corruption
  assert.equal(report.index.status, "stale");
  assert.ok(report.index.mismatches.some((m) => m.includes("not in the index")));
  const issue = report.issues.find((i) => i.code === "index-stale")!;
  assert.equal(issue.severity, "warning");
  assert.match(issue.suggestion!, /agent-ledger index/);
  assert.deepEqual(snapshotTree(s.root), before); // doctor did not refresh it
  void a;
});

test("doctor: index rows tampered behind a matching fingerprint are caught", { skip }, () => {
  const s = fresh();
  const a = finishedRun(s, "victim");
  const idx = new LedgerIndex(s);
  idx.rebuild();
  idx.close();
  // Rewrite a row directly; the stored fingerprint still matches live meta.
  const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as {
    DatabaseSync: new (p: string) => {
      prepare(sql: string): { run(...params: unknown[]): unknown }; close(): void;
    };
  };
  const db = new DatabaseSync(join(s.root, "index.sqlite"));
  db.prepare("UPDATE runs SET head_hash = 'forged' WHERE run_id = ?").run(a);
  db.close();

  const report = doctor(s.root);
  assert.equal(report.index.status, "stale");
  assert.ok(report.index.mismatches.some((m) => m.includes("head_hash")));
});

function requireNodeModule(): typeof import("node:module") {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return (globalThis as { process: NodeJS.Process }).process.mainModule
    ? ({} as never) : loadModule();
}
import { createRequire as loadCreateRequire } from "node:module";
function loadModule(): typeof import("node:module") {
  return { createRequire: loadCreateRequire } as typeof import("node:module");
}

test("doctor: orphaned (stale) and active append locks are warnings", () => {
  const s = fresh();
  const staleRun = finishedRun(s, "stale-lock");
  const staleLock = join(s.root, "runs", staleRun, ".append.lock");
  writeFileSync(staleLock, "99999 2027-01-01T00:00:00.000Z\n");
  const past = new Date(Date.now() - 10 * 60_000);
  utimesSync(staleLock, past, past);

  const activeRun = finishedRun(s, "active-lock");
  writeFileSync(join(s.root, "runs", activeRun, ".append.lock"), `${process.pid} now\n`);

  const report = doctor(s.root);
  assert.equal(report.ok, true);
  const stale = report.issues.find((i) => i.code === "stale-lock")!;
  assert.equal(stale.runId, staleRun);
  assert.equal(stale.severity, "warning");
  assert.match(stale.suggestion!, /rm .*\.append\.lock/);
  assert.ok(existsSync(staleLock)); // reported, never removed
  const active = report.issues.find((i) => i.code === "active-lock")!;
  assert.equal(active.runId, activeRun);
});

test("doctor: unfinished run is a warning, not an error", () => {
  const s = fresh();
  const running = s.createRun("still-going");
  s.append(running.runId, "note", { text: "working" });
  finishedRun(s, "done");

  const report = doctor(s.root);
  assert.equal(report.ok, true);
  assert.equal(report.summary.errors, 0);
  const issue = report.issues.find((i) => i.code === "unfinished-run")!;
  assert.equal(issue.runId, running.runId);
  assert.equal(issue.severity, "warning");
  assert.match(issue.suggestion!, /resume/);
  assert.deepEqual(report.summary.byStatus, { running: 1, finished: 1 });
});

test("doctor: empty and missing stores are healthy and stay uncreated", () => {
  const base = mkdtempSync(join(tmpdir(), "aledger-doctor-empty-"));
  const missing = join(base, "not-created-yet");
  const report = doctor(missing);
  assert.equal(report.ok, true);
  assert.equal(report.summary.runs, 0);
  assert.equal(report.summary.events, 0);
  assert.equal(report.summary.bytes, 0);
  assert.equal(report.summary.largestRun, undefined);
  assert.equal(existsSync(missing), false); // doctor created nothing

  const emptyDir = join(base, "empty");
  mkdirSync(emptyDir);
  const empty = doctor(emptyDir);
  assert.equal(empty.ok, true);
  assert.equal(empty.summary.runs, 0);
  assert.equal(empty.index.status, "missing");
  assert.equal(empty.views.present, false);
});

test("doctor: corrupt views.json, missing meta and corrupt JSONL are errors; scan continues", () => {
  const s = fresh();
  const good = finishedRun(s, "survivor");
  saveViewStore(viewsPath(s.root), saveView(loadViewStore(viewsPath(s.root)), "v1",
    { version: 1, target: "runs", all: true }).store);
  const views = JSON.parse(readFileSync(viewsPath(s.root), "utf8"));
  views.views[0].spec.limit = 999; // hand edit: queryHash no longer matches
  writeFileSync(viewsPath(s.root), JSON.stringify(views, null, 2));

  mkdirSync(join(s.root, "runs", "run_orphan_dir"), { recursive: true });
  const torn = finishedRun(s, "torn");
  const tornPath = join(s.root, "runs", torn, "events.jsonl");
  writeFileSync(tornPath, readFileSync(tornPath, "utf8") + "{not json\n");

  const report = doctor(s.root);
  assert.equal(report.ok, false);
  assert.equal(report.views.ok, false);
  assert.ok(report.issues.some((i) => i.code === "views-corrupt" && i.severity === "error"));
  assert.ok(report.issues.some((i) => i.code === "run-missing-meta" && i.runId === "run_orphan_dir"));
  assert.ok(report.issues.some((i) => i.code === "events-corrupt" && i.runId === torn));
  assert.equal(report.runs.find((r) => r.runId === good)?.ok, true);
  assert.equal(report.summary.runs, 3);
});

test("doctor CLI: exit codes, --json/--md, usage error, missing store not created", () => {
  const s = fresh();
  const cli = join(process.cwd(), "dist/src/cli.js");
  const run = (home: string, ...argv: string[]) =>
    spawnSync("node", [cli, ...argv],
      { env: { ...process.env, AGENT_LEDGER_HOME: home }, encoding: "utf8" });

  finishedRun(s, "cli-healthy");
  const text = run(s.root, "doctor");
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /healthy/);
  const json = run(s.root, "doctor", "--json");
  assert.equal(json.status, 0, json.stderr);
  assert.equal(JSON.parse(json.stdout).ok, true);
  const md = run(s.root, "doctor", "--md");
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /## agent-ledger doctor/);
  assert.equal(run(s.root, "doctor", "--json", "--md").status, 2);
  assert.equal(run(s.root, "doctor", "--bogus").status, 2);

  // Warning-only store (unfinished run) still exits 0.
  s.createRun("unfinished");
  assert.equal(run(s.root, "doctor").status, 0);

  // Tampered store exits 1.
  const runs = s.listRuns();
  const victim = runs.find((r) => r.name === "cli-healthy")!;
  const p = join(s.root, "runs", victim.runId, "events.jsonl");
  writeFileSync(p, readFileSync(p, "utf8").replace("cli-healthy-0", "forged"));
  const bad = run(s.root, "doctor", "--json");
  assert.equal(bad.status, 1);
  assert.equal(JSON.parse(bad.stdout).ok, false);

  // Missing store: healthy, and doctor must not create it.
  const missing = join(mkdtempSync(join(tmpdir(), "aledger-doctor-cli-")), "store");
  const empty = run(missing, "doctor");
  assert.equal(empty.status, 0, empty.stderr);
  assert.equal(existsSync(missing), false);
});
