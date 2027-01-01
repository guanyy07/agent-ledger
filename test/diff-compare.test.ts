import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  statSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  compareRuns, comparisonToMarkdown, comparisonToText,
} from "../src/diff.js";
import { LedgerStore } from "../src/store.js";

const tmpRoot = () => mkdtempSync(join(tmpdir(), "aledger-compare-"));
const T = (sec: number) => `2027-01-01T00:00:${String(sec).padStart(2, "0")}.000Z`;

interface RawEvent {
  kind: string;
  ts: string;
  tool?: string;
  runId?: string;
  data?: Record<string, unknown>;
}

/** Write a run directory directly (compare reads the record as written;
 *  chain verification is doctor's job, so hashes here are placeholders). */
function writeRun(
  root: string, runId: string,
  meta: Record<string, unknown>, events: RawEvent[],
): void {
  const dir = join(root, "runs", runId);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "meta.json"), JSON.stringify({
    runId, name: runId, status: "finished",
    createdAt: T(0), updatedAt: T(0),
    eventCount: events.length, headHash: "x", labels: {}, ...meta,
  }, null, 2));
  writeFileSync(join(dir, "events.jsonl"), events.map((e, i) => JSON.stringify({
    seq: i, runId: e.runId ?? runId, kind: e.kind, ts: e.ts,
    ...(e.tool ? { tool: e.tool } : {}),
    data: e.data ?? {}, prevHash: "x", hash: "x",
  })).join("\n") + (events.length ? "\n" : ""));
}

/** Baseline fails after a write error; candidate writes v2 and succeeds. */
function twoRuns(root: string): void {
  writeRun(root, "run_a", {
    name: "agent v1", status: "failed", labels: { variant: "a", keep: "x" },
  }, [
    { kind: "run.started", ts: T(0) },
    { kind: "llm.request", ts: T(1), data: { model: "gpt-x" } },
    { kind: "tool.call", ts: T(2), tool: "read_file", data: { args: { path: "a" } } },
    { kind: "tool.result", ts: T(3), tool: "read_file", data: { result: { content: "ok" } } },
    { kind: "tool.call", ts: T(4), tool: "write_file", data: { args: { content: "v1" } } },
    { kind: "tool.result", ts: T(5), tool: "write_file", data: { result: { error: "boom" } } },
    { kind: "run.finished", ts: T(10), data: { ok: false } },
  ]);
  writeRun(root, "run_b", {
    name: "agent v2", status: "finished", labels: { variant: "b", extra: "y" },
  }, [
    { kind: "run.started", ts: T(0) },
    { kind: "llm.request", ts: T(1), data: { model: "gpt-x" } },
    { kind: "tool.call", ts: T(2), tool: "read_file", data: { args: { path: "a" } } },
    { kind: "tool.result", ts: T(3), tool: "read_file", data: { result: { content: "ok" } } },
    { kind: "tool.call", ts: T(4), tool: "write_file", data: { args: { content: "v2" } } },
    { kind: "tool.result", ts: T(5), tool: "write_file", data: { result: { ok: true } } },
    { kind: "llm.request", ts: T(6), data: { model: "gpt-y" } },
    { kind: "run.finished", ts: T(25), data: { ok: true } },
  ]);
}

test("compare: summaries, deltas, common prefix, kinds/tools/models/labels, trajectory", () => {
  const root = tmpRoot();
  twoRuns(root);
  const r = compareRuns(root, "run_a", "run_b");

  // RunDiff fields stay at the top level (JSON superset of the old diff).
  assert.equal(r.identical, false);
  assert.equal(r.firstFork?.kind, "arg-drift");
  assert.equal(r.summary.fatal >= 1, true); // write_file drift
  assert.ok(r.signals.score < 1);

  assert.equal(r.relationship.kind, "none-recorded");
  // Started/llm/read/result match; the write call's args diverge.
  assert.equal(r.commonPrefix.events, 4);
  assert.equal(r.commonPrefix.baselineLastSeq, 3);
  assert.deepEqual(r.commonPrefix.divergence, {
    baseline: { seq: 4, kind: "tool.call", tool: "write_file" },
    candidate: { seq: 4, kind: "tool.call", tool: "write_file" },
  });

  assert.equal(r.baseline.status, "failed");
  assert.equal(r.candidate.status, "finished");
  assert.equal(r.baseline.durationMs, 10_000);
  assert.equal(r.candidate.durationMs, 25_000);
  assert.equal(r.baseline.finishedOk, false);
  assert.equal(r.candidate.finishedOk, true);
  assert.equal(r.baseline.errors, 2); // tool failure + failed finish
  assert.equal(r.candidate.errors, 0);
  assert.deepEqual(r.warnings, []);

  assert.equal(r.deltas.events, 1);
  assert.equal(r.deltas.toolFailures, -1);
  assert.equal(r.deltas.llmRequests, 1);
  assert.equal(r.deltas.errors, -2);
  assert.equal(r.deltas.durationMs, 15_000);
  assert.equal(r.deltas.statusChanged, true);
  assert.equal(r.deltas.finishedOkChanged, true);

  const write = r.tools.find((t) => t.tool === "write_file")!;
  assert.deepEqual(write.baseline, { calls: 1, results: 1, failures: 1, denied: 0 });
  assert.deepEqual(write.delta, { calls: 0, results: 0, failures: -1, denied: 0 });
  assert.deepEqual(r.models.find((m) => m.model === "gpt-y"),
    { model: "gpt-y", baseline: 0, candidate: 1, delta: 1 });
  assert.deepEqual(r.eventsByKind.find((k) => k.kind === "llm.request"),
    { kind: "llm.request", baseline: 1, candidate: 2, delta: 1 });
  assert.deepEqual(r.labelChanges, [
    { key: "extra", baseline: null, candidate: "y" },
    { key: "keep", baseline: "x", candidate: null },
    { key: "variant", baseline: "a", candidate: "b" },
  ]);
  assert.equal(r.coverage.hashChainVerified, false);
  assert.deepEqual(r.coverage.notRecorded, ["token usage", "cost"]);
  assert.match(r.coverage.alignment, /LCS over observable/);

  assert.match(comparisonToText(r), /relationship: none-recorded/);
  assert.match(comparisonToText(r), /common prefix: 4 event\(s\)/);
  assert.match(comparisonToText(r), /does not verify hash chains/);
  const md = comparisonToMarkdown(r);
  assert.match(md, /## agent-ledger diff: run_a vs run_b/);
  assert.match(md, /\| duration \| 10\.0s \| 25\.0s \| \+15000ms \|/);
  assert.match(md, /trajectory alignment/);
  assert.equal(JSON.parse(JSON.stringify(r)).baseline.runId, "run_a");
});

test("compare: fork vs parent (real store), both directions, unfinished fork inherits no finish", () => {
  const s = new LedgerStore(tmpRoot());
  const parent = s.createRun("agent");
  s.append(parent.runId, "llm.request", { model: "gpt-x" });
  s.append(parent.runId, "tool.call", { args: { path: "a" } }, "read_file");
  s.append(parent.runId, "tool.result", { result: { content: "ok" } }, "read_file");
  s.append(parent.runId, "checkpoint", { label: "after-read" }); // seq 4
  const fork = s.fork(parent.runId, 4, "agent (fork)");
  s.append(fork.runId, "tool.call", { args: { content: "v2" } }, "write_file");
  s.append(fork.runId, "tool.result", { result: { ok: true } }, "write_file");
  s.append(fork.runId, "run.finished", { ok: true });
  s.append(parent.runId, "tool.call", { args: { content: "v1" } }, "write_file");
  s.append(parent.runId, "tool.result", { result: { ok: true } }, "write_file");
  s.append(parent.runId, "run.finished", { ok: true });

  const r = compareRuns(s.root, parent.runId, fork.runId);
  assert.equal(r.relationship.kind, "candidate-fork-of-baseline");
  assert.equal(r.relationship.forkedAtSeq, 4);
  // Copied prefix (seq 0..4) matches despite re-chaining; then the parent
  // writes while the candidate records fork.created.
  assert.equal(r.commonPrefix.events, 5);
  assert.deepEqual(r.commonPrefix.divergence, {
    baseline: { seq: 5, kind: "tool.call", tool: "write_file" },
    candidate: { seq: 5, kind: "fork.created", tool: null },
  });
  assert.equal(r.candidate.parentRunId, parent.runId);
  assert.equal(r.candidate.finishedOk, true);
  assert.notEqual(r.candidate.durationMs, null); // from fork.created
  assert.equal(r.identical, false);
  assert.ok(r.summary.fatal >= 1);

  const back = compareRuns(s.root, fork.runId, parent.runId);
  assert.equal(back.relationship.kind, "baseline-fork-of-candidate");
  assert.equal(back.relationship.forkedAtSeq, 4);

  // Forking a finished run: the copied prefix contains the parent's
  // run.finished, but the fork itself has not finished.
  const lateFork = s.fork(parent.runId, undefined, "late fork");
  const late = compareRuns(s.root, parent.runId, lateFork.runId);
  assert.equal(late.candidate.finishedOk, null);
  assert.equal(late.candidate.durationMs, null);
  assert.equal(late.candidate.durationUnavailableReason, "missing-finish");
  assert.equal(late.deltas.finishedOkChanged, null);
});

test("compare: same run is identical with zero deltas and a full common prefix", () => {
  const root = tmpRoot();
  twoRuns(root);
  const r = compareRuns(root, "run_a", "run_a");
  assert.equal(r.relationship.kind, "same-run");
  assert.equal(r.identical, true);
  assert.equal(r.firstFork, undefined);
  assert.equal(r.commonPrefix.events, r.baseline.events);
  assert.equal(r.commonPrefix.divergence, null);
  assert.deepEqual(
    [r.deltas.events, r.deltas.toolCalls, r.deltas.errors, r.deltas.durationMs],
    [0, 0, 0, 0]);
  assert.equal(r.deltas.statusChanged, false);
  assert.deepEqual(r.labelChanges, []);
  assert.ok(r.tools.every((t) => t.delta.calls === 0 && t.delta.failures === 0));
});

test("compare: siblings, empty logs, and empty-vs-nonempty (non-observable drift stays honest)", () => {
  const root = tmpRoot();
  writeRun(root, "run_s1", {
    status: "forked", parentRunId: "run_parent", forkedAtSeq: 2,
  }, []);
  writeRun(root, "run_s2", {
    status: "forked", parentRunId: "run_parent", forkedAtSeq: 3,
  }, []);
  const sib = compareRuns(root, "run_s1", "run_s2");
  assert.equal(sib.relationship.kind, "siblings");
  assert.equal(sib.relationship.commonParentRunId, "run_parent");
  assert.equal(sib.identical, true);
  assert.equal(sib.commonPrefix.events, 0);
  assert.equal(sib.commonPrefix.divergence, null);
  assert.equal(sib.baseline.durationMs, null);
  assert.equal(sib.baseline.durationUnavailableReason, "missing-start");
  assert.equal(sib.deltas.durationMs, null);
  assert.equal(sib.baseline.finishedOk, null);

  writeRun(root, "run_note", { status: "running" }, [
    { kind: "note", ts: T(1), data: { text: "hi" } },
  ]);
  const r = compareRuns(root, "run_s1", "run_note");
  assert.equal(r.deltas.events, 1);
  assert.deepEqual(r.commonPrefix.divergence, {
    baseline: null,
    candidate: { seq: 0, kind: "note", tool: null },
  });
  // Notes are not observable: trajectory identical, kind delta still shown.
  assert.equal(r.identical, true);
  assert.deepEqual(r.eventsByKind, [{ kind: "note", baseline: 0, candidate: 1, delta: 1 }]);
});

test("compare: missing/corrupt runs throw, missing store is not created, good compare is read-only", () => {
  const root = tmpRoot();
  twoRuns(root);
  assert.throws(() => compareRuns(root, "run_a", "run_missing"), /run not found: run_missing/);
  assert.throws(() => compareRuns(root, "run_missing", "run_a"), /run not found: run_missing/);
  assert.throws(() => compareRuns(root, "..", "run_a"), /invalid run id/);
  assert.throws(() => compareRuns(root, "../run_a", "run_a"), /invalid run id/);

  const missingStore = join(tmpRoot(), "store");
  assert.throws(() => compareRuns(missingStore, "a", "b"), /run not found: a/);
  assert.equal(existsSync(missingStore), false);

  writeRun(root, "run_bad_meta", {}, []);
  writeFileSync(join(root, "runs", "run_bad_meta", "meta.json"), "{nope");
  assert.throws(() => compareRuns(root, "run_a", "run_bad_meta"), /run_bad_meta: meta\.json unreadable/);

  writeRun(root, "run_bad_events", {}, [{ kind: "run.started", ts: T(0) }]);
  writeFileSync(join(root, "runs", "run_bad_events", "events.jsonl"),
    `${JSON.stringify({ seq: 0, runId: "run_bad_events", kind: "run.started", ts: T(0), data: {} })}\n{torn\n`);
  assert.throws(() => compareRuns(root, "run_a", "run_bad_events"), /corrupt event log run_bad_events line 2/);

  mkdirSync(join(root, "runs", "run_no_events"), { recursive: true });
  writeFileSync(join(root, "runs", "run_no_events", "meta.json"),
    JSON.stringify({ runId: "run_no_events", status: "finished" }));
  assert.throws(() => compareRuns(root, "run_a", "run_no_events"), /run_no_events: events\.jsonl missing/);

  writeRun(root, "run_future", { schemaVersion: 2 }, []);
  assert.throws(() => compareRuns(root, "run_a", "run_future"), /unsupported ledger schemaVersion 2/);

  const snapshot = () => {
    const out = new Map<string, string>();
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir)) {
        const p = join(dir, entry);
        if (statSync(p).isDirectory()) walk(p);
        else out.set(p, createHash("sha256").update(readFileSync(p)).digest("hex"));
      }
    };
    walk(root);
    return out;
  };
  const before = snapshot();
  compareRuns(root, "run_a", "run_b");
  assert.deepEqual(snapshot(), before); // byte-identical: read-only
});

test("compare: meta/log disagreement and coverage gaps are warnings, durations null with reasons", () => {
  const root = tmpRoot();
  writeRun(root, "run_weird", {
    runId: "someone_else", status: "weird", eventCount: 99,
    labels: { n: 5, s: "x" },
  }, [
    { kind: "run.started", ts: "not-a-date", runId: "foreign" },
    { kind: "tool.call", ts: T(1), data: { args: {} } }, // no tool recorded
    { kind: "llm.request", ts: T(2), data: {} }, // no model recorded
    { kind: "run.finished", ts: T(3), data: { ok: true } },
  ]);
  writeRun(root, "run_backwards", { status: "finished" }, [
    { kind: "run.started", ts: T(10) },
    { kind: "run.finished", ts: T(5), data: {} }, // no ok recorded
  ]);
  const r = compareRuns(root, "run_weird", "run_backwards");

  assert.equal(r.baseline.metaRunId, "someone_else");
  assert.equal(r.baseline.status, "unknown");
  assert.equal(r.baseline.recordedStatus, "weird");
  assert.equal(r.baseline.metaEventCount, 99);
  assert.equal(r.baseline.events, 4);
  assert.deepEqual(r.baseline.labels, { s: "x" });
  assert.equal(r.baseline.durationMs, null);
  assert.equal(r.baseline.durationUnavailableReason, "invalid-timestamp");
  assert.equal(r.candidate.durationUnavailableReason, "finish-before-start");
  assert.equal(r.candidate.finishedOk, null);
  assert.equal(r.deltas.finishedOkChanged, null);
  assert.deepEqual(r.baseline.coverage, {
    unnamedToolCalls: 1, unnamedToolResults: 0, llmRequestsWithoutModel: 1,
    eventsWithInvalidTs: 1, eventsWithForeignRunId: 1,
  });
  const warnings = r.warnings.join("\n");
  assert.match(warnings, /meta\.json runId "someone_else" does not match/);
  assert.match(warnings, /status "weird" is not a known status/);
  assert.match(warnings, /eventCount 99 != 4 events read/);
  assert.match(warnings, /non-string label/);
  assert.match(warnings, /naming a different runId/);
  assert.match(warnings, /without a recorded tool name/);
  assert.match(warnings, /without a recorded model/);
  assert.match(comparisonToText(r), /warnings:/);
  assert.match(comparisonToMarkdown(r), /Warnings:/);
});

test("compare CLI: JSON default (superset), --text/--md, --fail-on gates, --policy, usage, missing store", () => {
  const root = tmpRoot();
  // "deploy" is not a built-in write hint: drift is warn until a policy
  // names it a write tool.
  for (const [id, version] of [["run_a", "v1"], ["run_b", "v2"]] as const) {
    writeRun(root, id, { status: "finished" }, [
      { kind: "run.started", ts: T(0) },
      { kind: "tool.call", ts: T(1), tool: "deploy", data: { args: { version } } },
      { kind: "tool.result", ts: T(2), tool: "deploy", data: { result: { ok: true } } },
      { kind: "run.finished", ts: T(3), data: { ok: true } },
    ]);
  }
  const policyFile = join(root, "policy.json");
  writeFileSync(policyFile, JSON.stringify({ rules: [], writeTools: ["deploy"] }));

  const cli = join(process.cwd(), "dist/src/cli.js");
  const run = (home: string, ...argv: string[]) =>
    spawnSync("node", [cli, ...argv],
      { env: { ...process.env, AGENT_LEDGER_HOME: home }, encoding: "utf8" });

  const json = run(root, "diff", "run_a", "run_b");
  assert.equal(json.status, 0, json.stderr); // default gate is fatal-only
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.identical, false); // old fields still top-level
  assert.equal(parsed.summary.warn, 1);
  assert.equal(parsed.summary.fatal, 0);
  assert.equal(parsed.baseline.runId, "run_a");
  assert.equal(parsed.relationship.kind, "none-recorded");
  assert.equal(run(root, "diff", "run_a", "run_b", "--json").status, 0);

  assert.equal(run(root, "diff", "run_a", "run_b", "--fail-on", "warn").status, 1);
  assert.equal(run(root, "diff", "run_a", "run_b", "--fail-on", "any").status, 1);
  assert.equal(run(root, "diff", "run_a", "run_b", "--fail-on", "never").status, 0);
  const withPolicy = run(root, "diff", "run_a", "run_b", "--policy", policyFile);
  assert.equal(withPolicy.status, 1, withPolicy.stderr); // deploy now fatal
  assert.equal(JSON.parse(withPolicy.stdout).summary.fatal, 1);

  const text = run(root, "diff", "run_a", "run_b", "--text");
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /agent-ledger diff — run_a \(baseline\) vs run_b \(candidate\)/);
  assert.match(text.stdout, /common prefix:/);
  const md = run(root, "diff", "run_a", "run_b", "--md");
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /## agent-ledger diff: run_a vs run_b/);
  assert.match(md.stdout, /trajectory alignment/);

  assert.equal(run(root, "diff", "run_a").status, 2);
  assert.equal(run(root, "diff", "run_a", "run_b", "run_c").status, 2);
  assert.equal(run(root, "diff", "run_a", "run_b", "--json", "--md").status, 2);
  assert.equal(run(root, "diff", "run_a", "run_b", "--bogus").status, 2);
  assert.equal(run(root, "diff", "run_a", "run_b", "--fail-on", "sometimes").status, 2);
  assert.equal(run(root, "diff", "run_a", "run_b", "--fail-on").status, 2);
  assert.equal(run(root, "diff", "run_a", "run_missing").status, 2);

  const missing = join(tmpRoot(), "store");
  const empty = run(missing, "diff", "run_a", "run_b");
  assert.equal(empty.status, 2);
  assert.match(empty.stderr, /run not found: run_a/);
  assert.equal(existsSync(missing), false); // comparing creates nothing
});
