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
import { stats, statsToMarkdown, statsToText } from "../src/stats.js";
import { LedgerStore } from "../src/store.js";

const tmpRoot = () => mkdtempSync(join(tmpdir(), "aledger-stats-"));

interface RawEvent {
  kind: string;
  ts: string;
  tool?: string;
  data?: Record<string, unknown>;
}

/** Write a run directory directly (stats reads meta/events as recorded;
 *  chain verification is doctor's job, so hashes here are placeholders). */
function writeRun(
  root: string, runId: string,
  meta: Record<string, unknown>, events: RawEvent[],
): void {
  const dir = join(root, "runs", runId);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "meta.json"), JSON.stringify({
    runId, name: runId, status: "finished",
    createdAt: "2027-01-01T00:00:00.000Z", updatedAt: "2027-01-01T00:00:00.000Z",
    eventCount: events.length, headHash: "x", labels: {}, ...meta,
  }, null, 2));
  writeFileSync(join(dir, "events.jsonl"), events.map((e, i) => JSON.stringify({
    seq: i, runId, kind: e.kind, ts: e.ts,
    ...(e.tool ? { tool: e.tool } : {}),
    data: e.data ?? {}, prevHash: "x", hash: "x",
  })).join("\n") + (events.length ? "\n" : ""));
}

const T = (day: number, sec: number) =>
  `2027-01-0${day}T00:00:${String(sec).padStart(2, "0")}.000Z`;

/** Three runs: finished (10s), failed (60s), running (no finish). */
function threeRuns(root: string): void {
  writeRun(root, "run_a", { status: "finished", createdAt: T(1, 0) }, [
    { kind: "run.started", ts: T(1, 0) },
    { kind: "llm.request", ts: T(1, 1), data: { model: "gpt-x", provider: "openai" } },
    { kind: "tool.call", ts: T(1, 2), tool: "read_file", data: { args: {} } },
    { kind: "tool.result", ts: T(1, 3), tool: "read_file", data: { result: { content: "ok" } } },
    { kind: "tool.call", ts: T(1, 4), tool: "read_file", data: { args: {} } },
    { kind: "tool.result", ts: T(1, 5), tool: "read_file", data: { result: { error: "boom" } } },
    { kind: "llm.response", ts: T(1, 6), data: { provider: "openai", status: 500 } },
    { kind: "run.finished", ts: T(1, 10), data: { ok: true } },
  ]);
  writeRun(root, "run_b", { status: "failed", createdAt: T(2, 0) }, [
    { kind: "run.started", ts: T(2, 0) },
    { kind: "llm.request", ts: T(2, 1), data: { provider: "anthropic" } }, // no model recorded
    { kind: "tool.call", ts: T(2, 2), tool: "write_file", data: { args: {} } },
    { kind: "tool.result", ts: T(2, 3), tool: "write_file",
      data: { result: { error: "denied by policy: writes need approval" }, denied: true } },
    { kind: "llm.response", ts: T(2, 4), data: { provider: "anthropic", status: 0, error: "timeout" } },
    { kind: "run.finished", ts: "2027-01-02T00:01:00.000Z", data: { ok: false, error: "agent crashed" } },
  ]);
  writeRun(root, "run_c", { status: "running", createdAt: T(3, 0) }, [
    { kind: "run.started", ts: T(3, 0) },
    { kind: "tool.call", ts: T(3, 1), tool: "read_file", data: { args: {} } }, // no result yet
    { kind: "tool.call", ts: T(3, 2), data: { args: {} } }, // no tool recorded
    { kind: "note", ts: T(3, 3), data: { text: "hi" } },
  ]);
}

test("stats: multi-run aggregate — status, kinds, duration, tools, models, errors, coverage", () => {
  const root = tmpRoot();
  threeRuns(root);
  const r = stats(root);

  assert.equal(r.storePresent, true);
  assert.equal(r.runs.total, 3);
  assert.deepEqual(r.runs.byStatus,
    { running: 1, finished: 1, failed: 1, forked: 0, unknown: 0 });
  assert.equal(r.events.total, 8 + 6 + 4);
  const kinds = Object.fromEntries(r.events.byKind.map((k) => [k.kind, k.count]));
  assert.deepEqual(kinds, {
    "run.started": 3, "llm.request": 2, "tool.call": 5, "tool.result": 3,
    "llm.response": 2, "run.finished": 2, "note": 1,
  });
  // Kinds sorted by count desc, then name.
  assert.equal(r.events.byKind[0].kind, "tool.call");

  // Duration: 10s and 60s; the running run has no finish (coverage, not 0).
  assert.equal(r.durationMs.count, 2);
  assert.equal(r.durationMs.min, 10_000);
  assert.equal(r.durationMs.max, 60_000);
  assert.equal(r.durationMs.median, 35_000);
  assert.equal(r.durationMs.mean, 35_000);
  assert.equal(r.durationMs.p95, 60_000);
  assert.deepEqual(r.durationMs.buckets.map((b) => b.count), [0, 0, 1, 1, 0]);
  assert.equal(r.coverage.duration.runsWithDuration, 2);
  assert.equal(r.coverage.duration.ratio, 2 / 3);
  assert.equal(r.coverage.duration.missingFinish, 1);

  // Per-tool: failure rate denominator is recorded results.
  const read = r.tools.find((t) => t.tool === "read_file")!;
  assert.deepEqual(
    { calls: read.calls, results: read.results, failures: read.failures, rate: read.failureRate },
    { calls: 3, results: 2, failures: 1, rate: 0.5 });
  const write = r.tools.find((t) => t.tool === "write_file")!;
  assert.equal(write.failureRate, 1);
  assert.equal(write.denied, 1);
  assert.equal(r.coverage.toolCalls.withoutTool, 1);
  assert.equal(r.coverage.toolCalls.total, 5);

  // Models from llm.request data.model only, with coverage for the rest.
  assert.deepEqual(r.models, [{ model: "gpt-x", requests: 1 }]);
  assert.deepEqual(r.coverage.llmRequests, { total: 2, withModel: 1, withoutModel: 1 });

  // Errors: tool boom + HTTP 500 + denied + llm timeout + failed finish.
  assert.equal(r.errors.total, 5);
  assert.equal(r.errors.groups, 5);
  const messages = r.errors.top.map((g) => g.message);
  assert.ok(messages.includes("boom"));
  assert.ok(messages.includes("HTTP 500 (no error message recorded)"));
  assert.ok(messages.includes("denied by policy: writes need approval"));
  assert.ok(messages.includes("timeout"));
  assert.ok(messages.includes("agent crashed"));

  // Token/cost are not recorded fields: labelled, never invented.
  assert.deepEqual(r.coverage.notRecorded, ["token usage", "cost"]);
  assert.equal(r.coverage.unreadableRuns.length, 0);
  assert.equal(r.coverage.runDirectories, 3);
});

test("stats: failure rate is null without results; repeated errors rank first", () => {
  const root = tmpRoot();
  const events: RawEvent[] = [{ kind: "run.started", ts: T(1, 0) }];
  for (let i = 0; i < 3; i++) {
    events.push({ kind: "tool.call", ts: T(1, i + 1), tool: "flaky", data: { args: {} } });
    events.push({ kind: "tool.result", ts: T(1, i + 1), tool: "flaky",
      data: { result: { isError: true, error: { message: "same failure" } } } });
  }
  events.push({ kind: "tool.call", ts: T(1, 9), tool: "never_returns", data: { args: {} } });
  events.push({ kind: "run.finished", ts: T(1, 10), data: { ok: false } }); // no message recorded
  writeRun(root, "run_x", { status: "failed" }, events);

  const r = stats(root, { topErrors: 1 });
  const never = r.tools.find((t) => t.tool === "never_returns")!;
  assert.equal(never.results, 0);
  assert.equal(never.failureRate, null); // unknown, not 0%
  const flaky = r.tools.find((t) => t.tool === "flaky")!;
  assert.equal(flaky.failureRate, 1);
  assert.equal(r.errors.total, 4);
  assert.equal(r.errors.groups, 2);
  assert.equal(r.errors.top.length, 1);
  assert.deepEqual(
    { count: r.errors.top[0].count, message: r.errors.top[0].message, share: r.errors.top[0].share },
    { count: 3, message: "same failure", share: 0.75 });
  // The message-less failed finish stays null in the full ranking.
  const all = stats(root);
  assert.equal(all.errors.top.find((g) => g.kind === "run.finished")?.message, null);
  assert.throws(() => stats(root, { topErrors: 0 }), /topErrors/);
});

test("stats: --since/--until bound meta.createdAt inclusively; unknown createdAt excluded and counted", () => {
  const root = tmpRoot();
  threeRuns(root);
  writeRun(root, "run_nodate", { status: "finished", createdAt: "not-a-date" }, [
    { kind: "run.started", ts: T(2, 0) },
    { kind: "run.finished", ts: T(2, 5), data: { ok: true } },
  ]);

  // No window: the dateless run is included like any other.
  assert.equal(stats(root).runs.total, 4);

  // Window covering exactly run_b's createdAt (both bounds inclusive).
  const r = stats(root, { since: T(2, 0), until: T(2, 0) });
  assert.equal(r.runs.total, 1);
  assert.equal(r.runs.byStatus.failed, 1);
  assert.equal(r.coverage.excludedByWindow, 2);
  assert.equal(r.coverage.excludedUnknownCreatedAt, 1);
  assert.equal(r.window.basis, "meta.createdAt");
  assert.equal(r.window.since, T(2, 0));
  // Accounting identity.
  assert.equal(
    r.runs.total + r.coverage.excludedByWindow
      + r.coverage.excludedUnknownCreatedAt + r.coverage.unreadableRuns.length,
    r.coverage.runDirectories);

  assert.throws(() => stats(root, { since: "yesterday" }), /ISO-8601/);
  assert.throws(() => stats(root, { since: T(3, 0), until: T(1, 0) }), /since is after until/);
});

test("stats: bad runs are counted and excluded, good runs still aggregate, nothing modified", () => {
  const root = tmpRoot();
  writeRun(root, "run_good", { status: "finished" }, [
    { kind: "run.started", ts: T(1, 0) },
    { kind: "run.finished", ts: T(1, 5), data: { ok: true } },
  ]);
  // Corrupt meta.
  mkdirSync(join(root, "runs", "run_bad_meta"), { recursive: true });
  writeFileSync(join(root, "runs", "run_bad_meta", "meta.json"), "{nope");
  writeFileSync(join(root, "runs", "run_bad_meta", "events.jsonl"), "");
  // Corrupt event line.
  writeRun(root, "run_bad_events", { status: "finished" }, [
    { kind: "run.started", ts: T(1, 0) },
  ]);
  writeFileSync(join(root, "runs", "run_bad_events", "events.jsonl"),
    `${JSON.stringify({ seq: 0, runId: "run_bad_events", kind: "run.started", ts: T(1, 0), data: {} })}\n{torn\n`);
  // Missing events file.
  mkdirSync(join(root, "runs", "run_no_events"), { recursive: true });
  writeFileSync(join(root, "runs", "run_no_events", "meta.json"),
    JSON.stringify({ runId: "run_no_events", status: "finished", createdAt: T(1, 0) }));
  // Stray file under runs/.
  writeFileSync(join(root, "runs", "stray.txt"), "hi");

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
  const r = stats(root);
  assert.deepEqual(snapshot(), before); // read-only, byte-identical

  assert.equal(r.runs.total, 1);
  assert.equal(r.events.total, 2);
  assert.equal(r.coverage.runDirectories, 4);
  assert.equal(r.coverage.strayEntries, 1);
  assert.deepEqual(r.coverage.unreadableRuns.map((u) => u.runId).sort(),
    ["run_bad_events", "run_bad_meta", "run_no_events"]);
  assert.ok(r.coverage.unreadableRuns.every((u) => u.reason.length > 0));
  assert.match(statsToText(r), /unreadable runs excluded.*3/);
});

test("stats: empty and missing stores report zeros and create nothing", () => {
  const missing = join(tmpRoot(), "store");
  const r = stats(missing);
  assert.equal(r.storePresent, false);
  assert.equal(r.runs.total, 0);
  assert.equal(r.events.total, 0);
  assert.deepEqual(r.events.byKind, []);
  assert.deepEqual(r.tools, []);
  assert.equal(r.errors.total, 0);
  assert.equal(r.durationMs.count, 0);
  assert.equal(r.durationMs.median, null);
  assert.equal(r.coverage.duration.ratio, null);
  assert.equal(existsSync(missing), false); // not created by reading

  const empty = tmpRoot();
  const r2 = stats(empty);
  assert.equal(r2.storePresent, true);
  assert.equal(r2.runs.total, 0);
  assert.equal(existsSync(join(empty, "runs")), false);

  const fileRoot = join(tmpRoot(), "afile");
  writeFileSync(fileRoot, "x");
  assert.throws(() => stats(fileRoot), /not a directory/);
});

test("stats: fork duration starts at fork.created, not the parent's run.started", () => {
  const root = tmpRoot();
  writeRun(root, "run_fork", {
    status: "finished", createdAt: T(2, 0), parentRunId: "run_parent", forkedAtSeq: 1,
  }, [
    { kind: "run.started", ts: T(1, 0) }, // parent's, copied prefix
    { kind: "run.finished", ts: T(1, 30), data: { ok: true } }, // parent's finish
    { kind: "fork.created", ts: T(2, 0), data: { parentRunId: "run_parent" } },
    { kind: "run.finished", ts: T(2, 5), data: { ok: true } },
  ]);
  const r = stats(root);
  assert.equal(r.durationMs.count, 1);
  assert.equal(r.durationMs.median, 5_000);
});

test("stats: real LedgerStore runs aggregate; text/md/json render coverage", () => {
  const s = new LedgerStore(tmpRoot());
  const run = s.createRun("agent");
  s.append(run.runId, "tool.call", { args: {} }, "read_file");
  s.append(run.runId, "tool.result", { result: { error: "nope" } }, "read_file");
  s.append(run.runId, "run.finished", { ok: false });

  const r = stats(s.root);
  assert.equal(r.runs.total, 1);
  assert.equal(r.runs.byStatus.failed, 1);
  assert.equal(r.tools[0].failureRate, 1);
  assert.equal(r.errors.total, 2); // tool failure + failed finish

  const text = statsToText(r);
  assert.match(text, /agent-ledger stats/);
  assert.match(text, /failure rate 100\.0%/);
  assert.match(text, /not reported.*token usage, cost/);
  const md = statsToMarkdown(r);
  assert.match(md, /## agent-ledger stats/);
  assert.match(md, /\| read_file \| 1 \| 1 \| 1 \| 0 \| 100\.0% \|/);
  assert.match(md, /duration coverage \| 1\/1 runs \(100\.0%\)/);
  // JSON round-trip (what --json prints).
  assert.equal(JSON.parse(JSON.stringify(r)).runs.total, 1);
});

test("stats CLI: --json/--md/--since, usage errors exit 2, missing store not created", () => {
  const root = tmpRoot();
  threeRuns(root);
  const cli = join(process.cwd(), "dist/src/cli.js");
  const run = (home: string, ...argv: string[]) =>
    spawnSync("node", [cli, ...argv],
      { env: { ...process.env, AGENT_LEDGER_HOME: home }, encoding: "utf8" });

  const text = run(root, "stats");
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /runs: 3 included/);

  const json = run(root, "stats", "--json");
  assert.equal(json.status, 0, json.stderr);
  assert.equal(JSON.parse(json.stdout).runs.total, 3);

  const md = run(root, "stats", "--md");
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /## agent-ledger stats/);

  const windowed = run(root, "stats", "--json", "--since", T(2, 0), "--until", T(2, 0));
  assert.equal(windowed.status, 0, windowed.stderr);
  assert.equal(JSON.parse(windowed.stdout).runs.total, 1);

  assert.equal(run(root, "stats", "--json", "--md").status, 2);
  assert.equal(run(root, "stats", "--bogus").status, 2);
  assert.equal(run(root, "stats", "--since").status, 2);
  assert.equal(run(root, "stats", "--since", "not-a-date").status, 2);
  assert.equal(run(root, "stats", "extra").status, 2);

  const missing = join(tmpRoot(), "store");
  const empty = run(missing, "stats", "--json");
  assert.equal(empty.status, 0, empty.stderr);
  assert.equal(JSON.parse(empty.stdout).runs.total, 0);
  assert.equal(existsSync(missing), false);
});
