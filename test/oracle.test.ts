import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import {
  autoBisectOracle, evaluateOracle, oracleBisectToMarkdown, oracleHash,
  oracleToMarkdown, parseOracleSpec, type OracleSpec,
} from "../src/oracle.js";
import type { LedgerEvent } from "../src/types.js";

let seq = 0;
function ev(kind: LedgerEvent["kind"], tool: string | undefined, data: Record<string, unknown> = {}): LedgerEvent {
  return { seq: seq++, runId: "run_x", kind, ts: "2027-01-01T00:00:00.000Z", tool, data, prevHash: "p", hash: "h" };
}
const call = (tool: string, args: Record<string, unknown> = {}) => ev("tool.call", tool, { args });
const result = (tool: string, data: Record<string, unknown>) => ev("tool.result", tool, data);
const finished = (ok: unknown = true) => ev("run.finished", undefined, { ok });
const spec = (invariants: unknown[], name?: string): OracleSpec =>
  parseOracleSpec({ version: 1, ...(name ? { name } : {}), invariants });
const status = (events: LedgerEvent[], invariants: unknown[], i = 0) =>
  evaluateOracle(events, spec(invariants)).results[i].status;

test("oracle parse: strict — empty/unknown/duplicate/illegal all throw, ids auto-generated", () => {
  assert.throws(() => parseOracleSpec({ version: 1, invariants: [] }), /non-empty/);
  assert.throws(() => parseOracleSpec({ version: 2, invariants: [{ type: "finished-ok" }] }), /version/);
  assert.throws(() => parseOracleSpec({ version: 1, invariants: [{ type: "finished-ok" }], extra: 1 }), /unknown field/);
  assert.throws(() => spec([{ type: "nope" }]), /unknown type/);
  assert.throws(() => spec([{ type: "finished-ok", max: 1 }]), /unknown field/);
  assert.throws(() => spec([{ id: "a", type: "finished-ok" }, { id: "a", type: "finished-ok" }]), /duplicate/);
  assert.throws(() => spec([{ type: "tool-required", tool: "read_*", min: 0 }]), /min/);
  assert.throws(() => spec([{ type: "tool-max-calls", tool: "read_*", max: 1.5 }]), /max/);
  assert.throws(() => spec([{ type: "max-tool-errors" }]), /max/);
  assert.throws(() => spec([{ type: "event-required", kind: "tool.explode" }]), /kind/);
  assert.throws(() => spec([{ type: "sequence", tools: ["only_one"] }]), /at least 2/);
  assert.throws(() => spec([{ type: "data-match", path: "args.x", equals: 1 }]), /path/);
  assert.throws(() => spec([{ type: "data-match", path: "$.__proto__", equals: 1 }]), /__proto__/);
  assert.throws(() => spec([{ type: "data-match", path: "$.x" }]), /exactly one/);
  assert.throws(() => spec([{ type: "data-match", path: "$.x", equals: 1, contains: "a" }]), /exactly one/);
  assert.throws(() => spec([{ type: "data-match", path: "$.x", pattern: "(" }]), /regex/);
  assert.throws(() => spec([{ type: "tool-forbidden", tool: "" }]), /tool/);
  // JSON string input + auto ids that never collide with explicit ones
  const parsed = parseOracleSpec(JSON.stringify({ version: 1, invariants: [
    { id: "finished-ok#2", type: "tool-forbidden", tool: "*shell*" },
    { type: "finished-ok" },
  ] }));
  assert.equal(parsed.invariants[1].id, "finished-ok#2'");
  assert.equal(spec([{ type: "tool-required", tool: "read_*" }]).invariants[0].type, "tool-required");
  // oracleHash is stable and spec-sensitive
  assert.equal(oracleHash(parsed), oracleHash(parseOracleSpec(JSON.parse(JSON.stringify(parsed)))));
  assert.notEqual(oracleHash(parsed), oracleHash(spec([{ type: "finished-ok" }])));
});

test("oracle: tool/event required, forbidden, max — pass/fail on finished runs", () => {
  seq = 0;
  const events = [ev("run.started", undefined), call("read_file"), call("read_file"),
    call("write_file"), ev("checkpoint", undefined, { label: "c" }), finished()];
  assert.equal(status(events, [{ type: "tool-required", tool: "read_*", min: 2 }]), "pass");
  assert.equal(status(events, [{ type: "tool-required", tool: "read_*", min: 3 }]), "fail");
  assert.equal(status(events, [{ type: "tool-forbidden", tool: "*shell*" }]), "pass");
  assert.equal(status(events, [{ type: "tool-forbidden", tool: "write_*" }]), "fail");
  assert.equal(status(events, [{ type: "tool-max-calls", tool: "read_*", max: 2 }]), "pass");
  assert.equal(status(events, [{ type: "tool-max-calls", tool: "read_*", max: 1 }]), "fail");
  assert.equal(status(events, [{ type: "event-required", kind: "checkpoint" }]), "pass");
  assert.equal(status(events, [{ type: "event-required", kind: "approval.granted" }]), "fail");
  assert.equal(status(events, [{ type: "event-forbidden", kind: "checkpoint" }]), "fail");
  assert.equal(status(events, [{ type: "event-max", kind: "tool.call", tool: "read_*", max: 1 }]), "fail");
  assert.equal(status(events, [{ type: "event-max", kind: "tool.call", max: 3 }]), "pass");
  const report = evaluateOracle(events, spec([
    { id: "reads", type: "tool-required", tool: "read_*", min: 2 },
    { type: "finished-ok" },
  ], "demo"));
  assert.equal(report.verdict, "good");
  assert.equal(report.finished, true);
  assert.match(oracleToMarkdown(report), /Verdict: \*\*good\*\*/);
  assert.match(oracleToMarkdown(report), /reads/);
});

test("oracle: unfinished run is indeterminate, never silently good", () => {
  seq = 0;
  const running = [ev("run.started", undefined), call("read_file")];
  // unmet requirement, unviolated prohibition, unmet sequence/data-match, no finish
  for (const inv of [
    { type: "tool-required", tool: "write_*" },
    { type: "tool-forbidden", tool: "*shell*" },
    { type: "tool-max-calls", tool: "read_*", max: 5 },
    { type: "event-required", kind: "checkpoint" },
    { type: "event-forbidden", kind: "checkpoint" },
    { type: "sequence", tools: ["read_*", "write_*"] },
    { type: "data-match", kind: "tool.call", path: "$.args.path", equals: "x" },
    { type: "finished-ok" },
    { type: "max-tool-errors", max: 0 },
    { type: "max-policy-denials", max: 0 },
  ]) assert.equal(status(running, [inv]), "indeterminate", JSON.stringify(inv));
  // already-violated prohibition fails even before finish
  assert.equal(status(running, [{ type: "tool-forbidden", tool: "read_*" }]), "fail");
  // satisfied requirement passes; verdict aggregation: fail > indeterminate > good
  assert.equal(evaluateOracle(running, spec([{ type: "tool-required", tool: "read_*" }])).verdict, "good");
  assert.equal(evaluateOracle(running, spec([
    { type: "tool-required", tool: "read_*" }, { type: "finished-ok" }])).verdict, "indeterminate");
  assert.equal(evaluateOracle(running, spec([
    { type: "tool-forbidden", tool: "read_*" }, { type: "finished-ok" }])).verdict, "bad");
});

test("oracle: sequence is an ordered subsequence of tool.call", () => {
  seq = 0;
  const events = [call("read_file"), call("search_web"), call("read_file"), call("write_file"), finished()];
  assert.equal(status(events, [{ type: "sequence", tools: ["read_*", "write_*"] }]), "pass");
  assert.equal(status(events, [{ type: "sequence", tools: ["search_*", "read_*", "write_*"] }]), "pass");
  assert.equal(status(events, [{ type: "sequence", tools: ["write_*", "read_*"] }]), "fail");
  const r = evaluateOracle(events, spec([{ type: "sequence", tools: ["read_*", "write_*"] }]));
  assert.deepEqual(r.results[0].evidenceSeqs, [0, 3]);
});

test("oracle: data-match equals/contains/pattern/exists over event.data", () => {
  seq = 0;
  const events = [
    call("write_file", { path: "notes.md", content: "hello world", meta: { rev: 2 } }),
    result("write_file", { result: { ok: true } }),
    finished(),
  ];
  assert.equal(status(events, [{ type: "data-match", kind: "tool.call", path: "$.args.path", equals: "notes.md" }]), "pass");
  assert.equal(status(events, [{ type: "data-match", kind: "tool.call", path: "$.args.meta", equals: { rev: 2 } }]), "pass");
  assert.equal(status(events, [{ type: "data-match", path: "$.args.content", contains: "world" }]), "pass");
  assert.equal(status(events, [{ type: "data-match", path: "$.args.path", pattern: "\\.md$" }]), "pass");
  assert.equal(status(events, [{ type: "data-match", kind: "tool.result", path: "$.result.ok", exists: true }]), "pass");
  assert.equal(status(events, [{ type: "data-match", kind: "tool.call", tool: "write_*", path: "$.args.path", equals: "other.md" }]), "fail");
  assert.equal(status(events, [{ type: "data-match", kind: "tool.call", tool: "read_*", path: "$.args.path", exists: true }]), "fail");
});

test("oracle: redacted data-match evidence is indeterminate, even when finished", () => {
  seq = 0;
  const events = [
    call("fetch_url", { url: "https://x", apiKey: "[REDACTED:ab12cd34]" }),
    finished(),
  ];
  const inv = { type: "data-match", kind: "tool.call", path: "$.args.apiKey", pattern: "^sk-" };
  assert.equal(status(events, [inv]), "indeterminate");
  assert.equal(evaluateOracle(events, spec([inv])).verdict, "indeterminate");
  // a visible match elsewhere still passes; exists is settled by the placeholder
  seq = 0;
  const visible = [call("fetch_url", { apiKey: "[REDACTED:ab12cd34]" }),
    call("fetch_url", { apiKey: "sk-visible" }), finished()];
  assert.equal(status(visible, [inv]), "pass");
  assert.equal(status(events, [{ type: "data-match", path: "$.args.apiKey", exists: true }]), "pass");
});

test("oracle: finished-ok, max-tool-errors, max-policy-denials", () => {
  seq = 0;
  const failed = [call("read_file"), finished(false)];
  assert.equal(status(failed, [{ type: "finished-ok" }]), "fail");
  seq = 0;
  const noOk = [ev("run.finished", undefined, {})];
  assert.equal(status(noOk, [{ type: "finished-ok" }]), "indeterminate");

  seq = 0;
  const errors = [
    result("a", { result: { ok: true } }),
    result("b", { result: { error: "boom" }, denied: true }),       // proxy denial
    result("c", { result: { isError: true, content: "nope" } }),    // MCP isError
    result("d", { result: { error: { code: 500 } } }),              // non-empty error object
    result("e", { result: { error: "" } }),                         // empty error: not an error
    finished(),
  ];
  assert.equal(status(errors, [{ type: "max-tool-errors", max: 3 }]), "pass");
  assert.equal(status(errors, [{ type: "max-tool-errors", max: 2 }]), "fail");

  seq = 0;
  const denials = [
    ev("policy.decision", "read_file", { decision: "allow" }),
    ev("policy.decision", "run_shell", { decision: "deny" }),
    ev("policy.decision", "write_file", { decision: "allow", wouldDecision: "deny", dryRun: true }),
    finished(),
  ];
  assert.equal(status(denials, [{ type: "max-policy-denials", max: 2 }]), "pass");
  assert.equal(status(denials, [{ type: "max-policy-denials", max: 1 }]), "fail");
});

test("oracle auto-bisect: exact first bad prefix, logarithmic probes", () => {
  seq = 0;
  const events: LedgerEvent[] = [ev("run.started", undefined)];
  for (let i = 0; i < 200; i++) events.push(call("read_file", { i }));
  const badAt = events.length; // 0-based index of the forbidden call
  events.push(call("run_shell", { cmd: "rm" }));
  for (let i = 0; i < 50; i++) events.push(call("read_file", { i }));
  events.push(finished());
  const s = spec([{ id: "no-shell", type: "tool-forbidden", tool: "*shell*" }, { type: "finished-ok" }]);
  const r = autoBisectOracle(events, s);
  assert.equal(r.bad, true);
  if (r.bad) {
    assert.equal(r.firstBadAt, badAt + 1);
    assert.equal(r.seq, events[badAt].seq);
    assert.equal(r.kind, "tool.call");
    assert.equal(r.tool, "run_shell");
    assert.deepEqual(r.failedInvariantIds, ["no-shell"]);
  }
  assert.ok(r.probes <= Math.ceil(Math.log2(events.length)) + 1, `probes=${r.probes}`);
  assert.match(oracleBisectToMarkdown(r), /First bad prefix/);
});

test("oracle auto-bisect: requirement fails only at run.finished; post-finish events do not rescue", () => {
  seq = 0;
  // write_file happens only AFTER the finish: requirement judged at finish -> fail,
  // and the first bad prefix is the run.finished event itself.
  const events = [ev("run.started", undefined), call("read_file"), finished(), call("write_file")];
  const s = spec([{ id: "must-write", type: "tool-required", tool: "write_*" }]);
  assert.equal(evaluateOracle(events, s).verdict, "bad");
  assert.equal(evaluateOracle(events.slice(0, 2), s).verdict, "indeterminate");
  const r = autoBisectOracle(events, s);
  assert.equal(r.bad, true);
  if (r.bad) {
    assert.equal(r.firstBadAt, 3);
    assert.equal(r.kind, "run.finished");
    assert.deepEqual(r.failedInvariantIds, ["must-write"]);
  }
  // prohibition, by contrast, scans past the finish: a forbidden call after
  // run.finished still turns the record bad at that event.
  seq = 0;
  const trailing = [call("read_file"), finished(), call("run_shell")];
  const s2 = spec([{ type: "tool-forbidden", tool: "*shell*" }, { type: "finished-ok" }]);
  assert.equal(evaluateOracle(trailing.slice(0, 2), s2).verdict, "good");
  const r2 = autoBisectOracle(trailing, s2);
  assert.equal(r2.bad, true);
  if (r2.bad) assert.equal(r2.firstBadAt, 3);
  // first finish wins for finished-ok: a later ok=true does not un-fail
  seq = 0;
  const twice = [finished(false), finished(true)];
  assert.equal(status(twice, [{ type: "finished-ok" }]), "fail");
});

test("oracle auto-bisect: monotonicity vs linear scan on a mixed run", () => {
  seq = 0;
  const events = [
    ev("run.started", undefined), call("read_file"), result("read_file", { result: { error: "x" } }),
    call("write_file"), ev("policy.decision", "write_file", { decision: "deny" }),
    call("read_file"), finished(false), call("run_shell"),
  ];
  const s = spec([
    { type: "tool-required", tool: "search_*" },
    { type: "tool-forbidden", tool: "*shell*" },
    { type: "max-tool-errors", max: 0 },
    { type: "sequence", tools: ["read_*", "write_*"] },
    { type: "finished-ok" },
  ]);
  // bad predicate must be monotone: once bad, every longer prefix stays bad
  const verdicts = events.map((_, i) => evaluateOracle(events.slice(0, i + 1), s).verdict);
  const firstBad = verdicts.indexOf("bad");
  assert.ok(firstBad >= 0);
  assert.ok(verdicts.slice(firstBad).every((v) => v === "bad"), verdicts.join(","));
  const r = autoBisectOracle(events, s);
  assert.equal(r.bad, true);
  if (r.bad) assert.equal(r.firstBadAt, firstBad + 1);
});

test("oracle auto-bisect: good/indeterminate runs are not reported bad", () => {
  seq = 0;
  const good = [call("read_file"), finished()];
  const s = spec([{ type: "tool-required", tool: "read_*" }, { type: "finished-ok" }]);
  assert.deepEqual(autoBisectOracle(good, s),
    { bad: false, verdict: "good", probes: 1, oracleHash: oracleHash(s), eventCount: 2 });
  seq = 0;
  const running = [call("read_file")];
  const r = autoBisectOracle(running, s);
  assert.equal(r.bad, false);
  if (!r.bad) assert.equal(r.verdict, "indeterminate");
  assert.match(oracleBisectToMarkdown(r), /No bad prefix/);
});

test("oracle CLI: check/bisect exit codes, --md, tampered chain refused", () => {
  const home = mkdtempSync(join(tmpdir(), "aledger-oracle-"));
  const store = new LedgerStore(home);
  const run = store.createRun("oracle-demo");
  store.append(run.runId, "tool.call", { args: { path: "a" } }, "read_file");
  store.append(run.runId, "tool.call", { args: { cmd: "ls" } }, "run_shell");
  store.append(run.runId, "run.finished", { ok: true });
  const specFile = join(home, "oracle.json");
  writeFileSync(specFile, JSON.stringify({ version: 1, name: "cli", invariants: [
    { id: "no-shell", type: "tool-forbidden", tool: "*shell*" }, { type: "finished-ok" }] }));
  const cli = join(process.cwd(), "dist/src/cli.js");
  const env = { ...process.env, AGENT_LEDGER_HOME: home };
  const runCli = (args: string[]) => {
    try {
      return { code: 0, out: execFileSync("node", [cli, ...args], { env, encoding: "utf8" }) };
    } catch (err) {
      const e = err as { status: number; stdout: string; stderr: string };
      return { code: e.status, out: e.stdout + e.stderr };
    }
  };
  const check = runCli(["oracle", "check", run.runId, "--spec", specFile]);
  assert.equal(check.code, 1); // bad
  assert.match(check.out, /"verdict": "bad"/);
  const bisect = runCli(["oracle", "bisect", run.runId, "--spec", specFile, "--md"]);
  assert.equal(bisect.code, 1);
  assert.match(bisect.out, /First bad prefix: \*\*3 event\(s\)\*\*/);
  assert.match(bisect.out, /no-shell/);
  // good spec exits 0; usage/spec errors exit 2
  writeFileSync(specFile, JSON.stringify({ version: 1, invariants: [{ type: "finished-ok" }] }));
  assert.equal(runCli(["oracle", "check", run.runId, "--spec", specFile]).code, 0);
  assert.equal(runCli(["oracle", "bisect", run.runId, "--spec", specFile]).code, 0);
  assert.equal(runCli(["oracle", "check", run.runId]).code, 2);
  writeFileSync(specFile, JSON.stringify({ version: 1, invariants: [] }));
  assert.equal(runCli(["oracle", "check", run.runId, "--spec", specFile]).code, 2);
  // tamper with the log: judgement refused with exit 1, never good
  writeFileSync(specFile, JSON.stringify({ version: 1, invariants: [{ type: "finished-ok" }] }));
  const logPath = join(home, "runs", run.runId, "events.jsonl");
  const lines = readFileSync(logPath, "utf8").trim().split("\n");
  const tampered = JSON.parse(lines[2]) as LedgerEvent; // the run_shell call
  tampered.tool = "read_file";
  lines[2] = JSON.stringify(tampered);
  writeFileSync(logPath, lines.join("\n") + "\n");
  const refused = runCli(["oracle", "check", run.runId, "--spec", specFile]);
  assert.equal(refused.code, 1);
  assert.match(refused.out, /failed verification/);
});
