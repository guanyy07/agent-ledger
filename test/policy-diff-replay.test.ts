import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_POLICY, evaluatePolicy, globMatch, parsePolicy } from "../src/policy.js";
import { diffRuns, diffToMarkdown } from "../src/diff.js";
import { ReplayEngine, ReplayMissError, resumePlan } from "../src/replay.js";
import { LedgerStore } from "../src/store.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("policy: allow / deny / require_approval / default / arg matching", () => {
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "read_file").decision, "allow");
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "shell_exec").decision, "deny");
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "write_file").decision, "require_approval");
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "unknown_tool").decision, "require_approval"); // default
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "write_file").isWrite, true);
  const p = parsePolicy(JSON.stringify({
    default: "allow",
    rules: [{ tool: "write_file", decision: "deny", argContains: ".env", reason: "no env writes" }],
  }));
  assert.equal(evaluatePolicy(p, "write_file", { path: ".env" }).decision, "deny");
  assert.equal(evaluatePolicy(p, "write_file", { path: "notes.md" }).decision, "allow");
  assert.throws(() => parsePolicy('{"rules":[{"tool":"x","decision":"maybe"}]}'), /invalid decision/);
  assert.equal(globMatch("read_*", "read_file"), true);
  assert.equal(globMatch("read_*", "write_file"), false);
});

test("policy: malformed field types fail closed instead of widening the gate", () => {
  // A truthy non-boolean dryRun ("false", 1) used to parse fine and turn
  // every verdict into allow — enforcement silently off. Same class:
  // non-string argContains/argPattern/contains and a string `exists`
  // made deny rules never match, so calls fell through to the default.
  const malformed: Array<[string, RegExp]> = [
    ['{"default":"deny","dryRun":"false","rules":[]}', /dryRun/],
    ['{"default":"deny","dryRun":1,"rules":[]}', /dryRun/],
    ['{"default":"allow","rules":[{"tool":"write_file","decision":"deny","argContains":{}}]}', /argContains/],
    ['{"default":"allow","rules":[{"tool":"write_file","decision":"deny","argPattern":null}]}', /argPattern/],
    ['{"default":"allow","rules":[{"tool":"write_file","decision":"deny","argMatchers":[{"path":"$.path","contains":{}}]}]}', /contains/],
    ['{"default":"allow","rules":[{"tool":"write_file","decision":"deny","argMatchers":[{"path":"$.path","pattern":42}]}]}', /pattern/],
    ['{"default":"allow","rules":[{"tool":"write_file","decision":"deny","argMatchers":[{"path":"$.path","exists":"false"}]}]}', /exists/],
    ['{"default":"allow","rules":[{"tool":"write_file","decision":"deny","argMatchers":"$.path"}]}', /argMatchers/],
    ['{"default":"allow","writeTools":"shell_exec","rules":[]}', /writeTools/],
    ['{"default":"allow","writeTools":[42],"rules":[]}', /writeTools/],
    ['{"default":"allow","rules":[],"rateLimit":{"max":"5","windowMs":1000}}', /rateLimit/],
    ['{"default":"allow","rules":[{"tool":"x","decision":"allow","rateLimit":{"max":2.5,"windowMs":1000}}]}', /rateLimit/],
    ['{"default":"allow","rules":[{"tool":"x","decision":"allow","reason":42}]}', /reason/],
    ['{"rules":[null]}', /rule #0/],
    ['{"rules":[{"tool":"x","decision":"deny","argMatchers":[null]}]}', /argMatcher/],
  ];
  for (const [json, pattern] of malformed) {
    assert.throws(() => parsePolicy(json), pattern, json);
  }
  // Well-typed policies still parse and enforce exactly as before.
  const p = parsePolicy(JSON.stringify({
    default: "deny", dryRun: false, writeTools: ["deploy"],
    rules: [{ tool: "write_file", decision: "deny", argContains: ".env",
      argMatchers: [{ path: "$.path", exists: true, contains: ".env" }],
      rateLimit: { max: 5, windowMs: 1000 }, reason: "no env writes" }],
  }));
  assert.equal(evaluatePolicy(p, "write_file", { path: ".env" }).decision, "deny");
  assert.equal(evaluatePolicy(p, "read_file").decision, "deny"); // default, not dry-run allow
  const dry = parsePolicy('{"default":"deny","dryRun":true,"rules":[]}');
  assert.equal(evaluatePolicy(dry, "shell_exec").decision, "allow");
  assert.equal(evaluatePolicy(dry, "shell_exec").wouldDecision, "deny");
});

function runWith(store: LedgerStore, name: string, steps: Array<[string, Record<string, unknown>, unknown]>): string {
  const r = store.createRun(name);
  for (const [tool, args, result] of steps) {
    store.append(r.runId, "tool.call", { args }, tool);
    store.append(r.runId, "tool.result", { result }, tool);
  }
  store.append(r.runId, "run.finished", { ok: true });
  return r.runId;
}

test("diff: identical runs, first fork, write drift is fatal, signals", () => {
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const a = runWith(s, "a", [["read_file", { path: "x" }, "1"], ["write_file", { path: "y", content: "v1" }, "ok"]]);
  const same = runWith(s, "same", [["read_file", { path: "x" }, "1"], ["write_file", { path: "y", content: "v1" }, "ok"]]);
  assert.equal(diffRuns(s.readEvents(a), s.readEvents(same)).identical, true);

  const drifted = runWith(s, "b", [["read_file", { path: "x" }, "1"], ["write_file", { path: "y", content: "v2" }, "ok"]]);
  const d = diffRuns(s.readEvents(a), s.readEvents(drifted));
  assert.equal(d.identical, false);
  assert.equal(d.firstFork?.kind, "arg-drift");
  assert.equal(d.firstFork?.tool, "write_file");
  assert.ok(d.summary.fatal >= 1);
  assert.ok(d.signals.score < 1);
  assert.match(diffToMarkdown(d), /First fork/);
});

test("diff: added / removed / output-drift classification", () => {
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const a = runWith(s, "a", [["read_file", { path: "x" }, "1"]]);
  const b = runWith(s, "b", [["read_file", { path: "x" }, "CHANGED"], ["read_file", { path: "z" }, "2"]]);
  const d = diffRuns(s.readEvents(a), s.readEvents(b));
  assert.ok(d.entries.some((e) => e.kind === "output-drift"));
  assert.ok(d.entries.some((e) => e.kind === "added"));
  const back = diffRuns(s.readEvents(b), s.readEvents(a));
  assert.ok(back.entries.some((e) => e.kind === "removed"));
});

test("replay: frozen results served once, miss fails closed with candidates", () => {
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const a = runWith(s, "a", [["read_file", { path: "x" }, { content: "hi" }]]);
  const replay = new ReplayEngine(s.readEvents(a));
  assert.deepEqual(replay.callTool("read_file", { path: "x" }), { content: "hi" });
  assert.equal(replay.remaining, 0);
  assert.throws(() => replay.callTool("read_file", { path: "x" }), ReplayMissError); // consumed
  const replay2 = new ReplayEngine(s.readEvents(a));
  try {
    replay2.callTool("read_file", { path: "other" });
    assert.fail("should throw");
  } catch (err) {
    assert.ok(err instanceof ReplayMissError);
    assert.deepEqual((err as ReplayMissError).miss.candidates[0].differingFields, ["path"]);
  }
});

test("resume plan: completed vs dangling calls and checkpoints", () => {
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const r = s.createRun("a");
  s.append(r.runId, "tool.call", { args: {} }, "read_file");
  s.append(r.runId, "tool.result", { result: 1 }, "read_file");
  s.append(r.runId, "checkpoint", { label: "mid" });
  s.append(r.runId, "tool.call", { args: {} }, "write_file"); // crash here
  const plan = resumePlan(s.readEvents(r.runId));
  assert.equal(plan.completedToolCalls.length, 1);
  assert.deepEqual(plan.danglingToolCalls.map((d) => d.tool), ["write_file"]);
  assert.equal(plan.checkpoints.length, 1);
  assert.ok(plan.advice.some((a) => a.includes("idempotency")));
});
