import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import { simulatePolicy, simulationToMarkdown } from "../src/simulate.js";
import type { LedgerEvent, Policy } from "../src/types.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-sim-")));

let seq = 0;
function ev(kind: LedgerEvent["kind"], tool: string | undefined, data: Record<string, unknown>, ts = "2027-01-01T00:00:00.000Z"): LedgerEvent {
  seq += 1;
  return { seq, runId: "run_x", kind, ts, tool, data, prevHash: "p", hash: "h" };
}
function call(tool: string, args: Record<string, unknown>, recorded?: string, ts?: string): LedgerEvent[] {
  const out = [ev("tool.call", tool, { args }, ts)];
  if (recorded) out.push(ev("policy.decision", tool, { decision: recorded }, ts));
  return out;
}

const CANDIDATE: Policy = {
  default: "require_approval",
  rules: [
    { tool: "read_*", decision: "allow" },
    { tool: "write_*", decision: "deny", reason: "writes frozen" },
    { tool: "*shell*", decision: "require_approval" },
  ],
};

test("simulate: flips vs recorded decisions, approval delta, blocked writes", () => {
  seq = 0;
  const events = [
    ...call("read_file", { path: "a" }, "allow"),          // unchanged
    ...call("write_file", { path: "b" }, "require_approval"), // tightened, blocked write
    ...call("run_shell", { cmd: "ls" }, "deny"),           // loosened
    ...call("delete_file", { path: "c" }, "allow"),        // -> require_approval (default), tightened
  ];
  const r = simulatePolicy([{ runId: "run_x", events }], CANDIDATE);
  assert.equal(r.summary.totalCalls, 4);
  assert.equal(r.summary.compared, 4);
  assert.equal(r.summary.flips, 3);
  assert.equal(r.summary.tightened, 2);
  assert.equal(r.summary.loosened, 1);
  assert.equal(r.summary.newlyBlockedWrites, 1);
  assert.equal(r.summary.newlyAllowedWrites, 0);
  // candidate approvals: run_shell + delete_file = 2; recorded: write_file = 1
  assert.equal(r.summary.approvalDelta, 1);
  assert.equal(r.baselineSource, "recorded");
  // loosened sorts first for the human reader
  assert.equal(r.calls[0].tool, "run_shell");
  assert.match(simulationToMarkdown(r), /Flips: 3/);
});

test("simulate: same policy as baseline yields zero flips (no semantic drift)", () => {
  seq = 0;
  const events = [
    ...call("read_file", { path: "a" }),
    ...call("write_file", { path: "b" }),
    ...call("run_shell", { cmd: "ls" }),
  ];
  const r = simulatePolicy([{ runId: "run_x", events }], CANDIDATE, { baselinePolicy: CANDIDATE });
  assert.equal(r.summary.flips, 0);
  assert.equal(r.summary.compared, 3);
  assert.equal(r.baselineSource, "policy");
});

test("simulate: rate limits replay on event timestamps, isolated per run", () => {
  seq = 0;
  const policy: Policy = {
    default: "allow",
    rules: [{ tool: "fetch_*", decision: "allow", rateLimit: { max: 2, windowMs: 1000 } }],
  };
  const t = (ms: number) => new Date(Date.UTC(2027, 0, 1) + ms).toISOString();
  const runA = [0, 100, 200, 2000].flatMap((ms) => call("fetch_url", { u: ms }, "allow", t(ms)));
  const runB = [0, 100, 200].flatMap((ms) => call("fetch_url", { u: ms }, "allow", t(ms)));
  const r = simulatePolicy(
    [{ runId: "a", events: runA }, { runId: "b", events: runB }], policy);
  // Each run: 3rd call inside the window is rate-limited; run A's 4th is outside.
  assert.equal(r.summary.rateLimited, 2);
  assert.equal(r.summary.tightened, 2);
  assert.equal(r.summary.inconclusive, 0);
});

test("simulate: redacted args are inconclusive only when an arg rule could match", () => {
  seq = 0;
  const events = call("write_file", { path: "x", token: "[REDACTED:ab12cd34]" }, "allow");
  const argPolicy: Policy = {
    default: "allow",
    rules: [{ tool: "write_*", decision: "deny", argMatchers: [{ path: "$.token", exists: true }] }],
  };
  const r1 = simulatePolicy([{ runId: "run_x", events }], argPolicy);
  assert.equal(r1.summary.inconclusive, 1);
  assert.equal(r1.summary.flips, 0);
  assert.match(r1.calls[0].inconclusive!, /redacted/);
  // Tool-name-only policy: verdict is still determinable, no false inconclusive.
  const r2 = simulatePolicy([{ runId: "run_x", events }], CANDIDATE);
  assert.equal(r2.summary.inconclusive, 0);
  assert.equal(r2.calls[0].candidate, "deny");
});

test("simulate: missing args / bad clock with rate limits fail closed", () => {
  seq = 0;
  const noArgs = [ev("tool.call", "read_file", {})];
  const r1 = simulatePolicy([{ runId: "run_x", events: noArgs }], CANDIDATE);
  assert.equal(r1.summary.inconclusive, 1);

  seq = 0;
  const policy: Policy = { default: "allow", rateLimit: { max: 5, windowMs: 1000 }, rules: [] };
  const backwards = [
    ...call("read_file", {}, "allow", "2027-01-01T00:00:02.000Z"),
    ...call("read_file", {}, "allow", "2027-01-01T00:00:01.000Z"),
  ];
  const r2 = simulatePolicy([{ runId: "run_x", events: backwards }], policy);
  assert.equal(r2.summary.inconclusive, 1);
  assert.match(r2.calls.find((c) => c.inconclusive)!.inconclusive!, /non-monotonic/);
});

test("simulate: unknown policy fields throw instead of being ignored", () => {
  assert.throws(
    () => simulatePolicy([], { rules: [], defualt: "allow" } as unknown as Policy),
    /unknown field "defualt"/);
  assert.throws(
    () => simulatePolicy([], { rules: [{ tool: "x", decision: "allow", argContain: "y" }] } as unknown as Policy),
    /unknown field "argContain"/);
});

test("simulate CLI: --md report, --fail-on loosened exit code, tampered run refused", () => {
  const s = fresh();
  const run = s.createRun("history");
  s.append(run.runId, "tool.call", { args: { cmd: "ls" } }, "run_shell");
  s.append(run.runId, "policy.decision", { decision: "deny", ruleIndex: 0, reason: "no shell" }, "run_shell");
  s.append(run.runId, "run.finished", { ok: true });
  const dir = mkdtempSync(join(tmpdir(), "aledger-sim-cli-"));
  const policyFile = join(dir, "candidate.json");
  writeFileSync(policyFile, JSON.stringify(CANDIDATE));
  const cli = join(process.cwd(), "dist/src/cli.js");
  const env = { ...process.env, AGENT_LEDGER_HOME: s.root };

  const md = execFileSync("node", [cli, "policy", "simulate", "--policy", policyFile, "--md", run.runId],
    { env, encoding: "utf8" });
  assert.match(md, /loosened/);
  assert.match(md, /run_shell/);

  assert.throws(
    () => execFileSync("node", [cli, "policy", "simulate", "--policy", policyFile, "--fail-on", "loosened", run.runId],
      { env, encoding: "utf8" }),
    (e: unknown) => (e as { status?: number }).status === 1);

  // Tamper with the chain: simulation must refuse, not report on forged history.
  const eventsPath = join(s.root, "runs", run.runId, "events.jsonl");
  writeFileSync(eventsPath, readFileSync(eventsPath, "utf8").replace('"deny"', '"allow"'));
  assert.throws(
    () => execFileSync("node", [cli, "policy", "simulate", "--policy", policyFile, run.runId],
      { env, encoding: "utf8" }),
    (e: unknown) => (e as { status?: number }).status === 1);
});
