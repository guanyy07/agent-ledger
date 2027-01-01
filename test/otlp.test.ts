import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";
import {
  exportOtlpTrace, isoToUnixNano, otlpTraceId, runToOtlpTrace,
  type OtlpSpan, type OtlpTrace,
} from "../src/otlp.js";
import type { EventKind, LedgerEvent, RunMeta } from "../src/types.js";

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-otlp-")));
const spans = (t: OtlpTrace): OtlpSpan[] => t.resourceSpans[0].scopeSpans[0].spans;
const attr = (s: OtlpSpan, key: string) =>
  s.attributes.find((a) => a.key === key)?.value;
const byName = (t: OtlpTrace, name: string) => spans(t).find((s) => s.name === name)!;

function meta(over: Partial<RunMeta> = {}): RunMeta {
  return {
    schemaVersion: 1, runId: "run_test", name: "test-agent", status: "finished",
    createdAt: "2027-01-01T00:00:00.000Z", updatedAt: "2027-01-01T00:00:10.000Z",
    eventCount: 0, headHash: "abc", labels: {}, ...over,
  };
}

let seq = 0;
function ev(kind: EventKind, ts: string, data: Record<string, unknown> = {}, tool?: string): LedgerEvent {
  return {
    seq: seq++, runId: "run_test", kind, ts, ...(tool ? { tool } : {}),
    data, prevHash: "x", hash: "y",
  };
}
const resetSeq = () => { seq = 0; };

test("otlp structure: resourceSpans/scopeSpans/spans, root + paired children, parent links", () => {
  const s = fresh();
  const r = s.createRun("agent-x", { source: "test" });
  s.append(r.runId, "llm.request", { provider: "openai", model: "gpt-x", prompt: "hi" });
  s.append(r.runId, "llm.response", { provider: "openai", status: 200, latencyMs: 42 });
  s.append(r.runId, "tool.call", { args: { path: "README.md" }, isWrite: false }, "read_file");
  s.append(r.runId, "policy.decision", { decision: "allow", ruleIndex: 0, reason: "ok" }, "read_file");
  s.append(r.runId, "tool.result", { result: { content: "# hi" }, latencyMs: 3 }, "read_file");
  s.append(r.runId, "checkpoint", { label: "after-read" });
  s.append(r.runId, "run.finished", { ok: true });

  const trace = exportOtlpTrace(s, r.runId);
  assert.equal(trace.resourceSpans.length, 1);
  const rs = trace.resourceSpans[0];
  assert.deepEqual(rs.resource.attributes,
    [{ key: "service.name", value: { stringValue: "agent-ledger" } }]);
  assert.equal(rs.scopeSpans.length, 1);
  assert.equal(rs.scopeSpans[0].scope.name, "agent-ledger");

  const all = spans(trace);
  // root + llm + tool + policy + checkpoint (started/finished are root events)
  assert.equal(all.length, 5);
  const root = all[0];
  assert.equal(root.name, "agent-x");
  assert.equal(root.parentSpanId, undefined);
  assert.equal(root.status.code, 1);
  assert.deepEqual(root.events?.map((e) => e.name), ["run.started", "run.finished"]);
  assert.equal(attr(root, "agent_ledger.run.id")?.stringValue, r.runId);
  assert.equal(attr(root, "agent_ledger.label.source")?.stringValue, "test");
  // int64 attributes are string-encoded, booleans stay booleans.
  assert.equal(attr(root, "agent_ledger.event_count")?.intValue, "8");
  assert.equal(attr(root, "agent_ledger.run.ok")?.boolValue, true);

  for (const child of all.slice(1)) {
    assert.equal(child.parentSpanId, root.spanId);
    assert.equal(child.traceId, root.traceId);
    assert.ok(BigInt(child.endTimeUnixNano) >= BigInt(child.startTimeUnixNano));
  }
  const llm = byName(trace, "llm.request gpt-x");
  assert.equal(llm.kind, 3);
  assert.equal(llm.status.code, 1);
  assert.equal(attr(llm, "gen_ai.request.model")?.stringValue, "gpt-x");
  assert.equal(attr(llm, "http.response.status_code")?.intValue, "200");
  assert.equal(attr(llm, "agent_ledger.paired")?.boolValue, true);
  assert.equal(attr(llm, "agent_ledger.instant")?.boolValue, false);

  const tool = byName(trace, "execute_tool read_file");
  assert.equal(tool.status.code, 1);
  assert.equal(attr(tool, "gen_ai.tool.name")?.stringValue, "read_file");
  assert.equal(attr(tool, "agent_ledger.event.seq")?.intValue, "3");
  assert.equal(attr(tool, "agent_ledger.event.end_seq")?.intValue, "5");

  const policy = byName(trace, "policy.decision read_file");
  assert.equal(policy.startTimeUnixNano, policy.endTimeUnixNano);
  assert.equal(attr(policy, "agent_ledger.instant")?.boolValue, true);
  assert.equal(attr(policy, "agent_ledger.policy.decision")?.stringValue, "allow");
  assert.equal(policy.status.code, 1);

  const checkpoint = byName(trace, "checkpoint");
  assert.equal(attr(checkpoint, "agent_ledger.checkpoint.label")?.stringValue, "after-read");
  assert.equal(checkpoint.status.code, 0);
});

test("otlp ids: deterministic, legal hex widths, never all-zero, distinct per run/span", () => {
  resetSeq();
  const events = [
    ev("run.started", "2027-01-01T00:00:00.000Z"),
    ev("tool.call", "2027-01-01T00:00:01.000Z", { args: {} }, "a"),
    ev("tool.result", "2027-01-01T00:00:02.000Z", { result: 1 }, "a"),
    ev("run.finished", "2027-01-01T00:00:03.000Z", { ok: true }),
  ];
  const a = runToOtlpTrace(meta(), events);
  const b = runToOtlpTrace(meta(), events);
  assert.deepEqual(a, b); // same run, same trace identity
  assert.match(spans(a)[0].traceId, /^[0-9a-f]{32}$/);
  assert.equal(spans(a)[0].traceId, otlpTraceId("run_test"));
  const ids = spans(a).map((s) => s.spanId);
  for (const id of ids) {
    assert.match(id, /^[0-9a-f]{16}$/);
    assert.notEqual(id, "0000000000000000");
  }
  assert.equal(new Set(ids).size, ids.length);
  const other = runToOtlpTrace(meta({ runId: "run_other" }),
    events.map((e) => ({ ...e, runId: "run_other" })));
  assert.notEqual(spans(other)[0].traceId, spans(a)[0].traceId);
});

test("otlp timestamps: exact unix-nano strings, sub-ms precision, offsets, invalid rejected", () => {
  assert.equal(isoToUnixNano("1970-01-01T00:00:00.000Z"), "0");
  assert.equal(isoToUnixNano("2027-01-01T00:00:00.123456789Z"), "1798761600123456789");
  assert.equal(isoToUnixNano("2027-01-01T08:00:00+08:00"), "1798761600000000000");
  assert.equal(isoToUnixNano("2027-01-01T00:00:00.1Z"), "1798761600100000000");
  assert.throws(() => isoToUnixNano("not-a-date"), /invalid ISO-8601/);
  assert.throws(() => isoToUnixNano("2027-02-30T00:00:00Z"), /invalid ISO-8601/);
  assert.throws(() => isoToUnixNano("2027-01-01T00:00:60Z"), /invalid ISO-8601/);
});

test("otlp status mapping: tool error, denied, policy deny, llm 500, approval denied, failed run", () => {
  resetSeq();
  const events = [
    ev("run.started", "2027-01-01T00:00:00.000Z"),
    ev("tool.call", "2027-01-01T00:00:01.000Z", { args: {} }, "boom"),
    ev("tool.result", "2027-01-01T00:00:02.000Z", { result: { error: "disk full" } }, "boom"),
    ev("tool.call", "2027-01-01T00:00:03.000Z", { args: {} }, "write_file"),
    ev("policy.decision", "2027-01-01T00:00:03.100Z",
      { decision: "deny", ruleIndex: 1, reason: "writes blocked" }, "write_file"),
    ev("tool.result", "2027-01-01T00:00:03.200Z",
      { result: { error: "denied: writes blocked" }, denied: true }, "write_file"),
    ev("llm.request", "2027-01-01T00:00:04.000Z", { provider: "x", model: "m" }),
    ev("llm.response", "2027-01-01T00:00:05.000Z", { provider: "x", status: 500, error: "upstream" }),
    ev("approval.requested", "2027-01-01T00:00:06.000Z",
      { approvalId: "ap1", reason: "write?" }, "write_file"),
    ev("approval.denied", "2027-01-01T00:00:07.000Z",
      { approvalId: "ap1", decidedBy: "cli" }, "write_file"),
    ev("run.finished", "2027-01-01T00:00:08.000Z", { ok: false, error: "gave up" }),
  ];
  const trace = runToOtlpTrace(meta({ status: "failed" }), events);
  const root = spans(trace)[0];
  assert.equal(root.status.code, 2);
  assert.equal(root.status.message, "gave up");

  const boom = byName(trace, "execute_tool boom");
  assert.equal(boom.status.code, 2);
  assert.equal(boom.status.message, "disk full");

  const denied = byName(trace, "execute_tool write_file");
  assert.equal(denied.status.code, 2);
  assert.match(denied.status.message!, /denied/);
  assert.equal(attr(denied, "agent_ledger.tool.denied")?.boolValue, true);

  const policy = byName(trace, "policy.decision write_file");
  assert.equal(policy.status.code, 2);
  assert.equal(policy.status.message, "writes blocked");

  const llm = byName(trace, "llm.request m");
  assert.equal(llm.status.code, 2);
  assert.equal(llm.status.message, "upstream");

  const approval = byName(trace, "approval write_file");
  assert.equal(approval.status.code, 2);
  assert.equal(attr(approval, "agent_ledger.paired")?.boolValue, true);
  assert.equal(attr(approval, "agent_ledger.approval.id")?.stringValue, "ap1");
});

test("otlp unpaired events: dangling/orphan are instant UNSET spans, clock skew clamped + marked", () => {
  resetSeq();
  const events = [
    ev("run.started", "2027-01-01T00:00:00.000Z"),
    ev("tool.call", "2027-01-01T00:00:01.000Z", { args: {} }, "dangling"),
    ev("tool.result", "2027-01-01T00:00:02.000Z", { result: 1 }, "orphan"),
    ev("llm.request", "2027-01-01T00:00:03.000Z", { model: "m" }),
    ev("note", "2027-01-01T00:00:04.000Z", { text: "hello" }),
  ];
  const trace = runToOtlpTrace(meta({ status: "running" }), events);
  const root = spans(trace)[0];
  assert.equal(root.status.code, 0); // still running: not claimed OK
  for (const name of ["execute_tool dangling", "llm.request m", "note"]) {
    const s = byName(trace, name);
    assert.equal(s.startTimeUnixNano, s.endTimeUnixNano, name);
    assert.equal(attr(s, "agent_ledger.instant")?.boolValue, true, name);
    assert.equal(attr(s, "agent_ledger.paired")?.boolValue, false, name);
    assert.equal(s.status.code, 0, name);
  }
  const orphan = byName(trace, "execute_tool orphan");
  assert.equal(attr(orphan, "agent_ledger.instant")?.boolValue, true);
  assert.equal(orphan.status.code, 1); // recorded result was fine

  resetSeq();
  const skewed = runToOtlpTrace(meta(), [
    ev("run.started", "2027-01-01T00:00:00.000Z"),
    ev("tool.call", "2027-01-01T00:00:05.000Z", { args: {} }, "a"),
    ev("tool.result", "2027-01-01T00:00:04.000Z", { result: 1 }, "a"), // clock went backwards
    ev("run.finished", "2027-01-01T00:00:06.000Z", { ok: true }),
  ]);
  const a = byName(skewed, "execute_tool a");
  assert.equal(a.endTimeUnixNano, a.startTimeUnixNano);
  assert.equal(attr(a, "agent_ledger.clock_skew")?.boolValue, true);
});

test("otlp privacy: args/prompts/results never exported, secret-shaped strings redacted", () => {
  resetSeq();
  const secret = "sk-abcdefghijklmnop1234";
  const events = [
    ev("run.started", "2027-01-01T00:00:00.000Z"),
    ev("llm.request", "2027-01-01T00:00:01.000Z",
      { model: "m", body: { messages: [{ content: "private prompt" }] } }),
    ev("llm.response", "2027-01-01T00:00:02.000Z",
      { status: 200, body: { text: "private completion" } }),
    ev("tool.call", "2027-01-01T00:00:03.000Z",
      { args: { apiKey: secret, path: "/etc/passwd" } }, "call_api"),
    // Hand-crafted log (bypassing store redaction): the error message
    // itself carries a secret-shaped string.
    ev("tool.result", "2027-01-01T00:00:04.000Z",
      { result: { error: `auth failed for ${secret}` } }, "call_api"),
    ev("run.finished", "2027-01-01T00:00:05.000Z", { ok: false }),
  ];
  const json = JSON.stringify(runToOtlpTrace(meta({ status: "failed" }), events));
  assert.ok(!json.includes(secret), "secret must not leave in a trace");
  assert.ok(!json.includes("private prompt"));
  assert.ok(!json.includes("private completion"));
  assert.ok(!json.includes("/etc/passwd"));
  assert.ok(json.includes("[REDACTED:"));
});

test("otlp export refuses a tampered run (library + CLI exit 1, no file written)", () => {
  const s = fresh();
  const r = s.createRun("victim");
  s.append(r.runId, "note", { text: "original" });
  s.append(r.runId, "run.finished", { ok: true });
  const logPath = join(s.root, "runs", r.runId, "events.jsonl");
  writeFileSync(logPath, readFileSync(logPath, "utf8").replace("original", "tampered"));
  assert.throws(() => exportOtlpTrace(s, r.runId), /refusing to export unverified run/);

  const cli = join(process.cwd(), "dist/src/cli.js");
  const env = { ...process.env, AGENT_LEDGER_HOME: s.root };
  const out = join(s.root, "trace.json");
  const res = spawnSync("node", [cli, "export", r.runId, out, "--format", "otlp"],
    { env, encoding: "utf8" });
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stderr, /failed verification/);
  assert.equal(existsSync(out), false);
  // Bundle format is refused the same way.
  const bundle = spawnSync("node", [cli, "export", r.runId, out], { env, encoding: "utf8" });
  assert.equal(bundle.status, 1);
  assert.equal(existsSync(out), false);
});

test("export CLI: otlp + bundle, overwrite refused without --force, usage errors exit 2", () => {
  const dir = mkdtempSync(join(tmpdir(), "aledger-otlp-cli-"));
  const home = join(dir, "store");
  const cli = join(process.cwd(), "dist/src/cli.js");
  const env = { ...process.env, AGENT_LEDGER_HOME: home };
  const run = (...argv: string[]) => spawnSync("node", [cli, ...argv], { env, encoding: "utf8" });

  assert.equal(run("demo").status, 0);
  const runId = run("list").stdout.trim().split(/\s+/)[0];

  const traceFile = join(dir, "trace.otlp.json");
  const ok = run("export", runId, traceFile, "--format", "otlp");
  assert.equal(ok.status, 0, ok.stderr);
  const trace = JSON.parse(readFileSync(traceFile, "utf8")) as OtlpTrace;
  assert.ok(spans(trace).length > 1);
  assert.match(spans(trace)[0].traceId, /^[0-9a-f]{32}$/);

  // No silent overwrite in either format; --force replaces explicitly.
  const again = run("export", runId, traceFile, "--format", "otlp");
  assert.equal(again.status, 2);
  assert.match(again.stderr, /already exists/);
  assert.equal(run("export", runId, traceFile, "--format", "otlp", "--force").status, 0);

  const bundleFile = join(dir, "run.bundle.json");
  assert.equal(run("export", runId, bundleFile).status, 0); // default format unchanged
  assert.equal(JSON.parse(readFileSync(bundleFile, "utf8")).format, "agent-ledger/replay-bundle");
  assert.equal(run("export", runId, bundleFile).status, 2);
  assert.equal(run("export", runId, bundleFile, "--force").status, 0);

  assert.equal(run("export", runId, join(dir, "x.json"), "--format", "jaeger").status, 2);
  assert.equal(run("export", runId, join(dir, "x.json"), "--format").status, 2);
  assert.equal(run("export", runId, join(dir, "x.json"), "--bogus").status, 2);
  // --policy only makes sense embedded in a bundle; refuse to ignore it.
  assert.equal(run("export", runId, join(dir, "x.json"), "--format", "otlp",
    "--policy", join(dir, "p.json")).status, 2);
  assert.equal(existsSync(join(dir, "x.json")), false);
});
