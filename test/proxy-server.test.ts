import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough } from "node:stream";
import { LedgerStore } from "../src/store.js";
import { DEFAULT_POLICY } from "../src/policy.js";
import { McpProxy } from "../src/proxy.js";
import { serveConsole } from "../src/server.js";

const here = dirname(fileURLToPath(import.meta.url)); // dist/test
const echoServer = join(here, "..", "..", "examples", "echo-mcp-server.mjs");

function collect(stream: PassThrough): { lines: () => Array<Record<string, unknown>> } {
  let buf = "";
  stream.on("data", (d) => { buf += d.toString(); });
  return { lines: () => buf.split("\n").filter(Boolean).map((l) => JSON.parse(l)) };
}
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

test("MCP proxy: allow forwards, deny blocks, require_approval gates, all recorded", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const run = store.createRun("proxy-test");
  const input = new PassThrough();
  const output = new PassThrough();
  const out = collect(output);
  const proxy = new McpProxy({
    store, runId: run.runId, policy: DEFAULT_POLICY,
    command: process.execPath, args: [echoServer],
    input, output,
    approvalHandler: async (tool) => tool === "write_file", // approve writes in this test
  });
  const send = (msg: unknown) => input.write(JSON.stringify(msg) + "\n");

  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_file", arguments: { path: "x" } } });
  send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "shell_exec", arguments: { cmd: "rm -rf /" } } });
  send({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "write_file", arguments: { path: "y", content: "hi" } } });
  await wait(600);
  proxy.close();

  const lines = out.lines();
  const byId = new Map(lines.map((l) => [l.id, l]));
  assert.ok(byId.get(1)?.result, "initialize passthrough");
  assert.ok(byId.get(3)?.result, "read_file allowed and forwarded");
  assert.match(JSON.stringify(byId.get(4)?.error), /denied by policy/);
  assert.ok(byId.get(5)?.result, "write_file approved then forwarded");
  assert.equal(proxy.stats.denied, 1);
  assert.equal(proxy.stats.approved, 1);

  const events = store.readEvents(run.runId);
  assert.ok(events.some((e) => e.kind === "policy.decision" && e.data.decision === "deny"));
  assert.ok(events.some((e) => e.kind === "approval.granted"));
  assert.ok(events.some((e) => e.kind === "note" && Array.isArray(e.data.toolsList)));
  assert.equal(store.verify(run.runId).ok, true);
});

test("MCP proxy: approval timeout fails closed", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const run = store.createRun("proxy-timeout");
  const input = new PassThrough();
  const output = new PassThrough();
  const out = collect(output);
  const proxy = new McpProxy({
    store, runId: run.runId, policy: DEFAULT_POLICY,
    command: process.execPath, args: [echoServer],
    input, output, approvalTimeoutMs: 150, approvalPollMs: 25,
  });
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "write_file", arguments: { path: "y" } } }) + "\n");
  await wait(500);
  proxy.close();
  assert.match(JSON.stringify(out.lines()[0]?.error), /approval not granted/);
  assert.equal(store.listApprovals()[0].status, "denied");
  assert.equal(store.listApprovals()[0].decidedBy, "timeout");
});

test("web console: runs, timeline, diff, approvals, fork over HTTP", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const a = store.createRun("a");
  store.append(a.runId, "tool.call", { args: { path: "x" } }, "read_file");
  store.append(a.runId, "tool.result", { result: 1 }, "read_file");
  const b = store.fork(a.runId);
  store.createApproval({ id: "apr_web", runId: a.runId, tool: "write_file", args: {}, reason: "test" });

  const server = await serveConsole(store, 0);
  const port = (server.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /agent-ledger/);
    const runs = await (await fetch(`${base}/api/runs`)).json() as unknown[];
    assert.equal(runs.length, 2);
    const detail = await (await fetch(`${base}/api/runs/${a.runId}`)).json() as { verify: { ok: boolean } };
    assert.equal(detail.verify.ok, true);
    const diff = await (await fetch(`${base}/api/diff?a=${a.runId}&b=${b.runId}`)).json() as { identical: boolean };
    assert.equal(diff.identical, true);
    const decided = await (await fetch(`${base}/api/approvals/apr_web`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ granted: true }),
    })).json() as { status: string };
    assert.equal(decided.status, "granted");
    const forked = await (await fetch(`${base}/api/runs/${a.runId}/fork`, {
      method: "POST", headers: { "content-type": "application/json" }, body: "{}",
    })).json() as { parentRunId: string };
    assert.equal(forked.parentRunId, a.runId);
    assert.equal((await fetch(`${base}/api/nope`)).status, 404);
  } finally {
    server.close();
  }
});

test("MCP proxy: batch, non-JSON and malformed tools/call are never forwarded", async () => {
  const store = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
  const run = store.createRun("proxy-malformed");
  const input = new PassThrough();
  const output = new PassThrough();
  const out = collect(output);
  const proxy = new McpProxy({
    store, runId: run.runId, policy: DEFAULT_POLICY,
    command: process.execPath, args: [echoServer],
    input, output,
  });
  // A batch wrapping a denied tool: no top-level method, used to pass
  // through unexamined. Same for a non-JSON line, and for tools/call
  // with a non-string name / non-object arguments (used to be recorded
  // verbatim, poisoning the run).
  input.write(JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "shell_exec", arguments: { cmd: "rm -rf /" } } }]) + "\n");
  input.write("this is not json\n");
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: 42, arguments: { cmd: "x" } } }) + "\n");
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call",
    params: { name: "read_file", arguments: "not-an-object" } }) + "\n");
  await wait(400);
  proxy.close();
  const lines = out.lines();
  assert.equal(lines.length, 4, "four errors, no forwarded results");
  assert.ok(lines.every((l) => l.error && !l.result));
  assert.equal(proxy.stats.allowed, 0);
  assert.equal(proxy.stats.passthrough, 0);
  assert.equal(store.verify(run.runId).ok, true, "run not poisoned by malformed calls");
});

test("MCP proxy: server->client request id collision is not a tool result", async () => {
  // JSON-RPC ids are per-direction. A server that sends
  // sampling/createMessage (its own id space) mid-tools/call, reusing
  // the client's id 1, used to have that request recorded as the call's
  // `tool.result: null`; the real result was then dropped, and
  // replay/resume treated the call as completed with a null result.
  const dir = mkdtempSync(join(tmpdir(), "aledger-"));
  const serverPath = join(dir, "sampling-server.mjs");
  writeFileSync(serverPath, `
import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1,
      method: "sampling/createMessage", params: { messages: [], maxTokens: 10 } }) + "\\n");
    setTimeout(() => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id,
      result: { content: [{ type: "text", text: "real result" }], isError: false } }) + "\\n"), 50);
  }
});
`);
  const store = new LedgerStore(join(dir, "store"));
  const run = store.createRun("sampling-collision");
  const input = new PassThrough();
  const output = new PassThrough();
  const out = collect(output);
  const proxy = new McpProxy({
    store, runId: run.runId, policy: DEFAULT_POLICY,
    command: process.execPath, args: [serverPath],
    input, output,
  });
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "read_file", arguments: { path: "x" } } }) + "\n");
  await wait(500);
  proxy.close();

  // Both server messages reach the client untouched…
  const lines = out.lines();
  assert.ok(lines.some((l) => l.method === "sampling/createMessage"),
    "sampling request forwarded to the client");
  assert.ok(lines.some((l) => (l.result as { content?: unknown })?.content),
    "real tool result forwarded to the client");
  // …but only the real response is recorded, exactly once.
  const results = store.readEvents(run.runId).filter((e) => e.kind === "tool.result");
  assert.equal(results.length, 1, "exactly one tool.result recorded");
  assert.match(JSON.stringify(results[0].data.result), /real result/);
  assert.equal(store.verify(run.runId).ok, true);
});

test("MCP proxy: later chunk cannot overtake a call parked in approval", async () => {
  // Client chunks used to be handled concurrently: an allowed
  // read_file arriving in a later chunk while an earlier
  // approval-gated write_file was still waiting was forwarded to (and
  // executed by) the server first, inverting client send order.
  const dir = mkdtempSync(join(tmpdir(), "aledger-"));
  const serverPath = join(dir, "order-server.mjs");
  writeFileSync(serverPath, `
import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id,
    result: { received: msg.params?.name ?? msg.method } }) + "\\n");
});
`);
  const store = new LedgerStore(join(dir, "store"));
  const run = store.createRun("chunk-order");
  const input = new PassThrough();
  const output = new PassThrough();
  const out = collect(output);
  const proxy = new McpProxy({
    store, runId: run.runId, policy: DEFAULT_POLICY,
    command: process.execPath, args: [serverPath],
    input, output,
    approvalHandler: async () => { await wait(300); return true; },
  });
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "write_file", arguments: { path: "y", content: "hi" } } }) + "\n");
  await wait(50); // separate chunk, while approval is still pending
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call",
    params: { name: "read_file", arguments: { path: "y" } } }) + "\n");
  await wait(900);
  proxy.close();
  const lines = out.lines();
  assert.deepEqual(lines.map((l) => l.id), [1, 2],
    "server receives (and answers) in client send order");
  assert.equal(proxy.stats.approved, 1);
  assert.equal(proxy.stats.allowed, 2);
});
