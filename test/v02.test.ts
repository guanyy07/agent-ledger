import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Recorder } from "../src/adapters.js";
import { bisectRuns } from "../src/bisect.js";
import { splitSseChunks, wrapFetch } from "../src/fetch.js";
import { PolicyEngine, evaluatePolicy, resolveArgPath } from "../src/policy.js";
import { createConsoleServer } from "../src/server.js";
import { LedgerStore } from "../src/store.js";
import type { Policy } from "../src/types.js";

function tmpStore(): LedgerStore {
  return new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-")));
}

test("policy argMatchers: path equals/contains/exists, prototype-safe", () => {
  const policy: Policy = {
    default: "allow",
    rules: [
      { tool: "write_file", decision: "deny", argMatchers: [{ path: "$.path", contains: ".env" }] },
      { tool: "http_*", decision: "require_approval", argMatchers: [{ path: "$.headers.authorization", exists: true }] },
    ],
  };
  assert.equal(evaluatePolicy(policy, "write_file", { path: "/app/.env" }).decision, "deny");
  assert.equal(evaluatePolicy(policy, "write_file", { path: "/app/readme.md" }).decision, "allow");
  assert.equal(evaluatePolicy(policy, "http_get", { headers: { authorization: "x" } }).decision, "require_approval");
  assert.equal(resolveArgPath({ a: [{ b: 1 }] }, "$.a[0].b").value, 1);
  assert.equal(resolveArgPath({}, "$.__proto__.polluted").found, false);
});

test("policy dry-run records wouldDecision but allows", () => {
  const v = evaluatePolicy({ dryRun: true, default: "deny", rules: [] }, "shell_exec", {});
  assert.equal(v.decision, "allow");
  assert.equal(v.wouldDecision, "deny");
  assert.equal(v.dryRun, true);
});

test("rate limit denies beyond max per window, recovers after window", () => {
  let now = 0;
  const engine = new PolicyEngine(
    { default: "allow", rules: [{ tool: "search_*", decision: "allow", rateLimit: { max: 2, windowMs: 1000 } }] },
    () => now,
  );
  assert.equal(engine.evaluate("search_web").decision, "allow");
  assert.equal(engine.evaluate("search_web").decision, "allow");
  const third = engine.evaluate("search_web");
  assert.equal(third.decision, "deny");
  assert.equal(third.rateLimited, true);
  now = 1001;
  assert.equal(engine.evaluate("search_web").decision, "allow");
});

test("bisect finds first drifting prefix in log probes", () => {
  const store = tmpStore();
  const mk = (name: string, driftAt: number) => {
    const run = store.createRun(name);
    for (let i = 0; i < 16; i++) {
      store.append(run.runId, "tool.call", { args: { i: i === driftAt ? 999 : i } }, "read_file");
      store.append(run.runId, "tool.result", { result: i }, "read_file");
    }
    return store.readEvents(run.runId);
  };
  const result = bisectRuns(mk("base", -1), mk("cand", 10));
  assert.equal(result.identical, false);
  assert.ok(result.probes <= 8, `probes=${result.probes}`);
  assert.equal(bisectRuns(mk("a", -1), mk("b", -1)).identical, true);
});

test("wrapFetch records OpenAI JSON turn, redacts key, passes through", async () => {
  const store = tmpStore();
  const run = store.createRun("fetch");
  const fake = async () => new Response(JSON.stringify({ id: "chatcmpl-1", choices: [] }), {
    status: 200, headers: { "content-type": "application/json" },
  });
  const f = wrapFetch({ store, runId: run.runId, fetchImpl: fake as typeof fetch });
  const res = await f("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { authorization: "Bearer sk-secretsecretsecret" },
    body: JSON.stringify({ model: "demo", messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(res.status, 200);
  const events = store.readEvents(run.runId);
  assert.deepEqual(events.map((e) => e.kind), ["run.started", "llm.request", "llm.response"]);
  assert.equal(events[1].data.provider, "openai");
  assert.ok(!JSON.stringify(events).includes("sk-secret"));
});

test("wrapFetch SSE pull passthrough preserves chunks", async () => {
  const store = tmpStore();
  const run = store.createRun("sse");
  const sse = 'data: {"delta":"a"}\n\ndata: {"delta":"b"}\n\ndata: [DONE]\n\n';
  const fake = async () => new Response(sse, { status: 200, headers: { "content-type": "text/event-stream" } });
  const f = wrapFetch({ store, runId: run.runId, fetchImpl: fake as typeof fetch });
  const res = await f("https://api.anthropic.com/v1/messages", {
    method: "POST", body: JSON.stringify({ model: "demo", max_tokens: 10, messages: [], stream: true }),
  });
  assert.equal(await res.text(), sse);
  const events = store.readEvents(run.runId);
  const resp = events.find((e) => e.kind === "llm.response")!;
  assert.equal(resp.data.provider, "anthropic");
  assert.equal((resp.data.chunks as string[]).length, 3);
  assert.equal(splitSseChunks(sse).length, 3);
});

test("Recorder wrapTool/wrapLlm + interceptor isolation", async () => {
  const store = tmpStore();
  const run = store.createRun("rec");
  const seen: string[] = [];
  const rec = new Recorder(store, run.runId, [
    { onEvent: (e) => { seen.push(e.kind); throw new Error("observer boom"); } },
  ]);
  const tool = rec.wrapTool("read_file", async (args: { path: string }) => ({ content: args.path }));
  assert.deepEqual(await tool({ path: "a.md" }), { content: "a.md" });
  const llm = rec.wrapLlm(async (req: { prompt: string }) => ({ text: req.prompt }), { provider: "demo" });
  assert.deepEqual(await llm({ prompt: "hi" }), { text: "hi" });
  assert.deepEqual(seen, ["tool.call", "tool.result", "llm.request", "llm.response"]);
  assert.equal(store.verify(run.runId).ok, true);
});

test("console search filter + SSE stream", async () => {
  const store = tmpStore();
  const a = store.createRun("alpha-agent", { team: "core" });
  store.createRun("beta-agent");
  const server = createConsoleServer(store);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  try {
    const runs = await (await fetch(`http://127.0.0.1:${port}/api/runs?q=alpha`)).json() as Array<{ name: string }>;
    assert.equal(runs.length, 1);
    assert.equal(runs[0].name, "alpha-agent");
    const ctrl = new AbortController();
    const res = await fetch(`http://127.0.0.1:${port}/api/runs/${a.runId}/stream?after=-1`, { signal: ctrl.signal });
    const reader = res.body!.getReader();
    const first = await reader.read();
    assert.ok(new TextDecoder().decode(first.value).includes("run.started"));
    ctrl.abort();
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((r) => server.close(() => r()));
  }
});
