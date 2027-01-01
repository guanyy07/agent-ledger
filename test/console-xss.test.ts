import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { consoleHtml } from "../src/server.js";

// Regression tests for the console inline-handler hardening: ledger-
// controllable strings (view names, runIds, approval ids, statuses)
// must never reach a JS-string / inline-handler context. The console
// has no inline handlers at all; clicks are delegated and identifiers
// travel in esc()'d data-id attributes, read back via dataset.
// NOTE: this runs the emitted script against a stub DOM, not a real
// browser — it proves escaping, delegation wiring and URL encoding,
// not browser rendering.

const PAYLOAD = (tag: string) =>
  `${tag}');alert(1);//"<script>alert(1)</script>` + "`${x}\n'\"";

/** Independent copy of the expected attribute/text escaping. */
const expectedEsc = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

test("console UI: no inline handlers, delegation wiring present, script parses", () => {
  const html = consoleHtml();
  assert.ok(!html.includes("onclick"), "no onclick anywhere in the page");
  assert.doesNotMatch(html, /\son(click|input|change|error|load|submit|focus|blur|keydown|mouseover)\s*=/);
  // Static controls migrated to the same data-action delegation.
  for (const action of ["theme", "refresh", "diff"]) {
    assert.match(html, new RegExp(`data-action="${action}"`));
  }
  assert.match(html, /document\.addEventListener\("click"/);
  assert.match(html, /\$\("search"\)\.addEventListener\("input",load\)/);
  assert.match(html, /\$\("status-filter"\)\.addEventListener\("change",load\)/);
  // Dynamic buttons carry identifiers only in data-id attributes.
  for (const action of ["run-view", "approve", "deny", "show", "fork"]) {
    assert.match(html, new RegExp(`data-action="${action}" data-id="`));
  }
  // The emitted inline script must parse as JS (SyntaxError regression).
  const script = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)![1];
  assert.doesNotThrow(() => new Function(script));
});

test("console UI: esc() neutralises both attribute quote styles", () => {
  const html = consoleHtml();
  const escLine = html.match(/const esc=.*/)![0];
  const esc = new Function(`${escLine} return esc;`)() as (s: unknown) => string;
  assert.equal(esc(`a'b"c<d>&`), "a&#39;b&quot;c&lt;d&gt;&amp;");
  assert.equal(esc(PAYLOAD("v")), expectedEsc(PAYLOAD("v")));
  assert.equal(esc(null), "");
});

interface StubEl {
  innerHTML: string; textContent: string; value: string; className: string;
  selectedIndex: number; dataset: Record<string, string>;
  classList: { toggle: () => void; remove: () => void; add: () => void };
  listeners: Map<string, (e: unknown) => void>;
  addEventListener: (type: string, fn: (e: unknown) => void) => void;
  querySelector: () => null;
}

test("console UI: crafted identifiers render escaped and delegate encoded", async () => {
  const viewName = PAYLOAD("view");
  const approvalId = PAYLOAD("approval");
  const runId = PAYLOAD("run");
  const runStatus = `x' onclick="alert(1)`;

  const elements = new Map<string, StubEl>();
  const el = (id: string): StubEl => {
    if (!elements.has(id)) {
      const listeners = new Map<string, (e: unknown) => void>();
      elements.set(id, {
        innerHTML: "", textContent: "", value: "", className: "",
        selectedIndex: 0, dataset: {},
        classList: { toggle: () => {}, remove: () => {}, add: () => {} },
        listeners,
        addEventListener: (type, fn) => { listeners.set(type, fn); },
        querySelector: () => null,
      });
    }
    return elements.get(id)!;
  };
  let clickHandler: ((e: unknown) => void) | null = null;
  const documentStub = {
    getElementById: el,
    documentElement: { dataset: {} as Record<string, string> },
    addEventListener: (type: string, fn: (e: unknown) => void) => {
      if (type === "click") clickHandler = fn;
    },
  };

  const calls: { path: string; method: string; body?: string }[] = [];
  const runs = [
    { runId, name: PAYLOAD("name"), status: runStatus, eventCount: 1, parentRunId: null, forkedAtSeq: null },
    { runId: "run-normal", name: "normal", status: "finished", eventCount: 2, parentRunId: null, forkedAtSeq: null },
  ];
  const fetchStub = async (path: string, opts?: { method?: string; body?: string }) => {
    calls.push({ path, method: opts?.method ?? "GET", body: opts?.body });
    let body: unknown = {};
    if (path === "/api/stats") {
      body = { runs: { total: 2, byStatus: {} }, events: { total: 3 }, tools: [],
        errors: { total: 0, top: [] }, coverage: { unreadableRuns: [] } };
    } else if (path === "/api/doctor") {
      body = { ok: true, issues: [], summary: { errors: 0, warnings: 0, infos: 0 },
        index: { status: "fresh" } };
    } else if (path.startsWith("/api/runs?")) body = runs;
    else if (path === "/api/approvals") {
      body = [{ id: approvalId, tool: PAYLOAD("tool"), args: {}, status: "pending", decidedBy: null }];
    } else if (path === "/api/views") {
      body = [{ name: viewName, spec: { target: "runs" }, queryHash: "abcdef0123456789",
        description: PAYLOAD("desc") }];
    } else if (path.startsWith("/api/views/")) {
      body = { count: 1, total: 1, target: "runs", truncated: false,
        queryHash: "abcdef0123456789", results: [] };
    } else if (path.endsWith("/fork")) body = { runId };
    else if (path.startsWith("/api/runs/")) {
      body = { meta: { name: PAYLOAD("meta") }, events: [], verify: { ok: true }, resume: {} };
    } else if (path.startsWith("/api/diff?")) {
      body = { identical: true, signals: { score: 0 }, summary: { fatal: 0, warn: 0 }, entries: [] };
    }
    return { ok: true, json: async () => body, text: async () => "" };
  };
  const streamUrls: string[] = [];
  class EventSourceStub {
    constructor(url: string) { streamUrls.push(url); }
    close() {}
  }

  const script = consoleHtml().match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)![1];
  vm.runInNewContext(script, {
    document: documentStub,
    fetch: fetchStub,
    localStorage: { getItem: () => null, setItem: () => {} },
    EventSource: EventSourceStub,
    console,
  });
  const flush = async () => {
    for (let i = 0; i < 25; i++) await new Promise((r) => setImmediate(r));
  };
  await flush();
  assert.ok(clickHandler, "delegated click handler registered");

  // Rendered markup: payloads only in escaped form, never executable.
  for (const id of ["views", "approvals", "runs", "diff-a", "diff-b"]) {
    const markup = el(id).innerHTML;
    assert.ok(!markup.includes("onclick=") || markup.includes("onclick=&quot;"),
      `${id}: no live onclick attribute`);
    assert.doesNotMatch(markup, /onclick\s*=\s*"/, `${id}: no onclick=" handler`);
    assert.ok(!markup.includes("<script>alert"), `${id}: no raw <script>`);
    assert.ok(!markup.includes("');alert"), `${id}: no JS-string breakout`);
  }
  assert.ok(el("views").innerHTML.includes(`data-id="${expectedEsc(viewName)}"`));
  assert.ok(el("approvals").innerHTML.includes(`data-id="${expectedEsc(approvalId)}"`));
  assert.ok(el("runs").innerHTML.includes(`data-id="${expectedEsc(runId)}"`));
  assert.ok(el("runs").innerHTML.includes(`class='badge ${expectedEsc(runStatus)}'`),
    "crafted status stays inside the class attribute");
  assert.ok(el("diff-a").innerHTML.includes(`value="${expectedEsc(runId)}"`));

  // Delegation: dataset identifiers round-trip and are URL-encoded.
  const click = async (action: string, id?: string) => {
    clickHandler!({ target: { closest: () => ({ dataset: { action, id } }) } });
    await flush();
  };
  const lastCall = (pred: (c: { path: string }) => boolean) =>
    [...calls].reverse().find(pred);

  await click("run-view", viewName);
  assert.equal(lastCall((c) => c.path.startsWith("/api/views/"))!.path,
    `/api/views/${encodeURIComponent(viewName)}/run`);

  await click("approve", approvalId);
  let call = lastCall((c) => c.path.startsWith("/api/approvals/"))!;
  assert.equal(call.path, `/api/approvals/${encodeURIComponent(approvalId)}`);
  assert.equal(call.method, "POST");
  assert.deepEqual(JSON.parse(call.body!), { granted: true });

  await click("deny", approvalId);
  call = lastCall((c) => c.path.startsWith("/api/approvals/"))!;
  assert.deepEqual(JSON.parse(call.body!), { granted: false });

  await click("show", runId);
  assert.equal(lastCall((c) => c.path.startsWith("/api/runs/"))!.path,
    `/api/runs/${encodeURIComponent(runId)}`);
  assert.ok(streamUrls.some((u) =>
    u.startsWith(`/api/runs/${encodeURIComponent(runId)}/stream?after=`)));

  await click("fork", runId);
  call = lastCall((c) => c.path.endsWith("/fork"))!;
  assert.equal(call.path, `/api/runs/${encodeURIComponent(runId)}/fork`);
  assert.equal(call.method, "POST");

  // Static controls still work through the same delegation.
  await click("theme");
  assert.equal(documentStub.documentElement.dataset.theme, "light");
  await click("theme");
  assert.equal(documentStub.documentElement.dataset.theme, "dark");

  const runsCallsBefore = calls.filter((c) => c.path.startsWith("/api/runs?")).length;
  await click("refresh");
  assert.ok(calls.filter((c) => c.path.startsWith("/api/runs?")).length > runsCallsBefore);

  el("diff-a").value = runId;
  el("diff-b").value = "run-normal";
  await click("diff");
  assert.equal(lastCall((c) => c.path.startsWith("/api/diff?"))!.path,
    `/api/diff?a=${encodeURIComponent(runId)}&b=run-normal`);

  // Search / status filter listeners (formerly oninput/onchange).
  el("search").value = PAYLOAD("q");
  el("search").listeners.get("input")!({});
  await flush();
  assert.ok(lastCall((c) => c.path.startsWith("/api/runs?"))!.path
    .includes(`q=${encodeURIComponent(PAYLOAD("q"))}`));

  el("status-filter").value = "finished";
  el("status-filter").listeners.get("change")!({});
  await flush();
  assert.ok(lastCall((c) => c.path.startsWith("/api/runs?"))!.path
    .includes("status=finished"));
});
