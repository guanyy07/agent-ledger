import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  getView, loadViewStore, parseQuerySpec, parseViewStore, queryHash,
  removeView, saveView, saveViewStore, viewsPath,
} from "../src/query.js";
import { serveConsole } from "../src/server.js";
import { LedgerStore } from "../src/store.js";
import {
  IndexStaleError, IndexVerificationError, LedgerIndex, sqliteAvailable,
} from "../src/sqlite-index.js";

// Spec parsing and the view store are pure fs/JSON and run everywhere;
// executing a spec needs node:sqlite (Node >= 22.5), like the index tests.
const skip = sqliteAvailable() ? false : "node:sqlite unavailable (Node < 22.5)";

function seeded() {
  const s = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-query-")));
  const a = s.createRun("alpha sync", { env: "prod", team: "core" });
  s.append(a.runId, "llm.request", { model: "gpt-x", prompt: "sync" });
  s.append(a.runId, "tool.call", { args: { path: "notes.md", content: "100% done" } }, "write_file");
  s.append(a.runId, "policy.decision", { decision: "deny", reason: "frozen" }, "write_file");
  s.append(a.runId, "run.finished", { ok: true });
  const b = s.createRun("beta read", { env: "dev" });
  s.append(b.runId, "llm.request", { model: "claude-y", prompt: "read" });
  s.append(b.runId, "tool.call", { args: { path: "README.md" } }, "read_file");
  // dry-run: effective decision is wouldDecision
  s.append(b.runId, "policy.decision", { decision: "allow", wouldDecision: "require_approval", dryRun: true }, "read_file");
  const c = s.createRun("gamma build", { env: "prod" });
  s.append(c.runId, "tool.call", { args: { path: "src/app.ts", opts: { deep: [1, 2] } } }, "write_file");
  s.append(c.runId, "tool.result", { result: { isError: true } }, "write_file");
  s.append(c.runId, "run.finished", { ok: false });
  return { s, a: a.runId, b: b.runId, c: c.runId };
}

const runIds = (idx: LedgerIndex, spec: unknown): string[] => {
  const r = idx.queryStructured(spec);
  assert.equal(r.target, "runs");
  return r.target === "runs" ? r.results.map((x) => x.runId) : [];
};

test("query spec: strict validation rejects typos, empties and bad values", () => {
  const bad: Array<[unknown, RegExp]> = [
    [{ version: 1, target: "runs" }, /empty query/],
    [{ version: 1, target: "runs", where: {} }, /empty query/],
    [{ version: 1, target: "runs", all: true, where: { status: "finished" } }, /mutually exclusive/],
    [{ version: 2, target: "runs", all: true }, /version must be 1/],
    [{ version: 1, target: "runz", all: true }, /target must be/],
    [{ version: 1, target: "runs", all: true, limt: 5 }, /unknown field "limt"/],
    [{ version: 1, target: "runs", where: { stats: "finished" } }, /unknown field "stats"/],
    [{ version: 1, target: "runs", where: { seqMin: 1 } }, /unknown field "seqMin" for target "runs"/],
    [{ version: 1, target: "events", where: { parentRunId: "x" } }, /unknown field "parentRunId" for target "events"/],
    [{ version: 1, target: "runs", where: { status: "done" } }, /illegal value "done"/],
    [{ version: 1, target: "runs", where: { kind: "tool.calls" } }, /illegal value/],
    [{ version: 1, target: "runs", where: { policyDecision: "maybe" } }, /illegal value/],
    [{ version: 1, target: "runs", all: true, limit: 0 }, /limit must be/],
    [{ version: 1, target: "runs", all: true, limit: 1001 }, /limit must be/],
    [{ version: 1, target: "runs", all: true, limit: 1.5 }, /limit must be/],
    [{ version: 1, target: "runs", all: true, offset: -1 }, /offset/],
    [{ version: 1, target: "runs", all: true, order: "ts-asc" }, /order for target "runs"/],
    [{ version: 1, target: "runs", where: { since: "last week" } }, /ISO-8601/],
    [{ version: 1, target: "runs", where: { since: "2027-02-01", until: "2027-01-01" } }, /since is after until/],
    [{ version: 1, target: "runs", where: { tool: "write_file", toolGlob: "write_*" } }, /mutually exclusive/],
    [{ version: 1, target: "runs", where: { model: "gpt-x", modelContains: "gpt" } }, /mutually exclusive/],
    [{ version: 1, target: "runs", where: { label: { key: "x')--", value: "y" } } }, /invalid label key/],
    [{ version: 1, target: "runs", where: { minEvents: 5, maxEvents: 2 } }, /minEvents 5 > maxEvents 2/],
    [{ version: 1, target: "runs", where: { anyOf: [] } }, /anyOf: must be a non-empty/],
    [{ version: 1, target: "runs", where: { not: {} } }, /empty filter/],
    [{ version: 1, target: "events", where: { data: { path: "$.args", equals: 1, contains: "x" } } }, /exactly one of/],
    [{ version: 1, target: "events", where: { data: { path: "$.__proto__.x", exists: true } } }, /must not walk/],
    [{ version: 1, target: "events", where: { data: { path: "$.args", pattern: "(" } } }, /illegal regex/],
    [{ version: 1, target: "events", where: { data: { path: "$.args", exists: "yes" } } }, /exists must be a boolean/],
    ["not json", /Unexpected token|not valid JSON/],
    [42, /must be an object/],
  ];
  for (const [spec, pattern] of bad) {
    assert.throws(() => parseQuerySpec(spec), pattern, JSON.stringify(spec));
  }
});

test("query spec: normalization fills defaults and pins a stable hash", () => {
  const spec = parseQuerySpec({
    version: 1, target: "runs",
    where: { status: "finished", since: "2027-01-01T08:00:00+08:00" },
  });
  assert.deepEqual(spec.where?.status, ["finished"]);
  assert.equal(spec.where?.since, "2027-01-01T00:00:00.000Z");
  assert.equal(spec.limit, 100);
  assert.equal(spec.offset, 0);
  assert.equal(spec.order, "created-asc");
  // Same meaning, different spelling -> same hash.
  assert.equal(queryHash(spec), queryHash(parseQuerySpec({
    version: 1, target: "runs", limit: 100, offset: 0, order: "created-asc",
    where: { status: ["finished"], since: "2027-01-01T00:00:00Z" },
  })));
  assert.notEqual(queryHash(spec), queryHash(parseQuerySpec({
    version: 1, target: "runs", where: { status: "failed" },
  })));
});

test("saved views: round-trip, overwrite refusal, tamper-evident store", () => {
  const root = mkdtempSync(join(tmpdir(), "aledger-views-"));
  const path = viewsPath(root);
  assert.deepEqual(loadViewStore(path).views, []); // missing file = empty

  const spec = { version: 1, target: "runs", where: { policyDecision: "deny" } };
  const first = saveView(loadViewStore(path), "denied-writes", spec,
    { description: "runs with a denial", now: "2027-01-01T00:00:00.000Z" });
  assert.equal(first.replaced, false);
  saveViewStore(path, first.store);

  const loaded = loadViewStore(path);
  const view = getView(loaded, "denied-writes")!;
  assert.equal(view.queryHash, queryHash(parseQuerySpec(spec)));
  assert.equal(view.description, "runs with a denial");
  assert.equal(view.createdAt, "2027-01-01T00:00:00.000Z");

  // Same name without overwrite: refused, store untouched.
  assert.throws(() => saveView(loaded, "denied-writes", spec), /already exists/);
  // With overwrite: replaced, createdAt preserved, hash follows the new spec.
  const spec2 = { version: 1, target: "events", where: { kind: "policy.decision" } };
  const second = saveView(loaded, "denied-writes", spec2,
    { overwrite: true, now: "2027-01-02T00:00:00.000Z" });
  assert.equal(second.replaced, true);
  assert.equal(second.view.createdAt, "2027-01-01T00:00:00.000Z");
  assert.equal(second.view.updatedAt, "2027-01-02T00:00:00.000Z");
  assert.equal(second.view.queryHash, queryHash(parseQuerySpec(spec2)));

  assert.throws(() => saveView(loaded, "../evil", spec), /invalid view name/);
  assert.throws(() => saveView(loaded, "ok", { version: 1, target: "runs" }), /empty query/);

  const removed = removeView(second.store, "denied-writes");
  assert.equal(removed.removed, true);
  assert.equal(removeView(removed.store, "denied-writes").removed, false);

  // Hand-edited file: hash mismatch and duplicates reject the whole store.
  saveViewStore(path, first.store);
  const tampered = JSON.parse(readFileSync(path, "utf8")) as { views: Array<{ spec: unknown }> };
  tampered.views[0].spec = { version: 1, target: "runs", all: true };
  writeFileSync(path, JSON.stringify(tampered));
  assert.throws(() => loadViewStore(path), /queryHash does not match/);
  const dup = JSON.parse(JSON.stringify(first.store)) as { views: unknown[] };
  dup.views.push(dup.views[0]);
  assert.throws(() => parseViewStore(dup), /duplicate view name/);
});

test("structured query: run filters, combinators, separate-EXISTS semantics", { skip }, () => {
  const { s, a, b, c } = seeded();
  const idx = new LedgerIndex(s);
  const q = (where: unknown) => runIds(idx, { version: 1, target: "runs", where, order: "name-asc" });
  assert.deepEqual(q({ status: "finished" }), [a]);
  assert.deepEqual(q({ status: ["finished", "failed"] }), [a, c]);
  assert.deepEqual(q({ label: { key: "env", value: "prod" } }), [a, c]);
  assert.deepEqual(q({ labels: { env: "prod", team: "core" } }), [a]);
  assert.deepEqual(q({ nameContains: "ALPHA" }), [a]); // case-insensitive, like legacy
  assert.deepEqual(q({ model: "gpt-x" }), [a]);
  assert.deepEqual(q({ modelContains: "claude" }), [b]);
  assert.deepEqual(q({ toolGlob: "write_*" }), [a, c]);
  assert.deepEqual(q({ tool: "read_file" }), [b]);
  assert.deepEqual(q({ policyDecision: "deny" }), [a]);
  assert.deepEqual(q({ policyDecision: "require_approval" }), [b]); // wouldDecision counts
  assert.deepEqual(q({ kind: "checkpoint" }), []);
  assert.deepEqual(q({ minEvents: 5 }), [a]);
  assert.deepEqual(q({ since: "2999-01-01" }), []);
  assert.deepEqual(q({ until: "2999-01-01" }), [a, b, c]);
  // Separate EXISTS: model event and policy event are different events.
  assert.deepEqual(q({ model: "gpt-x", policyDecision: "deny" }), [a]);
  assert.deepEqual(q({ model: "gpt-x", tool: "read_file" }), []);
  // Combinators.
  assert.deepEqual(q({ anyOf: [{ status: "failed" }, { tool: "read_file" }] }), [b, c]);
  assert.deepEqual(q({ label: { key: "env", value: "prod" }, not: { status: "failed" } }), [a]);
  assert.deepEqual(q({ allOf: [{ toolGlob: "write_*" }], not: { anyOf: [{ status: "failed" }] } }), [a]);
  // Injection-shaped input is a literal, never SQL.
  assert.deepEqual(q({ nameContains: "' OR 1=1 --" }), []);
  assert.deepEqual(q({ tool: "write_file' OR '1'='1" }), []);
  idx.close();
});

test("structured query: data matchers bind kind/tool to the same event", { skip }, () => {
  const { s, a, c } = seeded();
  const idx = new LedgerIndex(s);
  const q = (where: unknown) => runIds(idx, { version: 1, target: "runs", where, order: "name-asc" });
  assert.deepEqual(q({ data: { kind: "tool.call", toolGlob: "write_*", path: "$.args.path", pattern: "\\.md$" } }), [a]);
  assert.deepEqual(q({ data: { path: "$.args.path", equals: "src/app.ts" } }), [c]);
  assert.deepEqual(q({ data: { path: "$.args.opts", equals: { deep: [1, 2] } } }), [c]);
  assert.deepEqual(q({ data: { path: "$.args.content", contains: "100%" } }), [a]);
  assert.deepEqual(q({ data: { path: "$.args.content", exists: true } }), [a]);
  assert.deepEqual(q({ data: [{ path: "$.ok", equals: false }] }), [c]);
  // Same-event binding: the .md path is on a tool.call, not a tool.result.
  assert.deepEqual(q({ data: { kind: "tool.result", path: "$.args.path", pattern: "\\.md$" } }), []);
  idx.close();
});

test("structured query: events, ordering, limit/offset/total, selectRunIds", { skip }, () => {
  const { s, a, b } = seeded();
  const idx = new LedgerIndex(s);
  const ev = (spec: unknown) => {
    const r = idx.queryStructured(spec);
    assert.equal(r.target, "events");
    return r;
  };
  const decisions = ev({ version: 1, target: "events", where: { policyDecision: ["deny", "require_approval"] } });
  assert.equal(decisions.total, 2);
  const writes = ev({ version: 1, target: "events", where: { kind: "tool.call", toolGlob: "write_*" }, order: "ts-desc" });
  assert.equal(writes.total, 2);
  // textContains is literal: % is not a wildcard.
  assert.equal(ev({ version: 1, target: "events", where: { textContains: "100% done" } }).total, 1);
  assert.equal(ev({ version: 1, target: "events", where: { textContains: "100_ done" } }).total, 0);
  // Run-scoped leaves join through to the event's run.
  assert.equal(ev({ version: 1, target: "events", where: { status: "running", kind: "tool.call" } }).total, 1);
  assert.equal(ev({ version: 1, target: "events", where: { label: { key: "env", value: "dev" } } }).total, 4);
  assert.equal(ev({ version: 1, target: "events", where: { runId: a, seqMin: 2, seqMax: 3 } }).total, 2);

  const page1 = idx.queryStructured({ version: 1, target: "runs", all: true, order: "name-asc", limit: 2 });
  assert.equal(page1.total, 3);
  assert.equal(page1.count, 2);
  assert.equal(page1.truncated, true);
  const page2 = idx.queryStructured({ version: 1, target: "runs", all: true, order: "name-asc", limit: 2, offset: 2 });
  assert.equal(page2.count, 1);
  assert.equal(page2.truncated, false);
  // Zero matches is a result, not an error.
  const none = idx.queryStructured({ version: 1, target: "runs", where: { model: "nope" } });
  assert.deepEqual([none.total, none.count, none.truncated], [0, 0, false]);
  // selectRunIds dedupes event targets in result order.
  assert.deepEqual(
    idx.selectRunIds({ version: 1, target: "events", where: { kind: "llm.request" }, order: "ts-asc" }).sort(),
    [a, b].sort());
  idx.close();
});

test("structured query: missing index builds, stale index refreshes or refuses", { skip }, () => {
  const { s, b } = seeded();
  const idx = new LedgerIndex(s); // no index file yet
  assert.equal(runIds(idx, { version: 1, target: "runs", all: true }).length, 3);
  s.append(b, "checkpoint", { label: "later" });
  assert.equal(idx.isStale(), true);
  assert.equal(runIds(idx, { version: 1, target: "runs", where: { kind: "checkpoint" } }).length, 1);
  assert.equal(idx.isStale(), false);
  idx.close();

  const frozen = new LedgerIndex(s, { autoRefresh: false });
  s.append(b, "note", { text: "drift" });
  assert.throws(
    () => frozen.queryStructured({ version: 1, target: "runs", all: true }),
    (err: unknown) => err instanceof IndexStaleError);
  // Explicit opt-in answers from the snapshot.
  assert.equal(frozen.queryStructured(
    { version: 1, target: "runs", all: true }, { allowStale: true }).total, 3);
  frozen.close();
});

test("structured query: tampered chain refuses, previous index untouched", { skip }, () => {
  const { s, a, b } = seeded();
  const idx = new LedgerIndex(s);
  idx.rebuild();
  const path = join(s.root, "runs", a, "events.jsonl");
  writeFileSync(path, readFileSync(path, "utf8").replace("notes.md", "evil.md"));
  s.append(b, "note", { text: "force drift so the next query rebuilds" });
  assert.throws(
    () => idx.queryStructured({ version: 1, target: "runs", all: true }),
    (err: unknown) => err instanceof IndexVerificationError && /unverified run/.test(err.message));
  idx.close();
  // The pre-tamper snapshot is still intact for an explicit allowStale read.
  const frozen = new LedgerIndex(s, { autoRefresh: false });
  const snap = frozen.queryStructured(
    { version: 1, target: "events", where: { textContains: "notes.md" } }, { allowStale: true });
  assert.equal(snap.total, 1);
  frozen.close();
});

test("query/views/simulate CLI: selection, exit codes, overwrite semantics", { skip }, () => {
  const { s, a } = seeded();
  const home = s.root;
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
  const specFile = join(home, "q.json");
  writeFileSync(specFile, JSON.stringify({
    version: 1, target: "runs", where: { label: { key: "env", value: "prod" }, toolGlob: "write_*" },
  }));

  assert.equal(runCli(["views", "list"]).code, 0);
  const saved = runCli(["views", "save", "prod-writes", "--spec", specFile, "--description", "prod write runs"]);
  assert.equal(saved.code, 0, saved.out);
  assert.match(saved.out, /saved view "prod-writes"/);
  // Overwrite without --force is refused; with --force it replaces.
  assert.equal(runCli(["views", "save", "prod-writes", "--spec", specFile]).code, 2);
  assert.equal(runCli(["views", "save", "prod-writes", "--spec", specFile, "--force"]).code, 0);
  assert.match(runCli(["views", "list"]).out, /prod-writes/);
  assert.match(runCli(["views", "show", "prod-writes"]).out, /"queryHash"/);
  assert.equal(runCli(["views", "show", "nope"]).code, 1);

  const ran = runCli(["views", "run", "prod-writes"]);
  assert.equal(ran.code, 0, ran.out);
  assert.equal((JSON.parse(ran.out) as { total: number }).total, 2);
  const queried = runCli(["query", "--view", "prod-writes"]);
  assert.equal(queried.code, 0, queried.out);
  assert.equal((JSON.parse(queried.out) as { total: number }).total, 2);
  assert.equal(runCli(["query", "--spec", specFile]).code, 0);
  // Zero matches exits 0; bad spec / unknown view / unknown flag do not.
  writeFileSync(specFile, JSON.stringify({ version: 1, target: "runs", where: { model: "nope" } }));
  const zero = runCli(["query", "--spec", specFile]);
  assert.equal(zero.code, 0);
  assert.equal((JSON.parse(zero.out) as { total: number }).total, 0);
  writeFileSync(specFile, JSON.stringify({ version: 1, target: "runs", where: { bogus: 1 } }));
  assert.equal(runCli(["query", "--spec", specFile]).code, 2);
  assert.equal(runCli(["query", "--view", "nope"]).code, 1);
  assert.equal(runCli(["query", "runs", "--bogus", "x"]).code, 2);

  // Simulator traffic selection via the saved view, provenance pinned.
  const policyFile = join(home, "candidate.json");
  writeFileSync(policyFile, JSON.stringify({
    default: "allow", rules: [{ tool: "write_*", decision: "deny" }],
  }));
  const sim = runCli(["policy", "simulate", "--policy", policyFile, "--view", "prod-writes"]);
  assert.equal(sim.code, 0, sim.out);
  const report = JSON.parse(sim.out) as {
    selection: { source: string; view: string; queryHash: string; runIds: string[] };
    summary: { runs: number };
  };
  assert.equal(report.selection.source, "view");
  assert.equal(report.selection.view, "prod-writes");
  assert.equal(report.selection.runIds.length, 2);
  assert.ok(report.selection.runIds.includes(a));
  assert.equal(report.summary.runs, 2);
  const simMd = runCli(["policy", "simulate", "--policy", policyFile, "--view", "prod-writes", "--md"]);
  assert.match(simMd.out, /Traffic selected by saved view `prod-writes`/);
  // --query form, empty selection, and ambiguous selection.
  writeFileSync(specFile, JSON.stringify({ version: 1, target: "runs", where: { status: "failed" } }));
  const simQ = runCli(["policy", "simulate", "--policy", policyFile, "--query", specFile]);
  assert.equal(simQ.code, 0, simQ.out);
  assert.equal((JSON.parse(simQ.out) as { summary: { runs: number } }).summary.runs, 1);
  writeFileSync(specFile, JSON.stringify({ version: 1, target: "runs", where: { model: "nope" } }));
  assert.equal(runCli(["policy", "simulate", "--policy", policyFile, "--query", specFile]).code, 2);
  assert.equal(runCli(["policy", "simulate", "--policy", policyFile, "--view", "prod-writes", a]).code, 2);
  assert.equal(runCli(["policy", "simulate", "--policy", policyFile, "--veiw", "prod-writes"]).code, 2);
  assert.equal(runCli(["policy", "simulate", "--policy", policyFile, "--view", "nope"]).code, 1);

  assert.equal(runCli(["views", "remove", "prod-writes"]).code, 0);
  assert.equal(runCli(["views", "remove", "prod-writes"]).code, 1);
});

test("console: saved views list/show/run are read-only endpoints", { skip }, async () => {
  const { s, a } = seeded();
  const { store } = saveView(loadViewStore(viewsPath(s.root)), "denied",
    { version: 1, target: "runs", where: { policyDecision: "deny" } },
    { description: "runs with a denial" });
  saveViewStore(viewsPath(s.root), store);
  const server = await serveConsole(s, 0);
  const port = (server.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const list = await (await fetch(`${base}/api/views`)).json() as Array<{ name: string }>;
    assert.deepEqual(list.map((v) => v.name), ["denied"]);
    const one = await (await fetch(`${base}/api/views/denied`)).json() as { queryHash: string };
    assert.match(one.queryHash, /^[0-9a-f]{64}$/);
    const ran = await (await fetch(`${base}/api/views/denied/run`)).json() as {
      total: number; results: Array<{ runId: string }>;
    };
    assert.equal(ran.total, 1);
    assert.equal(ran.results[0].runId, a);
    assert.equal((await fetch(`${base}/api/views/nope`)).status, 404);
    assert.equal((await fetch(`${base}/api/views/nope/run`)).status, 404);
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /Saved views/);
  } finally {
    server.close();
  }
});
