/**
 * End-to-end demo, no network / no API keys:
 * record a fake agent run → fork it → drift a write → diff finds the fork
 * point → replay serves frozen results and fails closed on a miss.
 * Run: npm run demo   (store: .agent-ledger/ unless AGENT_LEDGER_HOME set)
 */
import { LedgerStore } from "../src/store.js";
import { diffRuns, diffToMarkdown } from "../src/diff.js";
import { ReplayEngine, ReplayMissError } from "../src/replay.js";

const store = new LedgerStore();
const base = store.createRun("demo-agent", { source: "examples/demo" });
store.append(base.runId, "llm.request", { model: "demo-model", prompt: "read README, write notes.md" });
store.append(base.runId, "tool.call", { args: { path: "README.md" } }, "read_file");
store.append(base.runId, "tool.result", { result: { content: "# hello" } }, "read_file");
store.append(base.runId, "checkpoint", { label: "after-read" });
store.append(base.runId, "tool.call", { args: { path: "notes.md", content: "summary v1" } }, "write_file");
store.append(base.runId, "tool.result", { result: { ok: true } }, "write_file");
store.append(base.runId, "run.finished", { ok: true });
console.log(`baseline ${base.runId}: verify=${JSON.stringify(store.verify(base.runId))}`);

const fork = store.fork(base.runId, 4, "demo-agent (prompt v2)");
store.append(fork.runId, "tool.call", { args: { path: "notes.md", content: "summary v2 — drifted" } }, "write_file");
store.append(fork.runId, "tool.result", { result: { ok: true } }, "write_file");
store.append(fork.runId, "run.finished", { ok: true });
console.log(`fork     ${fork.runId}\n`);
console.log(diffToMarkdown(diffRuns(store.readEvents(base.runId), store.readEvents(fork.runId))));

const replay = new ReplayEngine(store.readEvents(base.runId));
console.log("frozen replay read_file ->", JSON.stringify(replay.callTool("read_file", { path: "README.md" })));
try {
  replay.callTool("write_file", { path: "notes.md", content: "something never recorded" });
  console.log("ERROR: replay should have failed closed");
  process.exitCode = 1;
} catch (err) {
  if (err instanceof ReplayMissError) {
    console.log("frozen replay correctly failed closed:", err.message);
    console.log("closest candidates:", JSON.stringify(err.miss.candidates));
  } else throw err;
}
console.log("\nNext: agent-ledger serve   # web console on http://127.0.0.1:4317");
