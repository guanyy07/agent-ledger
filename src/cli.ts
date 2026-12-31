#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { bisectRuns } from "./bisect.js";
import { diffRuns, diffToMarkdown } from "./diff.js";
import { DEFAULT_POLICY, evaluatePolicy, parsePolicy } from "./policy.js";
import { McpProxy } from "./proxy.js";
import { replayMatrix, matrixToMarkdown } from "./matrix.js";
import { resumePlan } from "./replay.js";
import { simulatePolicy, simulationToMarkdown } from "./simulate.js";
import { captureFsSnapshot, captureGitSnapshot } from "./snapshot.js";
import { serveConsole } from "./server.js";
import { LedgerIndex } from "./sqlite-index.js";
import { LedgerStore } from "./store.js";
import type { EventKind, Policy, ReplayBundle, RunStatus } from "./types.js";

/**
 * agent-ledger CLI
 * Exit codes: 0 ok · 1 drift/secrets/verification failure · 2 usage/IO error
 */

const HELP = `agent-ledger — local-first agent execution & replay platform

Usage:
  agent-ledger init                      create .agent-ledger/ + default policy file
  agent-ledger demo                      record a fake agent run, fork it, diff it
  agent-ledger list                      list runs
  agent-ledger show <runId>              timeline + verify + resume plan
  agent-ledger verify <runId>            verify the hash chain
  agent-ledger fork <runId> [--at N] [--name X] [--git-dir DIR] [--require-snapshot] [--materialize DIR]
  agent-ledger checkpoint <runId> [--label X] [--git-dir DIR] [--fs-dir DIR]  record checkpoint (+ git/fs snapshot)
  agent-ledger snapshot [DIR] [--fs]     print git snapshot as JSON (--fs: filesystem tree hash)
  agent-ledger matrix <baseline> <label=runId|runId...> [--md] [--fail-on fatal|warn|any]
  agent-ledger resume <runId>            print the resume plan (JSON)
  agent-ledger diff <a> <b> [--md] [--fail-on fatal|warn|any]
  agent-ledger bisect <a> <b>            first drifting checkpoint (recorded runs)
  agent-ledger diff-bundle <base.json> <cand.json> [--md] [--fail-on ...]
  agent-ledger export <runId> <file>     export a replay bundle
  agent-ledger archive <runId> [--remove] [--force]   archive a finished run to archives/
  agent-ledger archives                  list archived runs
  agent-ledger restore <runId> [--as ID] restore an archived run
  agent-ledger import <file> [--as ID]   import a replay bundle
  agent-ledger index                     rebuild the optional SQLite index (Node >= 22.5)
  agent-ledger query runs|events [--status S] [--name text] [--label k=v]
                     [--tool T] [--kind K] [--text text] [--run ID]
                     [--since ISO] [--until ISO] [--limit N]   (JSON output)
  agent-ledger approvals                 list approval queue
  agent-ledger approve <id> | deny <id>
  agent-ledger policy check <tool> [argsJson] [--policy file]
  agent-ledger policy simulate [--policy candidate.json] [--baseline-policy old.json]
                     [runId...] [--md] [--fail-on loosened|any-flip|inconclusive]
                     what-if: candidate policy over recorded history (default: all runs)
  agent-ledger proxy [--policy file] [--name X] -- <mcp server command...>
  agent-ledger serve [--port 4317]       local web console (127.0.0.1)

Environment: AGENT_LEDGER_HOME overrides the store root (default .agent-ledger).
`;

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function loadPolicy(args: string[]): Policy {
  const file = flag(args, "--policy");
  return file ? parsePolicy(readFileSync(file, "utf8")) : DEFAULT_POLICY;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...args] = argv;
  const store = new LedgerStore();

  switch (cmd) {
    case undefined:
    case "help":
    case "--help":
    case "-h":
      console.log(HELP);
      return 0;

    case "init": {
      writeFileSync("agent-ledger.policy.json", JSON.stringify(DEFAULT_POLICY, null, 2) + "\n");
      console.log(`store: ${store.root}/  policy: agent-ledger.policy.json`);
      return 0;
    }

    case "demo": {
      const meta = store.createRun("demo-agent", { source: "demo" });
      const id = meta.runId;
      store.append(id, "llm.request", { model: "demo-model", prompt: "summarize the repo and write notes.md" });
      store.append(id, "tool.call", { args: { path: "README.md" } }, "read_file");
      store.append(id, "tool.result", { result: { content: "# demo" } }, "read_file");
      store.append(id, "checkpoint", { label: "after-read" });
      store.append(id, "tool.call", { args: { path: "notes.md", content: "summary v1" } }, "write_file");
      store.append(id, "tool.result", { result: { ok: true } }, "write_file");
      store.append(id, "run.finished", { ok: true });
      const fork = store.fork(id, 4, "demo-agent (fork: different write)");
      store.append(fork.runId, "tool.call", { args: { path: "notes.md", content: "summary v2 — drifted" } }, "write_file");
      store.append(fork.runId, "tool.result", { result: { ok: true } }, "write_file");
      store.append(fork.runId, "run.finished", { ok: true });
      console.log(`baseline: ${id}\nfork:     ${fork.runId}\n`);
      console.log(diffToMarkdown(diffRuns(store.readEvents(id), store.readEvents(fork.runId))));
      console.log(`console: agent-ledger serve   ·   verify: agent-ledger verify ${id}`);
      return 0;
    }

    case "list": {
      for (const r of store.listRuns()) {
        console.log(`${r.runId}  ${r.status.padEnd(8)}  ${String(r.eventCount).padStart(4)} events  ${r.name}${r.parentRunId ? `  (fork of ${r.parentRunId} @${r.forkedAtSeq})` : ""}`);
      }
      return 0;
    }

    case "show": {
      const id = args[0];
      if (!id) { console.error("usage: show <runId>"); return 2; }
      const meta = store.readMeta(id);
      console.log(`${meta.name} (${meta.runId}) status=${meta.status} events=${meta.eventCount}`);
      for (const e of store.readEvents(id)) {
        console.log(`  #${e.seq} ${e.kind}${e.tool ? " " + e.tool : ""} ${JSON.stringify(e.data)} [${e.hash.slice(0, 8)}]`);
      }
      console.log("verify:", JSON.stringify(store.verify(id)));
      console.log("resume:", JSON.stringify(resumePlan(store.readEvents(id)), null, 2));
      return 0;
    }

    case "verify": {
      if (!args[0]) { console.error("usage: verify <runId>"); return 2; }
      const v = store.verify(args[0]);
      console.log(JSON.stringify(v));
      return v.ok ? 0 : 1;
    }

    case "fork": {
      if (!args[0]) { console.error("usage: fork <runId> [--at N] [--name X] [--git-dir DIR] [--require-snapshot] [--materialize DIR]"); return 2; }
      const at = flag(args, "--at");
      const materializeDir = flag(args, "--materialize");
      const meta = store.fork(args[0], at !== undefined ? Number(at) : undefined, flag(args, "--name"), {
        cwd: flag(args, "--git-dir"),
        requireSnapshotMatch: args.includes("--require-snapshot"),
        materializeDir,
      });
      console.log(meta.runId);
      if (materializeDir) {
        const events = store.readEvents(meta.runId);
        const wt = events[events.length - 1]?.data.materializedWorktree as
          { path: string; head: string; warnings: string[] } | undefined;
        if (wt) {
          console.log(`worktree: ${wt.path} @ ${wt.head.slice(0, 12)} (detached; remove with: git worktree remove ${wt.path})`);
          for (const w of wt.warnings) console.error(`warning: ${w}`);
        }
      }
      return 0;
    }

    case "checkpoint": {
      if (!args[0]) { console.error("usage: checkpoint <runId> [--label X] [--git-dir DIR] [--fs-dir DIR]"); return 2; }
      const e = store.checkpoint(args[0], flag(args, "--label") ?? "checkpoint", { cwd: flag(args, "--git-dir"), fsDir: flag(args, "--fs-dir") });
      console.log(JSON.stringify(e.data));
      return 0;
    }

    case "snapshot": {
      const dir = args.find((a) => !a.startsWith("--")) ?? process.cwd();
      const snap = args.includes("--fs") ? captureFsSnapshot(dir) : captureGitSnapshot(dir);
      console.log(JSON.stringify(snap, null, 2));
      return 0;
    }

    case "matrix": {
      const positional = args.filter((x) => !x.startsWith("--") && x !== flag(args, "--fail-on") && x !== flag(args, "--policy"));
      const [baselineId, ...variantSpecs] = positional;
      if (!baselineId || variantSpecs.length === 0) {
        console.error("usage: matrix <baseline> <label=runId|runId...> [--md] [--fail-on fatal|warn|any]");
        return 2;
      }
      const variants = variantSpecs.map((spec) => {
        const eq = spec.indexOf("=");
        const runId = eq > 0 ? spec.slice(eq + 1) : spec;
        const label = eq > 0 ? spec.slice(0, eq) : store.readMeta(runId).name;
        return { label, events: store.readEvents(runId) };
      });
      const matrix = replayMatrix(store.readEvents(baselineId), variants, {
        baselineLabel: store.readMeta(baselineId).name, policy: loadPolicy(args),
      });
      console.log(args.includes("--md") ? matrixToMarkdown(matrix) : JSON.stringify(matrix, null, 2));
      const failOn = flag(args, "--fail-on") ?? "fatal";
      if (failOn === "fatal" && matrix.totals.fatal > 0) return 1;
      if (failOn === "warn" && matrix.rows.some((r) => r.fatal + r.warn > 0)) return 1;
      if (failOn === "any" && matrix.totals.identical < matrix.totals.variants) return 1;
      return 0;
    }

    case "resume": {
      if (!args[0]) { console.error("usage: resume <runId>"); return 2; }
      console.log(JSON.stringify(resumePlan(store.readEvents(args[0])), null, 2));
      return 0;
    }

    case "diff": {
      const [a, b] = args.filter((x) => !x.startsWith("--") && x !== flag(args, "--fail-on"));
      if (!a || !b) { console.error("usage: diff <a> <b> [--md] [--fail-on fatal|warn|any]"); return 2; }
      const diff = diffRuns(store.readEvents(a), store.readEvents(b));
      console.log(args.includes("--md") ? diffToMarkdown(diff) : JSON.stringify(diff, null, 2));
      const failOn = flag(args, "--fail-on") ?? "fatal";
      if (failOn === "fatal" && diff.summary.fatal > 0) return 1;
      if (failOn === "warn" && diff.summary.fatal + diff.summary.warn > 0) return 1;
      if (failOn === "any" && !diff.identical) return 1;
      return 0;
    }

    case "bisect": {
      const [a, b] = args;
      if (!a || !b) { console.error("usage: bisect <a> <b>"); return 2; }
      const result = bisectRuns(store.readEvents(a), store.readEvents(b), loadPolicy(args));
      console.log(JSON.stringify(result, null, 2));
      return result.identical ? 0 : 1;
    }

    case "diff-bundle": {
      const [a, b] = args.filter((x) => !x.startsWith("--") && x !== flag(args, "--fail-on") && x !== flag(args, "--policy"));
      if (!a || !b) { console.error("usage: diff-bundle <base.json> <cand.json> [--md] [--fail-on fatal|warn|any]"); return 2; }
      const base = JSON.parse(readFileSync(a, "utf8")) as ReplayBundle;
      const cand = JSON.parse(readFileSync(b, "utf8")) as ReplayBundle;
      const diff = diffRuns(base.events, cand.events, cand.policy ?? base.policy);
      console.log(args.includes("--md") ? diffToMarkdown(diff) : JSON.stringify(diff, null, 2));
      const failOn = flag(args, "--fail-on") ?? "fatal";
      if (failOn === "fatal" && diff.summary.fatal > 0) return 1;
      if (failOn === "warn" && diff.summary.fatal + diff.summary.warn > 0) return 1;
      if (failOn === "any" && !diff.identical) return 1;
      return 0;
    }

    case "export": {
      if (!args[0] || !args[1]) { console.error("usage: export <runId> <file>"); return 2; }
      writeFileSync(args[1], JSON.stringify(store.exportBundle(args[0], loadPolicy(args)), null, 2) + "\n");
      console.log(`exported ${args[0]} -> ${args[1]}`);
      return 0;
    }

    case "import": {
      if (!args[0]) { console.error("usage: import <file> [--as ID]"); return 2; }
      const bundle = JSON.parse(readFileSync(args[0], "utf8")) as ReplayBundle;
      const meta = store.importBundle(bundle, { asRunId: flag(args, "--as") });
      console.log(`imported as ${meta.runId} (${meta.eventCount} events, chain verified)`);
      return 0;
    }

    case "archive": {
      if (!args[0]) { console.error("usage: archive <runId> [--remove] [--force]"); return 2; }
      const info = store.archiveRun(args[0], { remove: args.includes("--remove"), force: args.includes("--force") });
      console.log(`archived ${info.runId} (${info.eventCount} events) -> ${info.path}${info.removed ? " (live run removed)" : ""}`);
      return 0;
    }

    case "archives": {
      for (const a of store.listArchives()) {
        console.log(`${a.runId}  ${String(a.eventCount).padStart(4)} events  ${a.removed ? "archived-only" : "also live"}  ${a.path}`);
      }
      return 0;
    }

    case "restore": {
      if (!args[0]) { console.error("usage: restore <runId> [--as ID]"); return 2; }
      const meta = store.restoreArchive(args[0], { asRunId: flag(args, "--as") });
      console.log(`restored as ${meta.runId} (${meta.eventCount} events, chain verified)`);
      return 0;
    }

    case "index": {
      const idx = new LedgerIndex(store);
      try {
        const stats = idx.rebuild();
        console.log(`indexed ${stats.runs} runs / ${stats.events} events -> ${stats.path}`);
      } finally { idx.close(); }
      return 0;
    }

    case "query": {
      if (args[0] !== "runs" && args[0] !== "events") {
        console.error("usage: query runs|events [--status S] [--name text] [--label k=v] [--tool T] [--kind K] [--text text] [--run ID] [--since ISO] [--until ISO] [--limit N]");
        return 2;
      }
      const labelFlag = flag(args, "--label");
      const eq = labelFlag?.indexOf("=") ?? -1;
      if (labelFlag && eq < 1) { console.error("--label expects k=v"); return 2; }
      const idx = new LedgerIndex(store);
      try {
        const limit = flag(args, "--limit") ? Number(flag(args, "--limit")) : undefined;
        const common = {
          tool: flag(args, "--tool"),
          kind: flag(args, "--kind") as EventKind | undefined,
          since: flag(args, "--since"),
          until: flag(args, "--until"),
          limit,
        };
        const result = args[0] === "runs"
          ? idx.queryRuns({
              ...common,
              status: flag(args, "--status") as RunStatus | undefined,
              nameContains: flag(args, "--name"),
              ...(labelFlag ? { label: { key: labelFlag.slice(0, eq), value: labelFlag.slice(eq + 1) } } : {}),
            })
          : idx.queryEvents({ ...common, runId: flag(args, "--run"), textContains: flag(args, "--text") });
        console.log(JSON.stringify(result, null, 2));
      } finally { idx.close(); }
      return 0;
    }

    case "approvals": {
      for (const a of store.listApprovals()) {
        console.log(`${a.id}  ${a.status.padEnd(8)}  ${a.tool}  ${JSON.stringify(a.args)}  (${a.reason})`);
      }
      return 0;
    }

    case "approve":
    case "deny": {
      if (!args[0]) { console.error(`usage: ${cmd} <approvalId>`); return 2; }
      const req = store.decideApproval(args[0], cmd === "approve", "cli");
      console.log(`${req.id} ${req.status}`);
      return 0;
    }

    case "policy": {
      if (args[0] === "simulate") {
        const failOn = flag(args, "--fail-on");
        if (failOn !== undefined && !["loosened", "any-flip", "inconclusive"].includes(failOn)) {
          console.error("usage: --fail-on loosened|any-flip|inconclusive"); return 2;
        }
        const flagValues = new Set([flag(args, "--policy"), flag(args, "--baseline-policy"), failOn]);
        const runIds = args.slice(1).filter((x) => !x.startsWith("--") && !flagValues.has(x));
        const ids = runIds.length ? runIds : store.listRuns().map((r) => r.runId);
        if (!ids.length) { console.error("policy simulate: no runs in store"); return 2; }
        // Fail closed: never simulate over a tampered chain and call it evidence.
        for (const id of ids) {
          const v = store.verify(id);
          if (!v.ok) { console.error(`policy simulate: run ${id} failed verification (${v.reason ?? "hash chain broken"}); refusing`); return 1; }
        }
        const baselineFile = flag(args, "--baseline-policy");
        const report = simulatePolicy(
          ids.map((runId) => ({ runId, events: store.readEvents(runId) })),
          loadPolicy(args),
          baselineFile ? { baselinePolicy: parsePolicy(readFileSync(baselineFile, "utf8")) } : {},
        );
        console.log(args.includes("--md") ? simulationToMarkdown(report) : JSON.stringify(report, null, 2));
        if (failOn === "loosened" && report.summary.loosened > 0) return 1;
        if (failOn === "any-flip" && report.summary.flips > 0) return 1;
        if (failOn === "inconclusive" && report.summary.inconclusive > 0) return 1;
        return 0;
      }
      if (args[0] !== "check" || !args[1]) { console.error("usage: policy check <tool> [argsJson] [--policy file] | policy simulate [--policy candidate.json] [runId...] [--md]"); return 2; }
      const toolArgs = args[2] && !args[2].startsWith("--") ? JSON.parse(args[2]) as Record<string, unknown> : {};
      console.log(JSON.stringify(evaluatePolicy(loadPolicy(args), args[1], toolArgs), null, 2));
      return 0;
    }

    case "proxy": {
      const sep = args.indexOf("--");
      if (sep < 0 || !args[sep + 1]) { console.error("usage: proxy [--policy file] [--name X] -- <mcp server command...>"); return 2; }
      const meta = store.createRun(flag(args, "--name") ?? "mcp-proxy-session", { source: "proxy" });
      console.error(`agent-ledger proxy: run ${meta.runId}, downstream: ${args.slice(sep + 1).join(" ")}`);
      const proxy = new McpProxy({
        store, runId: meta.runId, policy: loadPolicy(args),
        command: args[sep + 1], args: args.slice(sep + 2),
      });
      const code = await proxy.waitExit();
      store.append(meta.runId, "run.finished", { ok: code === 0, exitCode: code, stats: proxy.stats });
      return code ?? 0;
    }

    case "serve": {
      const port = Number(flag(args, "--port") ?? 4317);
      const server = await serveConsole(store, port);
      console.log(`agent-ledger console: http://127.0.0.1:${port}  (store: ${store.root})`);
      await new Promise(() => { void server; }); // serve until killed
      return 0;
    }

    default:
      console.error(`unknown command: ${cmd}\n\n${HELP}`);
      return 2;
  }
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 2;
  },
);
