#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  addTrustedKey, attachAttestation, generateKeyFiles, keyIdForPublicKey, loadPrivateKey, loadPublicKey,
  loadTrustStore, parseAttestation, removeTrustedKey, resolveKeyId, revokeKey,
  saveTrustStore, shortKeyId, signBundle, signRun, trustStatus,
  verifyAttestationAgainstBundle, verifyBundleAttestations, verifyRunAttestation,
  type AttestationResult,
} from "./attest.js";
import { bisectRuns } from "./bisect.js";
import {
  compareRuns, comparisonToMarkdown, comparisonToText, diffRuns, diffToMarkdown,
} from "./diff.js";
import { doctor, doctorToMarkdown, doctorToText } from "./doctor.js";
import { DEFAULT_POLICY, evaluatePolicy, parsePolicy } from "./policy.js";
import { autoBisectOracle, evaluateOracle, oracleBisectToMarkdown, oracleToMarkdown, parseOracleSpec } from "./oracle.js";
import { exportOtlpTrace } from "./otlp.js";
import { McpProxy } from "./proxy.js";
import { replayMatrix, matrixToMarkdown } from "./matrix.js";
import { resumePlan } from "./replay.js";
import {
  getView, loadViewStore, parseQuerySpec, queryHash, removeView, saveView, saveViewStore, viewsPath,
  type QuerySpec,
} from "./query.js";
import {
  DEFAULT_REDACTION_PROFILE, parseRedactionProfile, profileRef, redactionFingerprint,
  type RedactionProfile,
} from "./redaction.js";
import { simulatePolicy, simulationToMarkdown, type SimulationSelection } from "./simulate.js";
import { captureFsSnapshot, captureGitSnapshot } from "./snapshot.js";
import { serveConsole } from "./server.js";
import { stats, statsToMarkdown, statsToText } from "./stats.js";
import { IndexVerificationError, LedgerIndex, type QueryResult } from "./sqlite-index.js";
import { LedgerStore } from "./store.js";
import type { EventKind, Policy, ReplayBundle, RunStatus } from "./types.js";

/**
 * agent-ledger CLI
 * Exit codes: 0 ok · 1 drift/secrets/verification failure · 2 usage/IO error
 */

const HELP = `agent-ledger — local-first agent execution & replay platform

Usage:
  agent-ledger init                      create .agent-ledger/ + default policy file
  agent-ledger demo [--redaction-profile file]
                     record a fake agent run, fork it, diff it
  agent-ledger redaction [--profile file]
                     print a redaction profile + fingerprint as JSON
                     (default: the built-in profile; --profile validates
                     and fingerprints a profile file)
  agent-ledger list                      list runs
  agent-ledger show <runId>              timeline + verify + resume plan
  agent-ledger verify <runId>            verify the hash chain
  agent-ledger recover <runId> [--dry-run] [--json]
                     repair a crash-interrupted append: advance lagging
                     meta to the verified log head, quarantine a torn
                     final line (bytes preserved, never dropped);
                     anything else is refused unchanged (exit 1)
  agent-ledger doctor [--json] [--md]    whole-store integrity check (read-only:
                     every run's chain/meta/redaction ref, unfinished runs,
                     stale locks, SQLite index freshness, views.json hashes,
                     disk usage; exit 1 on corruption, warnings exit 0)
  agent-ledger stats [--json] [--md] [--since ISO] [--until ISO]
                     aggregate stats over the whole store (read-only:
                     runs by status, duration distribution with coverage,
                     events by kind, per-tool failure rates, error ranking;
                     --since/--until bound meta.createdAt inclusive;
                     unreadable runs are counted and excluded, exit 0)
  agent-ledger fork <runId> [--at N] [--name X] [--git-dir DIR] [--require-snapshot] [--materialize DIR]
  agent-ledger checkpoint <runId> [--label X] [--git-dir DIR] [--fs-dir DIR]  record checkpoint (+ git/fs snapshot)
  agent-ledger snapshot [DIR] [--fs]     print git snapshot as JSON (--fs: filesystem tree hash)
  agent-ledger matrix <baseline> <label=runId|runId...> [--md] [--fail-on fatal|warn|any]
  agent-ledger resume <runId>            print the resume plan (JSON)
  agent-ledger diff <a> <b> [--json] [--md] [--text] [--policy file]
                     [--fail-on fatal|warn|any|never]
                     compare two recorded runs (read-only: run summaries,
                     fork relationship, common prefix, per-kind/tool/model
                     deltas + trajectory alignment; JSON by default, a
                     superset of the old diff output; exit 1 when the
                     --fail-on gate trips, default fatal)
  agent-ledger bisect <a> <b>            first drifting checkpoint (recorded runs)
  agent-ledger oracle check <runId> --spec file [--md]
                     judge a run good|bad|indeterminate against oracle invariants
                     (exit 0 only when good; chain verified first)
  agent-ledger oracle bisect <runId> --spec file [--md]
                     first event prefix where the oracle verdict turns bad
  agent-ledger diff-bundle <base.json> <cand.json> [--md] [--fail-on ...]
  agent-ledger export <runId> <file> [--format bundle|otlp] [--policy file] [--force]
                     export a run (default: replay bundle; --format otlp
                     writes an OpenTelemetry OTLP/JSON trace for a
                     Collector/Jaeger/Tempo; --policy embeds in bundles
                     only; refuses to overwrite <file> without --force;
                     a tampered chain is refused, exit 1)
  agent-ledger archive <runId> [--remove] [--force]   archive a finished run to archives/
  agent-ledger archives                  list archived runs
  agent-ledger restore <runId> [--as ID] restore an archived run
  agent-ledger import <file> [--as ID]   import a replay bundle
  agent-ledger index                     rebuild the optional SQLite index (Node >= 22.5)
  agent-ledger query runs|events [--status S] [--name text] [--label k=v]
                     [--tool T] [--kind K] [--text text] [--run ID]
                     [--since ISO] [--until ISO] [--limit N]   (JSON output)
  agent-ledger query --spec query.json | --view NAME [--views file]
                     structured query over the SQLite index (JSON; zero
                     matches exits 0 with total 0; tampered chain exits 1)
  agent-ledger views list|show NAME|run NAME [--views file]
  agent-ledger views save NAME --spec query.json [--description text] [--force]
                     save a named query (refuses to overwrite without --force)
  agent-ledger views remove NAME
  agent-ledger approvals                 list approval queue
  agent-ledger approve <id> | deny <id>
  agent-ledger policy check <tool> [argsJson] [--policy file]
  agent-ledger policy simulate [--policy candidate.json] [--baseline-policy old.json]
                     [runId... | --view NAME | --query query.json] [--md]
                     [--fail-on loosened|any-flip|inconclusive]
                     what-if: candidate policy over recorded history (default:
                     all runs; --view/--query select traffic via the index,
                     spec limit applies, empty selection is an error)
  agent-ledger attest keygen [--private file] [--public file]
                     generate an Ed25519 signing key (private key 0600, never overwritten)
  agent-ledger attest sign <runId> [--key private.pem] [--policy file]
                     [--signer name] [--out attestation.json]
  agent-ledger attest sign-bundle <bundle.json> [--key private.pem]
                     [--signer name] [--out file] [--attach]
                     (--attach embeds the attestation in the bundle written to --out)
  agent-ledger attest verify <runId> <attestation.json> [--trust file]
                     [--public-key file] [--policy file] [--allow-untrusted]
  agent-ledger attest verify-bundle <bundle.json> [attestation.json]
                     [--trust file] [--public-key file] [--allow-untrusted]
                     (no attestation file: verify the bundle's embedded attestations)
  agent-ledger trust add <publicKey.pem> [--label name] [--trust file]
  agent-ledger trust list [--trust file]
  agent-ledger trust remove <keyId|prefix> [--trust file]
  agent-ledger trust revoke <keyId|prefix> [--reason text] [--trust file]
  agent-ledger trust revoke --public-key <file> [--reason text] [--trust file]
  agent-ledger proxy [--policy file] [--name X] [--redaction-profile file] -- <mcp server command...>
  agent-ledger serve [--port 4317] [--allow-host name[,name...]]
                     local web console (127.0.0.1; non-loopback Host
                     headers refused unless named via --allow-host)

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

/** Load + strictly validate a --redaction-profile file, if given. */
function loadRedactionProfile(args: string[]): RedactionProfile | undefined {
  const file = flag(args, "--redaction-profile");
  return file ? parseRedactionProfile(readFileSync(file, "utf8")) : undefined;
}

/** Positional args, skipping `--flag value` pairs named in valueFlags. */
function positionals(args: string[], valueFlags: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (valueFlags.includes(args[i])) { i++; continue; }
    if (!args[i].startsWith("--")) out.push(args[i]);
  }
  return out;
}

/** Resolve --view/--query to a spec + selection provenance, or null. */
function selectionSpec(
  store: LedgerStore, args: string[],
): { spec: QuerySpec; selection: Omit<SimulationSelection, "runIds"> } | { error: string } | null {
  const viewName = flag(args, "--view");
  const queryFile = flag(args, "--query") ?? flag(args, "--spec");
  if (viewName && queryFile) return { error: "--view and --query/--spec are mutually exclusive" };
  if (viewName) {
    const viewsFile = flag(args, "--views") ?? viewsPath(store.root);
    const view = getView(loadViewStore(viewsFile), viewName);
    if (!view) return { error: `no saved view named "${viewName}" in ${viewsFile}` };
    return { spec: view.spec, selection: { source: "view", view: view.name, queryHash: view.queryHash } };
  }
  if (queryFile) {
    const spec = parseQuerySpec(readFileSync(queryFile, "utf8"));
    return { spec, selection: { source: "query", queryHash: queryHash(spec) } };
  }
  return null;
}

/** Run a structured query; tampered chains surface as IndexVerificationError. */
function runStructured(store: LedgerStore, spec: QuerySpec): QueryResult {
  const idx = new LedgerIndex(store);
  try { return idx.queryStructured(spec); } finally { idx.close(); }
}

function printAttestationResult(r: AttestationResult): void {
  console.log(JSON.stringify(r, null, 2));
  for (const w of r.warnings) console.error(`warning: ${w}`);
}

/** 0 only for `valid` (or valid-but-untrusted with --allow-untrusted). */
function attestationExitCode(results: AttestationResult[], allowUntrusted: boolean): number {
  const ok = results.length > 0 && results.every(
    (r) => r.ok || (allowUntrusted && r.status === "valid-but-untrusted"));
  return ok ? 0 : 1;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...args] = argv;
  // doctor is read-only and must not create the store it checks, so it
  // runs before LedgerStore construction (which mkdirs the layout).
  if (cmd === "doctor") {
    const unknown = args.filter((x) => x !== "--json" && x !== "--md");
    if (unknown.length || (args.includes("--json") && args.includes("--md"))) {
      console.error("usage: doctor [--json] [--md]");
      return 2;
    }
    const report = doctor();
    console.log(args.includes("--json") ? JSON.stringify(report, null, 2)
      : args.includes("--md") ? doctorToMarkdown(report) : doctorToText(report));
    return report.ok ? 0 : 1;
  }
  // stats is likewise read-only and must not create the store it reads.
  if (cmd === "stats") {
    const valueFlags = ["--since", "--until"];
    const unknown = args.filter((x, i) =>
      x !== "--json" && x !== "--md" && !valueFlags.includes(x)
      && !valueFlags.includes(args[i - 1]));
    const missingValue = valueFlags.some((f) => {
      const i = args.indexOf(f);
      return i >= 0 && (args[i + 1] === undefined || args[i + 1].startsWith("--"));
    });
    if (unknown.length || missingValue || (args.includes("--json") && args.includes("--md"))) {
      console.error("usage: stats [--json] [--md] [--since ISO] [--until ISO]");
      return 2;
    }
    try {
      const report = stats(undefined, { since: flag(args, "--since"), until: flag(args, "--until") });
      console.log(args.includes("--json") ? JSON.stringify(report, null, 2)
        : args.includes("--md") ? statsToMarkdown(report) : statsToText(report));
      return 0;
    } catch (err) {
      console.error(`stats: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
  }
  // diff is likewise read-only: comparing runs must not create the store.
  if (cmd === "diff") {
    const usage = "usage: diff <a> <b> [--json] [--md] [--text] [--policy file] [--fail-on fatal|warn|any|never]";
    const formats = ["--json", "--md", "--text"].filter((f) => args.includes(f));
    const failOn = flag(args, "--fail-on") ?? "fatal";
    const ids = positionals(args, ["--fail-on", "--policy"]);
    const unknown = args.filter((x, i) =>
      x.startsWith("--") && !["--json", "--md", "--text", "--fail-on", "--policy"].includes(x)
      && !["--fail-on", "--policy"].includes(args[i - 1]));
    const missingValue = ["--fail-on", "--policy"].some((f) => {
      const i = args.indexOf(f);
      return i >= 0 && (args[i + 1] === undefined || args[i + 1].startsWith("--"));
    });
    if (ids.length !== 2 || formats.length > 1 || unknown.length || missingValue
      || !["fatal", "warn", "any", "never"].includes(failOn)) {
      console.error(usage);
      return 2;
    }
    try {
      const report = compareRuns(
        process.env.AGENT_LEDGER_HOME ?? ".agent-ledger", ids[0], ids[1],
        { policy: flag(args, "--policy") ? loadPolicy(args) : undefined });
      // JSON is the historical default; the report is a superset of the
      // old trajectory-diff object, so existing consumers keep working.
      console.log(args.includes("--md") ? comparisonToMarkdown(report)
        : args.includes("--text") ? comparisonToText(report)
        : JSON.stringify(report, null, 2));
      if (failOn === "fatal" && report.summary.fatal > 0) return 1;
      if (failOn === "warn" && report.summary.fatal + report.summary.warn > 0) return 1;
      if (failOn === "any" && !report.identical) return 1;
      return 0;
    } catch (err) {
      console.error(`diff: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
  }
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
      const unknownDemo = args.filter((x) => x.startsWith("--") && x !== "--redaction-profile");
      if (unknownDemo.length || positionals(args, ["--redaction-profile"]).length) {
        console.error("usage: demo [--redaction-profile file]");
        return 2;
      }
      const demoStore = new LedgerStore(store.root, { redactionProfile: loadRedactionProfile(args) });
      const meta = demoStore.createRun("demo-agent", { source: "demo" });
      const id = meta.runId;
      demoStore.append(id, "llm.request", { model: "demo-model", prompt: "summarize the repo and write notes.md" });
      demoStore.append(id, "tool.call", { args: { path: "README.md" } }, "read_file");
      demoStore.append(id, "tool.result", { result: { content: "# demo" } }, "read_file");
      demoStore.append(id, "checkpoint", { label: "after-read" });
      demoStore.append(id, "tool.call", { args: { path: "notes.md", content: "summary v1" } }, "write_file");
      demoStore.append(id, "tool.result", { result: { ok: true } }, "write_file");
      demoStore.append(id, "run.finished", { ok: true });
      const fork = demoStore.fork(id, 4, "demo-agent (fork: different write)");
      demoStore.append(fork.runId, "tool.call", { args: { path: "notes.md", content: "summary v2 — drifted" } }, "write_file");
      demoStore.append(fork.runId, "tool.result", { result: { ok: true } }, "write_file");
      demoStore.append(fork.runId, "run.finished", { ok: true });
      console.log(`baseline: ${id}\nfork:     ${fork.runId}\n`);
      console.log(diffToMarkdown(diffRuns(demoStore.readEvents(id), demoStore.readEvents(fork.runId))));
      console.log(`console: agent-ledger serve   ·   verify: agent-ledger verify ${id}`);
      return 0;
    }

    case "redaction": {
      const unknown = args.filter((x) => x.startsWith("--") && x !== "--profile");
      if (unknown.length || positionals(args, ["--profile"]).length) {
        console.error("usage: redaction [--profile file]");
        return 2;
      }
      const file = flag(args, "--profile");
      let profile: RedactionProfile;
      try {
        profile = file ? parseRedactionProfile(readFileSync(file, "utf8")) : DEFAULT_REDACTION_PROFILE;
      } catch (err) {
        console.error(`redaction: ${file ? `bad profile ${file}: ` : ""}${err instanceof Error ? err.message : String(err)}`);
        return 2;
      }
      console.log(JSON.stringify({
        profile,
        fingerprint: redactionFingerprint(profile),
        ref: profileRef(profile),
      }, null, 2));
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

    case "recover": {
      const usage = "usage: recover <runId> [--dry-run] [--json]";
      const ids = positionals(args, []);
      const unknown = args.filter((x) => x.startsWith("--") && x !== "--dry-run" && x !== "--json");
      if (ids.length !== 1 || unknown.length) { console.error(usage); return 2; }
      const report = store.recover(ids[0], { dryRun: args.includes("--dry-run") });
      if (args.includes("--json")) {
        console.log(JSON.stringify(report, null, 2));
      } else if (!report.ok) {
        console.error(`recover ${report.runId}: refused — ${report.reason}`);
        console.error("nothing was changed");
      } else if (report.actions.length === 0) {
        console.log(`recover ${report.runId}: healthy (${report.events} events, meta and log agree) — nothing to do`);
      } else {
        console.log(`recover ${report.runId}: ${report.dryRun ? "would repair" : "repaired"} (${report.events} verified events kept)`);
        for (const a of report.actions) console.log(`  ${a.kind}: ${a.detail}`);
        if (report.quarantinePath) console.log(`  torn bytes preserved at ${report.quarantinePath}`);
        if (report.dryRun) console.log("  dry run — nothing was written; re-run without --dry-run to apply");
      }
      return report.ok ? 0 : 1;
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

    case "bisect": {
      const [a, b] = args;
      if (!a || !b) { console.error("usage: bisect <a> <b>"); return 2; }
      const result = bisectRuns(store.readEvents(a), store.readEvents(b), loadPolicy(args));
      console.log(JSON.stringify(result, null, 2));
      return result.identical ? 0 : 1;
    }

    case "oracle": {
      const sub = args[0];
      const rest = args.slice(1);
      const specFile = flag(rest, "--spec");
      const [runId] = positionals(rest, ["--spec"]);
      const unknown = rest.filter((x) => x.startsWith("--") && x !== "--spec" && x !== "--md");
      if ((sub !== "check" && sub !== "bisect") || !runId || !specFile || unknown.length > 0) {
        console.error("usage: oracle check|bisect <runId> --spec file [--md]");
        return 2;
      }
      let spec;
      try {
        spec = parseOracleSpec(readFileSync(specFile, "utf8"));
      } catch (err) {
        console.error(`oracle: bad spec ${specFile}: ${err instanceof Error ? err.message : String(err)}`);
        return 2;
      }
      // Fail closed: never judge a tampered chain good (or bisect it).
      const v = store.verify(runId);
      if (!v.ok) {
        console.error(`oracle ${sub}: run ${runId} failed verification (${v.reason ?? "hash chain broken"}); refusing to judge`);
        return 1;
      }
      const events = store.readEvents(runId);
      if (sub === "check") {
        const report = evaluateOracle(events, spec);
        console.log(rest.includes("--md") ? oracleToMarkdown(report) : JSON.stringify(report, null, 2));
        return report.verdict === "good" ? 0 : 1;
      }
      const result = autoBisectOracle(events, spec);
      console.log(rest.includes("--md") ? oracleBisectToMarkdown(result) : JSON.stringify(result, null, 2));
      if (result.bad) return 1;
      return result.verdict === "good" ? 0 : 1;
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
      const usage = "usage: export <runId> <file> [--format bundle|otlp] [--policy file] [--force]";
      const format = flag(args, "--format") ?? "bundle";
      const unknown = args.filter((x) => x.startsWith("--") &&
        !["--format", "--policy", "--force"].includes(x));
      const missingValue = ["--format", "--policy"].some((f) => {
        const i = args.indexOf(f);
        return i >= 0 && (args[i + 1] === undefined || args[i + 1].startsWith("--"));
      });
      const [runId, file] = positionals(args, ["--format", "--policy"]);
      if (!runId || !file || positionals(args, ["--format", "--policy"]).length !== 2
        || unknown.length || missingValue
        || (format !== "bundle" && format !== "otlp")
        || (format === "otlp" && flag(args, "--policy") !== undefined)) {
        console.error(usage);
        return 2;
      }
      // Fail closed before touching <file>: a tampered chain exports
      // nothing, in either format (verification failure, exit 1).
      const check = store.verify(runId);
      if (!check.ok) {
        console.error(`export: run ${runId} failed verification (${check.reason ?? "hash chain broken"}); refusing to export`);
        return 1;
      }
      const payload = format === "otlp"
        ? exportOtlpTrace(store, runId)
        : store.exportBundle(runId, loadPolicy(args));
      try {
        // Never silently overwrite (same rule as attest --out / views
        // save): O_EXCL create unless --force was explicit.
        writeFileSync(file, JSON.stringify(payload, null, 2) + "\n",
          args.includes("--force") ? undefined : { flag: "wx" });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          console.error(`export: ${file} already exists (refusing to overwrite; pass --force to replace it)`);
          return 2;
        }
        throw err;
      }
      console.log(`exported ${runId} (${format}) -> ${file}`);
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
      // Structured form: query --spec file | --view NAME. Zero matches is a
      // normal result (exit 0, total 0); a tampered chain exits 1.
      if (args.includes("--spec") || args.includes("--view")) {
        const unknown = args.filter((x) => x.startsWith("--") &&
          !["--spec", "--view", "--views"].includes(x));
        const stray = positionals(args, ["--spec", "--view", "--views"]);
        if (unknown.length || stray.length) {
          console.error("usage: query --spec query.json | --view NAME [--views file]");
          return 2;
        }
        let sel;
        try { sel = selectionSpec(store, args); }
        catch (err) {
          console.error(`query: ${err instanceof Error ? err.message : String(err)}`);
          return 2;
        }
        if (!sel || "error" in sel) { console.error(`query: ${sel?.error ?? "no spec"}`); return 1; }
        try {
          console.log(JSON.stringify(runStructured(store, sel.spec), null, 2));
        } catch (err) {
          console.error(`query: ${err instanceof Error ? err.message : String(err)}`);
          return err instanceof IndexVerificationError ? 1 : 2;
        }
        return 0;
      }
      if (args[0] !== "runs" && args[0] !== "events") {
        console.error("usage: query runs|events [--status S] [--name text] [--label k=v] [--tool T] [--kind K] [--text text] [--run ID] [--since ISO] [--until ISO] [--limit N] | query --spec file | --view NAME");
        return 2;
      }
      const legacyFlags = ["--status", "--name", "--label", "--tool", "--kind", "--text", "--run", "--since", "--until", "--limit"];
      const unknownLegacy = args.filter((x) => x.startsWith("--") && !legacyFlags.includes(x));
      if (unknownLegacy.length) {
        console.error(`query: unknown flag ${unknownLegacy[0]} (refusing to guess)`);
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

    case "views": {
      const sub = args[0];
      const rest = args.slice(1);
      const viewsFile = flag(rest, "--views") ?? viewsPath(store.root);
      const unknown = rest.filter((x) => x.startsWith("--") &&
        !["--views", "--spec", "--description", "--force"].includes(x));
      if (unknown.length) { console.error(`views: unknown flag ${unknown[0]} (refusing to guess)`); return 2; }
      let viewStore;
      try { viewStore = loadViewStore(viewsFile); }
      catch (err) {
        console.error(`views: ${err instanceof Error ? err.message : String(err)}`);
        return 2;
      }
      if (sub === "list") {
        if (!viewStore.views.length) console.log(`(no saved views: ${viewsFile})`);
        for (const v of viewStore.views) {
          console.log(`${v.name}  ${v.spec.target}  query=${v.queryHash.slice(0, 12)}…  updated ${v.updatedAt}${v.description ? `  ${v.description}` : ""}`);
        }
        return 0;
      }
      const [name] = positionals(rest, ["--views", "--spec", "--description"]);
      if (sub === "show" || sub === "run" || sub === "remove") {
        if (!name) { console.error(`usage: views ${sub} NAME [--views file]`); return 2; }
        const view = getView(viewStore, name);
        if (!view) { console.error(`views: no saved view named "${name}" in ${viewsFile}`); return 1; }
        if (sub === "show") { console.log(JSON.stringify(view, null, 2)); return 0; }
        if (sub === "remove") {
          saveViewStore(viewsFile, removeView(viewStore, name).store);
          console.log(`removed view "${name}" from ${viewsFile}`);
          return 0;
        }
        try {
          console.log(JSON.stringify(runStructured(store, view.spec), null, 2));
        } catch (err) {
          console.error(`views run: ${err instanceof Error ? err.message : String(err)}`);
          return err instanceof IndexVerificationError ? 1 : 2;
        }
        return 0;
      }
      if (sub === "save") {
        const specFile = flag(rest, "--spec");
        if (!name || !specFile) {
          console.error("usage: views save NAME --spec query.json [--description text] [--force] [--views file]");
          return 2;
        }
        try {
          const { store: next, view, replaced } = saveView(
            viewStore, name, readFileSync(specFile, "utf8"),
            { description: flag(rest, "--description"), overwrite: rest.includes("--force") });
          saveViewStore(viewsFile, next);
          console.log(`${replaced ? "replaced" : "saved"} view "${view.name}" (${view.spec.target}, query=${view.queryHash.slice(0, 12)}…) -> ${viewsFile}`);
        } catch (err) {
          console.error(`views save: ${err instanceof Error ? err.message : String(err)}`);
          return 2;
        }
        return 0;
      }
      console.error("usage: views list|show NAME|save NAME --spec file [--force]|remove NAME|run NAME");
      return 2;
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
        const simFlags = ["--policy", "--baseline-policy", "--fail-on", "--view", "--query", "--views", "--md"];
        const unknownSim = args.slice(1).filter((x) => x.startsWith("--") && !simFlags.includes(x));
        if (unknownSim.length) {
          console.error(`policy simulate: unknown flag ${unknownSim[0]} (refusing to guess)`);
          return 2;
        }
        const runIds = positionals(args.slice(1),
          ["--policy", "--baseline-policy", "--fail-on", "--view", "--query", "--views"]);
        let selection: SimulationSelection | undefined;
        let ids: string[];
        if (args.includes("--view") || args.includes("--query")) {
          if (runIds.length) {
            console.error("policy simulate: runId arguments and --view/--query selection are mutually exclusive");
            return 2;
          }
          let sel;
          try { sel = selectionSpec(store, args); }
          catch (err) {
            console.error(`policy simulate: ${err instanceof Error ? err.message : String(err)}`);
            return 2;
          }
          if (!sel || "error" in sel) {
            console.error(`policy simulate: ${sel?.error ?? "no selection"}`);
            return 1;
          }
          try {
            const idx = new LedgerIndex(store);
            try { ids = idx.selectRunIds(sel.spec); } finally { idx.close(); }
          } catch (err) {
            console.error(`policy simulate: ${err instanceof Error ? err.message : String(err)}`);
            return err instanceof IndexVerificationError ? 1 : 2;
          }
          if (!ids.length) {
            console.error("policy simulate: selection matched 0 runs — no traffic to simulate (check the view/query and its limit)");
            return 2;
          }
          selection = { ...sel.selection, runIds: ids };
        } else {
          ids = runIds.length ? runIds : store.listRuns().map((r) => r.runId);
        }
        if (!ids.length) { console.error("policy simulate: no runs in store"); return 2; }
        // Fail closed: never simulate over a tampered chain and call it evidence.
        for (const id of ids) {
          const v = store.verify(id);
          if (!v.ok) { console.error(`policy simulate: run ${id} failed verification (${v.reason ?? "hash chain broken"}); refusing`); return 1; }
        }
        const baselineFile = flag(args, "--baseline-policy");
        const report = simulatePolicy(
          ids.map((runId) => ({ runId, events: store.readEvents(runId), meta: store.readMeta(runId) })),
          loadPolicy(args),
          {
            ...(baselineFile ? { baselinePolicy: parsePolicy(readFileSync(baselineFile, "utf8")) } : {}),
            ...(selection ? { selection } : {}),
          },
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


    case "attest": {
      const sub = args[0];
      const rest = args.slice(1);
      const defaultPrivate = join(store.root, "keys", "ed25519-private.pem");
      const defaultPublic = join(store.root, "keys", "ed25519-public.pem");
      const defaultTrust = join(store.root, "trust.json");
      const trustPath = flag(rest, "--trust") ?? defaultTrust;
      // Only consult a trust store the user named, or the default one when it
      // exists — otherwise verification honestly reports valid-but-untrusted.
      const trustStore = flag(rest, "--trust") || existsSync(defaultTrust)
        ? loadTrustStore(trustPath) : undefined;
      const pinned = flag(rest, "--public-key") ? loadPublicKey(flag(rest, "--public-key")!) : undefined;
      const verifyOpts = { trustStore, publicKey: pinned };

      if (sub === "keygen") {
        const gen = generateKeyFiles(
          flag(rest, "--private") ?? defaultPrivate,
          flag(rest, "--public") ?? defaultPublic);
        console.log(`keyId: ${gen.keyId} (short: ${gen.shortKeyId})`);
        console.log(`private key: ${gen.privateKeyPath} (0600 — protect it; there is no key custody/KMS)`);
        console.log(`public key:  ${gen.publicKeyPath}`);
        console.log(`next: agent-ledger trust add ${gen.publicKeyPath} --label <name>`);
        return 0;
      }

      if (sub === "sign") {
        const [runId] = positionals(rest, ["--key", "--policy", "--signer", "--out"]);
        if (!runId) { console.error("usage: attest sign <runId> [--key private.pem] [--policy file] [--signer name] [--out file]"); return 2; }
        const policyFile = flag(rest, "--policy");
        const privateKey = loadPrivateKey(flag(rest, "--key") ?? defaultPrivate);
        const policy = policyFile ? parsePolicy(readFileSync(policyFile, "utf8")) : undefined;
        let att;
        try {
          att = signRun(store, runId, privateKey, { policy, signer: flag(rest, "--signer") });
        } catch (err) {
          // Refusing to sign a tampered run is a verification failure, not usage.
          console.error(err instanceof Error ? err.message : String(err));
          return 1;
        }
        const out = flag(rest, "--out");
        if (out) {
          writeFileSync(out, JSON.stringify(att, null, 2) + "\n", { flag: "wx" });
          console.log(`signed ${runId} head=${att.payload.headHash.slice(0, 12)}… events=${att.payload.eventCount} key=${shortKeyId(att.payload.keyId)}… -> ${out}`);
        } else {
          console.log(JSON.stringify(att, null, 2));
        }
        return 0;
      }

      if (sub === "sign-bundle") {
        const [bundleFile] = positionals(rest, ["--key", "--signer", "--out"]);
        const out = flag(rest, "--out");
        if (!bundleFile) { console.error("usage: attest sign-bundle <bundle.json> [--key private.pem] [--signer name] [--out file] [--attach]"); return 2; }
        if (rest.includes("--attach") && !out) {
          console.error("attest sign-bundle --attach requires --out <file> (the input bundle is never modified in place)");
          return 2;
        }
        const bundle = JSON.parse(readFileSync(bundleFile, "utf8")) as ReplayBundle;
        const privateKey = loadPrivateKey(flag(rest, "--key") ?? defaultPrivate);
        let att;
        try {
          att = signBundle(bundle, privateKey, { signer: flag(rest, "--signer") });
        } catch (err) {
          console.error(err instanceof Error ? err.message : String(err));
          return 1;
        }
        if (rest.includes("--attach")) {
          writeFileSync(out!, JSON.stringify(attachAttestation(bundle, att), null, 2) + "\n");
          console.log(`signed bundle ${bundle.meta.runId} key=${shortKeyId(att.payload.keyId)}… -> ${out} (attestation embedded)`);
        } else if (out) {
          writeFileSync(out, JSON.stringify(att, null, 2) + "\n", { flag: "wx" });
          console.log(`signed bundle ${bundle.meta.runId} key=${shortKeyId(att.payload.keyId)}… -> ${out}`);
        } else {
          console.log(JSON.stringify(att, null, 2));
        }
        return 0;
      }

      if (sub === "verify") {
        const [runId, attFile] = positionals(rest, ["--trust", "--public-key", "--policy"]);
        if (!runId || !attFile) { console.error("usage: attest verify <runId> <attestation.json> [--trust file] [--public-key file] [--policy file] [--allow-untrusted]"); return 2; }
        const policyFile = flag(rest, "--policy");
        const result = verifyRunAttestation(
          store, runId, readFileSync(attFile, "utf8"),
          { ...verifyOpts, policy: policyFile ? parsePolicy(readFileSync(policyFile, "utf8")) : undefined });
        printAttestationResult(result);
        return attestationExitCode([result], rest.includes("--allow-untrusted"));
      }

      if (sub === "verify-bundle") {
        const [bundleFile, attFile] = positionals(rest, ["--trust", "--public-key"]);
        if (!bundleFile) { console.error("usage: attest verify-bundle <bundle.json> [attestation.json] [--trust file] [--public-key file] [--allow-untrusted]"); return 2; }
        const bundle = JSON.parse(readFileSync(bundleFile, "utf8")) as ReplayBundle;
        const results = attFile
          ? [verifyAttestationAgainstBundle(bundle, readFileSync(attFile, "utf8"), verifyOpts)]
          : verifyBundleAttestations(bundle, verifyOpts);
        if (!results.length) {
          console.error(`bundle ${bundleFile} carries no embedded attestations — nothing was verified`);
          return 1;
        }
        for (const r of results) printAttestationResult(r);
        return attestationExitCode(results, rest.includes("--allow-untrusted"));
      }

      console.error("usage: attest keygen|sign|sign-bundle|verify|verify-bundle …");
      return 2;
    }

    case "trust": {
      const sub = args[0];
      const rest = args.slice(1);
      const trustPath = flag(rest, "--trust") ?? join(store.root, "trust.json");

      if (sub === "add") {
        const [pubFile] = positionals(rest, ["--label", "--trust"]);
        if (!pubFile) { console.error("usage: trust add <publicKey.pem> [--label name] [--trust file]"); return 2; }
        const { store: next, key, alreadyTrusted } = addTrustedKey(
          loadTrustStore(trustPath), loadPublicKey(pubFile), { label: flag(rest, "--label") });
        saveTrustStore(trustPath, next);
        console.log(`${alreadyTrusted ? "already trusted" : "trusted"} ${key.keyId} (short: ${shortKeyId(key.keyId)})${key.label ? ` label=${key.label}` : ""} -> ${trustPath}`);
        return 0;
      }

      if (sub === "list") {
        const ts = loadTrustStore(trustPath);
        if (!ts.keys.length && !ts.revoked.length) console.log(`(empty trust store: ${trustPath})`);
        for (const k of ts.keys) {
          console.log(`${shortKeyId(k.keyId)}…  ${trustStatus(ts, k.keyId).padEnd(7)}  ${k.label ?? "-"}  added ${k.addedAt}  ${k.keyId}`);
        }
        for (const r of ts.revoked) {
          if (ts.keys.some((k) => k.keyId === r.keyId)) continue; // already shown as revoked
          console.log(`${shortKeyId(r.keyId)}…  revoked  -  revoked ${r.revokedAt}${r.reason ? ` (${r.reason})` : ""}  ${r.keyId}`);
        }
        return 0;
      }

      if (sub === "remove") {
        const [id] = positionals(rest, ["--trust"]);
        if (!id) { console.error("usage: trust remove <keyId|prefix> [--trust file]"); return 2; }
        const ts = loadTrustStore(trustPath);
        const keyId = resolveKeyId(ts, id);
        const { store: next, removed } = removeTrustedKey(ts, keyId);
        if (!removed) { console.error(`key ${shortKeyId(keyId)}… is not in the trusted list`); return 1; }
        saveTrustStore(trustPath, next);
        console.log(`removed ${keyId} from trusted list (revocations, if any, are kept)`);
        return 0;
      }

      if (sub === "revoke") {
        const ts = loadTrustStore(trustPath);
        const pubFile = flag(rest, "--public-key");
        const [id] = positionals(rest, ["--reason", "--trust", "--public-key"]);
        if (!pubFile && !id) { console.error("usage: trust revoke <keyId|prefix> [--reason text] | trust revoke --public-key <file> [--reason text]"); return 2; }
        const keyId = pubFile
          ? keyIdForPublicKey(loadPublicKey(pubFile))
          : resolveKeyId(ts, id);
        const { store: next, entry, alreadyRevoked } = revokeKey(ts, keyId, { reason: flag(rest, "--reason") });
        saveTrustStore(trustPath, next);
        console.log(`${alreadyRevoked ? "already revoked" : "revoked"} ${entry.keyId} at ${entry.revokedAt}${entry.reason ? ` (${entry.reason})` : ""}`);
        return 0;
      }

      console.error("usage: trust add|list|remove|revoke …");
      return 2;
    }

    case "proxy": {
      const sep = args.indexOf("--");
      if (sep < 0 || !args[sep + 1]) { console.error("usage: proxy [--policy file] [--name X] [--redaction-profile file] -- <mcp server command...>"); return 2; }
      const own = args.slice(0, sep);
      const unknownProxy = own.filter((x) => x.startsWith("--") &&
        !["--policy", "--name", "--redaction-profile"].includes(x));
      if (unknownProxy.length) {
        console.error(`proxy: unknown flag ${unknownProxy[0]} (refusing to guess)`);
        return 2;
      }
      const proxyStore = new LedgerStore(store.root, { redactionProfile: loadRedactionProfile(own) });
      const meta = proxyStore.createRun(flag(own, "--name") ?? "mcp-proxy-session", { source: "proxy" });
      console.error(`agent-ledger proxy: run ${meta.runId}, downstream: ${args.slice(sep + 1).join(" ")}`);
      const proxy = new McpProxy({
        store: proxyStore, runId: meta.runId, policy: loadPolicy(own),
        command: args[sep + 1], args: args.slice(sep + 2),
      });
      const code = await proxy.waitExit();
      proxyStore.append(meta.runId, "run.finished", { ok: code === 0, exitCode: code, stats: proxy.stats });
      return code ?? 0;
    }

    case "serve": {
      const port = Number(flag(args, "--port") ?? 4317);
      const allowedHosts = (flag(args, "--allow-host") ?? "")
        .split(",").map((h) => h.trim()).filter(Boolean);
      const server = await serveConsole(store, port, "127.0.0.1", { allowedHosts });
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
