import { existsSync, lstatSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { isToolError } from "./oracle.js";
import type { LedgerEvent, RunStatus } from "./types.js";

/**
 * Aggregate statistics over a whole store (`agent-ledger stats`,
 * ROADMAP 0.7, first item).
 *
 * Read-only by construction, like doctor: stats never constructs a
 * LedgerStore or LedgerIndex (both create directories/files), never
 * writes, repairs or auto-refreshes anything, and checking a missing
 * store does not create it. One bad run never stops the scan.
 *
 * Only fields the ledger actually records are aggregated:
 * - run status / creation time from `meta.json` (`status`, `createdAt`);
 * - event `kind` / `ts` / `tool`, and the payload shapes the recorders
 *   write: `tool.result` failures (`data.denied`, `data.result.isError`,
 *   `data.result.error` — the same definition the oracle uses),
 *   `llm.request` `data.model`, `llm.response` `data.error` /
 *   `data.status`, `run.finished` `data.ok`.
 * There is no normalised token-usage or cost field in ledger events
 * (provider payloads nested in `data.body` are not parsed), so stats
 * reports neither — see `coverage.notRecorded` — instead of inventing
 * numbers. Where a denominator is partial (duration needs both a start
 * and a finish timestamp; a tool failure rate needs recorded results),
 * the report carries explicit coverage counts next to the aggregate.
 *
 * Semantics pinned down:
 * - `--since` / `--until` bound `meta.createdAt`, inclusive on both
 *   ends (same basis as run queries), and aggregate whole included
 *   runs. Runs whose `createdAt` is missing/unparseable cannot be
 *   placed in a window: with a window set they are excluded and
 *   counted (`coverage.excludedUnknownCreatedAt`), never guessed.
 * - A run is *unreadable* when its meta is missing/corrupt/not an
 *   object, or its events file is missing or has a corrupt/non-object
 *   line. Unreadable runs are excluded from every aggregate and
 *   counted with reasons (`coverage.unreadableRuns`); partial data
 *   from a torn run would bias the numbers, so it is never half-counted.
 *   Accounting identity: included + excludedByWindow +
 *   excludedUnknownCreatedAt + unreadable = run directories scanned.
 * - Duration is start -> finish from the event log: first
 *   `run.started` (for forks, `fork.created` — the copied prefix's
 *   `run.started` is the parent's) to the last `run.finished`. Runs
 *   without both, with unparseable timestamps, or finishing before
 *   they start are excluded from the distribution and counted by
 *   reason. Percentiles: median is the middle value (mean of the two
 *   middles for even counts); p95 is nearest-rank.
 * - Per-tool `failureRate` is failures / recorded `tool.result`
 *   events for that tool (only results know the outcome; calls with
 *   no result yet are visible as calls > results), `null` when a tool
 *   has no results. Tool events without a recorded `tool` name are
 *   counted in coverage, not attributed to an invented tool.
 * - Error events are: failed `tool.result` (oracle definition),
 *   `llm.response` with a non-empty `data.error` or HTTP
 *   `data.status >= 400`, and `run.finished` with `data.ok === false`.
 *   Policy denials / denied approvals are decisions, not errors; they
 *   show up in the kind distribution and per-tool `denied` counts.
 *   The ranking groups by (kind, tool, recorded message); a missing
 *   message stays `null`, never a fabricated string.
 * - Stats does not verify hash chains — that is doctor's job. Stats
 *   aggregates the record as written; run doctor for integrity.
 */

export interface StatsOptions {
  /** Inclusive lower bound on meta.createdAt (ISO-8601). */
  since?: string;
  /** Inclusive upper bound on meta.createdAt (ISO-8601). */
  until?: string;
  /** How many error groups to rank in `errors.top`. Default 10, 1..100. */
  topErrors?: number;
  /** Clock override (tests); defaults to Date.now(). */
  now?: number;
}

export interface ToolStats {
  tool: string;
  /** tool.call events naming this tool. */
  calls: number;
  /** tool.result events naming this tool (the failure-rate denominator). */
  results: number;
  /** Failed tool.result events (oracle isToolError definition). */
  failures: number;
  /** Subset of failures recorded as policy/approval denials (data.denied). */
  denied: number;
  /** failures / results, or null when results is 0. */
  failureRate: number | null;
}

export interface ErrorGroup {
  kind: string;
  tool: string | null;
  /** Recorded error message (whitespace-normalised, capped at 200
   *  chars), or null when the event recorded none. */
  message: string | null;
  count: number;
  /** count / total error events, null when there are no errors. */
  share: number | null;
}

export interface StatsReport {
  root: string;
  generatedAt: string;
  /** False when the store root does not exist (zeros, nothing created). */
  storePresent: boolean;
  window: {
    since: string | null;
    until: string | null;
    /** Window bounds apply to this recorded field, inclusive. */
    basis: "meta.createdAt";
  };
  runs: {
    /** Included (readable, in-window) runs — the aggregate denominator. */
    total: number;
    byStatus: Record<RunStatus | "unknown", number>;
  };
  events: {
    total: number;
    byKind: Array<{ kind: string; count: number; share: number | null }>;
  };
  durationMs: {
    basis: string;
    /** Runs with a usable start+finish (see coverage for the rest). */
    count: number;
    min: number | null;
    mean: number | null;
    median: number | null;
    p95: number | null;
    max: number | null;
    buckets: Array<{ minMs: number; maxMs: number | null; count: number }>;
  };
  tools: ToolStats[];
  /** llm.request counts by recorded data.model. */
  models: Array<{ model: string; requests: number }>;
  errors: {
    total: number;
    byKind: Array<{ kind: string; count: number }>;
    /** Distinct (kind, tool, message) groups; `top` may show fewer. */
    groups: number;
    top: ErrorGroup[];
  };
  coverage: {
    /** Run directories found under runs/. */
    runDirectories: number;
    excludedByWindow: number;
    excludedUnknownCreatedAt: number;
    unreadableRuns: Array<{ runId: string; reason: string }>;
    /** Non-directory entries under runs/ (not runs; ignored). */
    strayEntries: number;
    /** Included runs whose meta.status is a known status. */
    runsWithKnownStatus: number;
    duration: {
      runsWithDuration: number;
      /** runsWithDuration / included runs, null when none included. */
      ratio: number | null;
      missingStart: number;
      missingFinish: number;
      invalidTimestamp: number;
      finishBeforeStart: number;
    };
    toolCalls: { total: number; withTool: number; withoutTool: number };
    toolResults: { total: number; withTool: number; withoutTool: number };
    llmRequests: { total: number; withModel: number; withoutModel: number };
    eventsWithInvalidTs: number;
    /** Things ledger events do not record in normalised form, and
     *  which stats therefore does not report. */
    notRecorded: string[];
  };
}

const RUN_STATUSES = new Set<string>(["running", "finished", "failed", "forked"]);
const ISO_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const MESSAGE_MAX = 200;
const DURATION_BUCKETS: Array<[number, number | null]> = [
  [0, 1_000], [1_000, 10_000], [10_000, 60_000], [60_000, 600_000], [600_000, null],
];

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);

const parseTs = (v: unknown): number | null => {
  if (typeof v !== "string") return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : null;
};

function parseBound(v: string | undefined, name: string): number | null {
  if (v === undefined) return null;
  if (typeof v !== "string" || !ISO_RE.test(v) || !Number.isFinite(Date.parse(v))) {
    throw new Error(`stats: ${name} must be an ISO-8601 timestamp, got ${JSON.stringify(v)}`);
  }
  return Date.parse(v);
}

/** Recorded error message of an error event, or null when none was recorded. */
function errorMessage(e: LedgerEvent): string | null {
  const clean = (s: string): string | null => {
    const t = s.replace(/\s+/g, " ").trim();
    if (!t) return null;
    return t.length > MESSAGE_MAX ? `${t.slice(0, MESSAGE_MAX - 1)}…` : t;
  };
  const fromValue = (v: unknown): string | null => {
    if (typeof v === "string") return clean(v);
    if (isObj(v) && typeof v.message === "string") return clean(v.message);
    return null;
  };
  if (e.kind === "tool.result") {
    const result = isObj(e.data.result) ? e.data.result : undefined;
    return result ? fromValue(result.error) : null;
  }
  if (e.kind === "llm.response") {
    const msg = fromValue(e.data.error);
    if (msg) return msg;
    // No message recorded, but the HTTP status was: label it as such.
    if (typeof e.data.status === "number" && e.data.status >= 400) {
      return `HTTP ${e.data.status} (no error message recorded)`;
    }
    return null;
  }
  if (e.kind === "run.finished") return fromValue(e.data.error);
  return null;
}

/** Is this event an error event (see header for the exact definition)? */
function isErrorEvent(e: LedgerEvent): boolean {
  if (e.kind === "tool.result") return isToolError(e);
  if (e.kind === "llm.response") {
    const err = e.data.error;
    if (typeof err === "string" ? err.trim().length > 0
      : err !== undefined && err !== null && err !== false) return true;
    return typeof e.data.status === "number" && e.data.status >= 400;
  }
  if (e.kind === "run.finished") return e.data.ok === false;
  return false;
}

interface ReadRun {
  status: RunStatus | "unknown";
  createdAtMs: number | null;
  isFork: boolean;
  events: LedgerEvent[];
}

/**
 * Aggregate a whole store root. Read-only: creates nothing, writes
 * nothing. Accepts a root path or anything with a `root` (e.g. a
 * LedgerStore — note constructing one creates directories; pass a path
 * for a purely read-only check of a possibly-missing store).
 */
export function stats(
  rootOrStore: string | { root: string } =
    process.env.AGENT_LEDGER_HOME ?? ".agent-ledger",
  opts: StatsOptions = {},
): StatsReport {
  const root = typeof rootOrStore === "string" ? rootOrStore : rootOrStore.root;
  const sinceMs = parseBound(opts.since, "since");
  const untilMs = parseBound(opts.until, "until");
  if (sinceMs !== null && untilMs !== null && sinceMs > untilMs) {
    throw new Error("stats: since is after until");
  }
  const topErrors = opts.topErrors ?? 10;
  if (!Number.isInteger(topErrors) || topErrors < 1 || topErrors > 100) {
    throw new Error(`stats: topErrors must be an integer 1..100, got ${JSON.stringify(opts.topErrors)}`);
  }
  const generatedAt = new Date(opts.now ?? Date.now()).toISOString();

  const coverage: StatsReport["coverage"] = {
    runDirectories: 0, excludedByWindow: 0, excludedUnknownCreatedAt: 0,
    unreadableRuns: [], strayEntries: 0, runsWithKnownStatus: 0,
    duration: {
      runsWithDuration: 0, ratio: null, missingStart: 0, missingFinish: 0,
      invalidTimestamp: 0, finishBeforeStart: 0,
    },
    toolCalls: { total: 0, withTool: 0, withoutTool: 0 },
    toolResults: { total: 0, withTool: 0, withoutTool: 0 },
    llmRequests: { total: 0, withModel: 0, withoutModel: 0 },
    eventsWithInvalidTs: 0,
    notRecorded: ["token usage", "cost"],
  };
  const report: StatsReport = {
    root, generatedAt, storePresent: false,
    window: {
      since: sinceMs === null ? null : new Date(sinceMs).toISOString(),
      until: untilMs === null ? null : new Date(untilMs).toISOString(),
      basis: "meta.createdAt",
    },
    runs: { total: 0, byStatus: { running: 0, finished: 0, failed: 0, forked: 0, unknown: 0 } },
    events: { total: 0, byKind: [] },
    durationMs: {
      basis: "first run.started (fork.created for forks) -> last run.finished, event ts",
      count: 0, min: null, mean: null, median: null, p95: null, max: null,
      buckets: DURATION_BUCKETS.map(([minMs, maxMs]) => ({ minMs, maxMs, count: 0 })),
    },
    tools: [], models: [],
    errors: { total: 0, byKind: [], groups: 0, top: [] },
    coverage,
  };

  if (!existsSync(root)) return report; // missing store: zeros, not created
  if (!statSync(root).isDirectory()) {
    throw new Error(`stats: store root ${root} exists but is not a directory`);
  }
  report.storePresent = true;

  const kindCounts = new Map<string, number>();
  const toolMap = new Map<string, ToolStats>();
  const modelCounts = new Map<string, number>();
  const errorKindCounts = new Map<string, number>();
  const errorGroups = new Map<string, ErrorGroup>();
  const durations: number[] = [];

  const runsDir = join(root, "runs");
  const entries = existsSync(runsDir) ? readdirSync(runsDir).sort() : [];
  for (const runId of entries) {
    const dir = join(runsDir, runId);
    let isDir = false;
    try { isDir = lstatSync(dir).isDirectory(); } catch { /* vanished */ }
    if (!isDir) { coverage.strayEntries += 1; continue; }
    coverage.runDirectories += 1;

    // ---- meta.json (status, createdAt, fork provenance) ----
    let meta: Record<string, unknown>;
    try {
      const raw: unknown = JSON.parse(readFileSync(join(dir, "meta.json"), "utf8"));
      if (!isObj(raw)) throw new Error("meta.json is not an object");
      meta = raw;
    } catch (err) {
      coverage.unreadableRuns.push({
        runId,
        reason: `meta.json unreadable: ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }
    const createdAtMs = parseTs(meta.createdAt);
    if (sinceMs !== null || untilMs !== null) {
      if (createdAtMs === null) { coverage.excludedUnknownCreatedAt += 1; continue; }
      if ((sinceMs !== null && createdAtMs < sinceMs)
        || (untilMs !== null && createdAtMs > untilMs)) {
        coverage.excludedByWindow += 1;
        continue;
      }
    }

    // ---- events.jsonl (whole run or nothing: no half-counted runs) ----
    let events: LedgerEvent[];
    try {
      const text = readFileSync(join(dir, "events.jsonl"), "utf8");
      events = [];
      const lines = text.split("\n").filter((l) => l.trim().length > 0);
      for (let i = 0; i < lines.length; i++) {
        let value: unknown;
        try { value = JSON.parse(lines[i]); }
        catch { throw new Error(`events.jsonl line ${i + 1} is not valid JSON`); }
        if (!isObj(value) || typeof value.kind !== "string" || !value.kind) {
          throw new Error(`events.jsonl line ${i + 1} is not an event object with a kind`);
        }
        events.push({
          ...(value as unknown as LedgerEvent),
          data: isObj(value.data) ? value.data : {},
          tool: typeof value.tool === "string" && value.tool ? value.tool : undefined,
        });
      }
    } catch (err) {
      coverage.unreadableRuns.push({
        runId,
        reason: `events.jsonl unreadable: ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }

    const run: ReadRun = {
      status: typeof meta.status === "string" && RUN_STATUSES.has(meta.status)
        ? meta.status as RunStatus : "unknown",
      createdAtMs,
      isFork: typeof meta.parentRunId === "string" && meta.parentRunId.length > 0,
      events,
    };
    report.runs.total += 1;
    report.runs.byStatus[run.status] += 1;
    if (run.status !== "unknown") coverage.runsWithKnownStatus += 1;

    // ---- duration (start/finish from the log; see header) ----
    const start = run.events.find((e) => e.kind === (run.isFork ? "fork.created" : "run.started"));
    const finishes = run.events.filter((e) => e.kind === "run.finished");
    const finish = finishes[finishes.length - 1];
    if (!start) coverage.duration.missingStart += 1;
    else if (!finish) coverage.duration.missingFinish += 1;
    else {
      const startMs = parseTs(start.ts);
      const finishMs = parseTs(finish.ts);
      if (startMs === null || finishMs === null) coverage.duration.invalidTimestamp += 1;
      else if (finishMs < startMs) coverage.duration.finishBeforeStart += 1;
      else durations.push(finishMs - startMs);
    }

    // ---- per-event aggregates ----
    for (const e of run.events) {
      report.events.total += 1;
      kindCounts.set(e.kind, (kindCounts.get(e.kind) ?? 0) + 1);
      if (parseTs(e.ts) === null) coverage.eventsWithInvalidTs += 1;

      if (e.kind === "tool.call" || e.kind === "tool.result") {
        const cov = e.kind === "tool.call" ? coverage.toolCalls : coverage.toolResults;
        cov.total += 1;
        if (e.tool) {
          cov.withTool += 1;
          let t = toolMap.get(e.tool);
          if (!t) {
            t = { tool: e.tool, calls: 0, results: 0, failures: 0, denied: 0, failureRate: null };
            toolMap.set(e.tool, t);
          }
          if (e.kind === "tool.call") t.calls += 1;
          else {
            t.results += 1;
            if (isToolError(e)) {
              t.failures += 1;
              if (e.data.denied === true) t.denied += 1;
            }
          }
        } else cov.withoutTool += 1;
      }

      if (e.kind === "llm.request") {
        coverage.llmRequests.total += 1;
        if (typeof e.data.model === "string" && e.data.model) {
          coverage.llmRequests.withModel += 1;
          modelCounts.set(e.data.model, (modelCounts.get(e.data.model) ?? 0) + 1);
        } else coverage.llmRequests.withoutModel += 1;
      }

      if (isErrorEvent(e)) {
        report.errors.total += 1;
        errorKindCounts.set(e.kind, (errorKindCounts.get(e.kind) ?? 0) + 1);
        const message = errorMessage(e);
        const key = `${e.kind}\0${e.tool ?? ""}\0${message ?? ""}`;
        const group = errorGroups.get(key);
        if (group) group.count += 1;
        else errorGroups.set(key, { kind: e.kind, tool: e.tool ?? null, message, count: 1, share: null });
      }
    }
  }

  // ---- finalise distributions (deterministic ordering) ----
  const byCountThenName = <T extends { count: number }>(name: (t: T) => string) =>
    (a: T, b: T) => b.count - a.count || name(a).localeCompare(name(b));
  report.events.byKind = [...kindCounts.entries()]
    .map(([kind, count]) => ({
      kind, count,
      share: report.events.total ? count / report.events.total : null,
    }))
    .sort(byCountThenName((k) => k.kind));
  report.tools = [...toolMap.values()]
    .map((t) => ({ ...t, failureRate: t.results ? t.failures / t.results : null }))
    .sort((a, b) => b.calls - a.calls || b.failures - a.failures || a.tool.localeCompare(b.tool));
  report.models = [...modelCounts.entries()]
    .map(([model, requests]) => ({ model, requests }))
    .sort((a, b) => b.requests - a.requests || a.model.localeCompare(b.model));
  report.errors.byKind = [...errorKindCounts.entries()]
    .map(([kind, count]) => ({ kind, count }))
    .sort(byCountThenName((k) => k.kind));
  report.errors.groups = errorGroups.size;
  report.errors.top = [...errorGroups.values()]
    .map((g) => ({ ...g, share: report.errors.total ? g.count / report.errors.total : null }))
    .sort((a, b) => b.count - a.count
      || a.kind.localeCompare(b.kind)
      || (a.tool ?? "").localeCompare(b.tool ?? "")
      || (a.message ?? "").localeCompare(b.message ?? ""))
    .slice(0, topErrors);

  durations.sort((a, b) => a - b);
  coverage.duration.runsWithDuration = durations.length;
  coverage.duration.ratio = report.runs.total ? durations.length / report.runs.total : null;
  if (durations.length) {
    const n = durations.length;
    const mid = Math.floor(n / 2);
    report.durationMs.count = n;
    report.durationMs.min = durations[0];
    report.durationMs.max = durations[n - 1];
    report.durationMs.mean = durations.reduce((s, d) => s + d, 0) / n;
    report.durationMs.median = n % 2 ? durations[mid] : (durations[mid - 1] + durations[mid]) / 2;
    report.durationMs.p95 = durations[Math.max(0, Math.ceil(0.95 * n) - 1)];
    for (const d of durations) {
      const bucket = report.durationMs.buckets.find(
        (b) => d >= b.minMs && (b.maxMs === null || d < b.maxMs))!;
      bucket.count += 1;
    }
  }
  return report;
}

const pct = (ratio: number | null): string =>
  ratio === null ? "n/a" : `${(ratio * 100).toFixed(1)}%`;

const fmtMs = (ms: number | null): string => {
  if (ms === null) return "n/a";
  if (ms < 1_000) return `${Math.round(ms)}ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)}s`;
  return `${(ms / 60_000).toFixed(1)}m`;
};

const bucketLabel = (b: { minMs: number; maxMs: number | null }): string =>
  b.maxMs === null ? `>=${fmtMs(b.minMs)}` : `${fmtMs(b.minMs)}–${fmtMs(b.maxMs)}`;

function coverageLines(report: StatsReport): string[] {
  const c = report.coverage;
  const lines: string[] = [];
  if (!report.storePresent) lines.push("store root does not exist yet (empty store; nothing created)");
  if (c.unreadableRuns.length) {
    lines.push(`unreadable runs excluded from all aggregates: ${c.unreadableRuns.length} ` +
      `(${c.unreadableRuns.map((r) => r.runId).join(", ")}) — run doctor for detail`);
  }
  if (c.excludedByWindow) lines.push(`runs excluded by window: ${c.excludedByWindow}`);
  if (c.excludedUnknownCreatedAt) {
    lines.push(`runs excluded (no parseable meta.createdAt to place in window): ${c.excludedUnknownCreatedAt}`);
  }
  if (c.strayEntries) lines.push(`stray non-directory entries under runs/ ignored: ${c.strayEntries}`);
  if (c.toolCalls.withoutTool || c.toolResults.withoutTool) {
    lines.push(`tool events without a recorded tool name (not attributed): ` +
      `${c.toolCalls.withoutTool} call(s), ${c.toolResults.withoutTool} result(s)`);
  }
  if (c.llmRequests.withoutModel) {
    lines.push(`llm.request events without a recorded model: ${c.llmRequests.withoutModel}/${c.llmRequests.total}`);
  }
  if (c.eventsWithInvalidTs) lines.push(`events with unparseable ts: ${c.eventsWithInvalidTs}`);
  lines.push(`not reported (no normalised field recorded in ledger events): ${c.notRecorded.join(", ")}`);
  return lines;
}

function windowLabel(report: StatsReport): string {
  const { since, until } = report.window;
  if (!since && !until) return "all runs";
  return `meta.createdAt in [${since ?? "…"}, ${until ?? "…"}] (inclusive)`;
}

/** Human-readable report (CLI default). */
export function statsToText(report: StatsReport): string {
  const lines = [
    `agent-ledger stats — ${report.root} (${windowLabel(report)})`,
    `runs: ${report.runs.total} included of ${report.coverage.runDirectories} run director` +
      `${report.coverage.runDirectories === 1 ? "y" : "ies"} scanned · events: ${report.events.total} · ` +
      `errors: ${report.errors.total}`,
    `status: ${Object.entries(report.runs.byStatus).map(([k, v]) => `${k} ${v}`).join(" · ")}`,
  ];
  const d = report.durationMs;
  const dc = report.coverage.duration;
  lines.push(d.count
    ? `duration (${d.basis}): n=${d.count}/${report.runs.total} runs (${pct(dc.ratio)} coverage) · ` +
      `min ${fmtMs(d.min)} · median ${fmtMs(d.median)} · mean ${fmtMs(d.mean)} · p95 ${fmtMs(d.p95)} · max ${fmtMs(d.max)}`
    : `duration: no run has both a start and a finish timestamp ` +
      `(0/${report.runs.total} runs; missing start ${dc.missingStart}, missing finish ${dc.missingFinish}, ` +
      `invalid ts ${dc.invalidTimestamp}, finish before start ${dc.finishBeforeStart})`);
  if (d.count) {
    lines.push(`duration buckets: ${d.buckets.map((b) => `${bucketLabel(b)}: ${b.count}`).join(" · ")}`);
  }
  if (report.events.byKind.length) {
    lines.push("", "events by kind:");
    for (const k of report.events.byKind) lines.push(`  ${k.kind.padEnd(20)} ${k.count} (${pct(k.share)})`);
  }
  if (report.tools.length) {
    lines.push("", "tools (failure rate = failures / recorded results):");
    for (const t of report.tools) {
      lines.push(`  ${t.tool.padEnd(24)} calls ${t.calls} · results ${t.results} · ` +
        `failures ${t.failures}${t.denied ? ` (${t.denied} denied)` : ""} · failure rate ${pct(t.failureRate)}`);
    }
  }
  if (report.models.length) {
    lines.push("", "llm.request by recorded model:");
    for (const m of report.models) lines.push(`  ${m.model.padEnd(24)} ${m.requests}`);
  }
  if (report.errors.top.length) {
    lines.push("", `top errors (${report.errors.top.length} of ${report.errors.groups} group(s), ${report.errors.total} error event(s)):`);
    for (const g of report.errors.top) {
      lines.push(`  ${g.count}× ${g.kind}${g.tool ? ` ${g.tool}` : ""} (${pct(g.share)}): ` +
        `${g.message ?? "(no error message recorded)"}`);
    }
  }
  lines.push("", "coverage:");
  for (const line of coverageLines(report)) lines.push(`  ${line}`);
  lines.push("", "stats is read-only and does not verify hash chains — run doctor for integrity.");
  return lines.join("\n") + "\n";
}

const cell = (v: unknown): string => String(v ?? "—").replace(/\|/g, "\\|").replace(/\n/g, " ");

/** Markdown report (CLI `--md`), for PRs / incident notes. */
export function statsToMarkdown(report: StatsReport): string {
  const d = report.durationMs;
  const dc = report.coverage.duration;
  const lines = [
    "## agent-ledger stats",
    "",
    `Store \`${report.root}\`, ${windowLabel(report)}, generated ${report.generatedAt}. ` +
      `**${report.runs.total} run(s)** included of ${report.coverage.runDirectories} scanned, ` +
      `**${report.events.total} event(s)**, **${report.errors.total} error event(s)**.`,
    "",
    "| metric | value |",
    "|---|---|",
    `| runs by status | ${Object.entries(report.runs.byStatus).map(([k, v]) => `${k}: ${v}`).join(", ")} |`,
    `| duration coverage | ${dc.runsWithDuration}/${report.runs.total} runs (${pct(dc.ratio)}); ` +
      `basis: ${cell(d.basis)} |`,
    `| duration min / median / mean / p95 / max | ${fmtMs(d.min)} / ${fmtMs(d.median)} / ` +
      `${fmtMs(d.mean)} / ${fmtMs(d.p95)} / ${fmtMs(d.max)} |`,
    `| duration buckets | ${d.buckets.map((b) => `${bucketLabel(b)}: ${b.count}`).join(", ")} |`,
    "",
  ];
  if (report.events.byKind.length) {
    lines.push("| event kind | count | share |", "|---|---:|---:|");
    for (const k of report.events.byKind) lines.push(`| ${cell(k.kind)} | ${k.count} | ${pct(k.share)} |`);
    lines.push("");
  }
  if (report.tools.length) {
    lines.push("| tool | calls | results | failures | denied | failure rate |",
      "|---|---:|---:|---:|---:|---:|");
    for (const t of report.tools) {
      lines.push(`| ${cell(t.tool)} | ${t.calls} | ${t.results} | ${t.failures} | ${t.denied} | ${pct(t.failureRate)} |`);
    }
    lines.push("", "_Failure rate denominator is recorded `tool.result` events for the tool._", "");
  }
  if (report.models.length) {
    lines.push("| model (llm.request) | requests |", "|---|---:|");
    for (const m of report.models) lines.push(`| ${cell(m.model)} | ${m.requests} |`);
    lines.push("");
  }
  if (report.errors.top.length) {
    lines.push(`Top errors (${report.errors.top.length} of ${report.errors.groups} group(s)):`, "",
      "| count | share | kind | tool | recorded message |", "|---:|---:|---|---|---|");
    for (const g of report.errors.top) {
      lines.push(`| ${g.count} | ${pct(g.share)} | ${cell(g.kind)} | ${cell(g.tool)} | ` +
        `${cell(g.message ?? "(no error message recorded)")} |`);
    }
    lines.push("");
  }
  lines.push("Coverage:", "");
  for (const line of coverageLines(report)) lines.push(`- ${line}`);
  lines.push("", "_Read-only aggregate; hash chains are not verified here — run `agent-ledger doctor` for integrity._", "");
  return lines.join("\n");
}
