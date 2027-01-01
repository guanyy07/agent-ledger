import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { canonical, hashValue } from "./hash.js";
import { isToolError } from "./oracle.js";
import { isWriteTool } from "./policy.js";
import type { LedgerEvent, Policy, RunStatus } from "./types.js";

/**
 * Trajectory diff (the "forkpoint + drift" layer).
 *
 * Two runs are aligned on the identity of their *observable* events
 * (tool calls/results, LLM turns) with an LCS alignment, then each aligned
 * or unaligned step is classified. The headline answer is the **first fork
 * point**: the earliest seq where the candidate stopped following the
 * baseline, and whether that fork involved a write (FATAL for CI gating).
 */

export type DriftKind = "identical" | "arg-drift" | "output-drift" | "added" | "removed" | "order-drift";
export type Severity = "ok" | "warn" | "fatal";

export interface DiffEntry {
  kind: DriftKind;
  severity: Severity;
  tool?: string;
  baselineSeq?: number;
  candidateSeq?: number;
  detail: string;
}

export interface RunDiff {
  identical: boolean;
  firstFork?: DiffEntry;
  entries: DiffEntry[];
  summary: Record<DriftKind, number> & { fatal: number; warn: number };
  /** Signal-gate style rollup: a 0..1 health score plus named signals. */
  signals: { score: number; notes: string[] };
}

const OBSERVABLE = new Set(["tool.call", "tool.result", "llm.request", "llm.response"]);

function identity(e: LedgerEvent): string {
  // A call's identity is tool+args; a result's identity is tool only (its
  // payload is compared as output, so output drift stays alignable).
  if (e.kind === "tool.call") return `tool.call:${e.tool}:${hashValue(e.data.args ?? {})}`;
  if (e.kind === "tool.result") return `tool.result:${e.tool}`;
  return `${e.kind}:${hashValue(e.data)}`;
}

function payload(e: LedgerEvent): string {
  return canonical(e.kind === "tool.call" ? (e.data.args ?? {}) : e.data);
}

/** LCS alignment returning pairs of indices (i in a, j in b). */
export function align(a: string[], b: string[]): Array<[number, number]> {
  const n = a.length, m = b.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--)
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const pairs: Array<[number, number]> = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { pairs.push([i, j]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) i++;
    else j++;
  }
  return pairs;
}

export function diffRuns(baseline: LedgerEvent[], candidate: LedgerEvent[], policy?: Policy): RunDiff {
  const a = baseline.filter((e) => OBSERVABLE.has(e.kind));
  const b = candidate.filter((e) => OBSERVABLE.has(e.kind));
  const pairs = align(a.map(identity), b.map(identity));
  const matchedA = new Set(pairs.map(([i]) => i));
  const matchedB = new Set(pairs.map(([, j]) => j));
  const entries: DiffEntry[] = [];

  const sev = (tool: string | undefined, kind: DriftKind): Severity => {
    if (kind === "identical") return "ok";
    if (tool && isWriteTool(tool, policy)) return "fatal";
    return "warn";
  };

  for (const [i, j] of pairs) {
    const ea = a[i], eb = b[j];
    if (payload(ea) === payload(eb)) {
      entries.push({ kind: "identical", severity: "ok", tool: ea.tool, baselineSeq: ea.seq, candidateSeq: eb.seq, detail: `${ea.kind} ${ea.tool ?? ""} identical`.trim() });
    } else {
      const kind: DriftKind = ea.kind === "tool.call" ? "arg-drift" : "output-drift";
      entries.push({ kind, severity: sev(ea.tool, kind), tool: ea.tool, baselineSeq: ea.seq, candidateSeq: eb.seq, detail: `${ea.kind} ${ea.tool ?? ""} payload differs`.trim() });
    }
  }
  // Unmatched baseline events: removed — unless the same identity exists in
  // the candidate at a different position (order drift, not removal).
  const bIds = new Map<string, number>();
  b.forEach((e, j) => { if (!matchedB.has(j)) bIds.set(identity(e), j); });
  a.forEach((e, i) => {
    if (matchedA.has(i)) return;
    const j = bIds.get(identity(e));
    if (j !== undefined) {
      entries.push({ kind: "order-drift", severity: sev(e.tool, "order-drift"), tool: e.tool, baselineSeq: e.seq, candidateSeq: b[j].seq, detail: `${e.kind} ${e.tool ?? ""} moved`.trim() });
      matchedB.add(j);
    } else if (e.kind === "tool.call") {
      // A baseline call with same tool but different args in candidate is
      // arg-drift; handled below via candidate scan. Default: removed.
      entries.push({ kind: "removed", severity: sev(e.tool, "removed"), tool: e.tool, baselineSeq: e.seq, detail: `${e.kind} ${e.tool ?? ""} present in baseline only`.trim() });
    } else {
      entries.push({ kind: "removed", severity: sev(e.tool, "removed"), tool: e.tool, baselineSeq: e.seq, detail: `${e.kind} ${e.tool ?? ""} present in baseline only`.trim() });
    }
  });
  b.forEach((e, j) => {
    if (matchedB.has(j)) return;
    // Same-tool call with different args = arg-drift against the removed one.
    const removedIdx = entries.findIndex((x) => x.kind === "removed" && x.tool === e.tool && e.kind === "tool.call");
    if (removedIdx >= 0) {
      const r = entries[removedIdx];
      entries[removedIdx] = { kind: "arg-drift", severity: sev(e.tool, "arg-drift"), tool: e.tool, baselineSeq: r.baselineSeq, candidateSeq: e.seq, detail: `tool.call ${e.tool} arguments drifted` };
    } else {
      entries.push({ kind: "added", severity: sev(e.tool, "added"), tool: e.tool, candidateSeq: e.seq, detail: `${e.kind} ${e.tool ?? ""} present in candidate only`.trim() });
    }
  });

  entries.sort((x, y) => (x.baselineSeq ?? x.candidateSeq ?? 0) - (y.baselineSeq ?? y.candidateSeq ?? 0));
  const summary = { identical: 0, "arg-drift": 0, "output-drift": 0, added: 0, removed: 0, "order-drift": 0, fatal: 0, warn: 0 } as RunDiff["summary"];
  for (const e of entries) {
    summary[e.kind] += 1;
    if (e.severity === "fatal") summary.fatal += 1;
    if (e.severity === "warn") summary.warn += 1;
  }
  const firstFork = entries.find((e) => e.kind !== "identical");
  const total = Math.max(entries.length, 1);
  const score = Math.max(0, 1 - (summary.fatal * 1 + summary.warn * 0.34) / total);
  const notes: string[] = [];
  if (summary.fatal > 0) notes.push(`${summary.fatal} write-tool drift(s) — gate CI on this`);
  if (firstFork) notes.push(`first fork at baseline seq ${firstFork.baselineSeq ?? "—"} / candidate seq ${firstFork.candidateSeq ?? "—"} (${firstFork.kind})`);
  if (!firstFork) notes.push("trajectories identical at the I/O boundary");
  return { identical: !firstFork, firstFork, entries, summary, signals: { score: Number(score.toFixed(3)), notes } };
}

export function diffToMarkdown(diff: RunDiff, title = "agent-ledger diff"): string {
  const lines = [`## ${title}`, ""];
  lines.push(diff.identical ? "✅ Trajectories identical." : `⚠️ First fork: **${diff.firstFork!.kind}** — ${diff.firstFork!.detail} (severity: ${diff.firstFork!.severity})`);
  lines.push("", `Signal score: **${diff.signals.score}** · fatal: ${diff.summary.fatal} · warn: ${diff.summary.warn}`, "");
  lines.push("| kind | severity | tool | baseline seq | candidate seq | detail |", "|---|---|---|---|---|---|");
  for (const e of diff.entries) {
    lines.push(`| ${e.kind} | ${e.severity} | ${e.tool ?? ""} | ${e.baselineSeq ?? ""} | ${e.candidateSeq ?? ""} | ${e.detail} |`);
  }
  return lines.join("\n") + "\n";
}

// ---------------------------------------------------------------------------
// Run comparison (`agent-ledger diff <a> <b>`, ROADMAP 0.7): the trajectory
// diff above, plus a run-level summary of both sides read straight from the
// store. Read-only by construction, like doctor/stats: it never constructs
// a LedgerStore/LedgerIndex (both create directories/files), never writes
// anything, and comparing runs in a missing store does not create it — the
// runs are simply not found.
//
// Honest boundaries, pinned down:
// - Only recorded fields are compared: meta (name/status/createdAt/
//   parentRunId/forkedAtSeq/labels/eventCount) and event kind/ts/tool plus
//   the payload shapes recorders write (tool.result failure shapes via the
//   oracle definition, llm.request data.model, llm.response data.error /
//   data.status, run.finished data.ok). Ledger events carry no normalised
//   token-usage or cost field, so neither is compared
//   (`coverage.notRecorded`) instead of parsing provider payloads.
// - Alignment is the trajectory diff's: LCS over *observable* events
//   (tool.call/tool.result/llm.request/llm.response), identity =
//   kind+tool+args-hash for calls, kind+tool for results (payload compared
//   as output), kind+payload-hash for LLM turns. Non-observable events
//   (policy decisions, approvals, checkpoints, notes, lifecycle) are not
//   aligned; they still show up in the per-kind counts/deltas.
// - `commonPrefix` is a separate, stricter notion: the longest leading run
//   of events (all kinds, in log order) whose kind, tool and canonical
//   data match. ts/hash/prevHash/runId are excluded — a fork re-chains its
//   copied prefix under a new runId, and a rerun at a later wall-clock time
//   is still the same recorded action. For a fork vs its parent this ends
//   exactly where `fork.created` (candidate) meets whatever the parent did
//   next; `relationship.forkedAtSeq` is the recorded fork point from meta.
// - Relationship is judged from the recorded `parentRunId` fields only
//   (same run / direct fork either way / siblings sharing a recorded
//   parent / none recorded). Deeper ancestry is not inferred — that would
//   mean reading runs the caller did not name.
// - Duration is first `run.started` (for forks, `fork.created` — the copied
//   prefix's start is the parent's) to the last `run.finished` *after* that
//   start in log order, so an unfinished fork does not inherit its parent's
//   finish from the copied prefix. Missing start/finish, unparseable
//   timestamps, or finish-before-start yield `durationMs: null` with a
//   named reason, never a guessed number; `finishedOk` is the recorded
//   `data.ok` of that same finish event (null when none/unrecorded).
// - A named run that cannot be read is an error, not a half-report:
//   missing run -> `run not found: <id>` (same as the store), corrupt
//   meta/events -> an error naming the run and line. Meta/log disagreement
//   that still allows a faithful comparison (meta runId/eventCount vs the
//   directory/log, unknown status, events naming another runId, unparseable
//   ts, unnamed tool events, llm.request without a model) is reported in
//   `warnings` and per-run `coverage`, never silently normalised away.
// - Comparison does not verify hash chains — that is doctor's job
//   (`coverage.hashChainVerified: false`). It compares the record as
//   written; run doctor/verify for integrity.
// ---------------------------------------------------------------------------

export interface CompareOptions {
  /** Policy for write-tool drift severity (same as diffRuns). */
  policy?: Policy;
  /** Clock override (tests); defaults to Date.now(). */
  now?: number;
}

export type DurationUnavailableReason =
  | "missing-start" | "missing-finish" | "invalid-timestamp" | "finish-before-start";

export interface RunSummary {
  /** Directory name — the id the caller asked for. */
  runId: string;
  /** meta.json's own runId, or null when unrecorded/non-string. */
  metaRunId: string | null;
  name: string | null;
  /** Known status, or "unknown" (see recordedStatus for what meta said). */
  status: RunStatus | "unknown";
  recordedStatus: string | null;
  createdAt: string | null;
  parentRunId: string | null;
  forkedAtSeq: number | null;
  /** Recorded string labels (non-string values are dropped + warned). */
  labels: Record<string, string>;
  /** meta.eventCount as recorded, or null; compare with `events`. */
  metaEventCount: number | null;
  /** Events actually read from events.jsonl. */
  events: number;
  /** tool.call/tool.result/llm.request/llm.response — the aligned subset. */
  observableEvents: number;
  startedAt: string | null;
  finishedAt: string | null;
  durationMs: number | null;
  durationUnavailableReason: DurationUnavailableReason | null;
  /** Recorded data.ok of the finish event used above, else null. */
  finishedOk: boolean | null;
  toolCalls: number;
  toolResults: number;
  /** Failed tool.result events (oracle isToolError definition). */
  toolFailures: number;
  /** Subset of failures recorded as policy/approval denials. */
  toolDenied: number;
  llmRequests: number;
  llmResponses: number;
  /** Error events, same definition as stats (failed tool.result,
   *  llm.response with recorded error or HTTP status >= 400,
   *  run.finished with data.ok === false). */
  errors: number;
  coverage: {
    unnamedToolCalls: number;
    unnamedToolResults: number;
    llmRequestsWithoutModel: number;
    eventsWithInvalidTs: number;
    /** Events whose recorded runId names a different run. */
    eventsWithForeignRunId: number;
  };
}

export type RunRelationshipKind =
  | "same-run"
  | "candidate-fork-of-baseline"
  | "baseline-fork-of-candidate"
  | "siblings"
  | "none-recorded";

export interface CountComparison {
  baseline: number;
  candidate: number;
  /** candidate - baseline. */
  delta: number;
}

export interface ToolComparison {
  tool: string;
  baseline: { calls: number; results: number; failures: number; denied: number };
  candidate: { calls: number; results: number; failures: number; denied: number };
  delta: { calls: number; results: number; failures: number; denied: number };
}

/**
 * The full comparison. Extends RunDiff: `identical`/`firstFork`/`entries`/
 * `summary`/`signals` are the trajectory diff, so the CLI's JSON output is
 * a superset of what `diff` printed before run summaries existed.
 */
export interface RunComparison extends RunDiff {
  root: string;
  generatedAt: string;
  baseline: RunSummary;
  candidate: RunSummary;
  relationship: {
    kind: RunRelationshipKind;
    /** Recorded fork point for a direct fork, else null. */
    forkedAtSeq: number | null;
    /** Shared recorded parent for siblings, else null. */
    commonParentRunId: string | null;
    detail: string;
  };
  commonPrefix: {
    /** Leading events (all kinds) with equal kind/tool/canonical data. */
    events: number;
    basis: string;
    baselineLastSeq: number | null;
    candidateLastSeq: number | null;
    /** First event after the common prefix on each side (null = log ended
     *  inside the prefix); null overall when both logs end together. */
    divergence: {
      baseline: { seq: number | null; kind: string; tool: string | null } | null;
      candidate: { seq: number | null; kind: string; tool: string | null } | null;
    } | null;
  };
  /** candidate - baseline; durationMs is null unless both sides have one. */
  deltas: {
    events: number;
    observableEvents: number;
    toolCalls: number;
    toolResults: number;
    toolFailures: number;
    toolDenied: number;
    llmRequests: number;
    llmResponses: number;
    errors: number;
    durationMs: number | null;
    statusChanged: boolean;
    /** Null when either side has no recorded finish outcome. */
    finishedOkChanged: boolean | null;
  };
  eventsByKind: Array<{ kind: string } & CountComparison>;
  tools: ToolComparison[];
  /** llm.request counts by recorded data.model. */
  models: Array<{ model: string } & CountComparison>;
  labelChanges: Array<{ key: string; baseline: string | null; candidate: string | null }>;
  coverage: {
    alignment: string;
    durationBasis: string;
    hashChainVerified: false;
    /** No normalised field recorded in ledger events; never invented. */
    notRecorded: string[];
  };
  warnings: string[];
}

const RUN_STATUSES = new Set<string>(["running", "finished", "failed", "forked"]);
const ALIGNMENT_BASIS =
  "LCS over observable events (tool.call/tool.result/llm.request/llm.response); " +
  "identity kind+tool+args-hash for calls, kind+tool for results, kind+payload-hash " +
  "for LLM turns; non-observable events are counted per kind, not aligned";
const DURATION_BASIS =
  "first run.started (fork.created for forks) -> last run.finished after it, event ts";
const COMMON_PREFIX_BASIS =
  "leading events with equal kind, tool and canonical data (ts/hash/runId excluded)";

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);

const strOrNull = (v: unknown): string | null =>
  typeof v === "string" && v ? v : null;

const parseTs = (v: unknown): number | null => {
  if (typeof v !== "string") return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : null;
};

const seqOf = (e: LedgerEvent): number | null =>
  typeof e.seq === "number" && Number.isFinite(e.seq) ? e.seq : null;

/** Error-event definition, kept identical to stats (see RunSummary.errors). */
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
  summary: RunSummary;
  events: LedgerEvent[];
  kindCounts: Map<string, number>;
  toolCounts: Map<string, ToolComparison["baseline"]>;
  modelCounts: Map<string, number>;
  warnings: string[];
}

/** Read one named run read-only; throws (never half-reads) on any problem. */
function readRunForCompare(root: string, runId: string, role: string): ReadRun {
  // Same id alphabet as the store, plus "." / ".." refused explicitly:
  // the store's regex alone would let ".." escape runs/.
  if (!/^[A-Za-z0-9._-]+$/.test(runId) || runId === "." || runId === "..") {
    throw new Error(`invalid run id: ${runId}`);
  }
  const dir = join(root, "runs", runId);
  const metaPath = join(dir, "meta.json");
  if (!existsSync(metaPath)) throw new Error(`run not found: ${runId}`);
  let meta: Record<string, unknown>;
  try {
    const raw: unknown = JSON.parse(readFileSync(metaPath, "utf8"));
    if (!isObj(raw)) throw new Error("meta.json is not an object");
    meta = raw;
  } catch (err) {
    throw new Error(`run ${runId}: meta.json unreadable: ${err instanceof Error ? err.message : String(err)}`);
  }
  const schemaVersion = typeof meta.schemaVersion === "number" ? meta.schemaVersion : 1;
  if (schemaVersion > 1) {
    throw new Error(`run ${runId}: unsupported ledger schemaVersion ${schemaVersion} (this build reads <= 1)`);
  }
  const eventsPath = join(dir, "events.jsonl");
  if (!existsSync(eventsPath)) throw new Error(`run ${runId}: events.jsonl missing`);
  const events: LedgerEvent[] = [];
  const lines = readFileSync(eventsPath, "utf8").split("\n").filter((l) => l.trim().length > 0);
  for (let i = 0; i < lines.length; i++) {
    let value: unknown;
    try { value = JSON.parse(lines[i]); }
    catch { throw new Error(`corrupt event log ${runId} line ${i + 1}`); }
    if (!isObj(value) || typeof value.kind !== "string" || !value.kind) {
      throw new Error(`corrupt event log ${runId} line ${i + 1}: not an event object with a kind`);
    }
    events.push({
      ...(value as unknown as LedgerEvent),
      ts: typeof value.ts === "string" ? value.ts : "",
      data: isObj(value.data) ? value.data : {},
      tool: typeof value.tool === "string" && value.tool ? value.tool : undefined,
    });
  }

  const warnings: string[] = [];
  const metaRunId = strOrNull(meta.runId);
  if (metaRunId !== runId) {
    warnings.push(`${role} meta.json runId ${metaRunId === null ? "is unrecorded" : `"${metaRunId}"`} ` +
      `does not match directory "${runId}"`);
  }
  const recordedStatus = strOrNull(meta.status);
  const status: RunSummary["status"] =
    recordedStatus !== null && RUN_STATUSES.has(recordedStatus)
      ? recordedStatus as RunStatus : "unknown";
  if (status === "unknown") {
    warnings.push(`${role} meta.json status ${recordedStatus === null ? "is unrecorded" : `"${recordedStatus}" is not a known status`}`);
  }
  const metaEventCount =
    typeof meta.eventCount === "number" && Number.isFinite(meta.eventCount) ? meta.eventCount : null;
  if (metaEventCount === null) warnings.push(`${role} meta.json records no numeric eventCount`);
  else if (metaEventCount !== events.length) {
    warnings.push(`${role} meta.json eventCount ${metaEventCount} != ${events.length} events read (run doctor)`);
  }
  const labels: Record<string, string> = {};
  let droppedLabels = 0;
  if (isObj(meta.labels)) {
    for (const [k, v] of Object.entries(meta.labels)) {
      if (typeof v === "string") labels[k] = v;
      else droppedLabels += 1;
    }
  }
  if (droppedLabels) warnings.push(`${role} meta.json has ${droppedLabels} non-string label value(s), dropped`);

  const parentRunId = strOrNull(meta.parentRunId);
  const forkedAtSeq =
    typeof meta.forkedAtSeq === "number" && Number.isInteger(meta.forkedAtSeq) && meta.forkedAtSeq >= 0
      ? meta.forkedAtSeq : null;

  // Duration / finish outcome (see header for the after-start rule).
  const startIdx = events.findIndex((e) => e.kind === (parentRunId ? "fork.created" : "run.started"));
  let finishIdx = -1;
  for (let i = events.length - 1; i >= 0; i--) {
    if (events[i].kind === "run.finished" && (startIdx < 0 || i > startIdx)) { finishIdx = i; break; }
  }
  const start = startIdx >= 0 ? events[startIdx] : undefined;
  const finish = finishIdx >= 0 ? events[finishIdx] : undefined;
  let durationMs: number | null = null;
  let durationUnavailableReason: DurationUnavailableReason | null = null;
  if (!start) durationUnavailableReason = "missing-start";
  else if (!finish) durationUnavailableReason = "missing-finish";
  else {
    const startMs = parseTs(start.ts);
    const finishMs = parseTs(finish.ts);
    if (startMs === null || finishMs === null) durationUnavailableReason = "invalid-timestamp";
    else if (finishMs < startMs) durationUnavailableReason = "finish-before-start";
    else durationMs = finishMs - startMs;
  }

  const kindCounts = new Map<string, number>();
  const toolCounts = new Map<string, ToolComparison["baseline"]>();
  const modelCounts = new Map<string, number>();
  const summary: RunSummary = {
    runId, metaRunId,
    name: strOrNull(meta.name),
    status, recordedStatus,
    createdAt: strOrNull(meta.createdAt),
    parentRunId, forkedAtSeq, labels, metaEventCount,
    events: events.length,
    observableEvents: events.filter((e) => OBSERVABLE.has(e.kind)).length,
    startedAt: start ? strOrNull(start.ts) : null,
    finishedAt: finish ? strOrNull(finish.ts) : null,
    durationMs, durationUnavailableReason,
    finishedOk: finish && typeof finish.data.ok === "boolean" ? finish.data.ok : null,
    toolCalls: 0, toolResults: 0, toolFailures: 0, toolDenied: 0,
    llmRequests: 0, llmResponses: 0, errors: 0,
    coverage: {
      unnamedToolCalls: 0, unnamedToolResults: 0, llmRequestsWithoutModel: 0,
      eventsWithInvalidTs: 0, eventsWithForeignRunId: 0,
    },
  };
  for (const e of events) {
    kindCounts.set(e.kind, (kindCounts.get(e.kind) ?? 0) + 1);
    if (parseTs(e.ts) === null) summary.coverage.eventsWithInvalidTs += 1;
    if (e.runId !== runId) summary.coverage.eventsWithForeignRunId += 1;
    if (isErrorEvent(e)) summary.errors += 1;
    if (e.kind === "tool.call" || e.kind === "tool.result") {
      const failed = e.kind === "tool.result" && isToolError(e);
      if (e.kind === "tool.call") summary.toolCalls += 1;
      else {
        summary.toolResults += 1;
        if (failed) {
          summary.toolFailures += 1;
          if (e.data.denied === true) summary.toolDenied += 1;
        }
      }
      if (!e.tool) {
        if (e.kind === "tool.call") summary.coverage.unnamedToolCalls += 1;
        else summary.coverage.unnamedToolResults += 1;
      } else {
        let t = toolCounts.get(e.tool);
        if (!t) { t = { calls: 0, results: 0, failures: 0, denied: 0 }; toolCounts.set(e.tool, t); }
        if (e.kind === "tool.call") t.calls += 1;
        else {
          t.results += 1;
          if (failed) {
            t.failures += 1;
            if (e.data.denied === true) t.denied += 1;
          }
        }
      }
    }
    if (e.kind === "llm.request") {
      summary.llmRequests += 1;
      if (typeof e.data.model === "string" && e.data.model) {
        modelCounts.set(e.data.model, (modelCounts.get(e.data.model) ?? 0) + 1);
      } else summary.coverage.llmRequestsWithoutModel += 1;
    }
    if (e.kind === "llm.response") summary.llmResponses += 1;
  }
  const cov = summary.coverage;
  if (cov.eventsWithForeignRunId) {
    warnings.push(`${role} log has ${cov.eventsWithForeignRunId} event(s) naming a different runId (run doctor)`);
  }
  if (cov.eventsWithInvalidTs) warnings.push(`${role} log has ${cov.eventsWithInvalidTs} event(s) with unparseable ts`);
  if (cov.unnamedToolCalls || cov.unnamedToolResults) {
    warnings.push(`${role} log has tool events without a recorded tool name (not attributed): ` +
      `${cov.unnamedToolCalls} call(s), ${cov.unnamedToolResults} result(s)`);
  }
  if (cov.llmRequestsWithoutModel) {
    warnings.push(`${role} log has ${cov.llmRequestsWithoutModel}/${summary.llmRequests} llm.request event(s) without a recorded model`);
  }
  return { summary, events, kindCounts, toolCounts, modelCounts, warnings };
}

/**
 * Compare two recorded runs in a store, read-only (see header). Accepts a
 * root path or anything with a `root` (e.g. a LedgerStore — note
 * constructing one creates directories; pass a path for a purely read-only
 * comparison). Throws when either named run is missing or unreadable.
 */
export function compareRuns(
  rootOrStore: string | { root: string },
  baselineRunId: string,
  candidateRunId: string,
  opts: CompareOptions = {},
): RunComparison {
  const root = typeof rootOrStore === "string" ? rootOrStore : rootOrStore.root;
  const base = readRunForCompare(root, baselineRunId, "baseline");
  const cand = readRunForCompare(root, candidateRunId, "candidate");
  const trajectory = diffRuns(base.events, cand.events, opts.policy);
  const b = base.summary;
  const c = cand.summary;

  let relationship: RunComparison["relationship"];
  if (baselineRunId === candidateRunId) {
    relationship = { kind: "same-run", forkedAtSeq: null, commonParentRunId: null,
      detail: "both sides name the same run" };
  } else if (c.parentRunId === baselineRunId) {
    relationship = { kind: "candidate-fork-of-baseline", forkedAtSeq: c.forkedAtSeq,
      commonParentRunId: null,
      detail: `candidate is a recorded fork of baseline${c.forkedAtSeq === null ? "" : ` at seq ${c.forkedAtSeq}`}` };
  } else if (b.parentRunId === candidateRunId) {
    relationship = { kind: "baseline-fork-of-candidate", forkedAtSeq: b.forkedAtSeq,
      commonParentRunId: null,
      detail: `baseline is a recorded fork of candidate${b.forkedAtSeq === null ? "" : ` at seq ${b.forkedAtSeq}`}` };
  } else if (b.parentRunId !== null && b.parentRunId === c.parentRunId) {
    relationship = { kind: "siblings", forkedAtSeq: null, commonParentRunId: b.parentRunId,
      detail: `both record parent ${b.parentRunId} (forked at seq ${b.forkedAtSeq ?? "—"} / ${c.forkedAtSeq ?? "—"})` };
  } else {
    relationship = { kind: "none-recorded", forkedAtSeq: null, commonParentRunId: null,
      detail: "no direct fork relationship in the recorded parentRunId fields (deeper ancestry is not inferred)" };
  }

  // Common prefix over all events (see header for the equality basis).
  const prefixKey = (e: LedgerEvent): string => `${e.kind}\0${e.tool ?? ""}\0${canonical(e.data)}`;
  let prefix = 0;
  while (prefix < base.events.length && prefix < cand.events.length
    && prefixKey(base.events[prefix]) === prefixKey(cand.events[prefix])) prefix += 1;
  const divergenceSide = (events: LedgerEvent[]) => {
    const e = events[prefix];
    return e ? { seq: seqOf(e), kind: e.kind, tool: e.tool ?? null } : null;
  };
  const divergence = prefix === base.events.length && prefix === cand.events.length
    ? null
    : { baseline: divergenceSide(base.events), candidate: divergenceSide(cand.events) };

  const countRows = <T extends string>(baseMap: Map<T, number>, candMap: Map<T, number>) =>
    [...new Set([...baseMap.keys(), ...candMap.keys()])]
      .map((key) => {
        const baseline = baseMap.get(key) ?? 0;
        const candidate = candMap.get(key) ?? 0;
        return { key, baseline, candidate, delta: candidate - baseline };
      })
      .sort((x, y) => Math.abs(y.delta) - Math.abs(x.delta)
        || (y.baseline + y.candidate) - (x.baseline + x.candidate)
        || x.key.localeCompare(y.key));

  const zeroTool = { calls: 0, results: 0, failures: 0, denied: 0 };
  const tools: ToolComparison[] = [...new Set([...base.toolCounts.keys(), ...cand.toolCounts.keys()])]
    .map((tool) => {
      const baseline = base.toolCounts.get(tool) ?? { ...zeroTool };
      const candidate = cand.toolCounts.get(tool) ?? { ...zeroTool };
      return {
        tool, baseline, candidate,
        delta: {
          calls: candidate.calls - baseline.calls,
          results: candidate.results - baseline.results,
          failures: candidate.failures - baseline.failures,
          denied: candidate.denied - baseline.denied,
        },
      };
    })
    .sort((x, y) => Math.abs(y.delta.calls) - Math.abs(x.delta.calls)
      || (y.baseline.calls + y.candidate.calls) - (x.baseline.calls + x.candidate.calls)
      || x.tool.localeCompare(y.tool));

  const labelKeys = [...new Set([...Object.keys(b.labels), ...Object.keys(c.labels)])].sort();
  const labelChanges = labelKeys
    .filter((key) => (b.labels[key] ?? null) !== (c.labels[key] ?? null))
    .map((key) => ({ key, baseline: b.labels[key] ?? null, candidate: c.labels[key] ?? null }));

  return {
    ...trajectory,
    root,
    generatedAt: new Date(opts.now ?? Date.now()).toISOString(),
    baseline: b,
    candidate: c,
    relationship,
    commonPrefix: {
      events: prefix,
      basis: COMMON_PREFIX_BASIS,
      baselineLastSeq: prefix > 0 ? seqOf(base.events[prefix - 1]) : null,
      candidateLastSeq: prefix > 0 ? seqOf(cand.events[prefix - 1]) : null,
      divergence,
    },
    deltas: {
      events: c.events - b.events,
      observableEvents: c.observableEvents - b.observableEvents,
      toolCalls: c.toolCalls - b.toolCalls,
      toolResults: c.toolResults - b.toolResults,
      toolFailures: c.toolFailures - b.toolFailures,
      toolDenied: c.toolDenied - b.toolDenied,
      llmRequests: c.llmRequests - b.llmRequests,
      llmResponses: c.llmResponses - b.llmResponses,
      errors: c.errors - b.errors,
      durationMs: b.durationMs !== null && c.durationMs !== null
        ? c.durationMs - b.durationMs : null,
      statusChanged: b.status !== c.status,
      finishedOkChanged: b.finishedOk === null || c.finishedOk === null
        ? null : b.finishedOk !== c.finishedOk,
    },
    eventsByKind: countRows(base.kindCounts, cand.kindCounts)
      .map(({ key, ...rest }) => ({ kind: key, ...rest })),
    tools,
    models: countRows(base.modelCounts, cand.modelCounts)
      .map(({ key, ...rest }) => ({ model: key, ...rest })),
    labelChanges,
    coverage: {
      alignment: ALIGNMENT_BASIS,
      durationBasis: DURATION_BASIS,
      hashChainVerified: false,
      notRecorded: ["token usage", "cost"],
    },
    warnings: [...base.warnings, ...cand.warnings],
  };
}

const signed = (n: number): string => (n > 0 ? `+${n}` : `${n}`);

const fmtDuration = (ms: number | null): string => {
  if (ms === null) return "n/a";
  const sign = ms < 0 ? "-" : "";
  const abs = Math.abs(ms);
  if (abs < 1_000) return `${sign}${Math.round(abs)}ms`;
  if (abs < 60_000) return `${sign}${(abs / 1_000).toFixed(1)}s`;
  return `${sign}${(abs / 60_000).toFixed(1)}m`;
};

const durationLabel = (s: RunSummary): string =>
  s.durationMs !== null ? fmtDuration(s.durationMs) : `n/a (${s.durationUnavailableReason})`;

const okLabel = (v: boolean | null): string => (v === null ? "n/a" : v ? "ok" : "not ok");

function relationshipLine(r: RunComparison): string {
  return `relationship: ${r.relationship.kind} — ${r.relationship.detail}`;
}

function commonPrefixLine(r: RunComparison): string {
  const p = r.commonPrefix;
  const head = `common prefix: ${p.events} event(s)` +
    (p.events > 0 ? ` (through baseline seq ${p.baselineLastSeq ?? "—"} / candidate seq ${p.candidateLastSeq ?? "—"})` : "");
  if (!p.divergence) return `${head}; logs end together`;
  const side = (s: { seq: number | null; kind: string; tool: string | null } | null): string =>
    s ? `${s.kind}${s.tool ? ` ${s.tool}` : ""} at seq ${s.seq ?? "—"}` : "(log ended)";
  return `${head}; then baseline ${side(p.divergence.baseline)} vs candidate ${side(p.divergence.candidate)}`;
}

/** Human-readable comparison (CLI `--text`). */
export function comparisonToText(r: RunComparison): string {
  const b = r.baseline;
  const c = r.candidate;
  const lines = [
    `agent-ledger diff — ${b.runId} (baseline) vs ${c.runId} (candidate)`,
    relationshipLine(r),
    commonPrefixLine(r),
    r.identical
      ? "trajectory: identical at the I/O boundary"
      : `trajectory: first fork ${r.firstFork!.kind} — ${r.firstFork!.detail} ` +
        `(severity ${r.firstFork!.severity}); signal score ${r.signals.score} · ` +
        `fatal ${r.summary.fatal} · warn ${r.summary.warn}`,
    "",
    `baseline:  ${b.name ?? "(unnamed)"} · status ${b.status} · finished ${okLabel(b.finishedOk)} · ` +
      `duration ${durationLabel(b)} · events ${b.events} (${b.observableEvents} observable)`,
    `candidate: ${c.name ?? "(unnamed)"} · status ${c.status} · finished ${okLabel(c.finishedOk)} · ` +
      `duration ${durationLabel(c)} · events ${c.events} (${c.observableEvents} observable)`,
    `deltas (candidate - baseline): events ${signed(r.deltas.events)} · ` +
      `tool calls ${signed(r.deltas.toolCalls)} · tool failures ${signed(r.deltas.toolFailures)} · ` +
      `llm requests ${signed(r.deltas.llmRequests)} · errors ${signed(r.deltas.errors)} · ` +
      `duration ${r.deltas.durationMs === null ? "n/a" : signed(r.deltas.durationMs) + "ms"}`,
  ];
  const changedKinds = r.eventsByKind.filter((k) => k.delta !== 0);
  if (changedKinds.length) {
    lines.push("", "event kinds changed:");
    for (const k of changedKinds) {
      lines.push(`  ${k.kind.padEnd(20)} ${k.baseline} -> ${k.candidate} (${signed(k.delta)})`);
    }
  }
  if (r.tools.length) {
    lines.push("", "tools (calls/results/failures, baseline -> candidate):");
    for (const t of r.tools) {
      lines.push(`  ${t.tool.padEnd(24)} ${t.baseline.calls}/${t.baseline.results}/${t.baseline.failures} -> ` +
        `${t.candidate.calls}/${t.candidate.results}/${t.candidate.failures}` +
        (t.delta.denied ? ` · denied ${signed(t.delta.denied)}` : ""));
    }
  }
  const changedModels = r.models.filter((m) => m.delta !== 0);
  if (changedModels.length) {
    lines.push("", "llm.request by recorded model changed:");
    for (const m of changedModels) {
      lines.push(`  ${m.model.padEnd(24)} ${m.baseline} -> ${m.candidate} (${signed(m.delta)})`);
    }
  }
  if (r.labelChanges.length) {
    lines.push("", "label changes:");
    for (const l of r.labelChanges) {
      lines.push(`  ${l.key}: ${l.baseline ?? "(absent)"} -> ${l.candidate ?? "(absent)"}`);
    }
  }
  const drift = r.entries.filter((e) => e.kind !== "identical");
  if (drift.length) {
    lines.push("", "drift entries:");
    for (const e of drift) {
      lines.push(`  ${e.kind} (${e.severity}) baseline seq ${e.baselineSeq ?? "—"} / ` +
        `candidate seq ${e.candidateSeq ?? "—"}: ${e.detail}`);
    }
  }
  if (r.warnings.length) {
    lines.push("", "warnings:");
    for (const w of r.warnings) lines.push(`  ${w}`);
  }
  lines.push("", `alignment: ${r.coverage.alignment}.`,
    `not compared (no normalised field recorded in ledger events): ${r.coverage.notRecorded.join(", ")}.`,
    "diff is read-only and does not verify hash chains — run doctor for integrity.");
  return lines.join("\n") + "\n";
}

const mdCell = (v: unknown): string =>
  String(v ?? "—").replace(/\|/g, "\\|").replace(/\n/g, " ");

/** Markdown comparison (CLI `--md`), for PRs / incident notes. */
export function comparisonToMarkdown(r: RunComparison): string {
  const b = r.baseline;
  const c = r.candidate;
  const lines = [
    `## agent-ledger diff: ${mdCell(b.runId)} vs ${mdCell(c.runId)}`,
    "",
    `${relationshipLine(r)}. ${commonPrefixLine(r)}.`,
    "",
    "| metric | baseline | candidate | delta |",
    "|---|---|---|---|",
    `| name | ${mdCell(b.name)} | ${mdCell(c.name)} | |`,
    `| status | ${b.status} | ${c.status} | ${r.deltas.statusChanged ? "changed" : "—"} |`,
    `| finished | ${okLabel(b.finishedOk)} | ${okLabel(c.finishedOk)} | ` +
      `${r.deltas.finishedOkChanged === null ? "n/a" : r.deltas.finishedOkChanged ? "changed" : "—"} |`,
    `| duration | ${durationLabel(b)} | ${durationLabel(c)} | ` +
      `${r.deltas.durationMs === null ? "n/a" : `${signed(r.deltas.durationMs)}ms`} |`,
    `| events (observable) | ${b.events} (${b.observableEvents}) | ${c.events} (${c.observableEvents}) | ${signed(r.deltas.events)} |`,
    `| tool calls / results / failures / denied | ${b.toolCalls}/${b.toolResults}/${b.toolFailures}/${b.toolDenied} | ` +
      `${c.toolCalls}/${c.toolResults}/${c.toolFailures}/${c.toolDenied} | ` +
      `${signed(r.deltas.toolCalls)}/${signed(r.deltas.toolResults)}/${signed(r.deltas.toolFailures)}/${signed(r.deltas.toolDenied)} |`,
    `| llm requests / responses | ${b.llmRequests}/${b.llmResponses} | ${c.llmRequests}/${c.llmResponses} | ` +
      `${signed(r.deltas.llmRequests)}/${signed(r.deltas.llmResponses)} |`,
    `| error events | ${b.errors} | ${c.errors} | ${signed(r.deltas.errors)} |`,
    "",
  ];
  const changedKinds = r.eventsByKind.filter((k) => k.delta !== 0);
  if (changedKinds.length) {
    lines.push("| event kind | baseline | candidate | delta |", "|---|---:|---:|---:|");
    for (const k of changedKinds) {
      lines.push(`| ${mdCell(k.kind)} | ${k.baseline} | ${k.candidate} | ${signed(k.delta)} |`);
    }
    lines.push("");
  }
  if (r.tools.length) {
    lines.push("| tool | calls | results | failures | denied |",
      "|---|---|---|---|---|");
    for (const t of r.tools) {
      const cell = (x: number, y: number) => `${x} -> ${y} (${signed(y - x)})`;
      lines.push(`| ${mdCell(t.tool)} | ${cell(t.baseline.calls, t.candidate.calls)} | ` +
        `${cell(t.baseline.results, t.candidate.results)} | ${cell(t.baseline.failures, t.candidate.failures)} | ` +
        `${cell(t.baseline.denied, t.candidate.denied)} |`);
    }
    lines.push("");
  }
  const changedModels = r.models.filter((m) => m.delta !== 0);
  if (changedModels.length) {
    lines.push("| model (llm.request) | baseline | candidate | delta |", "|---|---:|---:|---:|");
    for (const m of changedModels) {
      lines.push(`| ${mdCell(m.model)} | ${m.baseline} | ${m.candidate} | ${signed(m.delta)} |`);
    }
    lines.push("");
  }
  if (r.labelChanges.length) {
    lines.push("| label | baseline | candidate |", "|---|---|---|");
    for (const l of r.labelChanges) {
      lines.push(`| ${mdCell(l.key)} | ${mdCell(l.baseline ?? "(absent)")} | ${mdCell(l.candidate ?? "(absent)")} |`);
    }
    lines.push("");
  }
  if (r.warnings.length) {
    lines.push("Warnings:", "");
    for (const w of r.warnings) lines.push(`- ${w}`);
    lines.push("");
  }
  lines.push(diffToMarkdown(r, "trajectory alignment").trimEnd(), "",
    `_Alignment: ${r.coverage.alignment}. Duration basis: ${r.coverage.durationBasis}. ` +
    `Not compared (no normalised field recorded): ${r.coverage.notRecorded.join(", ")}. ` +
    "Read-only; hash chains are not verified here — run `agent-ledger doctor` for integrity._", "");
  return lines.join("\n");
}
