import { canonical, hashValue } from "./hash.js";
import { isWriteTool } from "./policy.js";
import type { LedgerEvent, Policy } from "./types.js";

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
