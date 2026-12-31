import { diffRuns, type RunDiff } from "./diff.js";
import { isWriteTool } from "./policy.js";
import type { LedgerEvent, Policy } from "./types.js";

/**
 * Replay matrix (ROADMAP 0.4): one baseline, N recorded variants
 * (model / prompt / policy), one table.
 *
 * This is a pure function over recorded runs — it never re-runs an agent.
 * Each variant is diffed against the same baseline with the usual
 * trajectory diff, so write drift stays `fatal` and the first fork point
 * is reported per variant. Rows keep input order; `rank` is a separate,
 * deterministic ordering (score desc, fatal asc, warn asc, label asc) so
 * ties never depend on insertion luck. Duplicate or empty labels fail
 * closed: a matrix whose rows cannot be told apart is worse than none.
 */

export interface MatrixVariant {
  /** Row label, e.g. "gpt-x/prompt-v2". Must be unique and non-empty. */
  label: string;
  events: LedgerEvent[];
  policy?: Policy;
}

export interface MatrixRow {
  label: string;
  runId: string;
  /** 1 = closest to baseline under the deterministic ordering above. */
  rank: number;
  identical: boolean;
  score: number;
  fatal: number;
  warn: number;
  summary: RunDiff["summary"];
  firstFork?: { kind: string; tool?: string; baselineSeq?: number; candidateSeq?: number; severity: string };
  events: number;
  toolCalls: number;
  writeCalls: number;
  notes: string[];
}

export interface ReplayMatrix {
  baselineRunId: string;
  baselineLabel: string;
  rows: MatrixRow[];
  /** Label of the rank-1 variant. */
  best?: string;
  totals: { variants: number; identical: number; fatal: number; warnOnly: number };
}

export function replayMatrix(
  baseline: LedgerEvent[],
  variants: MatrixVariant[],
  opts: { baselineLabel?: string; policy?: Policy } = {},
): ReplayMatrix {
  if (baseline.length === 0) throw new Error("replay matrix requires a non-empty baseline run");
  if (variants.length === 0) throw new Error("replay matrix requires at least one variant");
  const labels = new Set<string>();
  for (const v of variants) {
    const label = v.label?.trim();
    if (!label) throw new Error("replay matrix variant label must be non-empty");
    if (labels.has(label)) throw new Error(`duplicate replay matrix variant label: ${label}`);
    labels.add(label);
    if (!Array.isArray(v.events)) throw new Error(`replay matrix variant ${label} has no events array`);
  }

  const rows: MatrixRow[] = variants.map((v) => {
    const label = v.label.trim();
    const policy = v.policy ?? opts.policy;
    const diff = diffRuns(baseline, v.events, policy);
    const toolCalls = v.events.filter((e) => e.kind === "tool.call");
    return {
      label,
      runId: v.events[0]?.runId ?? "unknown",
      rank: 0, // filled below
      identical: diff.identical,
      score: diff.signals.score,
      fatal: diff.summary.fatal,
      warn: diff.summary.warn,
      summary: diff.summary,
      ...(diff.firstFork ? {
        firstFork: {
          kind: diff.firstFork.kind, tool: diff.firstFork.tool,
          baselineSeq: diff.firstFork.baselineSeq, candidateSeq: diff.firstFork.candidateSeq,
          severity: diff.firstFork.severity,
        },
      } : {}),
      events: v.events.length,
      toolCalls: toolCalls.length,
      writeCalls: toolCalls.filter((e) => e.tool && isWriteTool(e.tool, policy)).length,
      notes: diff.signals.notes,
    };
  });

  [...rows]
    .sort((a, b) =>
      b.score - a.score || a.fatal - b.fatal || a.warn - b.warn || a.label.localeCompare(b.label))
    .forEach((row, i) => { row.rank = i + 1; });

  return {
    baselineRunId: baseline[0]?.runId ?? "unknown",
    baselineLabel: opts.baselineLabel?.trim() || baseline[0]?.runId || "baseline",
    rows,
    best: rows.find((r) => r.rank === 1)?.label,
    totals: {
      variants: rows.length,
      identical: rows.filter((r) => r.identical).length,
      fatal: rows.filter((r) => r.fatal > 0).length,
      warnOnly: rows.filter((r) => r.fatal === 0 && r.warn > 0).length,
    },
  };
}

const cell = (v: unknown) => String(v ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");

export function matrixToMarkdown(matrix: ReplayMatrix, title = "agent-ledger replay matrix"): string {
  const lines = [`## ${title}`, ""];
  lines.push(`Baseline: **${cell(matrix.baselineLabel)}** (${cell(matrix.baselineRunId)}) · ` +
    `${matrix.totals.variants} variant(s), ${matrix.totals.identical} identical, ` +
    `${matrix.totals.fatal} with fatal drift` +
    (matrix.best ? ` · closest: **${cell(matrix.best)}**` : ""), "");
  lines.push("| rank | variant | identical | score | fatal | warn | first fork | tool calls | writes |",
    "|---|---|---|---|---|---|---|---|---|");
  for (const r of [...matrix.rows].sort((a, b) => a.rank - b.rank)) {
    const fork = r.firstFork
      ? `${r.firstFork.kind}${r.firstFork.tool ? ` ${r.firstFork.tool}` : ""} @${r.firstFork.baselineSeq ?? "—"}/${r.firstFork.candidateSeq ?? "—"}`
      : "—";
    lines.push(`| ${r.rank} | ${cell(r.label)} | ${r.identical ? "✅" : "⚠️"} | ${r.score} | ${r.fatal} | ${r.warn} | ${cell(fork)} | ${r.toolCalls} | ${r.writeCalls} |`);
  }
  return lines.join("\n") + "\n";
}
