import { hashValue } from "./hash.js";
import { PolicyEngine, globMatch, isWriteTool, parsePolicy } from "./policy.js";
import {
  DEFAULT_REDACTION_PROFILE, checkRedactionConsistency, parseRedactionProfileRef,
  profileRef, type RedactionProfileRef,
} from "./redaction.js";
import type { LedgerEvent, Policy, PolicyDecisionKind, RunMeta } from "./types.js";

/**
 * Policy Impact Simulator — what-if replay of a candidate policy over
 * recorded history.
 *
 * Before tightening (or loosening) the gate, answer from your own ledger:
 * "what would this policy have done to last week's runs?" Every recorded
 * `tool.call` is re-evaluated through the *same* PolicyEngine the live
 * proxy uses (no second matcher to drift), with rate limits replayed on
 * the events' own timestamps, and compared against what actually happened
 * (the recorded `policy.decision`) or against a baseline policy.
 *
 * Fail-closed rules — a simulation must never report false comfort:
 * - Unknown policy fields (typos) throw instead of being silently ignored.
 * - Calls whose args were redacted before disk are `inconclusive` when an
 *   argument-dependent rule could match them: the real args are gone, so
 *   any verdict would be a guess. The report carries each run's redaction
 *   profile ref (name/version/fingerprint, or `legacy-default` for
 *   pre-profile runs) so exactly what was hidden is on the record.
 * - Calls with missing/non-object args or no tool name are inconclusive.
 * - If the candidate (or baseline) has rate limits and a run's timestamps
 *   are missing/invalid/non-monotonic, affected calls are inconclusive
 *   rather than simulated against a made-up clock.
 * - `require_approval` is never assumed granted: it is reported as its
 *   own decision and counted in the approval-burden delta.
 *
 * Pure and offline: no agent re-run, no tool execution, no network.
 */

export interface SimulateRunInput {
  runId: string;
  events: LedgerEvent[];
  /**
   * Run meta, when available: its recorded redaction profile is reported
   * (and cross-checked against `run.started`). Without meta, the profile
   * ref is read from `run.started`; with neither, the run is reported as
   * `legacy-default` (see RunRedactionProfile).
   */
  meta?: RunMeta;
}

/**
 * Which redaction rules hid a run's secrets, as reported per run.
 * `source` says how we know: `meta` (full profile recorded in meta,
 * fingerprint re-validated), `run.started` (only the ref in the log was
 * available), or `legacy-default` (recorded before profiles existed —
 * those runs were redacted by the hardcoded rules that are now the
 * default profile, so the default ref is reported, labelled inferred
 * rather than recorded).
 */
export interface RunRedactionProfile extends RedactionProfileRef {
  runId: string;
  source: "meta" | "run.started" | "legacy-default";
}

export interface SimulateOptions {
  /**
   * Compare against this policy instead of the recorded decisions.
   * Useful when history was recorded without a proxy (no decisions),
   * or for candidate-vs-current diffs.
   */
  baselinePolicy?: Policy;
  /**
   * How the run set was chosen (e.g. a structured query / saved view),
   * pinned into the report so the traffic selection is auditable.
   * Pure metadata — `simulatePolicy` still simulates exactly `runs`.
   */
  selection?: SimulationSelection;
}

/** Provenance of the simulated run set (structured query / saved view). */
export interface SimulationSelection {
  source: "query" | "view";
  /** Saved-view name, when source is "view". */
  view?: string;
  /** sha256 over the canonical query spec (queryHash). */
  queryHash: string;
  /** Run ids the selection produced, in selection order. */
  runIds: string[];
}

export type FlipKind = "tightened" | "loosened";

export interface SimulatedCall {
  runId: string;
  seq: number;
  ts: string;
  tool: string;
  isWrite: boolean;
  /** Recorded (or baseline-policy) decision; null when unknown. */
  baseline: PolicyDecisionKind | null;
  /** Candidate decision; null when inconclusive. */
  candidate: PolicyDecisionKind | null;
  candidateRuleIndex: number | null;
  candidateReason: string | null;
  rateLimited: boolean;
  flip: FlipKind | null;
  /** Why no verdict could be reached; null when simulated. */
  inconclusive: string | null;
}

export interface SimulationSummary {
  runs: number;
  totalCalls: number;
  simulated: number;
  inconclusive: number;
  /** Calls with a known baseline decision. */
  compared: number;
  flips: number;
  tightened: number;
  loosened: number;
  /** Writes the candidate denies that the baseline did not deny. */
  newlyBlockedWrites: number;
  /** Writes the candidate allows that the baseline denied/held. */
  newlyAllowedWrites: number;
  /** Candidate require_approval count minus baseline, over compared calls. */
  approvalDelta: number;
  rateLimited: number;
  candidateCounts: Record<PolicyDecisionKind, number>;
  baselineCounts: Record<PolicyDecisionKind, number>;
}

export interface SimulationReport {
  /** sha256 over the canonical candidate policy — pin what was simulated. */
  candidatePolicyHash: string;
  /** Present when the run set came from a query/view selection. */
  selection?: SimulationSelection;
  baselineSource: "recorded" | "policy";
  baselinePolicyHash?: string;
  summary: SimulationSummary;
  /** Redaction profile per simulated run, in input order — exactly what
   *  was hidden before disk, so `inconclusive` verdicts are attributable. */
  redactionProfiles: RunRedactionProfile[];
  byTool: Array<{ tool: string; calls: number; flips: number; inconclusive: number }>;
  byRun: Array<{ runId: string; calls: number; flips: number; inconclusive: number }>;
  /** Flipped calls first (loosened writes first), then the rest, in seq order per run. */
  calls: SimulatedCall[];
}

const POLICY_KEYS = new Set(["default", "rules", "writeTools", "dryRun", "rateLimit"]);
const RULE_KEYS = new Set(["tool", "decision", "argContains", "argPattern", "argMatchers", "rateLimit", "reason"]);
const DECISIONS = new Set(["allow", "deny", "require_approval"]);

/** Strict policy validation for simulation: a typo must not silently widen the gate. */
export function assertSimulatablePolicy(policy: Policy, label = "policy"): Policy {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    throw new Error(`${label} must be an object`);
  }
  for (const k of Object.keys(policy)) {
    if (!POLICY_KEYS.has(k)) throw new Error(`${label}: unknown field "${k}" (refusing to guess)`);
  }
  // Reuse the live parser for structural validation (decisions, regexes, limits).
  const parsed = parsePolicy(JSON.stringify(policy));
  parsed.rules.forEach((rule, i) => {
    for (const k of Object.keys(rule)) {
      if (!RULE_KEYS.has(k)) throw new Error(`${label} rule #${i}: unknown field "${k}" (refusing to guess)`);
    }
  });
  return parsed;
}

function hasRateLimits(policy: Policy): boolean {
  return Boolean(policy.rateLimit) || policy.rules.some((r) => r.rateLimit);
}

/** True when any argument-dependent rule could match this tool. */
function argDependent(policy: Policy, tool: string): boolean {
  return policy.rules.some(
    (r) => globMatch(r.tool, tool)
      && (r.argContains !== undefined || r.argPattern !== undefined || (r.argMatchers?.length ?? 0) > 0),
  );
}

function containsRedacted(value: unknown): boolean {
  if (typeof value === "string") return value.includes("[REDACTED:");
  if (Array.isArray(value)) return value.some(containsRedacted);
  if (value !== null && typeof value === "object") {
    return Object.values(value as Record<string, unknown>).some(containsRedacted);
  }
  return false;
}

/** Strictness rank: higher = more restrictive. */
const RANK: Record<PolicyDecisionKind, number> = { allow: 0, require_approval: 1, deny: 2 };

function recordedDecisions(events: LedgerEvent[]): Map<number, PolicyDecisionKind> {
  // The proxy appends tool.call then policy.decision for the same tool.
  // Pair each decision with the most recent unpaired call of that tool.
  const pending = new Map<string, number[]>();
  const out = new Map<number, PolicyDecisionKind>();
  for (const e of events) {
    if (e.kind === "tool.call" && e.tool) {
      const q = pending.get(e.tool) ?? [];
      q.push(e.seq);
      pending.set(e.tool, q);
    } else if (e.kind === "policy.decision" && e.tool) {
      const q = pending.get(e.tool);
      const decision = (e.data.wouldDecision ?? e.data.decision) as string;
      if (q?.length && DECISIONS.has(decision)) {
        out.set(q.shift()!, decision as PolicyDecisionKind);
      }
    }
  }
  return out;
}

/**
 * Resolve a run's redaction profile identity, fail-closed: a meta whose
 * profile does not match its fingerprint or its `run.started` ref throws
 * instead of being reported as fact.
 */
function resolveRunRedaction(run: SimulateRunInput): RunRedactionProfile {
  if (run.meta) {
    if (run.meta.runId !== run.runId) {
      throw new Error(`simulate: meta is for run ${run.meta.runId}, not ${run.runId} (refusing to misattribute its redaction profile)`);
    }
    const check = checkRedactionConsistency(run.meta, run.events);
    if (check.error) throw new Error(`simulate: run ${run.runId}: ${check.error}`);
    if (check.record) {
      return { runId: run.runId, ...profileRef(check.record.profile), source: "meta" };
    }
    return { runId: run.runId, ...profileRef(DEFAULT_REDACTION_PROFILE), source: "legacy-default" };
  }
  const started = run.events.find((e) => e.kind === "run.started");
  if (started?.data.redaction !== undefined) {
    return { runId: run.runId, ...parseRedactionProfileRef(started.data.redaction), source: "run.started" };
  }
  return { runId: run.runId, ...profileRef(DEFAULT_REDACTION_PROFILE), source: "legacy-default" };
}

export function simulatePolicy(
  runs: SimulateRunInput[],
  candidateInput: Policy,
  options: SimulateOptions = {},
): SimulationReport {
  const candidate = assertSimulatablePolicy(candidateInput, "candidate policy");
  const baselinePolicy = options.baselinePolicy
    ? assertSimulatablePolicy(options.baselinePolicy, "baseline policy")
    : undefined;
  const clockMatters = hasRateLimits(candidate) || (baselinePolicy ? hasRateLimits(baselinePolicy) : false);

  const calls: SimulatedCall[] = [];
  const summary: SimulationSummary = {
    runs: runs.length, totalCalls: 0, simulated: 0, inconclusive: 0, compared: 0,
    flips: 0, tightened: 0, loosened: 0, newlyBlockedWrites: 0, newlyAllowedWrites: 0,
    approvalDelta: 0, rateLimited: 0,
    candidateCounts: { allow: 0, deny: 0, require_approval: 0 },
    baselineCounts: { allow: 0, deny: 0, require_approval: 0 },
  };

  for (const run of runs) {
    // One engine per run, mirroring the live proxy (one process per session):
    // rate-limit windows never leak across runs.
    let clock = 0;
    const engine = new PolicyEngine(candidate, () => clock);
    const baseEngine = baselinePolicy ? new PolicyEngine(baselinePolicy, () => clock) : undefined;
    const recorded = baselinePolicy ? new Map<number, PolicyDecisionKind>() : recordedDecisions(run.events);
    let lastTs = -Infinity;

    for (const e of run.events) {
      if (e.kind !== "tool.call") continue;
      summary.totalCalls += 1;
      const tool = e.tool ?? "";
      const call: SimulatedCall = {
        runId: run.runId, seq: e.seq, ts: e.ts, tool,
        isWrite: tool ? isWriteTool(tool, candidate) : false,
        baseline: recorded.get(e.seq) ?? null,
        candidate: null, candidateRuleIndex: null, candidateReason: null,
        rateLimited: false, flip: null, inconclusive: null,
      };
      const args = e.data.args;
      const ts = Date.parse(e.ts);

      if (!tool) call.inconclusive = "tool.call has no tool name";
      else if (!args || typeof args !== "object" || Array.isArray(args)) {
        call.inconclusive = "tool.call args missing or not an object";
      } else if (clockMatters && (!Number.isFinite(ts) || ts < lastTs)) {
        call.inconclusive = "timestamps missing/non-monotonic; rate-limit window cannot be replayed";
      } else if (
        containsRedacted(args)
        && (argDependent(candidate, tool) || (baselinePolicy ? argDependent(baselinePolicy, tool) : false))
      ) {
        call.inconclusive = "args were redacted before disk and an argument-dependent rule could match";
      }

      if (Number.isFinite(ts) && ts >= lastTs) lastTs = ts;

      if (call.inconclusive) {
        summary.inconclusive += 1;
        calls.push(call);
        continue;
      }

      clock = Number.isFinite(ts) ? ts : clock;
      const verdict = engine.evaluate(tool, args as Record<string, unknown>);
      call.candidate = verdict.wouldDecision ?? verdict.decision;
      call.candidateRuleIndex = verdict.ruleIndex;
      call.candidateReason = verdict.reason;
      call.rateLimited = Boolean(verdict.rateLimited);
      if (baseEngine) {
        const bv = baseEngine.evaluate(tool, args as Record<string, unknown>);
        call.baseline = bv.wouldDecision ?? bv.decision;
      }
      summary.simulated += 1;
      summary.candidateCounts[call.candidate] += 1;
      if (call.rateLimited) summary.rateLimited += 1;

      if (call.baseline) {
        summary.compared += 1;
        summary.baselineCounts[call.baseline] += 1;
        if (call.candidate === "require_approval") summary.approvalDelta += 1;
        if (call.baseline === "require_approval") summary.approvalDelta -= 1;
        if (call.candidate !== call.baseline) {
          call.flip = RANK[call.candidate] > RANK[call.baseline] ? "tightened" : "loosened";
          summary.flips += 1;
          summary[call.flip] += 1;
          if (call.isWrite && call.candidate === "deny" && call.baseline !== "deny") {
            summary.newlyBlockedWrites += 1;
          }
          if (call.isWrite && call.candidate === "allow" && call.baseline !== "allow") {
            summary.newlyAllowedWrites += 1;
          }
        }
      }
      calls.push(call);
    }
  }

  const byToolMap = new Map<string, { tool: string; calls: number; flips: number; inconclusive: number }>();
  const byRunMap = new Map<string, { runId: string; calls: number; flips: number; inconclusive: number }>();
  for (const c of calls) {
    const t = byToolMap.get(c.tool) ?? { tool: c.tool, calls: 0, flips: 0, inconclusive: 0 };
    t.calls += 1; if (c.flip) t.flips += 1; if (c.inconclusive) t.inconclusive += 1;
    byToolMap.set(c.tool, t);
    const r = byRunMap.get(c.runId) ?? { runId: c.runId, calls: 0, flips: 0, inconclusive: 0 };
    r.calls += 1; if (c.flip) r.flips += 1; if (c.inconclusive) r.inconclusive += 1;
    byRunMap.set(c.runId, r);
  }
  // Risk-first ordering for the flip list a human actually reads:
  // loosened writes, other loosened, tightened, inconclusive, unchanged.
  const risk = (c: SimulatedCall): number =>
    c.flip === "loosened" && c.isWrite ? 0
    : c.flip === "loosened" ? 1
    : c.flip === "tightened" ? 2
    : c.inconclusive ? 3 : 4;
  calls.sort((a, b) => risk(a) - risk(b));

  return {
    candidatePolicyHash: hashValue(candidate),
    ...(options.selection ? { selection: options.selection } : {}),
    baselineSource: baselinePolicy ? "policy" : "recorded",
    ...(baselinePolicy ? { baselinePolicyHash: hashValue(baselinePolicy) } : {}),
    summary,
    redactionProfiles: runs.map(resolveRunRedaction),
    byTool: [...byToolMap.values()].sort((a, b) => b.flips - a.flips || b.calls - a.calls),
    byRun: [...byRunMap.values()].sort((a, b) => b.flips - a.flips || b.calls - a.calls),
    calls,
  };
}

/** Group per-run profile refs for the Markdown header: name vN (fp…) ×k. */
function redactionSummary(profiles: RunRedactionProfile[]): string {
  if (!profiles.length) return "no runs";
  const groups = new Map<string, { label: string; count: number }>();
  for (const p of profiles) {
    const key = `${p.fingerprint}|${p.source}`;
    const label = p.source === "legacy-default"
      ? `legacy-default (pre-profile runs, default rules inferred)`
      : `\`${p.name}\` v${p.version} \`${p.fingerprint.slice(0, 12)}…\` (${p.source})`;
    const g = groups.get(key) ?? { label, count: 0 };
    g.count += 1;
    groups.set(key, g);
  }
  return [...groups.values()].map((g) => `${g.label} ×${g.count} run(s)`).join(", ");
}

export function simulationToMarkdown(report: SimulationReport): string {
  const s = report.summary;
  const lines: string[] = [
    "## agent-ledger policy simulate",
    "",
    `Candidate policy \`${report.candidatePolicyHash.slice(0, 12)}\` vs ${
      report.baselineSource === "recorded" ? "recorded decisions" : `baseline policy \`${report.baselinePolicyHash?.slice(0, 12)}\``
    } over ${s.runs} run(s), ${s.totalCalls} recorded tool call(s).`,
    ...(report.selection
      ? [`Traffic selected by ${report.selection.source === "view" ? `saved view \`${report.selection.view}\`` : "structured query"} (query \`${report.selection.queryHash.slice(0, 12)}\`): ${report.selection.runIds.length} run(s).`]
      : []),
    `Redaction: ${redactionSummary(report.redactionProfiles)}.`,
    "",
    `- **Flips: ${s.flips}** (${s.tightened} tightened, ${s.loosened} loosened) of ${s.compared} compared`,
    `- Newly blocked writes: **${s.newlyBlockedWrites}** · newly allowed writes: **${s.newlyAllowedWrites}**`,
    `- Approval burden delta: **${s.approvalDelta >= 0 ? "+" : ""}${s.approvalDelta}** require_approval`,
    `- Rate-limited under candidate: ${s.rateLimited}`,
    `- Inconclusive (fail-closed, not guessed): ${s.inconclusive}`,
    "",
  ];
  const interesting = report.calls.filter((c) => c.flip || c.inconclusive);
  if (interesting.length) {
    lines.push("| flip | tool | run | seq | baseline → candidate | detail |",
      "|---|---|---|---|---|---|");
    for (const c of interesting) {
      const detail = c.inconclusive ?? c.candidateReason ?? "";
      lines.push(`| ${c.flip ?? "inconclusive"}${c.isWrite ? " (write)" : ""} | ${c.tool} | ${c.runId} | ${c.seq} | ${c.baseline ?? "?"} → ${c.candidate ?? "?"} | ${detail.replace(/\|/g, "\\|")} |`);
    }
    lines.push("");
  } else if (s.compared === 0) {
    lines.push("No recorded decisions to compare against (history was not recorded through the proxy). Pass a baseline policy to diff candidate-vs-current.", "");
  } else {
    lines.push("No decision flips. The candidate policy would have behaved identically on this history.", "");
  }
  lines.push("_Offline what-if over recorded calls; nothing was executed. require_approval is never assumed granted._");
  return lines.join("\n");
}
