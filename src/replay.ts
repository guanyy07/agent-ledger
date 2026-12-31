import { canonical, hashValue } from "./hash.js";
import type { LedgerEvent } from "./types.js";

/**
 * Frozen-tools replay + resume planning.
 *
 * Replay serves recorded tool results for matching calls and **fails
 * closed** on a miss — a replay must never fall through to a live call,
 * least of all a write. Misses report the closest recorded candidates.
 *
 * Honest boundary: this freezes side effects at the I/O boundary. It does
 * not snapshot the world behind a tool, and it does not claim absolute
 * determinism of a live LLM.
 */

export interface ReplayMiss {
  tool: string;
  args: Record<string, unknown>;
  candidates: Array<{ seq: number; tool: string; differingFields: string[] }>;
}

export class ReplayMissError extends Error {
  readonly miss: ReplayMiss;
  constructor(miss: ReplayMiss) {
    super(`replay miss (fail-closed): no recorded result for ${miss.tool} with those arguments`);
    this.miss = miss;
  }
}

interface RecordedCall { seq: number; tool: string; args: Record<string, unknown>; result: unknown; consumed: boolean }

export class ReplayEngine {
  private calls: RecordedCall[] = [];

  constructor(events: LedgerEvent[]) {
    const pending = new Map<string, { seq: number; args: Record<string, unknown> }>();
    for (const e of events) {
      if (e.kind === "tool.call" && e.tool) {
        pending.set(e.tool, { seq: e.seq, args: (e.data.args ?? {}) as Record<string, unknown> });
      } else if (e.kind === "tool.result" && e.tool) {
        const p = pending.get(e.tool);
        this.calls.push({ seq: p?.seq ?? e.seq, tool: e.tool, args: p?.args ?? {}, result: e.data.result, consumed: false });
        pending.delete(e.tool);
      }
    }
  }

  get remaining(): number { return this.calls.filter((c) => !c.consumed).length; }

  /** Serve a recorded result, or throw ReplayMissError (fail-closed). */
  callTool(tool: string, args: Record<string, unknown> = {}): unknown {
    const want = hashValue(args);
    const hit = this.calls.find((c) => !c.consumed && c.tool === tool && hashValue(c.args) === want);
    if (hit) { hit.consumed = true; return hit.result; }
    const candidates = this.calls
      .filter((c) => c.tool === tool)
      .slice(0, 3)
      .map((c) => ({
        seq: c.seq, tool: c.tool,
        differingFields: [...new Set([...Object.keys(c.args), ...Object.keys(args)])]
          .filter((k) => canonical(c.args[k]) !== canonical(args[k])),
      }));
    throw new ReplayMissError({ tool, args, candidates });
  }
}

export interface ResumePlan {
  runId: string;
  resumeAfterSeq: number;
  /** Events already done — replay/skip these, do not re-execute writes. */
  completedToolCalls: Array<{ seq: number; tool: string }>;
  /** Tool calls recorded without a result: the crash point, re-issue with care. */
  danglingToolCalls: Array<{ seq: number; tool: string }>;
  checkpoints: Array<{ seq: number; label: unknown }>;
  advice: string[];
}

/** Where can this run safely resume, and what must not be re-executed? */
export function resumePlan(events: LedgerEvent[]): ResumePlan {
  const completed: ResumePlan["completedToolCalls"] = [];
  const dangling = new Map<string, { seq: number; tool: string }>();
  const checkpoints: ResumePlan["checkpoints"] = [];
  for (const e of events) {
    if (e.kind === "tool.call" && e.tool) dangling.set(e.tool, { seq: e.seq, tool: e.tool });
    if (e.kind === "tool.result" && e.tool) {
      const d = dangling.get(e.tool);
      if (d) { completed.push(d); dangling.delete(e.tool); }
    }
    if (e.kind === "checkpoint") checkpoints.push({ seq: e.seq, label: e.data.label });
  }
  const advice: string[] = [];
  if (dangling.size) advice.push("dangling tool call(s) may or may not have executed — check idempotency before re-issuing, especially writes");
  if (checkpoints.length) advice.push(`fork from checkpoint seq ${checkpoints[checkpoints.length - 1].seq} for a clean resume point`);
  advice.push("completed tool calls are frozen: serve them from the ledger (ReplayEngine), never re-execute");
  return {
    runId: events[0]?.runId ?? "unknown",
    resumeAfterSeq: events.length ? events[events.length - 1].seq : -1,
    completedToolCalls: completed,
    danglingToolCalls: [...dangling.values()],
    checkpoints,
    advice,
  };
}
