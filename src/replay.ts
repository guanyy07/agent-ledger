import { canonical, hashValue } from "./hash.js";
import type { LedgerEvent } from "./types.js";

/**
 * Frozen-tools replay + resume planning.
 *
 * Replay serves recorded tool results for matching calls and **fails
 * closed** on a miss — a replay must never fall through to a live call,
 * least of all a write. Misses report the closest recorded candidates.
 *
 * Parallel fan-out (ROADMAP 0.4): agents routinely issue N tool calls in
 * one turn and collect results out of order. Pairing is deterministic:
 * an explicit `callId` (also `id` / `toolCallId`) in the event data wins;
 * without one, results pair FIFO per tool — never "last call with that
 * name wins", which silently cross-wired same-tool parallel calls.
 * `callFanOut` matches a whole batch as a multiset (order-insensitive,
 * duplicates counted) and is atomic: if any member misses, nothing is
 * consumed. Orphan results (no preceding call) are reported, never served
 * against guessed arguments.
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

export interface PairedToolCall {
  seq: number;
  resultSeq?: number;
  tool: string;
  args: Record<string, unknown>;
  result?: unknown;
  callId?: string;
  fanOutId?: string;
}

export interface FanOutGroup {
  id: string;
  parallel: boolean;
  callSeqs: number[];
  tools: string[];
  /** Canonical (order-insensitive) identity of the batch. */
  key: string;
}

export interface ToolPairing {
  completed: PairedToolCall[];
  dangling: PairedToolCall[];
  orphanResults: Array<{ seq: number; tool: string; callId?: string }>;
  groups: FanOutGroup[];
}

function idOf(data: Record<string, unknown>, keys: string[]): string | undefined {
  for (const k of keys) {
    const v = data[k];
    if (typeof v === "string" && v.length > 0) return v;
    if (typeof v === "number" && Number.isFinite(v)) return String(v);
  }
  return undefined;
}

const callIdOf = (data: Record<string, unknown>) => idOf(data, ["callId", "toolCallId", "id"]);
const fanOutIdOf = (data: Record<string, unknown>) => idOf(data, ["fanOutId", "groupId", "parallelGroup"]);

/**
 * Pair tool.call / tool.result events deterministically. Explicit callId
 * matching first; otherwise FIFO per tool. Duplicate in-flight callIds are
 * ambiguous, so they fail closed instead of guessing.
 */
export function pairToolCalls(events: LedgerEvent[]): ToolPairing {
  const completed: PairedToolCall[] = [];
  const orphanResults: ToolPairing["orphanResults"] = [];
  const pendingById = new Map<string, PairedToolCall>();
  const pendingByTool = new Map<string, PairedToolCall[]>();
  const allCalls: PairedToolCall[] = [];
  const inferred = new Map<PairedToolCall, number>();
  let groupSeq = 0;
  let openGroup: number | undefined;
  let inFlight = 0;

  const dequeue = (call: PairedToolCall) => {
    if (call.callId) pendingById.delete(call.callId);
    const q = pendingByTool.get(call.tool);
    if (q) {
      const i = q.indexOf(call);
      if (i >= 0) q.splice(i, 1);
    }
  };

  for (const e of events) {
    if (e.kind === "tool.call" && e.tool) {
      const call: PairedToolCall = {
        seq: e.seq, tool: e.tool,
        args: (e.data.args ?? {}) as Record<string, unknown>,
        callId: callIdOf(e.data), fanOutId: fanOutIdOf(e.data),
      };
      if (call.callId && pendingById.has(call.callId)) {
        throw new Error(`duplicate in-flight tool callId ${call.callId} at seq ${e.seq}; refusing to guess pairing`);
      }
      if (inFlight === 0) openGroup = groupSeq++;
      inferred.set(call, openGroup!);
      inFlight += 1;
      allCalls.push(call);
      if (call.callId) pendingById.set(call.callId, call);
      const q = pendingByTool.get(e.tool) ?? [];
      q.push(call);
      pendingByTool.set(e.tool, q);
    } else if (e.kind === "tool.result" && e.tool) {
      const callId = callIdOf(e.data);
      let call: PairedToolCall | undefined;
      if (callId) {
        call = pendingById.get(callId);
        if (call && call.tool !== e.tool) {
          throw new Error(`tool.result seq ${e.seq} callId ${callId} is for ${call.tool}, not ${e.tool}; refusing to pair`);
        }
      } else {
        call = pendingByTool.get(e.tool)?.[0];
      }
      if (!call) {
        orphanResults.push({ seq: e.seq, tool: e.tool, ...(callId ? { callId } : {}) });
        continue;
      }
      dequeue(call);
      inFlight -= 1;
      call.resultSeq = e.seq;
      call.result = e.data.result;
      completed.push(call);
    }
  }

  const done = new Set(completed);
  const dangling = allCalls.filter((c) => !done.has(c));
  const byKey = new Map<string, PairedToolCall[]>();
  for (const c of allCalls) {
    const key = c.fanOutId ? `id:${c.fanOutId}` : `span:${inferred.get(c)}`;
    const members = byKey.get(key) ?? [];
    members.push(c);
    byKey.set(key, members);
  }
  const groups: FanOutGroup[] = [...byKey.values()]
    .sort((a, b) => a[0].seq - b[0].seq)
    .map((members) => ({
      id: members[0].fanOutId ?? `seq:${members[0].seq}`,
      parallel: members.length > 1,
      callSeqs: members.map((m) => m.seq),
      tools: members.map((m) => m.tool),
      key: hashValue(members.map((m) => `${m.tool}:${hashValue(m.args)}`).sort()),
    }));
  completed.sort((a, b) => a.seq - b.seq);
  return { completed, dangling, orphanResults, groups };
}

interface RecordedCall extends PairedToolCall { consumed: boolean }

export interface FanOutRequest {
  tool: string;
  args?: Record<string, unknown>;
  callId?: string;
}

export class ReplayEngine {
  private calls: RecordedCall[];
  readonly orphanResults: ToolPairing["orphanResults"];
  private readonly recordedGroups: FanOutGroup[];

  constructor(events: LedgerEvent[]) {
    const pairing = pairToolCalls(events);
    this.calls = pairing.completed.map((c) => ({ ...c, consumed: false }));
    this.orphanResults = pairing.orphanResults;
    this.recordedGroups = pairing.groups;
  }

  get remaining(): number { return this.calls.filter((c) => !c.consumed).length; }

  groups(): FanOutGroup[] {
    return this.recordedGroups.map((g) => ({ ...g, callSeqs: [...g.callSeqs], tools: [...g.tools] }));
  }

  private miss(tool: string, args: Record<string, unknown>): ReplayMissError {
    const candidates = this.calls
      .filter((c) => c.tool === tool)
      .slice(0, 3)
      .map((c) => ({
        seq: c.seq, tool: c.tool,
        differingFields: [...new Set([...Object.keys(c.args), ...Object.keys(args)])].sort()
          .filter((k) => canonical(c.args[k]) !== canonical(args[k])),
      }));
    return new ReplayMissError({ tool, args, candidates });
  }

  private find(req: FanOutRequest, reserved: Set<RecordedCall>): RecordedCall | undefined {
    const want = hashValue(req.args ?? {});
    return this.calls.find((c) =>
      !c.consumed && !reserved.has(c) && c.tool === req.tool && hashValue(c.args) === want &&
      (req.callId === undefined || c.callId === req.callId));
  }

  /** Serve a recorded result, or throw ReplayMissError (fail-closed). */
  callTool(tool: string, args: Record<string, unknown> = {}, opts: { callId?: string } = {}): unknown {
    const hit = this.find({ tool, args, callId: opts.callId }, new Set());
    if (hit) { hit.consumed = true; return hit.result; }
    throw this.miss(tool, args);
  }

  /**
   * Serve a parallel batch atomically. Matching is a multiset over
   * (tool, args[, callId]): any issue order works, identical duplicates
   * need identical recorded duplicates, results return in request order.
   * If any member misses, nothing is consumed — a half-served fan-out must
   * never let a retry double-serve the members that happened to match.
   */
  callFanOut(requests: FanOutRequest[]): unknown[] {
    if (requests.length === 0) throw new Error("callFanOut requires at least one request");
    const seenIds = new Set<string>();
    for (const r of requests) {
      if (!r.tool) throw new Error("callFanOut request is missing a tool name");
      if (r.callId !== undefined) {
        if (seenIds.has(r.callId)) throw new Error(`duplicate callId ${r.callId} in fan-out batch; refusing to guess`);
        seenIds.add(r.callId);
      }
    }
    const reserved = new Set<RecordedCall>();
    const hits: RecordedCall[] = [];
    for (const r of requests) {
      const hit = this.find(r, reserved);
      if (!hit) throw this.miss(r.tool, r.args ?? {});
      reserved.add(hit);
      hits.push(hit);
    }
    for (const h of hits) h.consumed = true;
    return hits.map((h) => h.result);
  }
}

export interface ResumePlan {
  runId: string;
  resumeAfterSeq: number;
  completedToolCalls: Array<{ seq: number; tool: string; callId?: string }>;
  danglingToolCalls: Array<{ seq: number; tool: string; callId?: string }>;
  parallelGroups: Array<{ id: string; callSeqs: number[]; danglingSeqs: number[] }>;
  orphanResults: ToolPairing["orphanResults"];
  checkpoints: Array<{ seq: number; label: unknown }>;
  advice: string[];
}

/** Where can this run safely resume, and what must not be re-executed? */
export function resumePlan(events: LedgerEvent[]): ResumePlan {
  const pairing = pairToolCalls(events);
  const checkpoints: ResumePlan["checkpoints"] = [];
  for (const e of events) {
    if (e.kind === "checkpoint") checkpoints.push({ seq: e.seq, label: e.data.label });
  }
  const danglingSeqs = new Set(pairing.dangling.map((d) => d.seq));
  const advice: string[] = [];
  if (pairing.dangling.length) advice.push("dangling tool call(s) may or may not have executed — check idempotency before re-issuing, especially writes");
  if (pairing.orphanResults.length) advice.push("orphan tool result(s) have no recorded call — treat their side effects as unknown, do not replay them");
  if (checkpoints.length) advice.push(`fork from checkpoint seq ${checkpoints[checkpoints.length - 1].seq} for a clean resume point`);
  advice.push("completed tool calls are frozen: serve them from the ledger (ReplayEngine), never re-execute");
  const slim = (c: PairedToolCall) => ({ seq: c.seq, tool: c.tool, ...(c.callId ? { callId: c.callId } : {}) });
  return {
    runId: events[0]?.runId ?? "unknown",
    resumeAfterSeq: events.length ? events[events.length - 1].seq : -1,
    completedToolCalls: pairing.completed.map(slim),
    danglingToolCalls: pairing.dangling.map(slim),
    parallelGroups: pairing.groups
      .filter((g) => g.parallel)
      .map((g) => ({ id: g.id, callSeqs: g.callSeqs, danglingSeqs: g.callSeqs.filter((s) => danglingSeqs.has(s)) })),
    orphanResults: pairing.orphanResults,
    checkpoints,
    advice,
  };
}
