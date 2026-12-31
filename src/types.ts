/**
 * Core types for agent-ledger.
 *
 * A *run* is an append-only, hash-chained sequence of events. Everything an
 * agent does that crosses an I/O boundary (LLM call, MCP tool call, policy
 * decision, human approval, checkpoint) is an event. Replay, fork, resume
 * and diff are all pure functions over that event log — there is no other
 * source of truth.
 */

import type { RedactionRecord } from "./redaction.js";

export type EventKind =
  | "run.started"
  | "run.finished"
  | "llm.request"
  | "llm.response"
  | "tool.call"
  | "tool.result"
  | "policy.decision"
  | "approval.requested"
  | "approval.granted"
  | "approval.denied"
  | "checkpoint"
  | "fork.created"
  | "signal"
  | "note";

export interface LedgerEvent {
  /** Monotonic sequence number within the run, starting at 0. */
  seq: number;
  runId: string;
  kind: EventKind;
  /** ISO-8601 timestamp (wall clock; ordering is by seq, not ts). */
  ts: string;
  /** Tool name for tool.* / policy.* / approval.* events. */
  tool?: string;
  /** Redacted payload. Secrets are replaced before this is ever written. */
  data: Record<string, unknown>;
  /** Hash of the previous event, or "genesis" for seq 0. */
  prevHash: string;
  /** sha256 over the canonical form of this event without `hash`. */
  hash: string;
}

export type RunStatus = "running" | "finished" | "failed" | "forked";

export interface RunMeta {
  /** Ledger schema version; readers fail closed on unknown future versions. */
  schemaVersion?: number;
  runId: string;
  name: string;
  status: RunStatus;
  createdAt: string;
  updatedAt: string;
  /** Set when this run was forked from another run. */
  parentRunId?: string;
  /** Seq in the parent run at which the fork was taken (inclusive). */
  forkedAtSeq?: number;
  eventCount: number;
  /** Hash of the last event, for cheap tamper checks. */
  headHash: string;
  labels: Record<string, string>;
  /**
   * Redaction rules this run was recorded under: full profile + its
   * fingerprint (see redaction.ts). Absent on runs recorded before
   * profiles existed — those used the hardcoded rules that are now the
   * default profile, and keep appending under it ("legacy-default").
   * Appends re-validate profile against fingerprint and fail closed on
   * mismatch; a present-but-invalid record is never silently downgraded.
   */
  redaction?: RedactionRecord;
}

export type PolicyDecisionKind = "allow" | "deny" | "require_approval";

/** Per-argument matcher: JSON-path-ish (`$.path`, `$.a.b[0]`) into tool args. */
export interface ArgMatcher {
  path: string;
  /** Exact deep-equal against the value at path. */
  equals?: unknown;
  /** String value at path contains this substring. */
  contains?: string;
  /** String value at path matches this regex. */
  pattern?: string;
  /** Only match when the path exists (true) or is absent (false). */
  exists?: boolean;
}

export interface RateLimit {
  /** Max allowed calls matching this rule (or policy-wide) per window. */
  max: number;
  windowMs: number;
}

export interface PolicyRule {
  /** Glob over tool names: `*`, `read_*`, `fs.write_file`, … */
  tool: string;
  decision: PolicyDecisionKind;
  /** Optional: only match when the canonical JSON of args contains this. */
  argContains?: string;
  /** Optional: only match when args (canonical JSON) matches this regex. */
  argPattern?: string;
  /** Optional: all per-argument matchers must hold. */
  argMatchers?: ArgMatcher[];
  /** Optional: calls beyond this rate are denied (stateful PolicyEngine). */
  rateLimit?: RateLimit;
  reason?: string;
}

export interface Policy {
  /** Decision when no rule matches. Defaults to "allow". */
  default?: PolicyDecisionKind;
  rules: PolicyRule[];
  /**
   * Tools treated as writes for drift severity. In addition, names matching
   * built-in write hints (write/delete/send/…) count as writes.
   */
  writeTools?: string[];
  /**
   * Dry-run: evaluate and record what *would* happen, but never block.
   * Verdict.decision becomes "allow"; wouldDecision keeps the real verdict.
   */
  dryRun?: boolean;
  /** Policy-wide rate limit across all allowed calls. */
  rateLimit?: RateLimit;
}

export interface PolicyVerdict {
  decision: PolicyDecisionKind;
  /** Index of the matched rule, or -1 for the default. */
  ruleIndex: number;
  reason: string;
  isWrite: boolean;
  /** In dry-run mode: the decision that would have been enforced. */
  wouldDecision?: PolicyDecisionKind;
  dryRun?: boolean;
  /** True when denied by a rate limit rather than a rule. */
  rateLimited?: boolean;
}

export interface ApprovalRequest {
  id: string;
  runId: string;
  tool: string;
  args: Record<string, unknown>;
  reason: string;
  requestedAt: string;
  status: "pending" | "granted" | "denied" | "expired";
  decidedAt?: string;
  decidedBy?: string;
}

export interface ReplayBundle {
  format: "agent-ledger/replay-bundle";
  version: 1;
  exportedAt: string;
  meta: RunMeta;
  events: LedgerEvent[];
  policy?: Policy;
  /** sha256 over canonical {meta, events} — verified on import. */
  bundleHash: string;
}
