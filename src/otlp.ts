import { redact, sha256 } from "./hash.js";
import { isToolError } from "./oracle.js";
import { pairToolCalls } from "./replay.js";
import type { LedgerStore } from "./store.js";
import type { LedgerEvent, RunMeta } from "./types.js";

/**
 * OTLP/JSON trace export: one recorded run -> one OpenTelemetry trace.
 *
 * The output is a hand-written OTLP `ExportTraceServiceRequest` in its
 * JSON encoding (`resourceSpans -> scopeSpans -> spans`), the shape an
 * OTel Collector file/otlp receiver, Jaeger (via the Collector) or
 * Tempo ingests. Zero dependencies — no OTel SDK is involved, and this
 * module makes no claim beyond producing that documented JSON shape.
 *
 * Span model:
 *   - the run is the root span (`run.started` / `run.finished` become
 *     span events on it, not child spans);
 *   - `tool.call`+`tool.result`, `llm.request`+`llm.response` and
 *     `approval.requested`+`approval.granted|denied` pair into one
 *     child span each with the recorded start/end timestamps (tool
 *     pairing reuses replay's deterministic callId/FIFO rules; LLM and
 *     approval pairing is FIFO / approvalId);
 *   - everything else — policy decisions, checkpoints, notes, and any
 *     unpaired start/end event — is an instant span (start == end at
 *     the event timestamp) marked `agent_ledger.instant=true`, so a
 *     dangling call is never dressed up with an invented duration.
 *
 * IDs are deterministic: traceId/spanIds are sha256 over the runId
 * (and event seq for children), truncated to the OTLP hex widths, so
 * re-exporting the same run yields the same trace identity.
 *
 * Privacy: attributes are a whitelist of metadata (tool/model names,
 * seq, decision, status codes, recorded error messages). Tool args,
 * prompts and results are never exported. Ledger payloads were
 * redacted before they were written (see store.append); whitelisted
 * strings are additionally passed through the built-in redactor so a
 * hand-crafted/imported log cannot smuggle a secret-shaped string out
 * through e.g. an error message.
 *
 * Fail-closed: `exportOtlpTrace` verifies the hash chain first and
 * refuses a tampered run, exactly like bundle export.
 */

export interface OtlpAnyValue {
  stringValue?: string;
  boolValue?: boolean;
  /** int64 in proto3 JSON encoding: a decimal string, never a number. */
  intValue?: string;
  doubleValue?: number;
}

export interface OtlpKeyValue {
  key: string;
  value: OtlpAnyValue;
}

export interface OtlpSpanEvent {
  name: string;
  timeUnixNano: string;
  attributes?: OtlpKeyValue[];
}

export interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  /** SpanKind: 1 = INTERNAL, 3 = CLIENT. */
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: OtlpKeyValue[];
  events?: OtlpSpanEvent[];
  /** StatusCode: 0 = UNSET, 1 = OK, 2 = ERROR. */
  status: { code: number; message?: string };
}

export interface OtlpTrace {
  resourceSpans: Array<{
    resource: { attributes: OtlpKeyValue[] };
    scopeSpans: Array<{
      scope: { name: string };
      spans: OtlpSpan[];
    }>;
  }>;
}

export interface OtlpOptions {
  /** `service.name` resource attribute. Default "agent-ledger". */
  serviceName?: string;
}

const MAX_ATTR_STRING = 1024;
const MAX_LABELS = 32;

/** Whitelisted strings still pass the redactor and a length cap. */
function safeString(value: string): string {
  const redacted = redact(value) as string;
  return redacted.length > MAX_ATTR_STRING
    ? `${redacted.slice(0, MAX_ATTR_STRING)}…[truncated]`
    : redacted;
}

function attr(key: string, value: string | number | boolean): OtlpKeyValue {
  if (typeof value === "string") return { key, value: { stringValue: safeString(value) } };
  if (typeof value === "boolean") return { key, value: { boolValue: value } };
  // Integers are int64 (string-encoded); anything else is a double.
  return Number.isInteger(value)
    ? { key, value: { intValue: String(value) } }
    : { key, value: { doubleValue: value } };
}

type Attrs = Array<OtlpKeyValue | undefined>;
const compact = (attrs: Attrs): OtlpKeyValue[] =>
  attrs.filter((a): a is OtlpKeyValue => a !== undefined);

const str = (v: unknown): string | undefined =>
  typeof v === "string" && v.length > 0 ? v : undefined;
const num = (v: unknown): number | undefined =>
  typeof v === "number" && Number.isFinite(v) ? v : undefined;
const bool = (v: unknown): boolean | undefined =>
  typeof v === "boolean" ? v : undefined;
const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * ISO-8601 -> unix nanoseconds as a decimal string. Parsed by hand
 * (not Date.parse) so fractional seconds beyond milliseconds survive
 * exactly and invalid dates fail closed instead of rolling over.
 * BigInt throughout: unix-nano exceeds Number.MAX_SAFE_INTEGER.
 */
export function isoToUnixNano(ts: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$/.exec(ts);
  if (!m) throw new Error(`invalid ISO-8601 timestamp: ${ts}`);
  const [, y, mo, d, h, mi, s, frac, tz] = m;
  const [year, month, day, hour, minute, second] = [y, mo, d, h, mi, s].map(Number);
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second);
  const back = new Date(utcMs);
  if (
    back.getUTCFullYear() !== year || back.getUTCMonth() !== month - 1
    || back.getUTCDate() !== day || back.getUTCHours() !== hour
    || back.getUTCMinutes() !== minute || back.getUTCSeconds() !== second
  ) throw new Error(`invalid ISO-8601 timestamp: ${ts}`);
  let offsetSeconds = 0;
  if (tz && tz !== "Z") {
    const sign = tz[0] === "-" ? -1 : 1;
    const oh = Number(tz.slice(1, 3));
    const om = Number(tz.slice(4, 6));
    if (oh > 23 || om > 59) throw new Error(`invalid ISO-8601 timestamp: ${ts}`);
    offsetSeconds = sign * (oh * 3600 + om * 60);
  }
  // Naive timestamps (no offset) are read as UTC: ledger events are
  // always written with Z, and a deterministic reading beats a
  // timezone-dependent one for imported logs.
  const epochSeconds = BigInt(utcMs / 1000 - offsetSeconds);
  const nanos = BigInt((frac ?? "").padEnd(9, "0").slice(0, 9) || "0");
  return (epochSeconds * 1_000_000_000n + nanos).toString();
}

function nonZeroHex(hex: string): string {
  // All-zero trace/span ids are invalid in OTLP. A sha256 prefix of
  // all zeros is not a realistic event, but the guard is one line.
  return /^0+$/.test(hex) ? `${hex.slice(0, -1)}1` : hex;
}

/** Deterministic trace id for a run: 32 lowercase hex chars. */
export function otlpTraceId(runId: string): string {
  return nonZeroHex(sha256(`agent-ledger/otlp/trace/${runId}`).slice(0, 32));
}

function spanId(runId: string, part: string): string {
  return nonZeroHex(sha256(`agent-ledger/otlp/span/${runId}/${part}`).slice(0, 16));
}

/** Recorded error message from an event, if one was recorded as text. */
function errorMessage(e: LedgerEvent): string | undefined {
  const direct = str(e.data.error) ?? str(e.data.message);
  if (direct) return direct;
  const result = isObj(e.data.result) ? e.data.result : undefined;
  if (!result) return undefined;
  if (str(result.error)) return str(result.error);
  if (isObj(result.error)) return str(result.error.message);
  return str(result.message);
}

interface SpanDraft {
  startSeq: number;
  name: string;
  kind: number;
  startTs: string;
  endTs: string;
  attributes: OtlpKeyValue[];
  status: { code: number; message?: string };
}

const OK = { code: 1 } as const;
const UNSET = { code: 0 } as const;
const errorStatus = (message: string) => ({ code: 2, message: safeString(message) });

/** Attributes every child span carries, paired or instant. */
function baseAttrs(start: LedgerEvent, end: LedgerEvent | undefined): Attrs {
  return [
    attr("agent_ledger.event.kind", start.kind),
    attr("agent_ledger.event.seq", start.seq),
    end && end.seq !== start.seq ? attr("agent_ledger.event.end_seq", end.seq) : undefined,
    attr("agent_ledger.paired", end !== undefined && end.seq !== start.seq),
    attr("agent_ledger.instant", end === undefined || end.seq === start.seq),
    start.tool ? attr("gen_ai.tool.name", start.tool) : undefined,
  ];
}

function toolSpan(
  call: LedgerEvent | undefined,
  result: LedgerEvent | undefined,
): SpanDraft {
  const start = call ?? result!;
  const tool = start.tool ?? "unknown";
  const attrs: Attrs = [
    ...baseAttrs(start, result),
    call && bool(call.data.isWrite) !== undefined
      ? attr("agent_ledger.tool.is_write", bool(call.data.isWrite)!) : undefined,
    call && (str(call.data.callId) ?? num(call.data.callId)) !== undefined
      ? attr("agent_ledger.tool.call_id", String(call.data.callId)) : undefined,
    result && bool(result.data.denied) !== undefined
      ? attr("agent_ledger.tool.denied", bool(result.data.denied)!) : undefined,
    result && num(result.data.latencyMs) !== undefined
      ? attr("agent_ledger.latency_ms", num(result.data.latencyMs)!) : undefined,
  ];
  let status: SpanDraft["status"] = UNSET; // dangling call: outcome unknown
  if (result) {
    if (result.data.denied === true) {
      status = errorStatus(errorMessage(result) ?? "tool call denied by policy");
    } else if (isToolError(result)) {
      status = errorStatus(errorMessage(result) ?? "tool call failed");
    } else {
      status = OK;
    }
  }
  return {
    startSeq: start.seq, name: `execute_tool ${tool}`, kind: 3,
    startTs: start.ts, endTs: (result ?? start).ts,
    attributes: compact(attrs), status,
  };
}

function llmSpan(
  request: LedgerEvent | undefined,
  response: LedgerEvent | undefined,
): SpanDraft {
  const start = request ?? response!;
  const model = request ? str(request.data.model) : undefined;
  const provider = str(start.data.provider) ?? (response ? str(response.data.provider) : undefined);
  const httpStatus = response ? num(response.data.status) : undefined;
  const attrs: Attrs = [
    ...baseAttrs(start, response),
    model ? attr("gen_ai.request.model", model) : undefined,
    provider ? attr("gen_ai.provider.name", provider) : undefined,
    request && bool(request.data.stream) !== undefined
      ? attr("agent_ledger.llm.stream", bool(request.data.stream)!) : undefined,
    httpStatus !== undefined ? attr("http.response.status_code", httpStatus) : undefined,
    response && num(response.data.latencyMs) !== undefined
      ? attr("agent_ledger.latency_ms", num(response.data.latencyMs)!) : undefined,
    response && bool(response.data.aborted) !== undefined
      ? attr("agent_ledger.llm.aborted", bool(response.data.aborted)!) : undefined,
  ];
  let status: SpanDraft["status"] = UNSET; // dangling request: outcome unknown
  if (response) {
    const message = errorMessage(response);
    if (message !== undefined || (httpStatus !== undefined && (httpStatus === 0 || httpStatus >= 400))) {
      status = errorStatus(message ?? `llm request failed (status ${httpStatus})`);
    } else if (httpStatus !== undefined) {
      status = OK;
    }
  }
  return {
    startSeq: start.seq,
    name: model ? `llm.request ${model}` : "llm.request",
    kind: 3, startTs: start.ts, endTs: (response ?? start).ts,
    attributes: compact(attrs), status,
  };
}

function approvalSpan(
  requested: LedgerEvent | undefined,
  decided: LedgerEvent | undefined,
): SpanDraft {
  const start = requested ?? decided!;
  const approvalId = str(start.data.approvalId)
    ?? (decided ? str(decided.data.approvalId) : undefined);
  const attrs: Attrs = [
    ...baseAttrs(start, decided),
    approvalId ? attr("agent_ledger.approval.id", approvalId) : undefined,
    requested && str(requested.data.reason)
      ? attr("agent_ledger.approval.reason", str(requested.data.reason)!) : undefined,
    decided && str(decided.data.decidedBy)
      ? attr("agent_ledger.approval.decided_by", str(decided.data.decidedBy)!) : undefined,
  ];
  const status: SpanDraft["status"] = !decided ? UNSET
    : decided.kind === "approval.denied" ? errorStatus("approval denied") : OK;
  return {
    startSeq: start.seq,
    name: start.tool ? `approval ${start.tool}` : "approval",
    kind: 1, startTs: start.ts, endTs: (decided ?? start).ts,
    attributes: compact(attrs), status,
  };
}

/** Instant span for a single unpaired / point-in-time event. */
function instantSpan(e: LedgerEvent): SpanDraft {
  const attrs: Attrs = [...baseAttrs(e, undefined)];
  let name: string = e.kind;
  let status: SpanDraft["status"] = UNSET;
  switch (e.kind) {
    case "policy.decision": {
      name = e.tool ? `policy.decision ${e.tool}` : "policy.decision";
      const decision = str(e.data.decision);
      const would = str(e.data.wouldDecision);
      attrs.push(
        decision ? attr("agent_ledger.policy.decision", decision) : undefined,
        would ? attr("agent_ledger.policy.would_decision", would) : undefined,
        num(e.data.ruleIndex) !== undefined
          ? attr("agent_ledger.policy.rule_index", num(e.data.ruleIndex)!) : undefined,
        str(e.data.reason) ? attr("agent_ledger.policy.reason", str(e.data.reason)!) : undefined,
        bool(e.data.dryRun) !== undefined
          ? attr("agent_ledger.policy.dry_run", bool(e.data.dryRun)!) : undefined,
        bool(e.data.rateLimited) !== undefined
          ? attr("agent_ledger.policy.rate_limited", bool(e.data.rateLimited)!) : undefined,
      );
      // Status follows the enforced decision, not the dry-run would-be
      // one: a dry-run deny did not block anything.
      if (decision === "deny") {
        status = errorStatus(str(e.data.reason) ?? "policy denied tool call");
      } else if (decision === "allow") {
        status = OK;
      } // require_approval stays UNSET: decided later, by a human
      break;
    }
    case "checkpoint":
      if (str(e.data.label)) {
        attrs.push(attr("agent_ledger.checkpoint.label", str(e.data.label)!));
      }
      break;
    case "fork.created":
      attrs.push(
        str(e.data.parentRunId)
          ? attr("agent_ledger.parent_run.id", str(e.data.parentRunId)!) : undefined,
        num(e.data.forkedAtSeq) !== undefined
          ? attr("agent_ledger.forked_at_seq", num(e.data.forkedAtSeq)!) : undefined,
      );
      break;
    default:
      break; // signal / note / anything unrecognised: metadata only
  }
  return {
    startSeq: e.seq, name, kind: 1, startTs: e.ts, endTs: e.ts,
    attributes: compact(attrs), status,
  };
}

/**
 * Convert a run (meta + events) to an OTLP/JSON trace. Pure: callers
 * that read from a store should use `exportOtlpTrace`, which verifies
 * the hash chain first. Throws on foreign-runId events or invalid
 * timestamps rather than emitting a trace that lies about its source.
 */
export function runToOtlpTrace(
  meta: RunMeta,
  events: LedgerEvent[],
  opts: OtlpOptions = {},
): OtlpTrace {
  for (const e of events) {
    if (e.runId !== meta.runId) {
      throw new Error(
        `event seq ${e.seq} belongs to run ${e.runId}, not ${meta.runId}; refusing to export a mixed trace`);
    }
  }
  const bySeq = new Map(events.map((e) => [e.seq, e]));
  const consumed = new Set<number>();
  const drafts: SpanDraft[] = [];

  // Tool calls: replay's deterministic pairing (callId, else FIFO per
  // tool; ambiguous in-flight callIds throw — fail closed, as replay).
  const pairing = pairToolCalls(events);
  for (const call of pairing.completed) {
    drafts.push(toolSpan(bySeq.get(call.seq), bySeq.get(call.resultSeq!)));
    consumed.add(call.seq).add(call.resultSeq!);
  }
  for (const call of pairing.dangling) {
    drafts.push(toolSpan(bySeq.get(call.seq), undefined));
    consumed.add(call.seq);
  }
  for (const orphan of pairing.orphanResults) {
    drafts.push(toolSpan(undefined, bySeq.get(orphan.seq)));
    consumed.add(orphan.seq);
  }

  // LLM turns: FIFO — wrapFetch records request/response in order;
  // parallel calls pair oldest-first, the only deterministic reading.
  const llmQueue: LedgerEvent[] = [];
  // Approvals: approvalId when recorded, else FIFO per tool.
  const approvalById = new Map<string, LedgerEvent>();
  const approvalQueue: LedgerEvent[] = [];

  for (const e of events) {
    if (consumed.has(e.seq)) continue;
    switch (e.kind) {
      case "run.started":
      case "run.finished":
        break; // represented by the root span + its span events
      case "llm.request":
        llmQueue.push(e);
        break;
      case "llm.response": {
        const request = llmQueue.shift();
        drafts.push(llmSpan(request, e));
        if (request) consumed.add(request.seq);
        consumed.add(e.seq);
        break;
      }
      case "approval.requested": {
        const id = str(e.data.approvalId);
        if (id) approvalById.set(id, e);
        approvalQueue.push(e);
        break;
      }
      case "approval.granted":
      case "approval.denied": {
        const id = str(e.data.approvalId);
        let requested = id ? approvalById.get(id) : undefined;
        if (requested && consumed.has(requested.seq)) requested = undefined;
        if (!requested) {
          requested = approvalQueue.find(
            (q) => !consumed.has(q.seq) && (q.tool === e.tool || !e.tool || !q.tool));
        }
        drafts.push(approvalSpan(requested, e));
        if (requested) consumed.add(requested.seq);
        consumed.add(e.seq);
        break;
      }
      case "tool.call":
      case "tool.result":
        // Only reachable without a tool name (pairToolCalls skips
        // those): still a span, honestly unpaired.
        drafts.push(toolSpan(
          e.kind === "tool.call" ? e : undefined,
          e.kind === "tool.result" ? e : undefined));
        consumed.add(e.seq);
        break;
      default:
        drafts.push(instantSpan(e));
        consumed.add(e.seq);
    }
  }
  // Starts that never met their end: instant spans, outcome UNSET.
  for (const e of llmQueue) {
    if (!consumed.has(e.seq)) { drafts.push(llmSpan(e, undefined)); consumed.add(e.seq); }
  }
  for (const e of approvalQueue) {
    if (!consumed.has(e.seq)) { drafts.push(approvalSpan(e, undefined)); consumed.add(e.seq); }
  }
  drafts.sort((a, b) => a.startSeq - b.startSeq);

  const traceId = otlpTraceId(meta.runId);
  const rootSpanId = spanId(meta.runId, "root");

  const started = events.find((e) => e.kind === "run.started");
  const finished = [...events].reverse().find((e) => e.kind === "run.finished");
  const rootStartTs = started?.ts ?? events[0]?.ts ?? meta.createdAt;
  // Root covers the whole recorded run; a still-running run ends at
  // its last recorded event and says so via run.status + UNSET.
  let rootEndNano = BigInt(isoToUnixNano(rootStartTs));
  for (const e of events) {
    const nano = BigInt(isoToUnixNano(e.ts));
    if (nano > rootEndNano) rootEndNano = nano;
  }
  const updatedNano = BigInt(isoToUnixNano(meta.updatedAt));
  if (updatedNano > rootEndNano) rootEndNano = updatedNano;

  const labelEntries = Object.entries(meta.labels ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const rootAttrs: Attrs = [
    attr("agent_ledger.run.id", meta.runId),
    attr("agent_ledger.run.name", meta.name),
    attr("agent_ledger.run.status", meta.status),
    attr("agent_ledger.event_count", events.length),
    attr("agent_ledger.head_hash", meta.headHash),
    meta.parentRunId ? attr("agent_ledger.parent_run.id", meta.parentRunId) : undefined,
    meta.forkedAtSeq !== undefined
      ? attr("agent_ledger.forked_at_seq", meta.forkedAtSeq) : undefined,
    finished && bool(finished.data.ok) !== undefined
      ? attr("agent_ledger.run.ok", bool(finished.data.ok)!) : undefined,
    finished && num(finished.data.exitCode) !== undefined
      ? attr("agent_ledger.run.exit_code", num(finished.data.exitCode)!) : undefined,
    ...labelEntries.slice(0, MAX_LABELS)
      .map(([k, v]) => attr(`agent_ledger.label.${k}`, String(v))),
    labelEntries.length > MAX_LABELS
      ? attr("agent_ledger.labels_truncated", true) : undefined,
  ];

  let rootStatus: SpanDraft["status"] = UNSET;
  if (meta.status === "failed" || finished?.data.ok === false) {
    rootStatus = errorStatus(
      (finished ? errorMessage(finished) : undefined) ?? "run failed");
  } else if (finished && finished.data.ok !== false) {
    rootStatus = OK;
  }

  const rootEvents: OtlpSpanEvent[] = events
    .filter((e) => e.kind === "run.started" || e.kind === "run.finished")
    .map((e) => ({
      name: e.kind,
      timeUnixNano: isoToUnixNano(e.ts),
      attributes: [attr("agent_ledger.event.seq", e.seq)],
    }));

  const root: OtlpSpan = {
    traceId,
    spanId: rootSpanId,
    name: safeString(meta.name || "agent-ledger run"),
    kind: 1,
    startTimeUnixNano: isoToUnixNano(rootStartTs),
    endTimeUnixNano: rootEndNano.toString(),
    attributes: compact(rootAttrs),
    ...(rootEvents.length ? { events: rootEvents } : {}),
    status: rootStatus,
  };

  const children: OtlpSpan[] = drafts.map((d) => {
    const startNano = isoToUnixNano(d.startTs);
    let endNano = isoToUnixNano(d.endTs);
    const attributes = [...d.attributes];
    if (BigInt(endNano) < BigInt(startNano)) {
      // Wall-clock skew between recorded events: clamp, and say so —
      // a negative duration would be rejected or misread downstream.
      endNano = startNano;
      attributes.push(attr("agent_ledger.clock_skew", true));
    }
    return {
      traceId,
      spanId: spanId(meta.runId, `seq:${d.startSeq}`),
      parentSpanId: rootSpanId,
      name: safeString(d.name),
      kind: d.kind,
      startTimeUnixNano: startNano,
      endTimeUnixNano: endNano,
      attributes,
      status: d.status,
    };
  });

  return {
    resourceSpans: [{
      resource: {
        attributes: [attr("service.name", opts.serviceName ?? "agent-ledger")],
      },
      scopeSpans: [{
        scope: { name: "agent-ledger" },
        spans: [root, ...children],
      }],
    }],
  };
}

/**
 * Export one run from a store as OTLP/JSON. The hash chain is verified
 * first; a tampered run is refused (fail-closed, like bundle export).
 */
export function exportOtlpTrace(
  store: LedgerStore,
  runId: string,
  opts: OtlpOptions = {},
): OtlpTrace {
  const check = store.verify(runId);
  if (!check.ok) {
    throw new Error(`refusing to export unverified run: ${check.reason ?? "hash chain broken"}`);
  }
  return runToOtlpTrace(store.readMeta(runId), store.readEvents(runId), opts);
}
