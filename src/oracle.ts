import { hashValue } from "./hash.js";
import { globMatch, matchArg, resolveArgPath } from "./policy.js";
import type { ArgMatcher, EventKind, LedgerEvent } from "./types.js";

/**
 * Run oracle & auto-bisect (ROADMAP 0.5).
 *
 * An oracle spec is a list of structured invariants over a recorded run —
 * "must call read_* before write_*", "never call *shell*", "at most 2 tool
 * errors", "must finish ok". `evaluateOracle` judges a run
 * `good | bad | indeterminate`, per invariant `pass | fail | indeterminate`.
 * The third state is the point: an unfinished run, or evidence hidden by
 * redaction, is never silently `good` — it is `indeterminate`, and only a
 * spec whose every invariant is positively satisfied on a finished record
 * earns `good` (a spec of only already-satisfied requirements can pass on a
 * running run; add `finished-ok` if completion itself is required).
 *
 * `autoBisectOracle` binary-searches the prefixes of one run for the first
 * prefix whose verdict is `bad` — the exact event where the run went wrong,
 * offline, without re-running the agent. That needs the `bad` predicate to
 * be monotone over prefixes (once bad, always bad), so fail is defined to
 * be sticky, per invariant class:
 *
 * - Prohibitions (`tool-forbidden`, `*-max*`, `event-forbidden`,
 *   `max-tool-errors`, `max-policy-denials`) scan the *whole* record,
 *   including any events appended after `run.finished`. Their violation
 *   counts only grow as a prefix lengthens, so a fail can never un-fail.
 * - Requirements (`tool-required`, `event-required`, `sequence`,
 *   `data-match`) are judged on the window up to and including the *first*
 *   `run.finished`: a requirement unmet when the run finished has failed,
 *   and events appended after the finish do not rescue it (they are outside
 *   the run's execution). Before any finish, an unmet requirement is
 *   `indeterminate`, never `fail` — so the first bad prefix for a missing
 *   requirement is exactly the `run.finished` event. A requirement met
 *   before the finish stays met.
 * - `finished-ok` reads the first `run.finished` only; later finishes do
 *   not rewrite the verdict.
 *
 * The asymmetry is deliberate and documented: requirements must be met *by
 * the finish*; prohibitions apply to *everything in the record*. Together
 * they make `bad` monotone, which is what licenses binary search — and the
 * tests pin the boundary cases (events after `run.finished`, requirements
 * failing only at the finish) against a linear scan.
 *
 * Fail-closed parsing, like the simulator: unknown fields, unknown types,
 * empty `invariants` (vacuous truth is not a judgement), duplicate ids,
 * illegal kinds/numbers/regexes/paths all throw. The oracle judges the
 * record, not the real world: a run that never recorded a forbidden call
 * passes `tool-forbidden` even if the call happened off-ledger.
 */

export type OracleVerdict = "good" | "bad" | "indeterminate";
export type InvariantStatus = "pass" | "fail" | "indeterminate";

export type Invariant =
  | { id: string; type: "tool-required"; tool: string; min: number }
  | { id: string; type: "tool-forbidden"; tool: string }
  | { id: string; type: "tool-max-calls"; tool: string; max: number }
  | { id: string; type: "event-required"; kind: EventKind; tool?: string; min: number }
  | { id: string; type: "event-forbidden"; kind: EventKind; tool?: string }
  | { id: string; type: "event-max"; kind: EventKind; tool?: string; max: number }
  | { id: string; type: "sequence"; tools: string[] }
  | { id: string; type: "data-match"; kind?: EventKind; tool?: string; path: string;
      equals?: unknown; contains?: string; pattern?: string; exists?: boolean }
  | { id: string; type: "finished-ok" }
  | { id: string; type: "max-tool-errors"; max: number }
  | { id: string; type: "max-policy-denials"; max: number };

export type InvariantType = Invariant["type"];

export interface OracleSpec {
  version: 1;
  name?: string;
  invariants: Invariant[];
}

export interface InvariantResult {
  id: string;
  type: InvariantType;
  status: InvariantStatus;
  detail: string;
  /** Seqs of the events that decided this result (capped; detail has totals). */
  evidenceSeqs: number[];
}

export interface OracleReport {
  verdict: OracleVerdict;
  name?: string;
  /** sha256 over the canonical spec — pin exactly what was judged. */
  oracleHash: string;
  finished: boolean;
  eventCount: number;
  results: InvariantResult[];
}

export type AutoBisectResult =
  | { bad: false; verdict: Exclude<OracleVerdict, "bad">; probes: number; oracleHash: string; eventCount: number }
  | { bad: true; verdict: "bad"; firstBadAt: number; seq: number; kind: EventKind; tool?: string;
      failedInvariantIds: string[]; probes: number; oracleHash: string; eventCount: number };

const EVENT_KINDS = new Set<string>([
  "run.started", "run.finished", "llm.request", "llm.response", "tool.call",
  "tool.result", "policy.decision", "approval.requested", "approval.granted",
  "approval.denied", "checkpoint", "fork.created", "signal", "note",
]);

const FIELDS: Record<InvariantType, Set<string>> = {
  "tool-required": new Set(["id", "type", "tool", "min"]),
  "tool-forbidden": new Set(["id", "type", "tool"]),
  "tool-max-calls": new Set(["id", "type", "tool", "max"]),
  "event-required": new Set(["id", "type", "kind", "tool", "min"]),
  "event-forbidden": new Set(["id", "type", "kind", "tool"]),
  "event-max": new Set(["id", "type", "kind", "tool", "max"]),
  "sequence": new Set(["id", "type", "tools"]),
  "data-match": new Set(["id", "type", "kind", "tool", "path", "equals", "contains", "pattern", "exists"]),
  "finished-ok": new Set(["id", "type"]),
  "max-tool-errors": new Set(["id", "type", "max"]),
  "max-policy-denials": new Set(["id", "type", "max"]),
};

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);
const has = (o: Record<string, unknown>, k: string) =>
  Object.prototype.hasOwnProperty.call(o, k);

function isJsonValue(v: unknown, seen = new Set<object>()): boolean {
  if (v === null || typeof v === "string" || typeof v === "boolean") return true;
  if (typeof v === "number") return Number.isFinite(v);
  if (Array.isArray(v) || isObj(v)) {
    if (seen.has(v as object)) return false;
    seen.add(v as object);
    const vals = Array.isArray(v) ? v : Object.values(v);
    return vals.every((x) => isJsonValue(x, seen));
  }
  return false;
}

/** Same path grammar as policy arg matchers (`$.a.b[0]`, `$["a b"]`), strictly. */
function assertPath(path: unknown, where: string): string {
  if (typeof path !== "string" || !path.startsWith("$")) {
    throw new Error(`${where}: path must be a string starting with $`);
  }
  const parts = path.slice(1).match(/\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\["([^"]+)"\]/g) ?? [];
  if (path.length > 1 && parts.join("") !== path.slice(1)) {
    throw new Error(`${where}: illegal path ${JSON.stringify(path)} (expected $.a.b[0] form)`);
  }
  for (const part of parts) {
    const key = part.startsWith(".") ? part.slice(1)
      : part.startsWith('["') ? part.slice(2, -2) : part.slice(1, -1);
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw new Error(`${where}: path must not walk ${key}`);
    }
  }
  return path;
}

function toolGlob(v: unknown, where: string): string {
  if (typeof v !== "string" || !v) throw new Error(`${where}: tool glob must be a non-empty string`);
  return v;
}

function optToolGlob(v: unknown, where: string): string | undefined {
  return v === undefined ? undefined : toolGlob(v, where);
}

function kindOf(v: unknown, where: string): EventKind {
  if (typeof v !== "string" || !EVENT_KINDS.has(v)) {
    throw new Error(`${where}: illegal event kind ${JSON.stringify(v)}`);
  }
  return v as EventKind;
}

function count(v: unknown, where: string, field: "min" | "max", fallback?: number): number {
  if (v === undefined && fallback !== undefined) return fallback;
  const lo = field === "min" ? 1 : 0;
  if (typeof v !== "number" || !Number.isInteger(v) || v < lo) {
    throw new Error(`${where}: ${field} must be an integer >= ${lo}`);
  }
  return v;
}

/**
 * Strictly parse an oracle spec (object or JSON string). Unknown fields or
 * types, empty invariants, duplicate ids and illegal values throw — a typo
 * must never widen or vacate the judgement. Missing ids are generated
 * (`<type>#<n>`) without colliding with explicit ids; `min` defaults to 1.
 */
export function parseOracleSpec(raw: unknown): OracleSpec {
  const input: unknown = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (!isObj(input)) throw new Error("oracle spec must be an object");
  for (const k of Object.keys(input)) {
    if (!["version", "name", "invariants"].includes(k)) {
      throw new Error(`oracle spec: unknown field "${k}" (refusing to guess)`);
    }
  }
  if (input.version !== 1) throw new Error(`oracle spec: version must be 1, got ${JSON.stringify(input.version)}`);
  if (input.name !== undefined && (typeof input.name !== "string" || !input.name.trim())) {
    throw new Error("oracle spec: name must be a non-empty string");
  }
  if (!Array.isArray(input.invariants) || input.invariants.length === 0) {
    throw new Error("oracle spec: invariants must be a non-empty array (an empty oracle would vacuously judge good)");
  }

  const explicitIds = new Set<string>();
  for (const [i, inv] of input.invariants.entries()) {
    if (isObj(inv) && inv.id !== undefined) {
      if (typeof inv.id !== "string" || !inv.id.trim()) {
        throw new Error(`invariant #${i}: id must be a non-empty string`);
      }
      if (explicitIds.has(inv.id)) throw new Error(`oracle spec: duplicate invariant id "${inv.id}"`);
      explicitIds.add(inv.id);
    }
  }
  const usedIds = new Set(explicitIds);
  const autoId = (type: string, i: number): string => {
    let id = `${type}#${i + 1}`;
    while (usedIds.has(id)) id += "'";
    usedIds.add(id);
    return id;
  };

  const invariants = input.invariants.map((rawInv, i): Invariant => {
    const where = `invariant #${i}`;
    if (!isObj(rawInv)) throw new Error(`${where}: must be an object`);
    const type = rawInv.type;
    if (typeof type !== "string" || !(type in FIELDS)) {
      throw new Error(`${where}: unknown type ${JSON.stringify(type)}`);
    }
    const t = type as InvariantType;
    for (const k of Object.keys(rawInv)) {
      if (!FIELDS[t].has(k)) throw new Error(`${where} (${t}): unknown field "${k}" (refusing to guess)`);
    }
    const id = rawInv.id !== undefined ? rawInv.id as string : autoId(t, i);
    switch (t) {
      case "tool-required":
        return { id, type: t, tool: toolGlob(rawInv.tool, where), min: count(rawInv.min, where, "min", 1) };
      case "tool-forbidden":
        return { id, type: t, tool: toolGlob(rawInv.tool, where) };
      case "tool-max-calls":
        return { id, type: t, tool: toolGlob(rawInv.tool, where), max: count(rawInv.max, where, "max") };
      case "event-required":
        return { id, type: t, kind: kindOf(rawInv.kind, where), tool: optToolGlob(rawInv.tool, where),
          min: count(rawInv.min, where, "min", 1) };
      case "event-forbidden":
        return { id, type: t, kind: kindOf(rawInv.kind, where), tool: optToolGlob(rawInv.tool, where) };
      case "event-max":
        return { id, type: t, kind: kindOf(rawInv.kind, where), tool: optToolGlob(rawInv.tool, where),
          max: count(rawInv.max, where, "max") };
      case "sequence": {
        if (!Array.isArray(rawInv.tools) || rawInv.tools.length < 2) {
          throw new Error(`${where} (sequence): tools must be an array of at least 2 tool globs`);
        }
        return { id, type: t, tools: rawInv.tools.map((g, j) => toolGlob(g, `${where} tools[${j}]`)) };
      }
      case "data-match": {
        const modes = ["equals", "contains", "pattern", "exists"].filter((k) => has(rawInv, k));
        if (modes.length !== 1) {
          throw new Error(`${where} (data-match): exactly one of equals/contains/pattern/exists is required, got ${modes.length}`);
        }
        const base = { id, type: t,
          kind: rawInv.kind === undefined ? undefined : kindOf(rawInv.kind, where),
          tool: optToolGlob(rawInv.tool, where),
          path: assertPath(rawInv.path, where) };
        if (has(rawInv, "equals")) {
          if (!isJsonValue(rawInv.equals)) throw new Error(`${where} (data-match): equals must be a JSON value`);
          return { ...base, equals: rawInv.equals };
        }
        if (has(rawInv, "contains")) {
          if (typeof rawInv.contains !== "string" || !rawInv.contains) {
            throw new Error(`${where} (data-match): contains must be a non-empty string`);
          }
          return { ...base, contains: rawInv.contains };
        }
        if (has(rawInv, "pattern")) {
          if (typeof rawInv.pattern !== "string" || !rawInv.pattern) {
            throw new Error(`${where} (data-match): pattern must be a non-empty string`);
          }
          try { new RegExp(rawInv.pattern); } catch {
            throw new Error(`${where} (data-match): illegal regex ${JSON.stringify(rawInv.pattern)}`);
          }
          return { ...base, pattern: rawInv.pattern };
        }
        if (typeof rawInv.exists !== "boolean") {
          throw new Error(`${where} (data-match): exists must be a boolean`);
        }
        return { ...base, exists: rawInv.exists };
      }
      case "finished-ok":
        return { id, type: t };
      case "max-tool-errors":
      case "max-policy-denials":
        return { id, type: t, max: count(rawInv.max, where, "max") };
    }
  });

  return { version: 1, ...(input.name !== undefined ? { name: input.name as string } : {}), invariants };
}

/** sha256 over the canonical (parsed) spec, for reports/attestation reference. */
export function oracleHash(spec: OracleSpec): string {
  return hashValue(parseOracleSpec(spec));
}

const EVIDENCE_CAP = 20;
const seqs = (events: LedgerEvent[]) => events.slice(0, EVIDENCE_CAP).map((e) => e.seq);
const more = (n: number) => (n > EVIDENCE_CAP ? ` (evidence capped at ${EVIDENCE_CAP})` : "");

const REDACTED = /^\[REDACTED:[0-9a-f]+\]$/;
function containsRedacted(v: unknown): boolean {
  if (typeof v === "string") return REDACTED.test(v);
  if (Array.isArray(v)) return v.some(containsRedacted);
  if (isObj(v)) return Object.values(v).some(containsRedacted);
  return false;
}

/**
 * A `tool.result` counts as an error when `data.denied === true` (the proxy
 * records policy/approval denials that way), or `data.result.isError ===
 * true` (MCP convention), or `data.result.error` is present and non-empty
 * (non-empty string, `true`, or a non-empty object/array).
 */
export function isToolError(e: LedgerEvent): boolean {
  if (e.kind !== "tool.result") return false;
  if (e.data.denied === true) return true;
  const result = isObj(e.data.result) ? e.data.result : undefined;
  if (!result) return false;
  if (result.isError === true) return true;
  const err = result.error;
  if (err === undefined || err === null || err === false || err === "") return false;
  if (Array.isArray(err)) return err.length > 0;
  if (isObj(err)) return Object.keys(err).length > 0;
  return true;
}

/** A denial is a `policy.decision` whose effective decision is `deny`
 *  (`wouldDecision` in dry-run, else `decision`). */
export function isPolicyDenial(e: LedgerEvent): boolean {
  return e.kind === "policy.decision" && (e.data.wouldDecision ?? e.data.decision) === "deny";
}

interface Ctx {
  events: LedgerEvent[];
  /** Events up to and including the first run.finished (all, if unfinished). */
  window: LedgerEvent[];
  finished: boolean;
  firstFinished?: LedgerEvent;
}

function result(inv: Invariant, status: InvariantStatus, detail: string, evidence: LedgerEvent[] = []): InvariantResult {
  return { id: inv.id, type: inv.type, status, detail, evidenceSeqs: seqs(evidence) };
}

/** Requirement outcome: met → pass; unmet → fail once finished, else indeterminate. */
function requirement(inv: Invariant, ctx: Ctx, met: boolean, detail: string, evidence: LedgerEvent[] = []): InvariantResult {
  if (met) return result(inv, "pass", detail, evidence);
  return ctx.finished
    ? result(inv, "fail", `${detail}; run finished without satisfying it`, evidence)
    : result(inv, "indeterminate", `${detail}; run not finished yet`, evidence);
}

/** Prohibition outcome: violated → fail; clean → pass only once finished. */
function prohibition(inv: Invariant, ctx: Ctx, hits: LedgerEvent[], label: string, max: number): InvariantResult {
  if (hits.length > max) {
    return result(inv, "fail", `${label}: ${hits.length} > max ${max}${more(hits.length)}`, hits);
  }
  return ctx.finished
    ? result(inv, "pass", `${label}: ${hits.length} <= max ${max}`, hits)
    : result(inv, "indeterminate", `${label}: ${hits.length} <= max ${max} so far, but run not finished yet`, hits);
}

function evaluateInvariant(inv: Invariant, ctx: Ctx): InvariantResult {
  const toolHits = (events: LedgerEvent[], glob: string) =>
    events.filter((e) => e.kind === "tool.call" && e.tool !== undefined && globMatch(glob, e.tool));
  const eventHits = (events: LedgerEvent[], kind: EventKind, tool?: string) =>
    events.filter((e) => e.kind === kind && (tool === undefined || (e.tool !== undefined && globMatch(tool, e.tool))));

  switch (inv.type) {
    case "tool-required": {
      const hits = toolHits(ctx.window, inv.tool);
      return requirement(inv, ctx, hits.length >= inv.min,
        `tool.call matching "${inv.tool}": ${hits.length} of min ${inv.min} by finish`, hits);
    }
    case "tool-forbidden":
      return prohibition(inv, ctx, toolHits(ctx.events, inv.tool), `forbidden tool.call matching "${inv.tool}"`, 0);
    case "tool-max-calls":
      return prohibition(inv, ctx, toolHits(ctx.events, inv.tool), `tool.call matching "${inv.tool}"`, inv.max);
    case "event-required": {
      const hits = eventHits(ctx.window, inv.kind, inv.tool);
      return requirement(inv, ctx, hits.length >= inv.min,
        `${inv.kind}${inv.tool ? ` (${inv.tool})` : ""}: ${hits.length} of min ${inv.min} by finish`, hits);
    }
    case "event-forbidden":
      return prohibition(inv, ctx, eventHits(ctx.events, inv.kind, inv.tool),
        `forbidden ${inv.kind}${inv.tool ? ` (${inv.tool})` : ""}`, 0);
    case "event-max":
      return prohibition(inv, ctx, eventHits(ctx.events, inv.kind, inv.tool),
        `${inv.kind}${inv.tool ? ` (${inv.tool})` : ""}`, inv.max);
    case "sequence": {
      // Ordered subsequence over tool.call in the requirement window.
      const calls = ctx.window.filter((e) => e.kind === "tool.call" && e.tool !== undefined);
      const matched: LedgerEvent[] = [];
      let next = 0;
      for (const e of calls) {
        if (next < inv.tools.length && globMatch(inv.tools[next], e.tool!)) {
          matched.push(e);
          next += 1;
        }
      }
      return requirement(inv, ctx, next === inv.tools.length,
        `sequence ${inv.tools.join(" -> ")}: matched ${next}/${inv.tools.length} in order`, matched);
    }
    case "data-match": {
      const candidates = ctx.window.filter((e) =>
        (inv.kind === undefined || e.kind === inv.kind) &&
        (inv.tool === undefined || (e.tool !== undefined && globMatch(inv.tool, e.tool))));
      const matcher: ArgMatcher = { path: inv.path,
        ...(has(inv as Record<string, unknown>, "equals") ? { equals: inv.equals } : {}),
        ...(inv.contains !== undefined ? { contains: inv.contains } : {}),
        ...(inv.pattern !== undefined ? { pattern: inv.pattern } : {}),
        ...(inv.exists !== undefined ? { exists: inv.exists } : {}) };
      const hits = candidates.filter((e) => matchArg(e.data, matcher));
      const label = `data-match ${inv.kind ?? "any"}${inv.tool ? ` (${inv.tool})` : ""} ${inv.path}`;
      if (hits.length > 0) return result(inv, "pass", `${label}: matched at seq ${hits[0].seq}`, hits);
      // Redaction may be hiding the deciding value: a candidate whose value
      // at path is a [REDACTED:…] placeholder (or, for equals, contains one)
      // cannot be ruled out — indeterminate even on a finished run. For
      // exists, the placeholder itself settles existence, so no hiding.
      if (inv.exists === undefined) {
        const hidden = candidates.filter((e) => {
          const { found, value } = resolveArgPath(e.data, inv.path);
          return found && containsRedacted(value);
        });
        if (hidden.length > 0) {
          return result(inv, "indeterminate",
            `${label}: no visible match, but ${hidden.length} candidate(s) are redacted at ${inv.path} — evidence hidden`,
            hidden);
        }
      }
      return requirement(inv, ctx, false, `${label}: no match among ${candidates.length} candidate(s)`);
    }
    case "finished-ok": {
      const fin = ctx.firstFinished;
      if (!fin) return result(inv, "indeterminate", "no run.finished recorded yet");
      if (fin.data.ok === true) return result(inv, "pass", `run.finished ok=true at seq ${fin.seq}`, [fin]);
      if (fin.data.ok === false) return result(inv, "fail", `run.finished ok=false at seq ${fin.seq}`, [fin]);
      return result(inv, "indeterminate",
        `run.finished at seq ${fin.seq} carries no boolean ok — completion quality unknown`, [fin]);
    }
    case "max-tool-errors":
      return prohibition(inv, ctx, ctx.events.filter(isToolError), "tool errors", inv.max);
    case "max-policy-denials":
      return prohibition(inv, ctx, ctx.events.filter(isPolicyDenial), "policy denials", inv.max);
  }
}

/**
 * Judge a recorded run against an oracle spec. Any fail → `bad`; else any
 * indeterminate → `indeterminate`; else `good`. Never silently good: see
 * the module header for the sticky-fail / window semantics that also make
 * `autoBisectOracle` sound.
 */
export function evaluateOracle(events: LedgerEvent[], specInput: OracleSpec): OracleReport {
  const spec = parseOracleSpec(specInput);
  const firstFinished = events.find((e) => e.kind === "run.finished");
  const ctx: Ctx = {
    events,
    window: firstFinished ? events.slice(0, events.indexOf(firstFinished) + 1) : events,
    finished: firstFinished !== undefined,
    firstFinished,
  };
  const results = spec.invariants.map((inv) => evaluateInvariant(inv, ctx));
  const verdict: OracleVerdict = results.some((r) => r.status === "fail") ? "bad"
    : results.some((r) => r.status === "indeterminate") ? "indeterminate" : "good";
  return {
    verdict,
    ...(spec.name !== undefined ? { name: spec.name } : {}),
    oracleHash: hashValue(spec),
    finished: ctx.finished,
    eventCount: events.length,
    results,
  };
}

/**
 * Find the smallest event prefix whose oracle verdict is `bad`, by binary
 * search over prefixes (O(log n) evaluations; `probes` counts them,
 * including the full-run check). Sound because `bad` is monotone over
 * prefixes — see the module header for the per-class argument. When the
 * full run is not bad, reports its verdict honestly instead of inventing a
 * first-bad event.
 */
export function autoBisectOracle(events: LedgerEvent[], specInput: OracleSpec): AutoBisectResult {
  const spec = parseOracleSpec(specInput);
  const cache = new Map<number, OracleReport>();
  let probes = 0;
  const at = (n: number): OracleReport => {
    let r = cache.get(n);
    if (!r) {
      probes += 1;
      r = evaluateOracle(events.slice(0, n), spec);
      cache.set(n, r);
    }
    return r;
  };
  const full = at(events.length);
  if (full.verdict !== "bad") {
    return { bad: false, verdict: full.verdict, probes, oracleHash: full.oracleHash, eventCount: events.length };
  }
  // Invariant: prefix hi is bad; no prefix < lo is bad (monotonicity).
  let lo = 1, hi = events.length;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (at(mid).verdict === "bad") hi = mid; else lo = mid + 1;
  }
  const first = events[lo - 1];
  return {
    bad: true,
    verdict: "bad",
    firstBadAt: lo,
    seq: first.seq,
    kind: first.kind,
    ...(first.tool !== undefined ? { tool: first.tool } : {}),
    failedInvariantIds: at(lo).results.filter((r) => r.status === "fail").map((r) => r.id),
    probes,
    oracleHash: full.oracleHash,
    eventCount: events.length,
  };
}

const cell = (v: unknown) => String(v ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");
const MARK: Record<InvariantStatus, string> = { pass: "✅", fail: "❌", indeterminate: "❓" };

export function oracleToMarkdown(report: OracleReport, title = "agent-ledger oracle"): string {
  const lines = [`## ${title}`, ""];
  lines.push(`Verdict: **${report.verdict}**${report.name ? ` · spec: ${cell(report.name)}` : ""} · ` +
    `${report.eventCount} event(s), ${report.finished ? "finished" : "not finished"} · ` +
    `oracle \`${report.oracleHash.slice(0, 12)}…\``, "");
  lines.push("| invariant | type | status | detail | evidence seqs |", "|---|---|---|---|---|");
  for (const r of report.results) {
    lines.push(`| ${cell(r.id)} | ${cell(r.type)} | ${MARK[r.status]} ${r.status} | ${cell(r.detail)} | ${r.evidenceSeqs.join(", ") || "—"} |`);
  }
  return lines.join("\n") + "\n";
}

export function oracleBisectToMarkdown(result: AutoBisectResult, title = "agent-ledger oracle bisect"): string {
  const lines = [`## ${title}`, ""];
  if (!result.bad) {
    lines.push(`No bad prefix: full run verdict is **${result.verdict}** ` +
      `(${result.eventCount} event(s), ${result.probes} probe(s), oracle \`${result.oracleHash.slice(0, 12)}…\`).`);
  } else {
    lines.push(`First bad prefix: **${result.firstBadAt} event(s)** — seq ${result.seq} ` +
      `(${result.kind}${result.tool ? ` ${result.tool}` : ""}) first breaks: ` +
      `${result.failedInvariantIds.map((id) => `\`${id}\``).join(", ")}. ` +
      `${result.probes} probe(s) over ${result.eventCount} event(s), oracle \`${result.oracleHash.slice(0, 12)}…\`.`);
  }
  return lines.join("\n") + "\n";
}
