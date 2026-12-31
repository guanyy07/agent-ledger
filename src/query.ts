import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { hashValue } from "./hash.js";
import type { EventKind, PolicyDecisionKind, RunStatus } from "./types.js";

/**
 * Structured query & saved views (ROADMAP 0.5).
 *
 * A query spec is a versioned JSON document describing a filter over the
 * SQLite index (`LedgerIndex.queryStructured` in sqlite-index.ts executes
 * it; this module owns parsing/validation and the saved-views store, so
 * specs can be validated and stored on Node 20 even though executing them
 * needs `node:sqlite`, Node >= 22.5).
 *
 * ```json
 * {
 *   "version": 1,
 *   "target": "runs",
 *   "where": {
 *     "status": ["finished", "failed"],
 *     "label": { "key": "env", "value": "prod" },
 *     "model": "gpt-x",
 *     "toolGlob": "write_*",
 *     "policyDecision": "deny",
 *     "since": "2027-01-01T00:00:00Z",
 *     "data": { "kind": "tool.call", "path": "$.args.path", "pattern": "\\.md$" }
 *   },
 *   "limit": 50
 * }
 * ```
 *
 * Fail-closed, like the oracle/simulator specs: unknown fields, unknown
 * operators, wrong types, illegal enums/timestamps/regexes/paths all
 * throw — a typo must never silently widen a selection (this spec feeds
 * simulator traffic selection, where a widened selection would quietly
 * change the evidence). An empty query is an error, not "everything":
 * to select all runs/events you must say so explicitly with
 * `"all": true` (and no `where`). `limit` is 1..1000 (default 100) and
 * out-of-range values throw rather than clamp, so a saved view means
 * exactly what it says.
 *
 * Semantics worth pinning down:
 * - `where` keys in one object are ANDed. `anyOf` / `allOf` take arrays
 *   of nested `where` objects, `not` takes one; nesting is capped.
 * - Run-scoped leaves (`status`, `nameContains`, `label(s)`, `runId`,
 *   `parentRunId`, `minEvents`/`maxEvents`, `since`/`until` on
 *   `createdAt`, `updatedSince`/`updatedUntil`) describe the run. For
 *   `target: "events"`, `status`/`nameContains`/`label(s)` describe the
 *   event's run, and `since`/`until` bound the event `ts`.
 * - Event-scoped leaves (`kind`, `tool`, `toolGlob`, `model`,
 *   `modelContains`, `policyDecision`, `textContains`, `data`,
 *   `eventSince`/`eventUntil`) describe an event. For `target: "runs"`
 *   each such leaf is its own EXISTS: "model X and tool Y" means the run
 *   contains an X event *and* (possibly a different) Y event. The one
 *   same-event constraint is inside a `data` matcher, whose optional
 *   `kind`/`tool`/`toolGlob` bind to the event carrying the data.
 * - `policyDecision` is the *effective* decision
 *   (`wouldDecision` in dry-run, else `decision`) of a `policy.decision`
 *   event, matching the oracle's `max-policy-denials` definition.
 * - `model` matches `data.model` on `llm.request`/`llm.response` events
 *   (where the fetch recorder puts it); `modelContains` is a literal,
 *   case-sensitive substring of that field.
 * - `textContains` is a literal substring of the (already redacted)
 *   event data JSON — `%`/`_` are not wildcards. Like the legacy
 *   `queryRuns`/`queryEvents`, `nameContains`/`textContains` are
 *   case-insensitive for ASCII (SQLite LIKE); `nameEquals`, `tool`,
 *   `toolGlob` (SQLite GLOB), `model` and `modelContains` are exact /
 *   case-sensitive.
 * - Ordering is deterministic with explicit tie-breakers (see
 *   `QueryOrder`); `total` counts every match, `results` is the
 *   `offset`/`limit` window, `truncated` says whether more exist.
 *
 * Saved views live in `<store root>/views.json` (next to `trust.json`
 * and `index.sqlite`), strictly parsed: unknown fields, duplicate
 * names, an invalid embedded spec, or a `queryHash` that does not match
 * the embedded spec (hand-edited file) are all rejected wholesale.
 * Saving over an existing name requires explicit `overwrite`
 * (`views save --force`); the original `createdAt` is preserved.
 */

export type QueryTarget = "runs" | "events";

/** Deterministic orders. Runs: `created-asc` = createdAt, runId;
 *  `created-desc` = createdAt DESC, runId; `name-asc` = name, runId.
 *  Events: `ts-asc` = ts, runId, seq; `ts-desc` = ts DESC, runId, seq DESC. */
export type QueryOrder = "created-asc" | "created-desc" | "name-asc" | "ts-asc" | "ts-desc";

export interface QueryDataMatcher {
  /** `$.a.b[0]` path into `event.data` (policy arg-matcher grammar). */
  path: string;
  /** Exactly one of equals/contains/pattern/exists (same as oracle data-match). */
  equals?: unknown;
  contains?: string;
  pattern?: string;
  exists?: boolean;
  /** Same-event constraints: the event carrying the data must also match. */
  kind?: EventKind;
  tool?: string;
  toolGlob?: string;
}

export interface QueryWhere {
  // run-scoped (for events: describe the event's run)
  status?: RunStatus[];
  nameContains?: string;
  nameEquals?: string;
  label?: { key: string; value: string };
  labels?: Record<string, string>;
  runId?: string[];
  parentRunId?: string;
  minEvents?: number;
  maxEvents?: number;
  /** Runs: createdAt bounds. Events: ts bounds. Inclusive, ISO-8601. */
  since?: string;
  until?: string;
  updatedSince?: string;
  updatedUntil?: string;
  // event-scoped (for runs: separate EXISTS per leaf)
  kind?: EventKind[];
  tool?: string;
  toolGlob?: string;
  model?: string;
  modelContains?: string;
  policyDecision?: PolicyDecisionKind[];
  textContains?: string;
  /** Runs only: an event whose ts is in [eventSince, eventUntil]. */
  eventSince?: string;
  eventUntil?: string;
  /** Events only: seq bounds. */
  seqMin?: number;
  seqMax?: number;
  data?: QueryDataMatcher[];
  // combinators
  anyOf?: QueryWhere[];
  allOf?: QueryWhere[];
  not?: QueryWhere;
}

export interface QuerySpec {
  version: 1;
  target: QueryTarget;
  /** Explicit select-everything; mutually exclusive with a non-empty where. */
  all?: true;
  where?: QueryWhere;
  limit: number;
  offset: number;
  order: QueryOrder;
}

export const QUERY_LIMIT_MAX = 1000;
export const QUERY_LIMIT_DEFAULT = 100;

const EVENT_KINDS = new Set<string>([
  "run.started", "run.finished", "llm.request", "llm.response", "tool.call",
  "tool.result", "policy.decision", "approval.requested", "approval.granted",
  "approval.denied", "checkpoint", "fork.created", "signal", "note",
]);
const RUN_STATUSES = new Set<string>(["running", "finished", "failed", "forked"]);
const DECISIONS = new Set<string>(["allow", "deny", "require_approval"]);
const RUN_ORDERS = new Set<string>(["created-asc", "created-desc", "name-asc"]);
const EVENT_ORDERS = new Set<string>(["ts-asc", "ts-desc"]);

/** Leaves valid per target; anything else is an unknown field and throws. */
const WHERE_KEYS: Record<QueryTarget, Set<string>> = {
  runs: new Set([
    "status", "nameContains", "nameEquals", "label", "labels", "runId",
    "parentRunId", "minEvents", "maxEvents", "since", "until",
    "updatedSince", "updatedUntil", "kind", "tool", "toolGlob", "model",
    "modelContains", "policyDecision", "textContains", "eventSince",
    "eventUntil", "data", "anyOf", "allOf", "not",
  ]),
  events: new Set([
    "status", "nameContains", "nameEquals", "label", "labels", "runId",
    "since", "until", "kind", "tool", "toolGlob", "model", "modelContains",
    "policyDecision", "textContains", "seqMin", "seqMax", "data",
    "anyOf", "allOf", "not",
  ]),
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

function str(v: unknown, where: string, max = 500): string {
  if (typeof v !== "string" || !v || v.length > max) {
    throw new Error(`${where}: must be a non-empty string (<= ${max} chars)`);
  }
  return v;
}

/** Enum leaf: single value or non-empty array, normalized to a deduped array. */
function enumList<T extends string>(v: unknown, allowed: Set<string>, where: string): T[] {
  const list = Array.isArray(v) ? v : [v];
  if (list.length === 0 || list.length > 50) {
    throw new Error(`${where}: must be a value or a non-empty array (<= 50)`);
  }
  for (const item of list) {
    if (typeof item !== "string" || !allowed.has(item)) {
      throw new Error(`${where}: illegal value ${JSON.stringify(item)} (expected one of ${[...allowed].join("|")})`);
    }
  }
  return [...new Set(list)] as T[];
}

function stringList(v: unknown, where: string): string[] {
  const list = Array.isArray(v) ? v : [v];
  if (list.length === 0 || list.length > 100) {
    throw new Error(`${where}: must be a string or a non-empty array (<= 100)`);
  }
  return [...new Set(list.map((item, i) => str(item, `${where}[${i}]`, 200)))];
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

/** Strict ISO-8601, normalized to UTC `toISOString()` for text comparison. */
function iso(v: unknown, where: string): string {
  if (typeof v !== "string" || !ISO_RE.test(v) || !Number.isFinite(Date.parse(v))) {
    throw new Error(`${where}: must be an ISO-8601 timestamp, got ${JSON.stringify(v)}`);
  }
  return new Date(Date.parse(v)).toISOString();
}

function nonNegInt(v: unknown, where: string, max = 1_000_000_000): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) {
    throw new Error(`${where}: must be an integer in [0, ${max}]`);
  }
  return v;
}

const LABEL_KEY_RE = /^[A-Za-z0-9_-]+$/;

function labelValue(v: unknown, where: string): string {
  if (typeof v !== "string" || v.length > 500) {
    throw new Error(`${where}: label value must be a string (<= 500 chars)`);
  }
  return v;
}

/** Same path grammar as policy arg matchers (`$.a.b[0]`, `$["a b"]`), strictly. */
function assertPath(path: unknown, where: string): string {
  if (typeof path !== "string" || !path.startsWith("$") || path.length > 500) {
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

function parseDataMatcher(raw: unknown, where: string): QueryDataMatcher {
  if (!isObj(raw)) throw new Error(`${where}: data matcher must be an object`);
  for (const k of Object.keys(raw)) {
    if (!["path", "equals", "contains", "pattern", "exists", "kind", "tool", "toolGlob"].includes(k)) {
      throw new Error(`${where}: unknown field "${k}" (refusing to guess)`);
    }
  }
  const modes = ["equals", "contains", "pattern", "exists"].filter((k) => has(raw, k));
  if (modes.length !== 1) {
    throw new Error(`${where}: exactly one of equals/contains/pattern/exists is required, got ${modes.length}`);
  }
  if (raw.tool !== undefined && raw.toolGlob !== undefined) {
    throw new Error(`${where}: tool and toolGlob are mutually exclusive`);
  }
  const out: QueryDataMatcher = { path: assertPath(raw.path, where) };
  if (raw.kind !== undefined) {
    if (typeof raw.kind !== "string" || !EVENT_KINDS.has(raw.kind)) {
      throw new Error(`${where}: illegal event kind ${JSON.stringify(raw.kind)}`);
    }
    out.kind = raw.kind as EventKind;
  }
  if (raw.tool !== undefined) out.tool = str(raw.tool, `${where}.tool`, 200);
  if (raw.toolGlob !== undefined) out.toolGlob = str(raw.toolGlob, `${where}.toolGlob`, 200);
  if (has(raw, "equals")) {
    if (!isJsonValue(raw.equals)) throw new Error(`${where}: equals must be a JSON value`);
    out.equals = raw.equals;
  } else if (has(raw, "contains")) {
    out.contains = str(raw.contains, `${where}.contains`);
  } else if (has(raw, "pattern")) {
    out.pattern = str(raw.pattern, `${where}.pattern`);
    try { new RegExp(out.pattern); } catch {
      throw new Error(`${where}: illegal regex ${JSON.stringify(out.pattern)}`);
    }
  } else {
    if (typeof raw.exists !== "boolean") throw new Error(`${where}: exists must be a boolean`);
    out.exists = raw.exists;
  }
  return out;
}

const MAX_WHERE_DEPTH = 5;
const MAX_WHERE_NODES = 50;

function parseWhere(raw: unknown, target: QueryTarget, where: string, depth: number, budget: { nodes: number }): QueryWhere {
  if (!isObj(raw)) throw new Error(`${where}: must be an object`);
  if (depth > MAX_WHERE_DEPTH) throw new Error(`${where}: nested too deeply (max ${MAX_WHERE_DEPTH})`);
  budget.nodes += 1;
  if (budget.nodes > MAX_WHERE_NODES) throw new Error(`query spec: too many where nodes (max ${MAX_WHERE_NODES})`);
  const allowed = WHERE_KEYS[target];
  for (const k of Object.keys(raw)) {
    if (!allowed.has(k)) {
      throw new Error(`${where}: unknown field "${k}" for target "${target}" (refusing to guess)`);
    }
  }
  if (Object.keys(raw).length === 0) {
    throw new Error(`${where}: empty filter object (an empty query never silently means "everything"; use "all": true at the top level)`);
  }
  const out: QueryWhere = {};
  if (raw.status !== undefined) out.status = enumList<RunStatus>(raw.status, RUN_STATUSES, `${where}.status`);
  if (raw.nameContains !== undefined) out.nameContains = str(raw.nameContains, `${where}.nameContains`);
  if (raw.nameEquals !== undefined) out.nameEquals = str(raw.nameEquals, `${where}.nameEquals`);
  if (raw.label !== undefined) {
    if (!isObj(raw.label)) throw new Error(`${where}.label: must be {key, value}`);
    for (const k of Object.keys(raw.label)) {
      if (k !== "key" && k !== "value") throw new Error(`${where}.label: unknown field "${k}"`);
    }
    const key = str(raw.label.key, `${where}.label.key`, 200);
    if (!LABEL_KEY_RE.test(key)) throw new Error(`${where}.label.key: invalid label key ${JSON.stringify(key)}`);
    out.label = { key, value: labelValue(raw.label.value, `${where}.label.value`) };
  }
  if (raw.labels !== undefined) {
    if (!isObj(raw.labels) || Object.keys(raw.labels).length === 0) {
      throw new Error(`${where}.labels: must be a non-empty object of key: value`);
    }
    out.labels = {};
    for (const [k, v] of Object.entries(raw.labels)) {
      if (!LABEL_KEY_RE.test(k)) throw new Error(`${where}.labels: invalid label key ${JSON.stringify(k)}`);
      out.labels[k] = labelValue(v, `${where}.labels.${k}`);
    }
  }
  if (raw.runId !== undefined) out.runId = stringList(raw.runId, `${where}.runId`);
  if (raw.parentRunId !== undefined) out.parentRunId = str(raw.parentRunId, `${where}.parentRunId`, 200);
  if (raw.minEvents !== undefined) out.minEvents = nonNegInt(raw.minEvents, `${where}.minEvents`);
  if (raw.maxEvents !== undefined) out.maxEvents = nonNegInt(raw.maxEvents, `${where}.maxEvents`);
  if (out.minEvents !== undefined && out.maxEvents !== undefined && out.minEvents > out.maxEvents) {
    throw new Error(`${where}: minEvents ${out.minEvents} > maxEvents ${out.maxEvents}`);
  }
  for (const k of ["since", "until", "updatedSince", "updatedUntil", "eventSince", "eventUntil"] as const) {
    if (raw[k] !== undefined) out[k] = iso(raw[k], `${where}.${k}`);
  }
  if (out.since && out.until && out.since > out.until) throw new Error(`${where}: since is after until`);
  if (out.eventSince && out.eventUntil && out.eventSince > out.eventUntil) {
    throw new Error(`${where}: eventSince is after eventUntil`);
  }
  if (raw.kind !== undefined) out.kind = enumList<EventKind>(raw.kind, EVENT_KINDS, `${where}.kind`);
  if (raw.tool !== undefined && raw.toolGlob !== undefined) {
    throw new Error(`${where}: tool and toolGlob are mutually exclusive`);
  }
  if (raw.tool !== undefined) out.tool = str(raw.tool, `${where}.tool`, 200);
  if (raw.toolGlob !== undefined) out.toolGlob = str(raw.toolGlob, `${where}.toolGlob`, 200);
  if (raw.model !== undefined && raw.modelContains !== undefined) {
    throw new Error(`${where}: model and modelContains are mutually exclusive`);
  }
  if (raw.model !== undefined) out.model = str(raw.model, `${where}.model`, 200);
  if (raw.modelContains !== undefined) out.modelContains = str(raw.modelContains, `${where}.modelContains`, 200);
  if (raw.policyDecision !== undefined) {
    out.policyDecision = enumList<PolicyDecisionKind>(raw.policyDecision, DECISIONS, `${where}.policyDecision`);
  }
  if (raw.textContains !== undefined) out.textContains = str(raw.textContains, `${where}.textContains`);
  if (raw.seqMin !== undefined) out.seqMin = nonNegInt(raw.seqMin, `${where}.seqMin`);
  if (raw.seqMax !== undefined) out.seqMax = nonNegInt(raw.seqMax, `${where}.seqMax`);
  if (out.seqMin !== undefined && out.seqMax !== undefined && out.seqMin > out.seqMax) {
    throw new Error(`${where}: seqMin ${out.seqMin} > seqMax ${out.seqMax}`);
  }
  if (raw.data !== undefined) {
    const list = Array.isArray(raw.data) ? raw.data : [raw.data];
    if (list.length === 0 || list.length > 20) {
      throw new Error(`${where}.data: must be a matcher or a non-empty array (<= 20)`);
    }
    out.data = list.map((m, i) => parseDataMatcher(m, `${where}.data[${i}]`));
  }
  for (const k of ["anyOf", "allOf"] as const) {
    if (raw[k] !== undefined) {
      if (!Array.isArray(raw[k]) || (raw[k] as unknown[]).length === 0 || (raw[k] as unknown[]).length > 20) {
        throw new Error(`${where}.${k}: must be a non-empty array of where objects (<= 20)`);
      }
      out[k] = (raw[k] as unknown[]).map((w, i) => parseWhere(w, target, `${where}.${k}[${i}]`, depth + 1, budget));
    }
  }
  if (raw.not !== undefined) out.not = parseWhere(raw.not, target, `${where}.not`, depth + 1, budget);
  return out;
}

/**
 * Strictly parse a query spec (object or JSON string) into its normalized
 * form (defaults filled, enums/timestamps normalized). The normalized form
 * is what `queryHash` pins and what a saved view stores.
 */
export function parseQuerySpec(raw: unknown): QuerySpec {
  const input: unknown = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (!isObj(input)) throw new Error("query spec must be an object");
  for (const k of Object.keys(input)) {
    if (!["version", "target", "all", "where", "limit", "offset", "order"].includes(k)) {
      throw new Error(`query spec: unknown field "${k}" (refusing to guess)`);
    }
  }
  if (input.version !== 1) throw new Error(`query spec: version must be 1, got ${JSON.stringify(input.version)}`);
  if (input.target !== "runs" && input.target !== "events") {
    throw new Error(`query spec: target must be "runs" or "events", got ${JSON.stringify(input.target)}`);
  }
  const target = input.target as QueryTarget;
  if (input.all !== undefined && typeof input.all !== "boolean") {
    throw new Error("query spec: all must be a boolean");
  }
  const hasWhere = input.where !== undefined && !(isObj(input.where) && Object.keys(input.where).length === 0);
  if (input.all === true && hasWhere) {
    throw new Error('query spec: "all": true and a non-empty "where" are mutually exclusive (say which you mean)');
  }
  if (input.all !== true && !hasWhere) {
    throw new Error('query spec: empty query — provide a non-empty "where", or "all": true to select everything explicitly');
  }
  const limit = input.limit === undefined ? QUERY_LIMIT_DEFAULT : input.limit;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > QUERY_LIMIT_MAX) {
    throw new Error(`query spec: limit must be an integer in [1, ${QUERY_LIMIT_MAX}] (out-of-range throws, never clamps)`);
  }
  const offset = input.offset === undefined ? 0 : nonNegInt(input.offset, "query spec.offset", 100_000_000);
  const orders = target === "runs" ? RUN_ORDERS : EVENT_ORDERS;
  const order = input.order === undefined ? (target === "runs" ? "created-asc" : "ts-asc") : input.order;
  if (typeof order !== "string" || !orders.has(order)) {
    throw new Error(`query spec: order for target "${target}" must be one of ${[...orders].join("|")}, got ${JSON.stringify(order)}`);
  }
  return {
    version: 1,
    target,
    ...(input.all === true ? { all: true as const } : {}),
    ...(hasWhere ? { where: parseWhere(input.where, target, "where", 1, { nodes: 0 }) } : {}),
    limit,
    offset,
    order: order as QueryOrder,
  };
}

/** sha256 over the canonical normalized spec — pin exactly what was selected. */
export function queryHash(spec: QuerySpec): string {
  return hashValue(parseQuerySpec(spec));
}

/** True when the spec contains a `data` matcher anywhere (needs the SQL helper). */
export function specUsesDataMatcher(where: QueryWhere | undefined): boolean {
  if (!where) return false;
  if (where.data?.length) return true;
  return [...(where.anyOf ?? []), ...(where.allOf ?? []), ...(where.not ? [where.not] : [])]
    .some((w) => specUsesDataMatcher(w));
}

// ---------------------------------------------------------------------------
// Saved views: <root>/views.json, strictly parsed, hash-pinned.
// ---------------------------------------------------------------------------

export const VIEW_STORE_FORMAT = "agent-ledger/views";
export const VIEW_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export interface SavedView {
  name: string;
  description?: string;
  spec: QuerySpec;
  /** sha256 over the canonical spec; verified on load (tamper-evident). */
  queryHash: string;
  createdAt: string;
  updatedAt: string;
}

export interface ViewStore {
  format: typeof VIEW_STORE_FORMAT;
  version: 1;
  views: SavedView[];
}

export function emptyViewStore(): ViewStore {
  return { format: VIEW_STORE_FORMAT, version: 1, views: [] };
}

/** Default views file for a store root (next to trust.json / index.sqlite). */
export function viewsPath(storeRoot: string): string {
  return join(storeRoot, "views.json");
}

export function assertViewName(name: unknown): string {
  if (typeof name !== "string" || !VIEW_NAME_RE.test(name)) {
    throw new Error(`invalid view name ${JSON.stringify(name)} (expected ${VIEW_NAME_RE})`);
  }
  return name;
}

/** Strictly parse a view store (object or JSON string). Any defect rejects
 *  the whole file — a hand-edited hash or spec must not half-load. */
export function parseViewStore(input: unknown): ViewStore {
  const raw: unknown = typeof input === "string" ? JSON.parse(input) : input;
  if (!isObj(raw)) throw new Error("view store must be an object");
  for (const k of Object.keys(raw)) {
    if (!["format", "version", "views"].includes(k)) {
      throw new Error(`view store: unknown field "${k}" (refusing to guess)`);
    }
  }
  if (raw.format !== VIEW_STORE_FORMAT) {
    throw new Error(`unsupported view store format: ${String(raw.format)}`);
  }
  if (raw.version !== 1) throw new Error(`view store: version must be 1, got ${JSON.stringify(raw.version)}`);
  if (!Array.isArray(raw.views)) throw new Error("view store: views must be an array");
  const seen = new Set<string>();
  const views = raw.views.map((entry, i): SavedView => {
    const where = `view store views[${i}]`;
    if (!isObj(entry)) throw new Error(`${where}: must be an object`);
    for (const k of Object.keys(entry)) {
      if (!["name", "description", "spec", "queryHash", "createdAt", "updatedAt"].includes(k)) {
        throw new Error(`${where}: unknown field "${k}" (refusing to guess)`);
      }
    }
    const name = assertViewName(entry.name);
    if (seen.has(name)) throw new Error(`view store: duplicate view name "${name}"`);
    seen.add(name);
    if (entry.description !== undefined &&
        (typeof entry.description !== "string" || !entry.description.trim() || entry.description.length > 500)) {
      throw new Error(`${where} (${name}): description must be a non-empty string (<= 500 chars)`);
    }
    let spec: QuerySpec;
    try {
      spec = parseQuerySpec(entry.spec);
    } catch (err) {
      throw new Error(`${where} (${name}): invalid spec: ${err instanceof Error ? err.message : String(err)}`);
    }
    const hash = hashValue(spec);
    if (entry.queryHash !== hash) {
      throw new Error(`${where} (${name}): queryHash does not match the embedded spec (file hand-edited? refusing to load)`);
    }
    const createdAt = iso(entry.createdAt, `${where} (${name}).createdAt`);
    const updatedAt = iso(entry.updatedAt, `${where} (${name}).updatedAt`);
    return {
      name,
      ...(entry.description !== undefined ? { description: entry.description as string } : {}),
      spec,
      queryHash: hash,
      createdAt,
      updatedAt,
    };
  });
  views.sort((a, b) => a.name.localeCompare(b.name));
  return { format: VIEW_STORE_FORMAT, version: 1, views };
}

/** Load the view store at `path`; a missing file is an empty store. */
export function loadViewStore(path: string): ViewStore {
  if (!existsSync(path)) return emptyViewStore();
  return parseViewStore(readFileSync(path, "utf8"));
}

/** Validate then atomically write (temp + rename), like the trust store. */
export function saveViewStore(path: string, store: ViewStore): void {
  const validated = parseViewStore(store);
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(validated, null, 2) + "\n");
  renameSync(tmp, path);
}

export function getView(store: ViewStore, name: string): SavedView | undefined {
  return store.views.find((v) => v.name === name);
}

/**
 * Insert or (only with `overwrite: true`) replace a view. Refusing to
 * silently overwrite is deliberate: a view name may be pinned in CI or a
 * simulator command, and swapping its meaning should be an explicit act.
 * Replacement preserves the original `createdAt`.
 */
export function saveView(
  store: ViewStore,
  name: string,
  specInput: unknown,
  opts: { description?: string; overwrite?: boolean; now?: string } = {},
): { store: ViewStore; view: SavedView; replaced: boolean } {
  assertViewName(name);
  const spec = parseQuerySpec(specInput);
  if (opts.description !== undefined &&
      (typeof opts.description !== "string" || !opts.description.trim() || opts.description.length > 500)) {
    throw new Error("view description must be a non-empty string (<= 500 chars)");
  }
  const existing = getView(store, name);
  if (existing && !opts.overwrite) {
    throw new Error(`view "${name}" already exists (queryHash ${existing.queryHash.slice(0, 12)}…); pass overwrite/--force to replace it`);
  }
  const now = opts.now ?? new Date().toISOString();
  const view: SavedView = {
    name,
    ...(opts.description !== undefined ? { description: opts.description } : {}),
    spec,
    queryHash: hashValue(spec),
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };
  const next = parseViewStore({
    format: VIEW_STORE_FORMAT,
    version: 1,
    views: [...store.views.filter((v) => v.name !== name), view],
  });
  return { store: next, view: getView(next, name)!, replaced: Boolean(existing) };
}

export function removeView(store: ViewStore, name: string): { store: ViewStore; removed: boolean } {
  assertViewName(name);
  const views = store.views.filter((v) => v.name !== name);
  return {
    store: parseViewStore({ format: VIEW_STORE_FORMAT, version: 1, views }),
    removed: views.length !== store.views.length,
  };
}
