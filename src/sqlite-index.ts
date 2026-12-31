import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { canonical } from "./hash.js";
import { matchArg, resolveArgPath } from "./policy.js";
import {
  parseQuerySpec, queryHash, specUsesDataMatcher,
  type QueryDataMatcher, type QuerySpec, type QueryWhere,
} from "./query.js";
import type { LedgerStore } from "./store.js";
import type { ArgMatcher, EventKind, RunMeta, RunStatus } from "./types.js";

/**
 * Optional SQLite index over the JSONL ledger (ROADMAP 0.3).
 *
 * The JSONL log stays the source of truth: this index is a derived,
 * deletable cache (`<root>/index.sqlite`) that makes cross-run queries
 * ("every run that called write_file", "all policy.decision events last
 * week") fast without scanning thousands of run directories. Delete the
 * file and `rebuild()` recreates it; nothing here can mutate a run.
 *
 * Zero runtime dependencies is preserved: `node:sqlite` ships with
 * Node >= 22.5, so it is loaded lazily via createRequire and the rest of
 * the package keeps working on Node 20. Constructing a LedgerIndex on an
 * older Node throws a clear error instead of failing obscurely.
 *
 * Integrity: rebuild() verifies every run's hash chain first and refuses
 * (leaving any previous index untouched) if one fails — a tampered log
 * must not get laundered into a trusted-looking index. Queries check
 * staleness against live run metadata (run set + event counts + head
 * hashes, meta files only) and rebuild automatically when it drifted,
 * unless `autoRefresh: false`.
 *
 * Structured queries (`queryStructured`, spec in query.ts) compile to
 * parameterized SQL over this index — never string-interpolated values.
 * A missing index file is created and rebuilt on first use; a stale one
 * auto-rebuilds (or, with `autoRefresh: false`, structured queries throw
 * `IndexStaleError` instead of answering from known-old data — the legacy
 * `queryRuns`/`queryEvents` still serve the snapshot, as before). If the
 * rebuild hits a tampered run it throws `IndexVerificationError` and the
 * previous index is left untouched: the query refuses rather than
 * laundering or silently serving pre-tamper results. `data` matchers run
 * through a registered deterministic SQL function using the same
 * arg-matcher semantics as policy/oracle, so equals/contains/pattern/
 * exists behave identically everywhere; that predicate is evaluated per
 * candidate row (other predicates still narrow via the indexes below).
 */

// Minimal structural typing for node:sqlite (not in @types/node 20).
interface SqliteStatement {
  run(...params: unknown[]): unknown;
  all(...params: unknown[]): Record<string, unknown>[];
  get(...params: unknown[]): Record<string, unknown> | undefined;
}
interface SqliteDb {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
  /** node:sqlite user-defined functions (for data matchers); may be absent. */
  function?(name: string, options: { deterministic: boolean }, fn: (...args: unknown[]) => unknown): void;
}

/** A run failed hash-chain verification during index rebuild. The previous
 *  index is left untouched; callers should refuse rather than serve stale. */
export class IndexVerificationError extends Error {}

/** The index is stale and this LedgerIndex was opened with autoRefresh: false,
 *  so a structured query refuses to answer from known-old data. */
export class IndexStaleError extends Error {}

export function sqliteAvailable(): boolean {
  try {
    createRequire(import.meta.url)("node:sqlite");
    return true;
  } catch {
    return false;
  }
}

function loadDatabaseSync(): new (path: string) => SqliteDb {
  try {
    const mod = createRequire(import.meta.url)("node:sqlite") as { DatabaseSync: new (path: string) => SqliteDb };
    return mod.DatabaseSync;
  } catch {
    throw new Error(
      `SQLite index requires node:sqlite (Node >= 22.5); this is Node ${process.versions.node}. ` +
      "The JSONL store itself works on Node >= 20 — only the optional index needs the newer runtime.",
    );
  }
}

export interface IndexStats {
  path: string;
  runs: number;
  events: number;
  rebuiltAt: string;
}

export interface RunQuery {
  status?: RunStatus;
  /** Case-insensitive substring of the run name (literal, not a pattern). */
  nameContains?: string;
  /** Exact label match. */
  label?: { key: string; value: string };
  /** Runs containing at least one event with this tool. */
  tool?: string;
  /** Runs containing at least one event of this kind. */
  kind?: EventKind;
  /** ISO timestamps bounding run createdAt. */
  since?: string;
  until?: string;
  limit?: number;
}

export interface EventQuery {
  runId?: string;
  kind?: EventKind;
  tool?: string;
  /** Case-insensitive literal substring of the (already redacted) event data JSON. */
  textContains?: string;
  since?: string;
  until?: string;
  limit?: number;
}

export interface IndexedEvent {
  runId: string;
  seq: number;
  kind: EventKind;
  ts: string;
  tool?: string;
  data: Record<string, unknown>;
  hash: string;
}

const clampLimit = (n: number | undefined): number =>
  n === undefined || Number.isNaN(n) ? 100 : Math.min(1000, Math.max(1, Math.floor(n)));

/** Escape a literal for LIKE ... ESCAPE '\'. */
const likeLiteral = (s: string): string =>
  `%${s.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;

/** Translate a `*`-only tool glob to a SQLite GLOB pattern (case-sensitive,
 *  unlike LIKE). `?`/`[`/`]` in the glob are literals, escaped as classes. */
const globPattern = (glob: string): string =>
  glob.replace(/\?/g, "[?]").replace(/\[/g, "[[]").replace(/\]/g, "[]]");

export type QueryResult =
  | { target: "runs"; spec: QuerySpec; queryHash: string; total: number;
      count: number; limit: number; offset: number; truncated: boolean; results: RunMeta[] }
  | { target: "events"; spec: QuerySpec; queryHash: string; total: number;
      count: number; limit: number; offset: number; truncated: boolean; results: IndexedEvent[] };

function runFromRow(r: Record<string, unknown>): RunMeta {
  return {
    schemaVersion: 1,
    runId: r.run_id as string,
    name: r.name as string,
    status: r.status as RunStatus,
    createdAt: r.created_at as string,
    updatedAt: r.updated_at as string,
    ...(r.parent_run_id ? { parentRunId: r.parent_run_id as string } : {}),
    ...(r.forked_at_seq !== null && r.forked_at_seq !== undefined ? { forkedAtSeq: r.forked_at_seq as number } : {}),
    eventCount: r.event_count as number,
    headHash: r.head_hash as string,
    labels: JSON.parse(r.labels_json as string) as Record<string, string>,
  };
}

function eventFromRow(r: Record<string, unknown>): IndexedEvent {
  return {
    runId: r.run_id as string,
    seq: r.seq as number,
    kind: r.kind as EventKind,
    ts: r.ts as string,
    ...(r.tool ? { tool: r.tool as string } : {}),
    data: JSON.parse(r.data_json as string) as Record<string, unknown>,
    hash: r.hash as string,
  };
}

export class LedgerIndex {
  readonly path: string;
  private readonly store: LedgerStore;
  private readonly autoRefresh: boolean;
  private db: SqliteDb;
  private dataMatchAvailable = false;

  constructor(store: LedgerStore, opts: { path?: string; autoRefresh?: boolean } = {}) {
    this.store = store;
    this.path = opts.path ?? join(store.root, "index.sqlite");
    this.autoRefresh = opts.autoRefresh ?? true;
    const DatabaseSync = loadDatabaseSync();
    mkdirSync(dirname(this.path), { recursive: true });
    this.db = new DatabaseSync(this.path);
    this.db.exec("PRAGMA journal_mode = WAL");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        parent_run_id TEXT, forked_at_seq INTEGER,
        event_count INTEGER NOT NULL, head_hash TEXT NOT NULL,
        labels_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS events (
        run_id TEXT NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL,
        ts TEXT NOT NULL, tool TEXT, data_json TEXT NOT NULL, hash TEXT NOT NULL,
        PRIMARY KEY (run_id, seq)
      );
      CREATE TABLE IF NOT EXISTS index_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
      CREATE INDEX IF NOT EXISTS idx_events_tool ON events(tool);
      CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
      CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
      CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at);
      CREATE INDEX IF NOT EXISTS idx_runs_name ON runs(name);
      CREATE INDEX IF NOT EXISTS idx_events_model
        ON events(json_extract(data_json, '$.model'));
      CREATE INDEX IF NOT EXISTS idx_events_decision
        ON events(coalesce(json_extract(data_json, '$.wouldDecision'),
                           json_extract(data_json, '$.decision')));
    `);
    // Data matchers (query.ts) with policy arg-matcher semantics, callable
    // from SQL so they compose with anyOf/allOf/not. If this Node's
    // node:sqlite lacks user functions, data-matcher queries throw a clear
    // error instead of silently matching nothing.
    try {
      this.db.function?.("aledger_data_match", { deterministic: true },
        (dataJson: unknown, path: unknown, mode: unknown, arg: unknown) => {
          let data: Record<string, unknown>;
          try { data = JSON.parse(String(dataJson)) as Record<string, unknown>; }
          catch { return 0; }
          if (!data || typeof data !== "object" || Array.isArray(data)) return 0;
          const matcher: ArgMatcher = { path: String(path) };
          if (mode === "equals") {
            try { matcher.equals = JSON.parse(String(arg)); } catch { return 0; }
          } else if (mode === "contains") matcher.contains = String(arg);
          else if (mode === "pattern") matcher.pattern = String(arg);
          else if (mode === "exists") matcher.exists = arg === "true";
          else return 0;
          // matchArg treats equals:undefined as absent; a JSON null equals
          // must still compare, so route it through resolveArgPath directly.
          if (mode === "equals" && matcher.equals === null) {
            const { found, value } = resolveArgPath(data, matcher.path);
            return found && value === null ? 1 : 0;
          }
          return matchArg(data, matcher) ? 1 : 0;
        });
      this.dataMatchAvailable = typeof this.db.function === "function";
    } catch {
      this.dataMatchAvailable = false;
    }
  }

  close(): void {
    this.db.close();
  }

  /** Fingerprint of live metadata, to detect index drift cheaply. */
  private liveFingerprint(metas: RunMeta[]): string {
    return metas.map((m) => `${m.runId}:${m.eventCount}:${m.headHash}:${m.status}`).join("|");
  }

  private storedFingerprint(): string | undefined {
    const row = this.db.prepare("SELECT value FROM index_meta WHERE key = 'fingerprint'").get();
    return row?.value as string | undefined;
  }

  isStale(): boolean {
    return this.storedFingerprint() !== this.liveFingerprint(this.store.listRuns());
  }

  /**
   * Rebuild the whole index from the JSONL store. Every run's hash chain
   * is verified first; on any failure this throws and the previous index
   * is left exactly as it was. The swap itself is one transaction.
   */
  rebuild(): IndexStats {
    const metas = this.store.listRuns();
    const allEvents = metas.map((meta) => {
      const check = this.store.verify(meta.runId);
      if (!check.ok) {
        throw new IndexVerificationError(`refusing to index unverified run ${meta.runId}: ${check.reason ?? "verification failed"} (index left unchanged)`);
      }
      return { meta, events: this.store.readEvents(meta.runId) };
    });
    const rebuiltAt = new Date().toISOString();
    let eventTotal = 0;
    this.db.exec("BEGIN");
    try {
      this.db.exec("DELETE FROM events; DELETE FROM runs; DELETE FROM index_meta;");
      const insRun = this.db.prepare(
        "INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?)",
      );
      const insEvent = this.db.prepare(
        "INSERT INTO events VALUES (?,?,?,?,?,?,?)",
      );
      for (const { meta, events } of allEvents) {
        insRun.run(
          meta.runId, meta.name, meta.status, meta.createdAt, meta.updatedAt,
          meta.parentRunId ?? null, meta.forkedAtSeq ?? null,
          meta.eventCount, meta.headHash, JSON.stringify(meta.labels),
        );
        for (const e of events) {
          insEvent.run(e.runId, e.seq, e.kind, e.ts, e.tool ?? null, JSON.stringify(e.data), e.hash);
          eventTotal += 1;
        }
      }
      const insMeta = this.db.prepare("INSERT INTO index_meta VALUES (?,?)");
      insMeta.run("fingerprint", this.liveFingerprint(metas));
      insMeta.run("rebuilt_at", rebuiltAt);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
    return { path: this.path, runs: metas.length, events: eventTotal, rebuiltAt };
  }

  private ensureFresh(): void {
    if (this.autoRefresh && this.isStale()) this.rebuild();
  }

  stats(): IndexStats & { stale: boolean } {
    const runs = this.db.prepare("SELECT COUNT(*) AS n FROM runs").get()?.n as number;
    const events = this.db.prepare("SELECT COUNT(*) AS n FROM events").get()?.n as number;
    const rebuiltAt = (this.db.prepare("SELECT value FROM index_meta WHERE key = 'rebuilt_at'").get()?.value as string) ?? "";
    return { path: this.path, runs, events, rebuiltAt, stale: this.isStale() };
  }

  queryRuns(q: RunQuery = {}): RunMeta[] {
    this.ensureFresh();
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.status) { where.push("r.status = ?"); params.push(q.status); }
    if (q.nameContains) { where.push("r.name LIKE ? ESCAPE '\\'"); params.push(likeLiteral(q.nameContains)); }
    if (q.label) {
      if (!/^[A-Za-z0-9_-]+$/.test(q.label.key)) throw new Error(`invalid label key: ${q.label.key}`);
      where.push("json_extract(r.labels_json, '$.' || ?) = ?");
      params.push(q.label.key, q.label.value);
    }
    if (q.tool) { where.push("EXISTS (SELECT 1 FROM events e WHERE e.run_id = r.run_id AND e.tool = ?)"); params.push(q.tool); }
    if (q.kind) { where.push("EXISTS (SELECT 1 FROM events e WHERE e.run_id = r.run_id AND e.kind = ?)"); params.push(q.kind); }
    if (q.since) { where.push("r.created_at >= ?"); params.push(q.since); }
    if (q.until) { where.push("r.created_at <= ?"); params.push(q.until); }
    params.push(clampLimit(q.limit));
    const rows = this.db.prepare(
      `SELECT r.* FROM runs r ${where.length ? `WHERE ${where.join(" AND ")}` : ""}
       ORDER BY r.created_at, r.run_id LIMIT ?`,
    ).all(...params);
    return rows.map(runFromRow);
  }

  queryEvents(q: EventQuery = {}): IndexedEvent[] {
    this.ensureFresh();
    const where: string[] = [];
    const params: unknown[] = [];
    if (q.runId) { where.push("run_id = ?"); params.push(q.runId); }
    if (q.kind) { where.push("kind = ?"); params.push(q.kind); }
    if (q.tool) { where.push("tool = ?"); params.push(q.tool); }
    if (q.textContains) { where.push("data_json LIKE ? ESCAPE '\\'"); params.push(likeLiteral(q.textContains)); }
    if (q.since) { where.push("ts >= ?"); params.push(q.since); }
    if (q.until) { where.push("ts <= ?"); params.push(q.until); }
    params.push(clampLimit(q.limit));
    const rows = this.db.prepare(
      `SELECT * FROM events ${where.length ? `WHERE ${where.join(" AND ")}` : ""}
       ORDER BY ts, run_id, seq LIMIT ?`,
    ).all(...params);
    return rows.map(eventFromRow);
  }

  /**
   * Execute a structured query spec (query.ts) over the index.
   * Missing/stale index: rebuilt first when `autoRefresh` (default), which
   * verifies every chain and throws `IndexVerificationError` on a tampered
   * run rather than answering. With `autoRefresh: false` a stale index
   * throws `IndexStaleError` unless `allowStale` is set explicitly.
   * Zero matches is a normal result (`total: 0`), not an error.
   */
  queryStructured(specInput: unknown, opts: { allowStale?: boolean } = {}): QueryResult {
    const spec = parseQuerySpec(specInput);
    if (specUsesDataMatcher(spec.where) && !this.dataMatchAvailable) {
      throw new Error(
        `data matchers need node:sqlite user-defined functions, unavailable on Node ${process.versions.node}; ` +
        "other structured-query fields work — drop the data matcher or upgrade Node (>= 22.5)");
    }
    if (this.isStale()) {
      if (this.autoRefresh) this.rebuild();
      else if (!opts.allowStale) {
        throw new IndexStaleError(
          "SQLite index is stale (live runs drifted from the indexed snapshot) and autoRefresh is off; " +
          "rebuild it or pass allowStale to answer from the snapshot explicitly");
      }
    }
    const params: unknown[] = [];
    const whereSql = spec.all ? "1 = 1" : this.whereToSql(spec.where!, spec.target, params);
    const from = spec.target === "runs"
      ? "runs r"
      : "events e JOIN runs r ON r.run_id = e.run_id";
    const total = this.db.prepare(
      `SELECT COUNT(*) AS n FROM ${from} WHERE ${whereSql}`,
    ).get(...params)?.n as number;
    const orderSql = {
      "created-asc": "r.created_at ASC, r.run_id ASC",
      "created-desc": "r.created_at DESC, r.run_id ASC",
      "name-asc": "r.name ASC, r.run_id ASC",
      "ts-asc": "e.ts ASC, e.run_id ASC, e.seq ASC",
      "ts-desc": "e.ts DESC, e.run_id ASC, e.seq DESC",
    }[spec.order];
    const select = spec.target === "runs" ? "r.*" : "e.*";
    const rows = this.db.prepare(
      `SELECT ${select} FROM ${from} WHERE ${whereSql} ORDER BY ${orderSql} LIMIT ? OFFSET ?`,
    ).all(...params, spec.limit, spec.offset);
    const base = {
      spec, queryHash: queryHash(spec), total,
      count: rows.length, limit: spec.limit, offset: spec.offset,
      truncated: spec.offset + rows.length < total,
    };
    return spec.target === "runs"
      ? { target: "runs", ...base, results: rows.map(runFromRow) }
      : { target: "events", ...base, results: rows.map(eventFromRow) };
  }

  /**
   * Run ids selected by a spec, in result order, deduplicated. For
   * `target: "events"` these are the distinct runs of the matched events.
   * The spec's limit/offset apply — selection is exactly what the spec
   * says, which is what makes it safe to feed the simulator.
   */
  selectRunIds(specInput: unknown, opts: { allowStale?: boolean } = {}): string[] {
    const result = this.queryStructured(specInput, opts);
    const ids = result.target === "runs"
      ? result.results.map((r) => r.runId)
      : result.results.map((e) => e.runId);
    return [...new Set(ids)];
  }

  /** Compile a validated where tree to parameterized SQL. Values are only
   *  ever bound parameters; the only interpolated text is fixed fragments
   *  and `?` placeholder counts derived from validated array lengths. */
  private whereToSql(w: QueryWhere, target: "runs" | "events", params: unknown[]): string {
    const conds: string[] = [];
    const inList = (col: string, values: string[]) => {
      params.push(...values);
      return `${col} IN (${values.map(() => "?").join(", ")})`;
    };
    // Run-scoped leaves (alias r; for events, r is the event's run).
    if (w.status) conds.push(inList("r.status", w.status));
    if (w.nameContains) { conds.push("r.name LIKE ? ESCAPE '\\'"); params.push(likeLiteral(w.nameContains)); }
    if (w.nameEquals) { conds.push("r.name = ?"); params.push(w.nameEquals); }
    if (w.label) {
      conds.push("json_extract(r.labels_json, '$.' || ?) = ?");
      params.push(w.label.key, w.label.value);
    }
    if (w.labels) {
      for (const [k, v] of Object.entries(w.labels)) {
        conds.push("json_extract(r.labels_json, '$.' || ?) = ?");
        params.push(k, v);
      }
    }
    if (w.runId) conds.push(inList("r.run_id", w.runId));
    if (w.parentRunId) { conds.push("r.parent_run_id = ?"); params.push(w.parentRunId); }
    if (w.minEvents !== undefined) { conds.push("r.event_count >= ?"); params.push(w.minEvents); }
    if (w.maxEvents !== undefined) { conds.push("r.event_count <= ?"); params.push(w.maxEvents); }
    const sinceCol = target === "runs" ? "r.created_at" : "e.ts";
    if (w.since) { conds.push(`${sinceCol} >= ?`); params.push(w.since); }
    if (w.until) { conds.push(`${sinceCol} <= ?`); params.push(w.until); }
    if (w.updatedSince) { conds.push("r.updated_at >= ?"); params.push(w.updatedSince); }
    if (w.updatedUntil) { conds.push("r.updated_at <= ?"); params.push(w.updatedUntil); }

    // Event-scoped leaves (alias e). For runs each leaf is its own EXISTS,
    // so leaves may be satisfied by different events (see query.ts header);
    // a data matcher's kind/tool bind to its own event inside the EXISTS.
    const eventConds: string[] = [];
    if (w.kind) eventConds.push(inList("e.kind", w.kind));
    if (w.tool) { eventConds.push("e.tool = ?"); params.push(w.tool); }
    if (w.toolGlob) { eventConds.push("e.tool GLOB ?"); params.push(globPattern(w.toolGlob)); }
    if (w.model) {
      eventConds.push("e.kind IN ('llm.request', 'llm.response') AND json_extract(e.data_json, '$.model') = ?");
      params.push(w.model);
    }
    if (w.modelContains) {
      eventConds.push(
        "e.kind IN ('llm.request', 'llm.response') AND json_type(e.data_json, '$.model') = 'text' " +
        "AND instr(json_extract(e.data_json, '$.model'), ?) > 0");
      params.push(w.modelContains);
    }
    if (w.policyDecision) {
      eventConds.push(
        "e.kind = 'policy.decision' AND coalesce(json_extract(e.data_json, '$.wouldDecision'), " +
        `json_extract(e.data_json, '$.decision')) IN (${w.policyDecision.map(() => "?").join(", ")})`);
      params.push(...w.policyDecision);
    }
    if (w.textContains) { eventConds.push("e.data_json LIKE ? ESCAPE '\\'"); params.push(likeLiteral(w.textContains)); }
    if (w.eventSince) { eventConds.push("e.ts >= ?"); params.push(w.eventSince); }
    if (w.eventUntil) { eventConds.push("e.ts <= ?"); params.push(w.eventUntil); }
    if (w.seqMin !== undefined) { eventConds.push("e.seq >= ?"); params.push(w.seqMin); }
    if (w.seqMax !== undefined) { eventConds.push("e.seq <= ?"); params.push(w.seqMax); }
    for (const cond of eventConds) {
      conds.push(target === "runs"
        ? `EXISTS (SELECT 1 FROM events e WHERE e.run_id = r.run_id AND (${cond}))`
        : `(${cond})`);
    }
    for (const m of w.data ?? []) {
      const cond = this.dataMatcherSql(m, params);
      conds.push(target === "runs"
        ? `EXISTS (SELECT 1 FROM events e WHERE e.run_id = r.run_id AND (${cond}))`
        : `(${cond})`);
    }

    if (w.anyOf) {
      conds.push(`(${w.anyOf.map((sub) => `(${this.whereToSql(sub, target, params)})`).join(" OR ")})`);
    }
    if (w.allOf) {
      conds.push(`(${w.allOf.map((sub) => `(${this.whereToSql(sub, target, params)})`).join(" AND ")})`);
    }
    if (w.not) conds.push(`NOT (${this.whereToSql(w.not, target, params)})`);
    return conds.length ? conds.join(" AND ") : "1 = 1";
  }

  private dataMatcherSql(m: QueryDataMatcher, params: unknown[]): string {
    const conds: string[] = [];
    if (m.kind) { conds.push("e.kind = ?"); params.push(m.kind); }
    if (m.tool) { conds.push("e.tool = ?"); params.push(m.tool); }
    if (m.toolGlob) { conds.push("e.tool GLOB ?"); params.push(globPattern(m.toolGlob)); }
    const mode = "equals" in m ? "equals"
      : m.contains !== undefined ? "contains"
      : m.pattern !== undefined ? "pattern" : "exists";
    const arg = mode === "equals" ? canonical(m.equals)
      : mode === "contains" ? m.contains!
      : mode === "pattern" ? m.pattern!
      : String(m.exists);
    conds.push("aledger_data_match(e.data_json, ?, ?, ?) = 1");
    params.push(m.path, mode, arg);
    return conds.join(" AND ");
  }
}
