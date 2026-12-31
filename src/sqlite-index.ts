import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import type { LedgerStore } from "./store.js";
import type { EventKind, RunMeta, RunStatus } from "./types.js";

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
}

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

export class LedgerIndex {
  readonly path: string;
  private readonly store: LedgerStore;
  private readonly autoRefresh: boolean;
  private db: SqliteDb;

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
    `);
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
        throw new Error(`refusing to index unverified run ${meta.runId}: ${check.reason ?? "verification failed"} (index left unchanged)`);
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
    return rows.map((r) => ({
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
    }));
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
    return rows.map((r) => ({
      runId: r.run_id as string,
      seq: r.seq as number,
      kind: r.kind as EventKind,
      ts: r.ts as string,
      ...(r.tool ? { tool: r.tool as string } : {}),
      data: JSON.parse(r.data_json as string) as Record<string, unknown>,
      hash: r.hash as string,
    }));
  }
}

