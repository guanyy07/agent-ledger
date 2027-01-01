import { existsSync, lstatSync, readFileSync, readdirSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { checkRedactionConsistency } from "./redaction.js";
import { parseViewStore, viewsPath } from "./query.js";
import { eventHash } from "./store.js";
import type { LedgerEvent, RunMeta, RunStatus } from "./types.js";

/**
 * Whole-store integrity check (`agent-ledger doctor`, ROADMAP 0.6).
 *
 * `verify <runId>` answers for one run; doctor answers for the store:
 * every run's hash chain, meta <-> log agreement (head, count, status,
 * redaction profile ref vs `run.started`), unfinished runs, orphaned /
 * stale append locks, the optional SQLite index (present? stale? rows
 * disagreeing with the JSONL truth?), the saved-views file (hash-pinned,
 * so a hand edit is detectable), and disk usage.
 *
 * Read-only by construction: doctor never constructs a LedgerStore or
 * LedgerIndex (both create directories/files), never repairs, deletes or
 * rewrites anything, and never auto-refreshes the index — it reports,
 * with a concrete command the operator can run, and leaves the decision
 * to them. A single bad run never stops the scan: every run is checked
 * in isolation and all findings are collected.
 *
 * Severity grading:
 * - `error`   tampering/corruption/inconsistency in the source of truth
 *             (or a corrupt derived file). `ok: false`, CLI exit 1.
 * - `warning` needs attention but is not corruption: an unfinished run
 *             (may be live, may have crashed), a stale/active append
 *             lock, a stale index (normal drift; queries auto-refresh).
 *             CLI exit stays 0.
 * - `info`    optional pieces absent (no index, no saved views, empty
 *             or not-yet-created store) — healthy, just noted.
 *
 * Honest boundary: doctor proves internal consistency. An attacker who
 * rewrites a whole chain *and* its meta consistently is only caught by
 * an external anchor (attestation / a bundle held elsewhere) — that is
 * what `attest verify` is for.
 */

export type DoctorSeverity = "error" | "warning" | "info";

export interface DoctorIssue {
  severity: DoctorSeverity;
  /** Stable machine-readable code, e.g. "chain-hash", "index-stale". */
  code: string;
  message: string;
  runId?: string;
  path?: string;
  /** Concrete next step / command. Doctor itself never runs it. */
  suggestion?: string;
}

export interface DoctorRunReport {
  runId: string;
  name?: string;
  status?: RunStatus;
  /** Events successfully parsed from events.jsonl (0 if unreadable). */
  events: number;
  /** Bytes of the run directory (all files in it). */
  bytes: number;
  /** True when a run.finished event is present in the log. */
  finished: boolean;
  /** "profile" = recorded redaction profile; "legacy" = pre-profile run;
   *  "invalid" = meta/run.started disagree; "unknown" = meta unreadable. */
  redaction: "profile" | "legacy" | "invalid" | "unknown";
  ok: boolean;
  errors: number;
  warnings: number;
}

export type DoctorIndexStatus =
  | "missing" | "fresh" | "stale" | "corrupt" | "unchecked";

export interface DoctorIndexReport {
  present: boolean;
  path: string;
  status: DoctorIndexStatus;
  bytes?: number;
  /** Rows in the index (when readable). */
  runs?: number;
  events?: number;
  rebuiltAt?: string;
  /** How index rows disagree with the live JSONL store (capped). */
  mismatches: string[];
}

export interface DoctorViewsReport {
  present: boolean;
  path: string;
  ok: boolean;
  count?: number;
}

export interface DoctorReport {
  root: string;
  checkedAt: string;
  /** True iff there are no error-severity issues (warnings may exist). */
  ok: boolean;
  summary: {
    runs: number;
    events: number;
    /** Total bytes under the store root (runs, index, views, …). */
    bytes: number;
    errors: number;
    warnings: number;
    infos: number;
    byStatus: Partial<Record<RunStatus, number>>;
    largestRun?: { runId: string; bytes: number; events: number };
  };
  runs: DoctorRunReport[];
  index: DoctorIndexReport;
  views: DoctorViewsReport;
  issues: DoctorIssue[];
}

export interface DoctorOptions {
  /** Append-lock age after which a lock counts as orphaned/stale.
   *  Matches LedgerStore's default lockStaleMs. Default 30000. */
  lockStaleMs?: number;
  /** Clock override (tests); defaults to Date.now(). */
  now?: number;
}

const RUN_STATUSES = new Set(["running", "finished", "failed", "forked"]);
const MAX_MISMATCHES = 50;

/** Single-quote a path for a suggested shell command. */
const q = (p: string): string => `'${p.replace(/'/g, `'\\''`)}'`;

/** Prefix for suggested CLI commands when the root is not the default. */
const cliPrefix = (root: string): string =>
  root === ".agent-ledger" ? "" : `AGENT_LEDGER_HOME=${q(root)} `;

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);

/** Recursive byte total; symlinks are counted, never followed. */
function treeBytes(path: string, issues: DoctorIssue[]): number {
  let total = 0;
  let st;
  try { st = lstatSync(path); } catch { return 0; }
  if (!st.isDirectory()) return st.size;
  let entries: string[];
  try { entries = readdirSync(path); } catch (err) {
    issues.push({ severity: "warning", code: "unreadable-dir", path,
      message: `cannot list ${path}: ${err instanceof Error ? err.message : String(err)} (its bytes are not counted)` });
    return 0;
  }
  for (const entry of entries) total += treeBytes(join(path, entry), issues);
  return total;
}

interface LiveRun {
  report: DoctorRunReport;
  meta?: RunMeta;
  /** Parsed event count when events.jsonl was readable. */
  parsedEvents?: number;
}

function checkRun(
  root: string, runId: string, now: number, lockStaleMs: number,
  issues: DoctorIssue[],
): LiveRun {
  const dir = join(root, "runs", runId);
  const report: DoctorRunReport = {
    runId, events: 0, bytes: 0, finished: false,
    redaction: "unknown", ok: true, errors: 0, warnings: 0,
  };
  const add = (issue: DoctorIssue) => issues.push({ runId, ...issue });
  const restoreHint =
    `investigate before trusting this run; restore a known-good copy with ` +
    `\`${cliPrefix(root)}agent-ledger restore ${runId} --as <newRunId>\` (if archived) ` +
    `or \`${cliPrefix(root)}agent-ledger import <bundle.json> --as <newRunId>\` — doctor never rewrites history`;
  // Crash-shaped damage (torn final line, meta lagging the log) has a
  // dedicated repair path; recover refuses anything that is not exactly
  // that shape, so pointing at its dry run first is safe.
  const recoverHint =
    `if this was a crash-interrupted append, ` +
    `\`${cliPrefix(root)}agent-ledger recover ${runId} --dry-run\` shows the repair ` +
    `(meta advance / torn-tail quarantine) and \`${cliPrefix(root)}agent-ledger recover ${runId}\` applies it; ` +
    `recover refuses anything else unchanged — then: ${restoreHint}`;

  try {
    report.bytes = treeBytes(dir, issues);

    // Stray temp files from a crashed atomic meta write.
    for (const entry of readdirSync(dir)) {
      if (/^meta\.json\..*\.tmp$/.test(entry)) {
        add({ severity: "warning", code: "stray-temp", path: join(dir, entry),
          message: `leftover temp file ${entry} in run ${runId} (a meta write was interrupted)`,
          suggestion: `rm ${q(join(dir, entry))}  # safe once no writer is active on this run` });
      }
    }

    // Append lock: fresh = a writer may be appending right now; older
    // than lockStaleMs = orphaned (the store steals stale locks on the
    // next append, so this is a warning, never an error).
    const lockPath = join(dir, ".append.lock");
    if (existsSync(lockPath)) {
      let ageMs = 0;
      let holder = "";
      try {
        ageMs = now - statSync(lockPath).mtimeMs;
        holder = readFileSync(lockPath, "utf8").trim();
      } catch { /* raced removal; treat as fresh */ }
      if (ageMs > lockStaleMs) {
        add({ severity: "warning", code: "stale-lock", path: lockPath,
          message: `orphaned append lock on run ${runId}: ${Math.round(ageMs / 1000)}s old ` +
            `(stale after ${Math.round(lockStaleMs / 1000)}s${holder ? `, holder recorded as "${holder}"` : ""}); ` +
            `the holder most likely crashed mid-append`,
          suggestion: `rm ${q(lockPath)}  # or just append: the store steals stale locks automatically. ` +
            `Then re-run doctor to check the chain for a torn append` });
      } else {
        add({ severity: "warning", code: "active-lock", path: lockPath,
          message: `append lock present on run ${runId} (${Math.max(0, Math.round(ageMs / 1000))}s old` +
            `${holder ? `, holder "${holder}"` : ""}) — a writer may be appending right now, ` +
            `so this run's tail may move during the check`,
          suggestion: `wait for the writer to finish, then re-run doctor; only remove ${q(lockPath)} if you are sure no writer is alive` });
      }
    }

    // ---- meta.json ----
    const metaPath = join(dir, "meta.json");
    let meta: RunMeta | undefined;
    if (!existsSync(metaPath)) {
      add({ severity: "error", code: "run-missing-meta", path: metaPath,
        message: `run directory ${runId} has no meta.json (interrupted createRun, or meta deleted) — the run is invisible to list/verify`,
        suggestion: restoreHint + `; if this is a leftover empty directory, remove it manually: rm -rf ${q(dir)}` });
    } else {
      let raw: unknown;
      try {
        raw = JSON.parse(readFileSync(metaPath, "utf8"));
      } catch (err) {
        add({ severity: "error", code: "meta-corrupt", path: metaPath,
          message: `meta.json of run ${runId} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
          suggestion: restoreHint });
      }
      if (raw !== undefined) {
        if (!isObj(raw)) {
          add({ severity: "error", code: "meta-invalid", path: metaPath,
            message: `meta.json of run ${runId} is not an object`, suggestion: restoreHint });
        } else if (typeof raw.schemaVersion === "number" && raw.schemaVersion > 1) {
          add({ severity: "error", code: "schema-unsupported", path: metaPath,
            message: `run ${runId} has schemaVersion ${raw.schemaVersion}; this build reads <= 1 (upgrade agent-ledger rather than editing the file)`,
            suggestion: `upgrade agent-ledger; do not hand-edit ${q(metaPath)}` });
          meta = raw as unknown as RunMeta;
        } else {
          const problems: string[] = [];
          if (raw.runId !== runId) problems.push(`meta.runId is ${JSON.stringify(raw.runId)}, directory is ${runId}`);
          if (typeof raw.name !== "string") problems.push("meta.name is not a string");
          if (typeof raw.status !== "string" || !RUN_STATUSES.has(raw.status)) {
            problems.push(`meta.status is ${JSON.stringify(raw.status)} (expected running|finished|failed|forked)`);
          }
          if (!Number.isInteger(raw.eventCount) || (raw.eventCount as number) < 0) {
            problems.push(`meta.eventCount is ${JSON.stringify(raw.eventCount)}`);
          }
          if (typeof raw.headHash !== "string" || !raw.headHash) problems.push("meta.headHash is missing");
          if (!isObj(raw.labels)) problems.push("meta.labels is not an object");
          for (const problem of problems) {
            add({ severity: "error", code: problem.startsWith("meta.runId") ? "meta-runid-mismatch" : "meta-invalid",
              path: metaPath, message: `run ${runId}: ${problem}`, suggestion: restoreHint });
          }
          meta = raw as unknown as RunMeta;
        }
      }
    }
    if (meta) {
      report.name = typeof meta.name === "string" ? meta.name : undefined;
      report.status = RUN_STATUSES.has(meta.status) ? meta.status : undefined;
    }

    // ---- events.jsonl: parse, then chain ----
    const eventsPath = join(dir, "events.jsonl");
    let events: LedgerEvent[] | undefined;
    if (!existsSync(eventsPath)) {
      add({ severity: "error", code: "run-missing-events", path: eventsPath,
        message: `run ${runId} has no events.jsonl — its history is gone`,
        suggestion: restoreHint });
    } else {
      const lines = readFileSync(eventsPath, "utf8").split("\n").filter((l) => l.trim().length > 0);
      const parsed: LedgerEvent[] = [];
      let corrupt = false;
      lines.forEach((line, i) => {
        try {
          const value: unknown = JSON.parse(line);
          if (!isObj(value)) throw new Error("event is not an object");
          parsed.push(value as unknown as LedgerEvent);
        } catch (err) {
          corrupt = true;
          add({ severity: "error", code: "events-corrupt", path: eventsPath,
            message: `run ${runId} events.jsonl line ${i + 1} is corrupt: ${err instanceof Error ? err.message : String(err)} ` +
              `(torn append or hand edit; lines after it cannot be trusted as a chain)`,
            suggestion: recoverHint });
        }
      });
      if (!corrupt) events = parsed;
      report.events = parsed.length;
    }

    if (events) {
      if (events.length === 0) {
        add({ severity: "error", code: "run-empty", path: eventsPath,
          message: `run ${runId} has an empty event log (createRun was interrupted before run.started, or the log was truncated)`,
          suggestion: restoreHint + `; if it is a leftover, remove it manually: rm -rf ${q(dir)}` });
      } else {
        if (events[0].kind !== "run.started") {
          add({ severity: "error", code: "first-event-not-started", path: eventsPath,
            message: `run ${runId} starts with ${JSON.stringify(events[0].kind)}, not run.started`,
            suggestion: restoreHint });
        }
        let prev = "genesis";
        let chainBroken = false;
        events.forEach((e, i) => {
          if (chainBroken) return; // first break is the evidence; don't spam
          if (e.seq !== i) {
            chainBroken = true;
            add({ severity: "error", code: "seq-mismatch", path: eventsPath,
              message: `run ${runId} event at position ${i} has seq ${JSON.stringify(e.seq)} (reordered, duplicated or dropped events)`,
              suggestion: restoreHint });
          } else if (e.runId !== runId) {
            chainBroken = true;
            add({ severity: "error", code: "event-runid-mismatch", path: eventsPath,
              message: `run ${runId} event seq ${e.seq} carries runId ${JSON.stringify(e.runId)}`,
              suggestion: restoreHint });
          } else if (e.prevHash !== prev) {
            chainBroken = true;
            add({ severity: "error", code: "chain-prevhash", path: eventsPath,
              message: `run ${runId} hash chain breaks at seq ${e.seq}: prevHash does not match the previous event's hash`,
              suggestion: restoreHint });
          } else {
            const { hash, ...rest } = e;
            if (typeof hash !== "string" || eventHash(rest) !== hash) {
              chainBroken = true;
              add({ severity: "error", code: "chain-hash", path: eventsPath,
                message: `run ${runId} event seq ${e.seq} hash mismatch (tampered or corrupted)`,
                suggestion: restoreHint });
            } else {
              prev = hash;
            }
          }
        });

        report.finished = events.some((e) => e.kind === "run.finished");

        if (meta) {
          if (!chainBroken && typeof meta.headHash === "string" && meta.headHash !== prev) {
            add({ severity: "error", code: "meta-head-mismatch", path: metaPath,
              message: `run ${runId} meta.headHash does not match the log head (meta hand-edited, log truncated/extended, or a torn append)`,
              suggestion: recoverHint });
          }
          if (Number.isInteger(meta.eventCount) && meta.eventCount !== events.length) {
            add({ severity: "error", code: "meta-count-mismatch", path: metaPath,
              message: `run ${runId} meta.eventCount is ${meta.eventCount} but the log has ${events.length} events`,
              suggestion: recoverHint });
          }
          // meta <-> run.started redaction profile ref (same check verify runs).
          const redaction = checkRedactionConsistency(meta, events);
          if (redaction.error) {
            report.redaction = "invalid";
            add({ severity: "error", code: "redaction-mismatch", path: metaPath,
              message: `run ${runId}: ${redaction.error}`,
              suggestion: restoreHint });
          } else {
            report.redaction = redaction.record ? "profile" : "legacy";
          }
          // Status vs log. Forked runs may legitimately contain the
          // parent's run.finished in their copied prefix, so only the
          // running/finished/failed contradictions are errors.
          const lastFinished = [...events].reverse().find((e) => e.kind === "run.finished");
          if ((meta.status === "finished" || meta.status === "failed") && !lastFinished) {
            add({ severity: "error", code: "status-inconsistent", path: metaPath,
              message: `run ${runId} meta.status is "${meta.status}" but the log has no run.finished event`,
              suggestion: restoreHint });
          } else if (meta.status === "running" && lastFinished) {
            add({ severity: "error", code: "status-inconsistent", path: metaPath,
              message: `run ${runId} meta.status is "running" but the log already has run.finished at seq ${lastFinished.seq} (torn append or hand-edited meta)`,
              suggestion: recoverHint });
          } else if (lastFinished && (meta.status === "finished" || meta.status === "failed")) {
            const ok = lastFinished.data?.ok !== false;
            if ((meta.status === "finished") !== ok) {
              add({ severity: "error", code: "status-inconsistent", path: metaPath,
                message: `run ${runId} meta.status is "${meta.status}" but run.finished recorded ok=${JSON.stringify(lastFinished.data?.ok)}`,
                suggestion: restoreHint });
            }
          }
        }
      }
    }

    // Unfinished: still running, or a fork that was never continued to
    // a finish of its own. Warning, not error — it may be live.
    if (meta && (meta.status === "running" || meta.status === "forked") && !report.finished) {
      add({ severity: "warning", code: "unfinished-run", path: dir,
        message: `run ${runId} (${report.name ?? "unnamed"}) is ${meta.status} with ${report.events} events and no run.finished — ` +
          `either still in progress or the writer crashed/was killed`,
        suggestion: `\`${cliPrefix(root)}agent-ledger show ${runId}\` to inspect, ` +
          `\`${cliPrefix(root)}agent-ledger resume ${runId}\` for the resume plan (dangling calls = crash point); ` +
          `archive only once you know the writer is dead: \`${cliPrefix(root)}agent-ledger archive ${runId} --force\`` });
    }

    return { report, meta, parsedEvents: events?.length };
  } catch (err) {
    // One bad run must never abort the whole-store scan.
    add({ severity: "error", code: "run-unreadable", path: dir,
      message: `run ${runId} could not be checked: ${err instanceof Error ? err.message : String(err)}`,
      suggestion: `check permissions on ${q(dir)}, then re-run doctor` });
    return { report };
  }
}

// Minimal structural typing for node:sqlite (not in @types/node 20),
// mirroring sqlite-index.ts. Doctor opens the index read-only and never
// constructs LedgerIndex (whose constructor creates the file/tables).
interface SqliteStatement {
  all(...params: unknown[]): Record<string, unknown>[];
  get(...params: unknown[]): Record<string, unknown> | undefined;
}
interface SqliteDb {
  prepare(sql: string): SqliteStatement;
  close(): void;
}

function checkIndex(
  root: string, live: LiveRun[], issues: DoctorIssue[],
): DoctorIndexReport {
  const path = join(root, "index.sqlite");
  const rebuildCmd = `${cliPrefix(root)}agent-ledger index`;
  if (!existsSync(path)) {
    issues.push({ severity: "info", code: "index-missing", path,
      message: "no SQLite index (optional derived cache; the JSONL log is the source of truth)",
      suggestion: `\`${rebuildCmd}\` builds it (Node >= 22.5) for fast cross-run queries` });
    return { present: false, path, status: "missing", mismatches: [] };
  }
  const report: DoctorIndexReport = {
    present: true, path, status: "unchecked", mismatches: [],
    bytes: statSync(path).size
      + (existsSync(`${path}-wal`) ? statSync(`${path}-wal`).size : 0)
      + (existsSync(`${path}-shm`) ? statSync(`${path}-shm`).size : 0),
  };

  let DatabaseSync: new (p: string, opts?: { readOnly?: boolean }) => SqliteDb;
  try {
    DatabaseSync = (createRequire(import.meta.url)("node:sqlite") as
      { DatabaseSync: new (p: string, opts?: { readOnly?: boolean }) => SqliteDb }).DatabaseSync;
  } catch {
    issues.push({ severity: "warning", code: "index-unchecked", path,
      message: `SQLite index exists but node:sqlite is unavailable on Node ${process.versions.node} ` +
        `(needs >= 22.5), so doctor could not inspect it; the JSONL checks above still stand`,
      suggestion: `re-run doctor on Node >= 22.5, or rebuild the index there: \`${rebuildCmd}\`` });
    return report;
  }

  let db: SqliteDb;
  try {
    db = new DatabaseSync(path, { readOnly: true });
  } catch (err) {
    report.status = "corrupt";
    issues.push({ severity: "error", code: "index-corrupt", path,
      message: `SQLite index cannot be opened read-only: ${err instanceof Error ? err.message : String(err)} ` +
        `(corrupt file, or a live WAL that needs recovery by a writer)`,
      suggestion: `the index is a deletable cache: rm ${q(path)} ${q(`${path}-wal`)} ${q(`${path}-shm`)} && ${rebuildCmd}` });
    return report;
  }

  try {
    const tables = new Set(
      db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()
        .map((r) => r.name as string));
    if (!tables.has("runs") || !tables.has("events") || !tables.has("index_meta")) {
      report.status = "corrupt";
      issues.push({ severity: "error", code: "index-corrupt", path,
        message: `SQLite index is missing expected tables (found: ${[...tables].join(", ") || "none"}) — ` +
          `not an agent-ledger index, or a torn creation`,
        suggestion: `the index is a deletable cache: rm ${q(path)} ${q(`${path}-wal`)} ${q(`${path}-shm`)} && ${rebuildCmd}` });
      return report;
    }

    const runRows = db.prepare(
      "SELECT run_id, name, status, event_count, head_hash FROM runs").all();
    const eventAgg = new Map(
      db.prepare("SELECT run_id, COUNT(*) AS n, MAX(seq) AS max_seq FROM events GROUP BY run_id").all()
        .map((r) => [r.run_id as string, r]));
    const metaRows = new Map(
      db.prepare("SELECT key, value FROM index_meta").all()
        .map((r) => [r.key as string, r.value as string]));
    report.runs = runRows.length;
    report.events = [...eventAgg.values()].reduce((n, r) => n + (r.n as number), 0);
    report.rebuiltAt = metaRows.get("rebuilt_at");

    const mismatches: string[] = [];
    const liveById = new Map(live.filter((l) => l.meta).map((l) => [l.report.runId, l]));
    const indexedIds = new Set<string>();
    for (const row of runRows) {
      const runId = row.run_id as string;
      indexedIds.add(runId);
      const liveRun = liveById.get(runId);
      if (!liveRun?.meta) {
        mismatches.push(`index has run ${runId} which is not in the live store (deleted/archived run still indexed)`);
        continue;
      }
      const meta = liveRun.meta;
      if (row.event_count !== meta.eventCount) {
        mismatches.push(`run ${runId}: index event_count ${row.event_count} != meta ${meta.eventCount}`);
      }
      if (row.head_hash !== meta.headHash) {
        mismatches.push(`run ${runId}: index head_hash differs from meta headHash`);
      }
      if (row.status !== meta.status) {
        mismatches.push(`run ${runId}: index status ${JSON.stringify(row.status)} != meta status ${JSON.stringify(meta.status)}`);
      }
      if (row.name !== meta.name) {
        mismatches.push(`run ${runId}: index name differs from meta name`);
      }
      const agg = eventAgg.get(runId);
      const indexedEvents = (agg?.n as number | undefined) ?? 0;
      const liveEvents = liveRun.parsedEvents ?? meta.eventCount;
      if (indexedEvents !== liveEvents) {
        mismatches.push(`run ${runId}: index holds ${indexedEvents} events, JSONL log has ${liveEvents}`);
      } else if (liveEvents > 0 && agg?.max_seq !== liveEvents - 1) {
        mismatches.push(`run ${runId}: index max seq ${agg?.max_seq} != ${liveEvents - 1}`);
      }
    }
    for (const runId of liveById.keys()) {
      if (!indexedIds.has(runId)) mismatches.push(`live run ${runId} is not in the index`);
    }
    for (const runId of eventAgg.keys()) {
      if (!indexedIds.has(runId)) {
        mismatches.push(`index events reference run ${runId} which has no index runs row`);
      }
    }

    // The fingerprint LedgerIndex uses for staleness, recomputed in
    // listRuns order (readdir order, stable sort by createdAt) so a
    // fresh index is not falsely flagged on createdAt ties.
    const metasInListOrder = live
      .filter((l) => l.meta)
      .map((l) => l.meta!)
      .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
    const liveFingerprint = metasInListOrder
      .map((m) => `${m.runId}:${m.eventCount}:${m.headHash}:${m.status}`).join("|");
    const fingerprintMatches = metaRows.get("fingerprint") === liveFingerprint;

    report.mismatches = mismatches.slice(0, MAX_MISMATCHES);
    if (mismatches.length === 0 && fingerprintMatches) {
      report.status = "fresh";
    } else {
      report.status = "stale";
      const detail = mismatches.length
        ? `${mismatches.length} disagreement(s) with the JSONL store: ` +
          mismatches.slice(0, 5).join("; ") + (mismatches.length > 5 ? "; …" : "")
        : "stored fingerprint differs from live run metadata (queries will auto-rebuild)";
      const tampered = issues.some((i) => i.severity === "error" && i.runId);
      issues.push({ severity: "warning", code: "index-stale", path,
        message: `SQLite index is stale — ${detail}. ` +
          `This is normal drift (the index is a derived cache; structured queries auto-refresh it)`,
        suggestion: tampered
          ? `fix the run errors above first (rebuild refuses tampered chains), then: ${rebuildCmd}`
          : `\`${rebuildCmd}\` rebuilds it from the verified JSONL log` });
    }
    return report;
  } catch (err) {
    report.status = "corrupt";
    issues.push({ severity: "error", code: "index-corrupt", path,
      message: `SQLite index could not be read: ${err instanceof Error ? err.message : String(err)}`,
      suggestion: `the index is a deletable cache: rm ${q(path)} ${q(`${path}-wal`)} ${q(`${path}-shm`)} && ${rebuildCmd}` });
    return report;
  } finally {
    try { db.close(); } catch { /* already closed */ }
  }
}

function checkViews(root: string, issues: DoctorIssue[]): DoctorViewsReport {
  const path = viewsPath(root);
  if (!existsSync(path)) {
    issues.push({ severity: "info", code: "views-missing", path,
      message: "no saved views file (views.json absent — nothing saved yet)" });
    return { present: false, path, ok: true };
  }
  try {
    // Strict parse: unknown fields, duplicate names, invalid specs and
    // queryHash mismatches (hand-edited file) all throw wholesale.
    const store = parseViewStore(readFileSync(path, "utf8"));
    return { present: true, path, ok: true, count: store.views.length };
  } catch (err) {
    issues.push({ severity: "error", code: "views-corrupt", path,
      message: `views.json failed integrity validation: ${err instanceof Error ? err.message : String(err)} ` +
        `(saved views are hash-pinned; a hand edit or torn write is detected, never half-loaded)`,
      suggestion: `restore views.json from backup, or remove it and re-save views: rm ${q(path)} && ` +
        `${cliPrefix(root)}agent-ledger views save <name> --spec <query.json>` });
    return { present: true, path, ok: false };
  }
}

/**
 * Check a whole store root. Read-only: creates nothing, repairs nothing.
 * Accepts a root path or anything with a `root` (e.g. a LedgerStore —
 * note constructing one creates directories; pass a path for a purely
 * read-only check of a possibly-missing store).
 */
export function doctor(
  rootOrStore: string | { root: string } =
    process.env.AGENT_LEDGER_HOME ?? ".agent-ledger",
  opts: DoctorOptions = {},
): DoctorReport {
  const root = typeof rootOrStore === "string" ? rootOrStore : rootOrStore.root;
  const now = opts.now ?? Date.now();
  const lockStaleMs = opts.lockStaleMs ?? 30_000;
  const issues: DoctorIssue[] = [];

  if (!existsSync(root)) {
    issues.push({ severity: "info", code: "root-missing", path: root,
      message: `store root ${root} does not exist yet (empty store; nothing to check)`,
      suggestion: `\`${cliPrefix(root)}agent-ledger init\` creates it` });
    return {
      root, checkedAt: new Date(now).toISOString(), ok: true,
      summary: { runs: 0, events: 0, bytes: 0, errors: 0, warnings: 0, infos: 1, byStatus: {} },
      runs: [],
      index: { present: false, path: join(root, "index.sqlite"), status: "missing", mismatches: [] },
      views: { present: false, path: viewsPath(root), ok: true },
      issues,
    };
  }
  if (!statSync(root).isDirectory()) {
    issues.push({ severity: "error", code: "root-not-directory", path: root,
      message: `store root ${root} exists but is not a directory` });
    return {
      root, checkedAt: new Date(now).toISOString(), ok: false,
      summary: { runs: 0, events: 0, bytes: 0, errors: 1, warnings: 0, infos: 0, byStatus: {} },
      runs: [],
      index: { present: false, path: join(root, "index.sqlite"), status: "missing", mismatches: [] },
      views: { present: false, path: viewsPath(root), ok: false },
      issues,
    };
  }

  // Runs, in readdir order (checkIndex's fingerprint depends on it).
  const runsDir = join(root, "runs");
  const live: LiveRun[] = [];
  if (existsSync(runsDir)) {
    for (const entry of readdirSync(runsDir)) {
      const entryPath = join(runsDir, entry);
      let isDir = false;
      try { isDir = lstatSync(entryPath).isDirectory(); } catch { /* vanished */ }
      if (!isDir) {
        issues.push({ severity: "warning", code: "stray-entry", path: entryPath,
          message: `stray non-directory entry in runs/: ${entry} (not a run; ignored by list/verify)`,
          suggestion: `inspect it, then remove manually if it is not needed: rm ${q(entryPath)}` });
        continue;
      }
      live.push(checkRun(root, entry, now, lockStaleMs, issues));
    }
  }

  const legacy = live.filter((l) => l.report.redaction === "legacy");
  if (legacy.length) {
    issues.push({ severity: "info", code: "legacy-redaction",
      message: `${legacy.length} run(s) predate redaction profiles (recorded under the legacy hardcoded rules, ` +
        `now the default profile): ${legacy.slice(0, 5).map((l) => l.report.runId).join(", ")}` +
        (legacy.length > 5 ? ", …" : "") });
  }

  const index = checkIndex(root, live, issues);
  const views = checkViews(root, issues);
  const bytes = treeBytes(root, issues);

  for (const { report } of live) {
    report.errors = issues.filter((i) => i.runId === report.runId && i.severity === "error").length;
    report.warnings = issues.filter((i) => i.runId === report.runId && i.severity === "warning").length;
    report.ok = report.errors === 0;
  }
  const runs = live.map((l) => l.report)
    .sort((a, b) => a.runId.localeCompare(b.runId));
  const byStatus: Partial<Record<RunStatus, number>> = {};
  for (const r of runs) if (r.status) byStatus[r.status] = (byStatus[r.status] ?? 0) + 1;
  const largest = [...runs].sort((a, b) => b.bytes - a.bytes || a.runId.localeCompare(b.runId))[0];
  const severityRank: Record<DoctorSeverity, number> = { error: 0, warning: 1, info: 2 };
  issues.sort((a, b) =>
    severityRank[a.severity] - severityRank[b.severity]
    || (a.runId ?? "").localeCompare(b.runId ?? "")
    || a.code.localeCompare(b.code));

  const errors = issues.filter((i) => i.severity === "error").length;
  return {
    root,
    checkedAt: new Date(now).toISOString(),
    ok: errors === 0,
    summary: {
      runs: runs.length,
      events: runs.reduce((n, r) => n + r.events, 0),
      bytes,
      errors,
      warnings: issues.filter((i) => i.severity === "warning").length,
      infos: issues.filter((i) => i.severity === "info").length,
      byStatus,
      ...(largest ? { largestRun: { runId: largest.runId, bytes: largest.bytes, events: largest.events } } : {}),
    },
    runs, index, views, issues,
  };
}

const fmtBytes = (n: number): string =>
  n < 1024 ? `${n} B`
    : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KiB`
    : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MiB`
    : `${(n / 1024 ** 3).toFixed(2)} GiB`;

const MARK: Record<DoctorSeverity, string> = { error: "✗", warning: "⚠", info: "ℹ" };

function headline(report: DoctorReport): string {
  const s = report.summary;
  return `${report.ok ? "healthy" : "UNHEALTHY"} — ${s.runs} run(s), ${s.events} event(s), ` +
    `${fmtBytes(s.bytes)} total, ${s.errors} error(s), ${s.warnings} warning(s)`;
}

/** Human-readable report (CLI default). */
export function doctorToText(report: DoctorReport): string {
  const lines = [
    `agent-ledger doctor — ${report.root}`,
    headline(report),
  ];
  const s = report.summary;
  if (s.largestRun) {
    lines.push(`largest run: ${s.largestRun.runId} (${fmtBytes(s.largestRun.bytes)}, ${s.largestRun.events} events)`);
  }
  lines.push(
    `index: ${report.index.status}${report.index.present
      ? ` (${report.index.runs ?? "?"} runs / ${report.index.events ?? "?"} events indexed` +
        `${report.index.rebuiltAt ? `, rebuilt ${report.index.rebuiltAt}` : ""})` : ""}`,
    `views: ${report.views.present
      ? report.views.ok ? `${report.views.count} saved view(s), hash-pinned OK` : "CORRUPT (see below)"
      : "none saved"}`,
  );
  for (const issue of report.issues) {
    lines.push("", `${MARK[issue.severity]} [${issue.severity}] ${issue.code}` +
      `${issue.runId ? ` ${issue.runId}` : ""}: ${issue.message}`);
    if (issue.suggestion) lines.push(`  fix: ${issue.suggestion}`);
  }
  if (!report.issues.length) lines.push("", "no issues found");
  lines.push("", report.ok
    ? "doctor is read-only: nothing was repaired or deleted."
    : "doctor is read-only: nothing was repaired or deleted — run the suggested commands yourself.");
  return lines.join("\n") + "\n";
}

const cell = (v: unknown): string => String(v ?? "—").replace(/\|/g, "\\|").replace(/\n/g, " ");

/** Markdown report (CLI `--md`), for PRs / incident notes. */
export function doctorToMarkdown(report: DoctorReport): string {
  const s = report.summary;
  const lines = [
    "## agent-ledger doctor",
    "",
    `Store \`${report.root}\` checked ${report.checkedAt}: **${headline(report)}**`,
    "",
    "| metric | value |",
    "|---|---|",
    `| runs | ${s.runs}${Object.keys(s.byStatus).length
      ? ` (${Object.entries(s.byStatus).map(([k, v]) => `${k}: ${v}`).join(", ")})` : ""} |`,
    `| events | ${s.events} |`,
    `| disk usage | ${fmtBytes(s.bytes)} (${s.bytes} bytes) |`,
    `| largest run | ${s.largestRun
      ? `\`${s.largestRun.runId}\` (${fmtBytes(s.largestRun.bytes)}, ${s.largestRun.events} events)` : "—"} |`,
    `| SQLite index | ${report.index.status}${report.index.present
      ? ` (${report.index.runs ?? "?"} runs / ${report.index.events ?? "?"} events)` : ""} |`,
    `| saved views | ${report.views.present
      ? report.views.ok ? `${report.views.count} view(s), OK` : "corrupt" : "none"} |`,
    "",
  ];
  if (report.issues.length) {
    lines.push("| severity | code | run | finding | suggested fix |",
      "|---|---|---|---|---|");
    for (const issue of report.issues) {
      lines.push(`| ${MARK[issue.severity]} ${issue.severity} | ${cell(issue.code)} | ` +
        `${issue.runId ? `\`${cell(issue.runId)}\`` : "—"} | ${cell(issue.message)} | ` +
        `${issue.suggestion ? `\`${cell(issue.suggestion)}\`` : "—"} |`);
    }
    lines.push("");
  } else {
    lines.push("No issues found.", "");
  }
  lines.push("_Read-only check: doctor repairs and deletes nothing._", "");
  return lines.join("\n");
}
