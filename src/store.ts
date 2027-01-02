import { appendFileSync, closeSync, existsSync, ftruncateSync, linkSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, renameSync, rmdirSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { canonical, hashValue, sha256 } from "./hash.js";
import {
  DEFAULT_REDACTION_PROFILE, checkRedactionConsistency, parseRedactionProfile,
  parseRedactionRecord, profileRef, redactWithProfile, redactionRecord,
  type RedactionProfile,
} from "./redaction.js";
import { captureFsSnapshot, captureGitSnapshot, compareFsSnapshot, compareGitSnapshot, materializeGitSnapshot, parseFsSnapshot, parseGitSnapshot, type FsSnapshot, type FsSnapshotCheck, type GitSnapshot, type MaterializeResult, type SnapshotCheck } from "./snapshot.js";
import type { ApprovalRequest, EventKind, LedgerEvent, Policy, ReplayBundle, RunMeta } from "./types.js";

/**
 * Zero-dependency, local-first event store.
 *
 * Layout (default root: `.agent-ledger/`):
 *   runs/<runId>/meta.json       run metadata (rewritten atomically)
 *   runs/<runId>/events.jsonl    append-only, hash-chained event log
 *   approvals/<id>.json          pending/decided approval requests
 *
 * Why JSONL instead of SQLite for the MVP: the log is Git-reviewable,
 * append-only by construction (WAL-like: one line = one commit), and needs
 * no native dependency. The hash chain gives tamper evidence SQLite alone
 * would not. A SQLite index can be layered on later without changing the
 * format (see ROADMAP).
 */

export function newRunId(): string {
  return `run_${new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14)}_${randomBytes(4).toString("hex")}`;
}

export function eventHash(e: Omit<LedgerEvent, "hash">): string {
  return sha256(canonical(e));
}

/**
 * Ids that become a single path segment under the store root (run ids,
 * approval ids). The character class alone is not enough: "." and ".."
 * match it yet resolve to `runs/` itself / the store root, so a crafted
 * bundle with `meta.runId: ".."` imported straight into the root — and
 * archiving that pseudo-run with `remove` then deleted the whole store.
 * Refuse both explicitly; every id-to-path construction goes through
 * this check.
 */
export function isValidLedgerId(id: unknown): id is string {
  return typeof id === "string" && /^[A-Za-z0-9._-]+$/.test(id) && id !== "." && id !== "..";
}

function assertValidLedgerId(id: string, kind: "run" | "approval"): void {
  if (!isValidLedgerId(id)) throw new Error(`invalid ${kind} id: ${id}`);
}

const EVENT_KINDS: ReadonlySet<string> = new Set<EventKind>([
  "run.started", "run.finished", "llm.request", "llm.response",
  "tool.call", "tool.result", "policy.decision", "approval.requested",
  "approval.granted", "approval.denied", "checkpoint", "fork.created",
  "signal", "note",
]);
const RUN_STATUSES: ReadonlySet<string> = new Set([
  "running", "finished", "failed", "forked",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isParseableTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

/**
 * Structural + source-chain validation for an untrusted replay bundle,
 * run before import writes anything. `bundleHash` alone proves nothing
 * about shape — anyone can recompute it — and import used to trust the
 * rest: a bundle whose meta was just `{runId}` imported "successfully"
 * and verified ok, then crashed `list` (no status) and the console (no
 * labels); wrong-typed labels/status/timestamps and a traversal
 * `parentRunId` were stored verbatim; and because import re-chains
 * events under the target id without first checking the source chain,
 * garbage `prevHash`/`hash` values were laundered into a freshly
 * verified run. A seq gap was caught only by the post-write verify,
 * which left the half-imported run in place and blocked re-import
 * under the same id. So: meta and every event must match the recorded
 * shapes, seq must be contiguous, the source hash chain must verify
 * as-is, and meta's eventCount/headHash must agree with the log —
 * all before the run directory is touched. Unknown extra fields are
 * preserved (attested bundles carry them); legacy bundles without
 * `schemaVersion`/`redaction` still import.
 *
 * Shared with attestation (`verifyBundleIntegrity` in attest.ts) and
 * with in-store `verify()` (via the meta/events halves below): a bundle
 * that import would refuse must not verify as intact, be signable, or
 * sit in the store as a "verified" run either — one definition of
 * well-formed, so the checks cannot drift apart. Returns the first
 * problem found, or null when the bundle is well-formed.
 */
function metaShapeProblem(meta: unknown): string | null {
  if (!isPlainObject(meta)) return "meta is not an object";
  if (typeof meta.runId !== "string" || meta.runId.length === 0) {
    return "meta.runId is not a non-empty string";
  }
  if (meta.schemaVersion !== undefined
    && (!Number.isInteger(meta.schemaVersion) || (meta.schemaVersion as number) < 0)) {
    return `meta.schemaVersion is ${JSON.stringify(meta.schemaVersion)}`;
  }
  if ((meta.schemaVersion as number | undefined ?? 1) > 1) {
    return `unsupported ledger schemaVersion ${meta.schemaVersion} (this build reads <= 1)`;
  }
  if (typeof meta.name !== "string") return "meta.name is not a string";
  if (typeof meta.status !== "string" || !RUN_STATUSES.has(meta.status)) {
    return `meta.status is not a known run status: ${JSON.stringify(meta.status)}`;
  }
  if (!isParseableTimestamp(meta.createdAt)) return "meta.createdAt is not a parseable timestamp";
  if (!isParseableTimestamp(meta.updatedAt)) return "meta.updatedAt is not a parseable timestamp";
  if (!isPlainObject(meta.labels)
    || !Object.values(meta.labels).every((v) => typeof v === "string")) {
    return "meta.labels is not an object of string values";
  }
  if (meta.parentRunId !== undefined && !isValidLedgerId(meta.parentRunId)) {
    return `meta.parentRunId is not a valid run id: ${JSON.stringify(meta.parentRunId)}`;
  }
  if (meta.forkedAtSeq !== undefined
    && (!Number.isInteger(meta.forkedAtSeq) || (meta.forkedAtSeq as number) < 0)) {
    return `meta.forkedAtSeq is ${JSON.stringify(meta.forkedAtSeq)}`;
  }
  if (!Number.isInteger(meta.eventCount) || (meta.eventCount as number) < 0) {
    return `meta.eventCount is ${JSON.stringify(meta.eventCount)}`;
  }
  if (typeof meta.headHash !== "string" || meta.headHash.length === 0) {
    return "meta.headHash is not a non-empty string";
  }
  return null;
}

/**
 * Event-shape half of the well-formed check. With `checkChain` the
 * source hash chain must also verify as-is (bundle import/attestation);
 * without it, only shape is judged — `verify()` runs its own chain loop
 * first so it can report `badSeq`, then asks this for the rest.
 */
function eventsShapeProblem(
  events: unknown, runId: unknown, checkChain: boolean,
): string | null {
  if (!Array.isArray(events)) return "events is not an array";
  let prev = "genesis";
  for (const [i, raw] of events.entries()) {
    const event: unknown = raw;
    if (!isPlainObject(event)) return `events[${i}] is not an object`;
    if (event.seq !== i) {
      return `events[${i}] has seq ${JSON.stringify(event.seq)} (seq must be contiguous from 0)`;
    }
    if (event.runId !== runId) {
      return `event seq ${i} belongs to a different run: ${JSON.stringify(event.runId)}`;
    }
    if (typeof event.kind !== "string" || !EVENT_KINDS.has(event.kind)) {
      return `event seq ${i} has unknown kind ${JSON.stringify(event.kind)}`;
    }
    if (!isParseableTimestamp(event.ts)) {
      return `event seq ${i} ts is not a parseable timestamp`;
    }
    if (!isPlainObject(event.data)) return `event seq ${i} data is not an object`;
    if (event.tool !== undefined && typeof event.tool !== "string") {
      return `event seq ${i} tool is not a string`;
    }
    if (checkChain) {
      if (event.prevHash !== prev) {
        return `hash chain broken at seq ${i}: prevHash mismatch`;
      }
      const { hash, ...rest } = event;
      if (typeof hash !== "string" || eventHash(rest as Omit<LedgerEvent, "hash">) !== hash) {
        return `hash chain broken at seq ${i}: hash mismatch (tampered or corrupted)`;
      }
      prev = hash;
    }
  }
  return null;
}

export function bundleShapeProblem(bundle: ReplayBundle): string | null {
  const metaProblem = metaShapeProblem(bundle.meta);
  if (metaProblem) return metaProblem;
  const meta = bundle.meta;
  const eventsProblem = eventsShapeProblem(bundle.events, meta.runId, true);
  if (eventsProblem) return eventsProblem;
  if (meta.eventCount !== bundle.events.length) {
    return `meta.eventCount ${meta.eventCount} does not match ${bundle.events.length} events`;
  }
  const head = bundle.events.length ? bundle.events[bundle.events.length - 1].hash : "genesis";
  if (meta.headHash !== head) {
    return "meta.headHash does not match the bundle log head";
  }
  return null;
}

function validateBundleForImport(bundle: ReplayBundle): void {
  const problem = bundleShapeProblem(bundle);
  if (problem) throw new Error(`refusing to import bundle: ${problem}`);
}

export interface ArchiveInfo {
  runId: string;
  /** Path of the archived replay bundle (`archives/<runId>.bundle.json`). */
  path: string;
  eventCount: number;
  bundleHash: string;
  /** True when the live run directory was removed after archiving. */
  removed: boolean;
}

export interface ForkOptions {
  /** Directory whose git worktree is checked against the latest snapshot
   *  checkpoint at/before the fork point. Report-only unless required. */
  cwd?: string;
  /** Fail closed (no fork created) when the worktree does not match the
   *  recorded snapshot, or when no snapshot was recorded. Requires cwd. */
  requireSnapshotMatch?: boolean;
  /** Check out the recorded snapshot commit into this separate directory
   *  (never the live worktree) before forking. Requires cwd (the repo);
   *  fails closed — no fork, no checkout — when no snapshot was recorded
   *  at/before the fork point or the target is unusable. */
  materializeDir?: string;
}

export type RecoveryActionKind =
  | "meta-advanced" | "torn-tail-quarantined" | "trailing-newline-added";

export interface RecoveryAction {
  kind: RecoveryActionKind;
  detail: string;
}

/**
 * Outcome of `LedgerStore.recover`. `ok: false` means recovery was
 * refused and nothing was changed (`reason` says why); `ok: true` with
 * `changed: false` means the run was already healthy. With `dryRun`,
 * `actions` describes what *would* happen and nothing was written.
 */
export interface RecoveryReport {
  runId: string;
  ok: boolean;
  dryRun: boolean;
  changed: boolean;
  actions: RecoveryAction[];
  /** Events in the verified log prefix recovery kept. */
  events: number;
  metaBefore: { eventCount: number; headHash: string; status: string };
  metaAfter?: { eventCount: number; headHash: string; status: string };
  /** Where the torn tail bytes were preserved (never silently dropped). */
  quarantinePath?: string;
  reason?: string;
}

export interface StoreOptions {
  /** Max wait for a per-run append lock before failing closed. Default 5000. */
  lockTimeoutMs?: number;
  /** A lock older than this is treated as abandoned (holder crashed). Default 30000. */
  lockStaleMs?: number;
  /**
   * Redaction profile for runs created through this store (validated in
   * the constructor; invalid profiles throw). Recorded in each new run's
   * meta and `run.started` event. Appends to an existing run always use
   * *that run's* recorded profile — this option never re-rules history.
   * Default: DEFAULT_REDACTION_PROFILE (the legacy hardcoded rules).
   */
  redactionProfile?: RedactionProfile;
}

export class LedgerStore {
  readonly root: string;
  /** Normalised profile for new runs, when one was supplied. */
  readonly redactionProfile?: RedactionProfile;
  private readonly lockTimeoutMs: number;
  private readonly lockStaleMs: number;

  constructor(root = process.env.AGENT_LEDGER_HOME ?? ".agent-ledger", opts: StoreOptions = {}) {
    this.root = root;
    this.lockTimeoutMs = opts.lockTimeoutMs ?? 5_000;
    this.lockStaleMs = opts.lockStaleMs ?? 30_000;
    // Validate eagerly: a malformed profile must fail at construction,
    // not halfway through recording a run.
    this.redactionProfile = opts.redactionProfile
      ? parseRedactionProfile(opts.redactionProfile) : undefined;
    mkdirSync(join(root, "runs"), { recursive: true });
    mkdirSync(join(root, "approvals"), { recursive: true });
    mkdirSync(join(root, "archives"), { recursive: true });
  }

  /**
   * Advisory file lock (O_EXCL create) shared by the per-run append lock
   * and the per-approval decision lock: the store is multi-process by
   * design (proxy + console + CLI), so read-check-write sequences need
   * the same exactly-one-winner guarantee in both places. Fail-closed:
   * on timeout we throw rather than proceed unlocked. A lock older than
   * lockStaleMs is stolen (holder presumably crashed mid-write;
   * verify() will surface any tear in a run log).
   */
  private withFileLock<T>(lockPath: string, timeoutMessage: string, fn: () => T): T {
    const deadline = Date.now() + this.lockTimeoutMs;
    let fd: number | undefined;
    for (;;) {
      try {
        fd = openSync(lockPath, "wx");
        writeSync(fd, `${process.pid} ${new Date().toISOString()}\n`);
        break;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        try {
          if (Date.now() - statSync(lockPath).mtimeMs > this.lockStaleMs) {
            unlinkSync(lockPath); // abandoned; retry create (still O_EXCL)
            continue;
          }
        } catch { continue; } // lock vanished between checks; retry
        if (Date.now() >= deadline) throw new Error(timeoutMessage);
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
    try {
      return fn();
    } finally {
      closeSync(fd);
      try { unlinkSync(lockPath); } catch { /* already stolen/removed */ }
    }
  }

  /**
   * Per-run append lock (`runs/<id>/.append.lock`) so two processes
   * appending to the same run cannot both read the same headHash and
   * fork the chain / duplicate a seq.
   */
  private withRunLock<T>(runId: string, fn: () => T): T {
    return this.withFileLock(
      join(this.runDir(runId), ".append.lock"),
      `run ${runId} is locked by another process (timed out after ${this.lockTimeoutMs}ms); refusing to append unlocked`,
      fn,
    );
  }

  private runDir(runId: string): string {
    assertValidLedgerId(runId, "run");
    return join(this.root, "runs", runId);
  }

  createRun(name: string, labels: Record<string, string> = {}, runId = newRunId()): RunMeta {
    // Runtime shape, not just types: a JS caller (or a malformed MCP
    // message upstream) must not be able to mint a run verify() would
    // then refuse forever — the same shapes metaShapeProblem enforces.
    if (typeof name !== "string") throw new Error("run name is not a string");
    if (!isPlainObject(labels)
      || !Object.values(labels).every((v) => typeof v === "string")) {
      throw new Error("run labels is not an object of string values");
    }
    const dir = this.runDir(runId);
    if (existsSync(dir)) throw new Error(`run already exists: ${runId}`);
    mkdirSync(dir, { recursive: true });
    const now = new Date().toISOString();
    // Record exactly which redaction rules this run lives under: full
    // profile + fingerprint in meta, compact ref in run.started (below).
    const record = redactionRecord(this.redactionProfile ?? DEFAULT_REDACTION_PROFILE);
    const meta: RunMeta = {
      schemaVersion: 1,
      runId, name, status: "running", createdAt: now, updatedAt: now,
      eventCount: 0, headHash: "genesis", labels,
      redaction: record,
    };
    writeFileSync(join(dir, "events.jsonl"), "");
    this.writeMeta(meta);
    this.append(runId, "run.started", { name, labels, redaction: profileRef(record.profile) });
    return this.readMeta(runId);
  }

  private writeMeta(meta: RunMeta): void {
    const path = join(this.runDir(meta.runId), "meta.json");
    const tmp = `${path}.${process.pid}.${randomBytes(3).toString("hex")}.tmp`;
    writeFileSync(tmp, JSON.stringify(meta, null, 2) + "\n");
    renameSync(tmp, path); // atomic on POSIX & Windows (same volume)
  }

  readMeta(runId: string): RunMeta {
    const path = join(this.runDir(runId), "meta.json");
    if (!existsSync(path)) throw new Error(`run not found: ${runId}`);
    const meta = JSON.parse(readFileSync(path, "utf8")) as RunMeta;
    if (!isPlainObject(meta)) throw new Error(`run ${runId} meta is not an object`);
    if ((meta.schemaVersion ?? 1) > 1) throw new Error(`unsupported ledger schemaVersion ${meta.schemaVersion} (this build reads <= 1)`);
    return meta;
  }

  /**
   * The redaction profile a run's appends must use: its recorded profile
   * (re-validated against its fingerprint — a hand-edited meta throws
   * here, fail-closed, never a silent downgrade to default rules), or
   * the default profile for legacy runs recorded before profiles.
   */
  profileForMeta(meta: RunMeta): RedactionProfile {
    if (meta.redaction === undefined) return DEFAULT_REDACTION_PROFILE;
    return parseRedactionRecord(meta.redaction).profile;
  }

  listRuns(): RunMeta[] {
    const dir = join(this.root, "runs");
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((d) => existsSync(join(dir, d, "meta.json")))
      .map((d) => this.readMeta(d))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  readEvents(runId: string): LedgerEvent[] {
    const path = join(this.runDir(runId), "events.jsonl");
    if (!existsSync(path)) throw new Error(`run not found: ${runId}`);
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((l, i) => {
        try { return JSON.parse(l) as LedgerEvent; }
        catch { throw new Error(`corrupt event log ${runId} line ${i + 1}`); }
      });
  }

  /**
   * Append one event. Payload is redacted first — secrets never land on
   * disk. The append is a single write of one line (the WAL unit).
   */
  append(runId: string, kind: EventKind, data: Record<string, unknown> = {}, tool?: string): LedgerEvent {
    // Runtime shape (types are erased for JS callers, and the MCP proxy
    // forwards client-supplied tool names): an unknown kind, non-object
    // data or non-string tool written here would poison the run —
    // verify/export/sign/fork would refuse it from then on, with the
    // bad event already chained in. Refuse before anything is written.
    if (typeof kind !== "string" || !EVENT_KINDS.has(kind)) {
      throw new Error(`unknown event kind ${JSON.stringify(kind)}; refusing to append`);
    }
    if (!isPlainObject(data)) throw new Error("event data is not an object; refusing to append");
    if (tool !== undefined && typeof tool !== "string") {
      throw new Error("event tool is not a string; refusing to append");
    }
    return this.withRunLock(runId, () => this.appendLocked(runId, kind, data, tool));
  }

  /**
   * Fail closed when meta and the log tail disagree. Append allocates
   * seq/prevHash from meta, so appending onto a log that is ahead of
   * meta (writer crashed after the event line landed, before the meta
   * rewrite) would duplicate a seq and fork the hash chain permanently.
   * Only the tail is read (expanding backwards), so append stays O(tail),
   * not O(run). `recover()` is the explicit repair path.
   */
  private assertLogTailMatchesMeta(runId: string, meta: RunMeta): void {
    const path = join(this.runDir(runId), "events.jsonl");
    const diverge = (why: string): Error => new Error(
      `run ${runId}: meta and event log diverge (${why}); refusing to append ` +
      `(it would fork the hash chain) — run \`agent-ledger recover ${runId}\` ` +
      `(or \`recover ${runId} --dry-run\` to inspect first)`);
    if (!existsSync(path)) throw diverge("events.jsonl is missing");
    const size = statSync(path).size;
    if (size === 0) {
      if (meta.eventCount !== 0 || meta.headHash !== "genesis") {
        throw diverge(`log is empty but meta claims ${meta.eventCount} events`);
      }
      return;
    }
    const fd = openSync(path, "r");
    try {
      // Read backwards in expanding chunks until the last line is whole.
      let chunk = 65_536;
      let tail = "";
      for (;;) {
        const start = Math.max(0, size - chunk);
        const buf = Buffer.alloc(size - start);
        readSync(fd, buf, 0, buf.length, start);
        tail = buf.toString("utf8");
        // Whole last line captured once a newline precedes it (or at BOF).
        if (start === 0 || tail.slice(0, -1).includes("\n")) break;
        chunk *= 4;
      }
      if (!tail.endsWith("\n")) {
        throw diverge("log does not end with a newline (torn append?)");
      }
      const lines = tail.split("\n").filter((l) => l.trim().length > 0);
      const lastLine = lines[lines.length - 1];
      let last: LedgerEvent;
      try { last = JSON.parse(lastLine) as LedgerEvent; }
      catch { throw diverge("last log line is not valid JSON (torn append?)"); }
      if (last.runId !== runId || last.seq !== meta.eventCount - 1 || last.hash !== meta.headHash) {
        throw diverge(
          `log tail is seq ${JSON.stringify(last.seq)} hash ${String(last.hash).slice(0, 12)}… ` +
          `but meta claims ${meta.eventCount} events head ${meta.headHash.slice(0, 12)}…`);
      }
    } finally { closeSync(fd); }
  }

  private appendLocked(runId: string, kind: EventKind, data: Record<string, unknown> = {}, tool?: string): LedgerEvent {
    const meta = this.readMeta(runId);
    this.assertLogTailMatchesMeta(runId, meta);
    const base: Omit<LedgerEvent, "hash"> = {
      seq: meta.eventCount,
      runId,
      kind,
      ts: new Date().toISOString(),
      ...(tool ? { tool } : {}),
      // Redact under the run's own recorded profile (validated above via
      // profileForMeta — a tampered meta throws before anything is written).
      data: redactWithProfile(data, this.profileForMeta(meta)) as Record<string, unknown>,
      prevHash: meta.headHash,
    };
    const event: LedgerEvent = { ...base, hash: eventHash(base) };
    appendFileSync(join(this.runDir(runId), "events.jsonl"), JSON.stringify(event) + "\n");
    meta.eventCount += 1;
    meta.headHash = event.hash;
    meta.updatedAt = event.ts;
    if (kind === "run.finished") meta.status = data.ok === false ? "failed" : "finished";
    this.writeMeta(meta);
    return event;
  }

  /** Recompute the whole hash chain. Returns the first bad seq, if any. */
  /**
   * Verify a run in the store: hash chain, meta/log agreement, the same
   * meta/event shape bundle import and attestation enforce, and the
   * redaction record. Shape matters here because verify is the gate for
   * export, archive (whose `--remove` deletes the live copy), signing,
   * oracle, simulate, OTLP and the index: previously it checked only
   * the chain, so a re-chained run with an unknown event kind,
   * non-object `data`, or a bogus status/labels verified "ok", was
   * signable, and archived+removed into a bundle restore then refused
   * (reproduced). One definition of well-formed, shared with bundles.
   * Throws only when the run does not exist (or its id is invalid);
   * a malformed run is a verdict (`ok: false`), never an exception.
   */
  verify(runId: string): { ok: boolean; events: number; badSeq?: number; reason?: string } {
    assertValidLedgerId(runId, "run");
    let meta: RunMeta;
    try {
      meta = this.readMeta(runId);
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("run not found")) throw err;
      return { ok: false, events: 0, reason: err instanceof Error ? err.message : String(err) };
    }
    let events: LedgerEvent[];
    try {
      events = this.readEvents(runId);
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("run not found")) throw err;
      return { ok: false, events: 0, reason: err instanceof Error ? err.message : String(err) };
    }
    let prev = "genesis";
    for (const [i, e] of events.entries()) {
      if (!isPlainObject(e)) {
        return { ok: false, events: events.length, badSeq: i, reason: `events[${i}] is not an object` };
      }
      if (e.seq !== i) return { ok: false, events: events.length, badSeq: e.seq, reason: `seq mismatch at position ${i} (reordered, duplicated or dropped events)` };
      if (e.runId !== runId) return { ok: false, events: events.length, badSeq: e.seq, reason: "event runId does not match the run" };
      if (e.prevHash !== prev) return { ok: false, events: events.length, badSeq: e.seq, reason: "prevHash mismatch" };
      const { hash, ...rest } = e;
      if (eventHash(rest) !== hash) return { ok: false, events: events.length, badSeq: e.seq, reason: "hash mismatch (tampered or corrupted)" };
      prev = hash;
    }
    if (meta.headHash !== prev) return { ok: false, events: events.length, reason: "meta headHash does not match log head" };
    if (meta.eventCount !== events.length) return { ok: false, events: events.length, reason: "meta eventCount does not match log length" };
    if (meta.runId !== runId) {
      return { ok: false, events: events.length,
        reason: `meta.runId ${JSON.stringify(meta.runId)} does not match the run directory` };
    }
    const shape = metaShapeProblem(meta) ?? eventsShapeProblem(events, runId, false);
    if (shape) return { ok: false, events: events.length, reason: shape };
    const redaction = checkRedactionConsistency(meta, events);
    if (redaction.error) return { ok: false, events: events.length, reason: redaction.error };
    return { ok: true, events: events.length };
  }

  /**
   * Repair the two crash shapes an interrupted append can leave, and
   * nothing else. Append writes the event line first, then rewrites
   * meta, so a crash in between leaves either:
   *
   *  1. meta lag — the log holds fully-chained events meta does not
   *     claim yet. Recovery advances meta to the verified log head
   *     (status follows a `run.finished` in the recovered tail).
   *  2. torn tail — the final line is a partial write (unparseable,
   *     no trailing newline). Recovery preserves those bytes in a
   *     `recovery-torn-tail.seq<N>.log` quarantine file in the run
   *     directory, then truncates the log to the verified prefix.
   *     (A missing trailing newline on an otherwise valid final event
   *     is likewise restored, so the next append cannot glue onto it.)
   *
   * Everything else is refused with nothing changed: mid-log
   * corruption, a broken hash chain, meta ahead of the log (log
   * truncated or meta hand-edited — recovery never rolls meta back,
   * that would bless a truncation), meta pointing at a different
   * chain, or a redaction-profile inconsistency. The kept prefix must
   * verify end-to-end (seq, runId, prevHash, hash) and meta must be
   * an exact prefix of it before anything is written. Runs under the
   * per-run append lock; `dryRun` writes nothing at all.
   */
  recover(runId: string, opts: { dryRun?: boolean } = {}): RecoveryReport {
    const dryRun = opts.dryRun ?? false;
    if (dryRun) {
      // No lock (a dry run must not write, not even a lock file), but
      // refuse to judge a run a live writer may be appending to.
      const lockPath = join(this.runDir(runId), ".append.lock");
      if (existsSync(lockPath)
        && Date.now() - statSync(lockPath).mtimeMs <= this.lockStaleMs) {
        const meta = this.readMeta(runId);
        return {
          runId, ok: false, dryRun, changed: false, actions: [], events: 0,
          metaBefore: { eventCount: meta.eventCount, headHash: meta.headHash, status: meta.status },
          reason: "an append lock is held (a writer may be active); re-run once it finishes or goes stale",
        };
      }
      return this.recoverLocked(runId, true);
    }
    return this.withRunLock(runId, () => this.recoverLocked(runId, false));
  }

  private recoverLocked(runId: string, dryRun: boolean): RecoveryReport {
    const meta = this.readMeta(runId);
    const metaBefore = { eventCount: meta.eventCount, headHash: meta.headHash, status: meta.status };
    const refuse = (reason: string, events = 0): RecoveryReport => ({
      runId, ok: false, dryRun, changed: false, actions: [], events, metaBefore, reason,
    });
    const eventsPath = join(this.runDir(runId), "events.jsonl");
    if (!existsSync(eventsPath)) return refuse("events.jsonl is missing — history is gone, restore from a bundle/archive instead");
    const raw = readFileSync(eventsPath);

    // Split into newline-terminated lines plus a possible final segment.
    const segments: { start: number; end: number; text: string }[] = [];
    let segStart = 0;
    for (let i = 0; i < raw.length; i++) {
      if (raw[i] === 0x0a) {
        segments.push({ start: segStart, end: i + 1, text: raw.subarray(segStart, i).toString("utf8") });
        segStart = i + 1;
      }
    }
    const tailSegment = segStart < raw.length
      ? { start: segStart, end: raw.length, text: raw.subarray(segStart).toString("utf8") }
      : undefined;

    const events: LedgerEvent[] = [];
    for (const [i, seg] of segments.entries()) {
      if (seg.text.trim().length === 0) continue;
      let value: unknown;
      try { value = JSON.parse(seg.text); }
      catch {
        return refuse(`events.jsonl line ${i + 1} is corrupt and is not the final line — ` +
          `not a torn append; refusing to rewrite history (restore from a bundle/archive)`, events.length);
      }
      if (typeof value !== "object" || value === null || Array.isArray(value)) {
        return refuse(`events.jsonl line ${i + 1} is not an event object — refusing to rewrite history`, events.length);
      }
      events.push(value as LedgerEvent);
    }

    let tornTail: Buffer | undefined;
    let missingNewline = false;
    if (tailSegment && tailSegment.text.trim().length > 0) {
      let value: unknown;
      try { value = JSON.parse(tailSegment.text); } catch { value = undefined; }
      if (value === undefined) {
        tornTail = raw.subarray(tailSegment.start);
      } else if (typeof value === "object" && value !== null && !Array.isArray(value)) {
        events.push(value as LedgerEvent);
        missingNewline = true;
      } else {
        return refuse("final log line parses but is not an event object — not a torn append; refusing", events.length);
      }
    } else if (tailSegment) {
      // Whitespace-only tail (e.g. a lone "\r"): not crash-shaped.
      return refuse("log ends with a whitespace-only fragment — not a torn append; refusing", events.length);
    }

    // The kept prefix must be a fully verified chain.
    let prev = "genesis";
    for (const [i, e] of events.entries()) {
      if (e.seq !== i) return refuse(`event at position ${i} has seq ${JSON.stringify(e.seq)} (reordered, duplicated or dropped events) — refusing`, events.length);
      if (e.runId !== runId) return refuse(`event seq ${e.seq} carries runId ${JSON.stringify(e.runId)} — refusing`, events.length);
      if (e.prevHash !== prev) return refuse(`hash chain breaks at seq ${e.seq}: prevHash mismatch — refusing`, events.length);
      const { hash, ...rest } = e;
      if (typeof hash !== "string" || eventHash(rest) !== hash) {
        return refuse(`event seq ${e.seq} hash mismatch (tampered or corrupted) — refusing`, events.length);
      }
      prev = hash;
    }

    // Meta must be an exact prefix of the verified log: lag is the
    // crash shape; ahead/divergent means truncation or hand-editing.
    if (!Number.isInteger(meta.eventCount) || meta.eventCount < 0) {
      return refuse(`meta.eventCount is ${JSON.stringify(meta.eventCount)} — refusing`, events.length);
    }
    if (meta.eventCount > events.length) {
      return refuse(`meta claims ${meta.eventCount} events but the verified log has ${events.length} ` +
        `(log truncated or meta hand-edited) — recovery never rolls meta back; restore from a bundle/archive`, events.length);
    }
    const prefixHead = meta.eventCount === 0 ? "genesis" : events[meta.eventCount - 1].hash;
    if (meta.headHash !== prefixHead) {
      return refuse(`meta.headHash does not match the log at seq ${meta.eventCount - 1} ` +
        `(meta points at a different chain) — refusing`, events.length);
    }
    // Shape too, before anything is written: recovery repairs crash
    // shapes only, so a malformed meta/event (unknown kind, non-object
    // data, bogus status — none of which a torn append produces) is
    // refused here rather than truncated/advanced into a run verify()
    // then rejects with the repair already applied.
    if (meta.runId !== runId) {
      return refuse(`meta.runId ${JSON.stringify(meta.runId)} does not match the run directory — refusing`, events.length);
    }
    const shape = metaShapeProblem(meta) ?? eventsShapeProblem(events, runId, false);
    if (shape) return refuse(`${shape} — not crash damage; refusing`, events.length);
    const redaction = checkRedactionConsistency(meta, events);
    if (redaction.error) return refuse(redaction.error, events.length);

    const actions: RecoveryAction[] = [];
    const lag = events.length - meta.eventCount;
    if (tornTail) {
      actions.push({ kind: "torn-tail-quarantined",
        detail: `${tornTail.length} torn byte(s) after seq ${events.length - 1} preserved to a quarantine file, log truncated to the verified prefix` });
    }
    if (missingNewline) {
      actions.push({ kind: "trailing-newline-added",
        detail: `final event seq ${events.length - 1} had no trailing newline; restored so the next append cannot glue onto it` });
    }
    let status = meta.status;
    if (lag > 0) {
      const tailFinished = events.slice(meta.eventCount)
        .filter((e) => e.kind === "run.finished").at(-1);
      if (tailFinished) status = tailFinished.data?.ok === false ? "failed" : "finished";
      actions.push({ kind: "meta-advanced",
        detail: `meta advanced ${meta.eventCount} → ${events.length} events (crash after the event line landed, before the meta rewrite)` +
          (status !== meta.status ? `; status ${meta.status} → ${status} from the recovered run.finished` : "") });
    }

    const metaAfter = { eventCount: events.length, headHash: prev, status };
    if (actions.length === 0) {
      return { runId, ok: true, dryRun, changed: false, actions, events: events.length, metaBefore, metaAfter };
    }
    if (dryRun) {
      return { runId, ok: true, dryRun, changed: false, actions, events: events.length, metaBefore, metaAfter };
    }

    // Apply in crash-safe order: quarantine first, then truncate the
    // torn bytes, then advance meta. A crash between steps leaves a
    // state the next recover() can still finish.
    let quarantinePath: string | undefined;
    if (tornTail) {
      const base = join(this.runDir(runId), `recovery-torn-tail.seq${events.length}.log`);
      quarantinePath = base;
      for (let n = 2; existsSync(quarantinePath); n++) quarantinePath = `${base}.${n}`;
      writeFileSync(quarantinePath, tornTail, { flag: "wx" });
      const fd = openSync(eventsPath, "r+");
      try { ftruncateSync(fd, tailSegment!.start); } finally { closeSync(fd); }
    }
    if (missingNewline) appendFileSync(eventsPath, "\n");
    if (lag > 0) {
      this.writeMeta({
        ...meta, eventCount: events.length, headHash: prev, status,
        updatedAt: events[events.length - 1].ts ?? meta.updatedAt,
      });
    }
    const check = this.verify(runId);
    if (!check.ok) {
      return { runId, ok: false, dryRun, changed: true, actions, events: events.length,
        metaBefore, metaAfter, quarantinePath,
        reason: `recovery applied but post-recovery verification failed: ${check.reason}` };
    }
    return { runId, ok: true, dryRun, changed: true, actions, events: events.length,
      metaBefore, metaAfter, quarantinePath };
  }

  /**
   * Fork a run at `atSeq` (inclusive): the new run starts as an exact copy
   * of the parent's events up to that point, then diverges. This is the
   * "resume from checkpoint with a different prompt/model/policy" primitive.
   */
  /**
   * Append a checkpoint, optionally recording a git snapshot (HEAD +
   * dirty-state hash, never file contents) of `cwd`. Fork can later
   * verify/report whether the worktree still matches. The worktree is
   * never modified by checkpointing or forking (lite snapshots, 0.4).
   */
  checkpoint(runId: string, label: string, opts: { cwd?: string; snapshot?: GitSnapshot; fsDir?: string; fsSnapshot?: FsSnapshot } = {}): LedgerEvent {
    const snapshot = opts.snapshot ?? (opts.cwd ? captureGitSnapshot(opts.cwd) : undefined);
    const fsSnapshot = opts.fsSnapshot ?? (opts.fsDir ? captureFsSnapshot(opts.fsDir) : undefined);
    return this.append(runId, "checkpoint", {
      label,
      ...(snapshot ? { gitSnapshot: parseGitSnapshot(snapshot) } : {}),
      ...(fsSnapshot ? { fsSnapshot: parseFsSnapshot(fsSnapshot) } : {}),
    });
  }

  /** Latest recorded fs snapshot at/before `atSeq`, if any. */
  recordedFsSnapshot(runId: string, atSeq?: number): { seq: number; snapshot: FsSnapshot } | undefined {
    let found: { seq: number; snapshot: FsSnapshot } | undefined;
    for (const e of this.readEvents(runId)) {
      if (atSeq !== undefined && e.seq > atSeq) break;
      if (e.kind === "checkpoint" && e.data.fsSnapshot !== undefined) {
        found = { seq: e.seq, snapshot: parseFsSnapshot(e.data.fsSnapshot) };
      }
    }
    return found;
  }

  /** Compare the tree at `dir` with the latest recorded fs snapshot. */
  fsSnapshotCheck(runId: string, dir: string, atSeq?: number): FsSnapshotCheck {
    const recorded = this.recordedFsSnapshot(runId, atSeq);
    if (!recorded) {
      return { status: "no-recorded-snapshot", matches: false,
        reasons: ["no fs snapshot checkpoint recorded at/before the fork point"] };
    }
    return compareFsSnapshot(recorded.snapshot,
      captureFsSnapshot(dir, { exclude: recorded.snapshot.excluded }));
  }

  /** Latest recorded git snapshot at/before `atSeq`, if any. */
  recordedSnapshot(runId: string, atSeq?: number): { seq: number; snapshot: GitSnapshot } | undefined {
    let found: { seq: number; snapshot: GitSnapshot } | undefined;
    for (const e of this.readEvents(runId)) {
      if (atSeq !== undefined && e.seq > atSeq) break;
      if (e.kind === "checkpoint" && e.data.gitSnapshot !== undefined) {
        found = { seq: e.seq, snapshot: parseGitSnapshot(e.data.gitSnapshot) };
      }
    }
    return found;
  }

  /** Compare the worktree at `cwd` with the latest recorded snapshot. */
  snapshotCheck(runId: string, cwd = process.cwd(), atSeq?: number): SnapshotCheck {
    const recorded = this.recordedSnapshot(runId, atSeq);
    if (!recorded) {
      return { status: "no-recorded-snapshot", matches: false,
        reasons: ["no git snapshot checkpoint recorded at/before the fork point"] };
    }
    return compareGitSnapshot(recorded.snapshot, captureGitSnapshot(cwd));
  }

  /** Check out the latest recorded snapshot commit at/before `atSeq` into a
   *  separate directory (see materializeGitSnapshot). Fail-closed when no
   *  snapshot was recorded. */
  materializeSnapshot(runId: string, repoDir: string, targetDir: string, atSeq?: number): MaterializeResult & { seq: number } {
    const recorded = this.recordedSnapshot(runId, atSeq);
    if (!recorded) {
      throw new Error("refusing to materialise: no git snapshot checkpoint recorded at/before the fork point (fail-closed)");
    }
    return { seq: recorded.seq, ...materializeGitSnapshot(recorded.snapshot, { repoDir, targetDir }) };
  }

  fork(runId: string, atSeq?: number, name?: string, opts: ForkOptions = {}): RunMeta {
    if (name !== undefined && typeof name !== "string") {
      throw new Error("fork name is not a string");
    }
    // atSeq lands in the child's meta.forkedAtSeq, which verify()
    // requires to be an integer — but the range check below only
    // compares, so a fractional atSeq (CLI `--at 1.5`, console POST
    // body) minted a child that could never verify, export or fork,
    // and NaN (CLI `--at abc`) passed every comparison, sliced an
    // empty prefix and left a half-created orphan run. Refuse
    // non-integers before anything is read or written.
    if (atSeq !== undefined && !Number.isInteger(atSeq)) {
      throw new Error(`fork atSeq must be an integer seq, got ${String(atSeq)}`);
    }
    // Fork re-chains the copied prefix under the child id, so without
    // this gate it laundered a tampered or malformed parent into a
    // freshly verified child (reproduced: hash-mismatched parent forked
    // fine, child verified ok and exported/imported cleanly) — the
    // exact hole bundle import closed, left open here and in the
    // console's fork endpoint. Every other consumer of a run (export,
    // sign, archive, oracle, simulate, OTLP, index) verifies first;
    // fork now does too, before any snapshot check, materialisation or
    // child creation. A crash-shaped parent goes through `recover`
    // first, like append.
    const check = this.verify(runId);
    if (!check.ok) {
      throw new Error(
        `refusing to fork unverified run ${runId}: ${check.reason ?? "verification failed"} ` +
        `(no fork created; repair with \`agent-ledger recover ${runId} --dry-run\` if this is crash damage)`);
    }
    const parent = this.readMeta(runId);
    // The child inherits the parent's redaction profile (its copied prefix
    // was hidden under those rules). Validate before any side effect: a
    // tampered parent meta fails closed and creates nothing. Legacy
    // parents stay legacy — no record is invented for the child.
    const parentRecord = parent.redaction === undefined
      ? undefined : parseRedactionRecord(parent.redaction);
    const events = this.readEvents(runId);
    const cut = atSeq ?? events.length - 1;
    if (cut < 0 || cut >= events.length) throw new Error(`fork seq ${cut} out of range 0..${events.length - 1}`);
    if (opts.requireSnapshotMatch && !opts.cwd) {
      throw new Error("requireSnapshotMatch requires cwd (fail-closed)");
    }
    // Checked before the child run exists: a required mismatch creates nothing.
    const snapshotCheck = opts.cwd ? this.snapshotCheck(runId, opts.cwd, cut) : undefined;
    if (opts.requireSnapshotMatch && !snapshotCheck?.matches) {
      throw new Error(`refusing to fork: worktree does not match recorded snapshot (${snapshotCheck?.reasons.join("; ")})`);
    }
    // Materialise before the child exists: a failure here creates nothing.
    let materialized: MaterializeResult | undefined;
    if (opts.materializeDir) {
      if (!opts.cwd) throw new Error("materializeDir requires cwd (the source repo; fail-closed)");
      const recorded = this.recordedSnapshot(runId, cut);
      if (!recorded) {
        throw new Error("refusing to materialise: no git snapshot checkpoint recorded at/before the fork point (fail-closed, no fork created)");
      }
      materialized = materializeGitSnapshot(recorded.snapshot, { repoDir: opts.cwd, targetDir: opts.materializeDir });
    }
    const childId = newRunId();
    const dir = this.runDir(childId);
    mkdirSync(dir, { recursive: true });
    const kept = events.slice(0, cut + 1).map((e) => ({ ...e, runId: childId }));
    // Re-chain: runId changed, so hashes must be recomputed honestly rather
    // than copied — provenance is recorded in meta + fork.created instead.
    let prev = "genesis";
    for (const e of kept) {
      e.prevHash = prev;
      const { hash: _old, ...rest } = e;
      e.hash = eventHash(rest);
      prev = e.hash;
    }
    writeFileSync(join(dir, "events.jsonl"), kept.map((e) => JSON.stringify(e)).join("\n") + "\n");
    const now = new Date().toISOString();
    const meta: RunMeta = {
      schemaVersion: 1,
      runId: childId,
      name: name ?? `${parent.name} (fork @${cut})`,
      status: "forked",
      createdAt: now, updatedAt: now,
      parentRunId: runId, forkedAtSeq: cut,
      eventCount: kept.length, headHash: prev,
      labels: { ...parent.labels },
      ...(parentRecord ? { redaction: parentRecord } : {}),
    };
    this.writeMeta(meta);
    this.append(childId, "fork.created", {
      parentRunId: runId, forkedAtSeq: cut,
      ...(parentRecord ? { redaction: profileRef(parentRecord.profile) } : {}),
      ...(snapshotCheck ? { gitSnapshotCheck: {
        status: snapshotCheck.status, matches: snapshotCheck.matches, reasons: snapshotCheck.reasons,
      } } : {}),
      ...(materialized ? { materializedWorktree: {
        path: materialized.targetDir, head: materialized.head,
        recordedDirty: materialized.recordedDirty, warnings: materialized.warnings,
      } } : {}),
    });
    return this.readMeta(childId);
  }

  // ---- approvals (file queue shared by proxy, CLI and web console) ----

  createApproval(req: Omit<ApprovalRequest, "status" | "requestedAt">): ApprovalRequest {
    // The id becomes `approvals/<id>.json`; an unvalidated id such as
    // "../escaped" wrote the approval outside the queue (and
    // decideApproval would happily read/write it back). Same for runId,
    // which decideApproval later turns into a run directory.
    assertValidLedgerId(req.id, "approval");
    assertValidLedgerId(req.runId, "run");
    if (typeof req.tool !== "string" || !isPlainObject(req.args)
      || typeof req.reason !== "string") {
      throw new Error("approval tool/reason must be strings and args an object");
    }
    // Redact under the approval's run profile when that run exists (its
    // meta is re-validated — tampering throws, fail-closed); otherwise
    // this store's profile, else the default.
    let profile = this.redactionProfile ?? DEFAULT_REDACTION_PROFILE;
    if (existsSync(join(this.root, "runs", req.runId, "meta.json"))) {
      profile = this.profileForMeta(this.readMeta(req.runId));
    }
    const full: ApprovalRequest = {
      ...req, args: redactWithProfile(req.args, profile) as Record<string, unknown>,
      status: "pending", requestedAt: new Date().toISOString(),
    };
    // Publish atomically and never overwrite: write a temp file, then
    // hard-link it into place — link(2) fails with EEXIST if the id is
    // taken, so reusing an id cannot reset a pending approval to
    // different tool/args under the human about to decide it, nor
    // resurrect a decided one for a second grant. Pollers
    // (listApprovals in the proxy/console) also never see a torn file.
    const path = join(this.root, "approvals", `${full.id}.json`);
    const tmp = `${path}.${process.pid}.${randomBytes(3).toString("hex")}.tmp`;
    writeFileSync(tmp, JSON.stringify(full, null, 2) + "\n");
    try {
      linkSync(tmp, path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") {
        throw new Error(`approval already exists: ${full.id} (ids are single-use; refusing to overwrite)`);
      }
      throw err;
    } finally {
      try { unlinkSync(tmp); } catch { /* already gone */ }
    }
    return full;
  }

  listApprovals(status?: ApprovalRequest["status"]): ApprovalRequest[] {
    const dir = join(this.root, "approvals");
    return readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => JSON.parse(readFileSync(join(dir, f), "utf8")) as ApprovalRequest)
      .filter((a) => !status || a.status === status)
      .sort((a, b) => a.requestedAt.localeCompare(b.requestedAt));
  }

  decideApproval(id: string, granted: boolean, decidedBy = "cli"): ApprovalRequest {
    // Ids arrive from the CLI and the console URL (decoded), so this is
    // a trust boundary: refuse anything that is not one path segment
    // before it reaches the filesystem.
    assertValidLedgerId(id, "approval");
    const path = join(this.root, "approvals", `${id}.json`);
    if (!existsSync(path)) throw new Error(`approval not found: ${id}`);
    // Exactly one decider wins, across processes. The queue is shared
    // by design — console, CLI, and the proxy's own timeout all decide
    // through here — and the old unlocked read-check-write let two of
    // them both succeed: the file kept whichever decision landed last,
    // the ledger recorded both approval.granted and approval.denied,
    // and the proxy polling the file could forward a write whose final
    // recorded decision was "denied". The whole decide (re-read,
    // status check, atomic publish, ledger append) runs under a
    // per-approval lock; the loser re-reads the winner's decision and
    // gets the "already …" error. Lock order is approval -> run append
    // (the append below); nothing takes them in the opposite order.
    return this.withFileLock(
      join(this.root, "approvals", `${id}.lock`),
      `approval ${id} is locked by another process (timed out after ${this.lockTimeoutMs}ms); refusing to decide unlocked`,
      () => {
        const req = JSON.parse(readFileSync(path, "utf8")) as ApprovalRequest;
        if (req.status !== "pending") throw new Error(`approval ${id} already ${req.status}`);
        req.status = granted ? "granted" : "denied";
        req.decidedAt = new Date().toISOString();
        req.decidedBy = decidedBy;
        // Atomic publish (tmp + rename, like writeMeta): the proxy
        // polls this file, and a torn read would throw inside its
        // approval wait instead of returning the decision.
        const tmp = `${path}.${process.pid}.${randomBytes(3).toString("hex")}.tmp`;
        writeFileSync(tmp, JSON.stringify(req, null, 2) + "\n");
        renameSync(tmp, path);
        // A hand-crafted approval file could carry a traversal runId;
        // treat it like a missing run (decision stands, nothing appended)
        // instead of letting runDir throw after the decision was written.
        if (isValidLedgerId(req.runId) && typeof req.tool === "string"
          && existsSync(join(this.runDir(req.runId), "meta.json"))) {
          this.append(req.runId, granted ? "approval.granted" : "approval.denied",
            { approvalId: id, decidedBy }, req.tool);
        }
        return req;
      },
    );
  }

  // ---- replay bundles ----

  exportBundle(runId: string, policy?: Policy): ReplayBundle {
    const meta = this.readMeta(runId);
    const events = this.readEvents(runId);
    const check = this.verify(runId);
    if (!check.ok) throw new Error(`refusing to export unverified run: ${check.reason}`);
    return {
      format: "agent-ledger/replay-bundle",
      version: 1,
      exportedAt: new Date().toISOString(),
      meta, events, ...(policy ? { policy } : {}),
      bundleHash: hashValue({ meta, events }),
    };
  }

  importBundle(bundle: ReplayBundle, opts: { asRunId?: string } = {}): RunMeta {
    if (!bundle || typeof bundle !== "object"
      || bundle.format !== "agent-ledger/replay-bundle" || bundle.version !== 1) {
      throw new Error("unsupported bundle format/version");
    }
    if (hashValue({ meta: bundle.meta, events: bundle.events }) !== bundle.bundleHash) {
      throw new Error("bundle hash mismatch — bundle was modified after export");
    }
    // Shape + source chain, before anything is written (see
    // validateBundleForImport): a recomputed bundleHash must not be
    // enough to store a meta/events shape the rest of the system
    // cannot read, or to launder a broken chain via re-chaining.
    validateBundleForImport(bundle);
    // A bundle carrying a redaction profile must prove it: strict parse,
    // fingerprint re-check, and agreement with the run.started ref —
    // checked before anything is written, so a forged profile (even with
    // a recomputed bundleHash) is refused, never imported and downgraded.
    const redaction = checkRedactionConsistency(bundle.meta, bundle.events);
    if (redaction.error) {
      throw new Error(`refusing to import bundle: ${redaction.error}`);
    }
    const runId = opts.asRunId ?? bundle.meta.runId;
    const dir = this.runDir(runId);
    if (existsSync(join(dir, "meta.json"))) throw new Error(`run already exists: ${runId} (pass asRunId to import under a new id)`);
    const dirExisted = existsSync(dir);
    mkdirSync(dir, { recursive: true });
    const events = bundle.events.map((e) => ({ ...e, runId }));
    let prev = "genesis";
    for (const e of events) {
      e.prevHash = prev;
      const { hash: _old, ...rest } = e;
      e.hash = eventHash(rest);
      prev = e.hash;
    }
    const meta: RunMeta = {
      ...bundle.meta, runId, eventCount: events.length, headHash: prev,
      ...(redaction.record ? { redaction: redaction.record } : {}),
    };
    try {
      writeFileSync(join(dir, "events.jsonl"), events.map((e) => JSON.stringify(e)).join("\n") + (events.length ? "\n" : ""));
      this.writeMeta(meta);
      const check = this.verify(runId);
      if (!check.ok) throw new Error(`imported run failed verification: ${check.reason}`);
    } catch (err) {
      // A failed import must not leave a half-imported run behind: it
      // would list as a real run and block re-import under the same id.
      // Remove only the files import wrote (and the directory, if
      // import created it and it is now empty).
      for (const f of ["events.jsonl", "meta.json"]) {
        try { unlinkSync(join(dir, f)); } catch { /* never written */ }
      }
      if (!dirExisted) {
        try { rmdirSync(dir); } catch { /* not empty; leave it */ }
      }
      throw err;
    }
    return meta;
  }

  // ---- archival / compaction (ROADMAP 0.3) ----

  private archivePath(runId: string): string {
    assertValidLedgerId(runId, "run");
    return join(this.root, "archives", `${runId}.bundle.json`);
  }

  /**
   * Archive a finished run into `archives/<runId>.bundle.json` (a normal
   * replay bundle, so `import`/`restoreArchive` bring it back verbatim).
   * Fail-closed throughout: a running run is refused (pass `force` to
   * override), an unverified chain is refused by exportBundle, an existing
   * archive is never overwritten, and with `remove: true` the live run
   * directory is deleted only after the bundle is written atomically and
   * re-read with its bundleHash re-checked — all under the per-run append
   * lock, so no concurrent append can slip between export and removal.
   */
  archiveRun(runId: string, opts: { remove?: boolean; force?: boolean } = {}): ArchiveInfo {
    return this.withRunLock(runId, () => {
      const meta = this.readMeta(runId);
      if (meta.status === "running" && !opts.force) {
        throw new Error(`refusing to archive running run ${runId} (pass force to override)`);
      }
      const path = this.archivePath(runId);
      if (existsSync(path)) throw new Error(`archive already exists: ${path} (refusing to overwrite)`);
      const bundle = this.exportBundle(runId); // verifies the chain first
      const tmp = `${path}.${process.pid}.${randomBytes(3).toString("hex")}.tmp`;
      writeFileSync(tmp, JSON.stringify(bundle, null, 2) + "\n");
      renameSync(tmp, path); // atomic publish; a crash never leaves a torn archive
      const reread = JSON.parse(readFileSync(path, "utf8")) as ReplayBundle;
      if (hashValue({ meta: reread.meta, events: reread.events }) !== reread.bundleHash) {
        throw new Error(`archive ${path} failed bundle-hash re-check; live run kept`);
      }
      if (opts.remove) rmSync(this.runDir(runId), { recursive: true, force: true });
      return { runId, path, eventCount: bundle.events.length, bundleHash: bundle.bundleHash, removed: !!opts.remove };
    });
  }

  listArchives(): ArchiveInfo[] {
    const dir = join(this.root, "archives");
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((f) => f.endsWith(".bundle.json"))
      .sort()
      .map((f) => {
        const bundle = JSON.parse(readFileSync(join(dir, f), "utf8")) as ReplayBundle;
        return {
          runId: bundle.meta.runId, path: join(dir, f),
          eventCount: bundle.events.length, bundleHash: bundle.bundleHash,
          // bundle.meta.runId is file content, not a trusted id: never
          // let it traverse out of runs/ even for an existence probe.
          removed: !isValidLedgerId(bundle.meta.runId)
            || !existsSync(join(this.root, "runs", bundle.meta.runId, "meta.json")),
        };
      });
  }

  /** Bring an archived run back into the live store (chain re-verified). */
  restoreArchive(runId: string, opts: { asRunId?: string } = {}): RunMeta {
    const path = this.archivePath(runId);
    if (!existsSync(path)) throw new Error(`archive not found: ${runId}`);
    return this.importBundle(JSON.parse(readFileSync(path, "utf8")) as ReplayBundle, opts);
  }
}
