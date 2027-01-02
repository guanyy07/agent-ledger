import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, lstatSync, openSync, readdirSync, readSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { canonical, sha256 } from "./hash.js";

/**
 * Git snapshot checkpoints — lite (ROADMAP 0.4).
 *
 * A checkpoint records *where the worktree was* (HEAD + a hash of the
 * dirty state) so a later fork can verify/report whether the tree still
 * matches what the agent saw. It deliberately does **not** restore or
 * overwrite a worktree: silently resetting a user's files to replay a run
 * is exactly the kind of destructive magic this project refuses. Full
 * worktree materialisation (separate checkout, never in place) is future
 * work; see ROADMAP.
 *
 * Privacy: only hashes and counts are recorded — no file contents, no
 * paths. `dirtyHash` covers, per changed/untracked path (sorted): the
 * porcelain status code, the path (plus the source path for renames/
 * copies), the index entry (mode + blob id per stage, or none), the
 * worktree file mode, and a sha256 of the worktree file content
 * (symlinks hash their target, never followed). The index entry is
 * what makes staged content visible: without it, two states with the
 * same status code and worktree bytes but different staged bytes
 * (e.g. `MM` with a different blob staged) hashed identically and
 * verified as a match. Ignored
 * files are excluded, matching git's own view. Anything ambiguous —
 * not a repo, no HEAD commit, unreadable/oversized file — fails closed
 * with an error instead of recording a partial snapshot.
 */

export interface GitSnapshot {
  kind: "git";
  /** Full HEAD commit hash. */
  head: string;
  /** Branch name, or undefined when HEAD is detached. */
  branch?: string;
  dirty: boolean;
  /** sha256 over the sorted changed-path records; hash of "" when clean. */
  dirtyHash: string;
  /** Number of changed + untracked paths (ignored files excluded). */
  changedFiles: number;
}

export interface SnapshotCheck {
  status: "match" | "mismatch" | "no-recorded-snapshot";
  matches: boolean;
  headMatches?: boolean;
  dirtyMatches?: boolean;
  recorded?: GitSnapshot;
  current?: GitSnapshot;
  reasons: string[];
}

/** Refuse to hash unbounded content into a checkpoint; fail closed instead. */
const MAX_HASH_BYTES = 256 * 1024 * 1024;

function git(cwd: string, args: string[]): string {
  try {
    return execFileSync("git", ["-C", cwd, ...args], {
      encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" },
    });
  } catch (err) {
    const e = err as { stderr?: string; message: string };
    throw new Error(`git ${args[0]} failed in ${cwd}: ${(e.stderr || e.message).trim().split("\n")[0]}`);
  }
}

function hashFile(path: string, budget: { left: number }): string {
  const st = lstatSync(path);
  if (st.isSymbolicLink()) return sha256(`symlink:${readlinkSync(path)}`);
  if (!st.isFile()) return sha256(`other:${st.mode}`);
  if (st.size > budget.left) {
    throw new Error(`refusing to snapshot: changed files exceed ${MAX_HASH_BYTES} bytes to hash (fail-closed, no partial snapshot)`);
  }
  budget.left -= st.size;
  const hash = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(64 * 1024);
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally { closeSync(fd); }
  return hash.digest("hex");
}

/**
 * Index entries (`mode:blobId:stage`, sorted) for the given paths, keyed
 * by exact path; absent paths (untracked, staged deletions) get no entry.
 * Unmerged paths yield one entry per conflict stage. Literal pathspecs
 * keep glob characters in filenames from matching other files, and the
 * exact-key lookup discards anything a directory pathspec pulled in.
 */
function readIndexEntries(root: string, paths: string[]): Map<string, string[]> {
  const byPath = new Map<string, string[]>();
  const unique = [...new Set(paths)];
  for (let i = 0; i < unique.length; i += 256) { // stay well under ARG_MAX
    const batch = unique.slice(i, i + 256);
    const raw = git(root, ["ls-files", "--stage", "-z", "--", ...batch.map((p) => `:(literal)${p}`)]);
    for (const field of raw.split("\0")) {
      if (!field) continue;
      const tab = field.indexOf("\t");
      const [mode, oid, stage] = field.slice(0, tab).split(" ");
      const path = field.slice(tab + 1);
      if (!mode || !oid || !stage || tab < 0) {
        throw new Error(`unexpected git ls-files output (fail-closed, no partial snapshot)`);
      }
      const list = byPath.get(path) ?? [];
      list.push(`${mode}:${oid}:${stage}`);
      byPath.set(path, list);
    }
  }
  for (const list of byPath.values()) list.sort();
  return byPath;
}

/** Capture HEAD + dirty-state hash for the repo containing `cwd`. */
export function captureGitSnapshot(cwd = process.cwd()): GitSnapshot {
  const root = git(cwd, ["rev-parse", "--show-toplevel"]).trim();
  const head = git(root, ["rev-parse", "--verify", "HEAD"]).trim();
  if (!/^[0-9a-f]{40,64}$/.test(head)) throw new Error(`unexpected HEAD value from git: ${head}`);
  let branch: string | undefined;
  try {
    branch = execFileSync("git", ["-C", root, "symbolic-ref", "--quiet", "--short", "HEAD"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } }).trim() || undefined;
  } catch { branch = undefined; } // detached HEAD

  // -z: NUL-separated, no quoting; renames emit "XY new\0old\0".
  const raw = git(root, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  const fields = raw.split("\0").filter((f) => f.length > 0);
  const entries: Array<{ code: string; path: string; oldPath?: string }> = [];
  for (let i = 0; i < fields.length; i++) {
    const code = fields[i].slice(0, 2);
    const path = fields[i].slice(3);
    // Rename/copy: the following field is the source path — record it too,
    // or renames from different sources to the same destination collide.
    const oldPath = code.includes("R") || code.includes("C") ? fields[++i] : undefined;
    entries.push({ code, path, ...(oldPath !== undefined ? { oldPath } : {}) });
  }
  const indexEntries = readIndexEntries(root, entries.flatMap((e) => e.oldPath ? [e.path, e.oldPath] : [e.path]));
  const records: string[] = [];
  const budget = { left: MAX_HASH_BYTES };
  for (const { code, path, oldPath } of entries) {
    let contentHash: string;
    try {
      const st = lstatSync(join(root, path));
      contentHash = `${(st.mode & 0o777).toString(8)}:${hashFile(join(root, path), budget)}`;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") contentHash = "deleted";
      else throw err;
    }
    records.push(canonical({
      code, path, ...(oldPath !== undefined ? { oldPath } : {}),
      index: indexEntries.get(path) ?? null,
      ...(oldPath !== undefined ? { oldIndex: indexEntries.get(oldPath) ?? null } : {}),
      contentHash,
    }));
  }
  records.sort();
  return {
    kind: "git",
    head,
    ...(branch ? { branch } : {}),
    dirty: records.length > 0,
    dirtyHash: sha256(records.join("\n")),
    changedFiles: records.length,
  };
}

/** Validate an untrusted recorded snapshot (e.g. from event data). */
export function parseGitSnapshot(value: unknown): GitSnapshot {
  const v = value as Partial<GitSnapshot> | null;
  if (!v || typeof v !== "object" || v.kind !== "git" ||
      typeof v.head !== "string" || !/^[0-9a-f]{40,64}$/.test(v.head) ||
      typeof v.dirtyHash !== "string" || !/^[0-9a-f]{64}$/.test(v.dirtyHash) ||
      typeof v.dirty !== "boolean" || typeof v.changedFiles !== "number") {
    throw new Error("invalid recorded git snapshot (fail-closed)");
  }
  return {
    kind: "git", head: v.head,
    ...(typeof v.branch === "string" && v.branch ? { branch: v.branch } : {}),
    dirty: v.dirty, dirtyHash: v.dirtyHash, changedFiles: v.changedFiles,
  };
}

export function compareGitSnapshot(recorded: GitSnapshot, current: GitSnapshot): SnapshotCheck {
  const headMatches = recorded.head === current.head;
  const dirtyMatches = recorded.dirtyHash === current.dirtyHash;
  const reasons: string[] = [];
  if (!headMatches) reasons.push(`HEAD moved: recorded ${recorded.head.slice(0, 12)}, current ${current.head.slice(0, 12)}`);
  if (!dirtyMatches) {
    reasons.push(`worktree dirty state differs: recorded ${recorded.changedFiles} changed file(s), current ${current.changedFiles}`);
  }
  if (headMatches && dirtyMatches) reasons.push("worktree matches the recorded snapshot (HEAD + dirty state)");
  return {
    status: headMatches && dirtyMatches ? "match" : "mismatch",
    matches: headMatches && dirtyMatches,
    headMatches, dirtyMatches, recorded, current, reasons,
  };
}

/** Capture the current snapshot and compare it with a recorded one. */
export function verifyGitSnapshot(recorded: unknown, cwd = process.cwd()): SnapshotCheck {
  return compareGitSnapshot(parseGitSnapshot(recorded), captureGitSnapshot(cwd));
}

export interface MaterializeResult {
  /** Absolute path of the new checkout. */
  targetDir: string;
  /** Recorded commit now checked out (detached HEAD) in `targetDir`. */
  head: string;
  /** True when the recorded snapshot had uncommitted changes (see warnings). */
  recordedDirty: boolean;
  warnings: string[];
}

function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel !== "" && !rel.startsWith(`..${sep}`) && rel !== "..";
}

/**
 * Canonical form of a path that may not exist yet: `realpath` the
 * longest existing ancestor and re-append the not-yet-created tail.
 * Plain `resolve()` is lexical, so a symlinked parent
 * (`link -> <repo>`, target `link/nested`) sailed past the overlap
 * check below and `git worktree add` created the checkout *inside*
 * the live worktree (reproduced). A broken symlink ancestor (link to
 * a not-yet-created dir inside the repo) makes `realpath` throw, so
 * follow it manually — otherwise the same bypass reopens through a
 * dangling link. Anything unresolvable fails closed.
 */
function canonicalizePath(path: string): string {
  let cur = resolve(path);
  const tail: string[] = [];
  for (let hops = 0; hops < 40; hops++) {
    try {
      return join(realpathSync(cur), ...tail);
    } catch { /* cur does not (fully) exist — walk up / follow link */ }
    let st;
    try {
      st = lstatSync(cur);
    } catch {
      const parent = dirname(cur);
      if (parent === cur) {
        throw new Error(`refusing to materialise into ${path}: cannot resolve ${cur} (fail-closed)`);
      }
      tail.unshift(basename(cur));
      cur = parent;
      continue;
    }
    if (!st.isSymbolicLink()) {
      throw new Error(`refusing to materialise into ${path}: cannot resolve ${cur} (fail-closed)`);
    }
    cur = resolve(dirname(cur), readlinkSync(cur), ...tail);
    tail.length = 0;
  }
  throw new Error(`refusing to materialise into ${path}: too many symlink hops (fail-closed)`);
}

/**
 * Materialise a recorded git snapshot as a *separate* checkout
 * (`git worktree add --detach`) so a fork can resume from the code the
 * agent actually saw. The live worktree is never touched: the target must
 * be outside the source repo (and not contain it, symlinks resolved —
 * a symlinked parent pointing into the repo counts as inside), must not
 * already hold anything, and the recorded commit must exist locally —
 * anything else
 * fails closed before a checkout is created. Only the recorded commit is
 * restored; uncommitted changes were recorded as hashes only, so a dirty
 * snapshot materialises as the clean commit plus an explicit warning.
 * Remove the checkout later with `git worktree remove <targetDir>`.
 */
export function materializeGitSnapshot(
  recorded: unknown,
  opts: { repoDir: string; targetDir: string },
): MaterializeResult {
  const snap = parseGitSnapshot(recorded);
  const root = realpathSync(git(opts.repoDir, ["rev-parse", "--show-toplevel"]).trim());
  const target = resolve(opts.targetDir);
  // Overlap is judged on the canonical path, not the lexical one: a
  // symlinked parent must not smuggle the checkout into the live tree.
  const canonical = canonicalizePath(target);
  if (canonical === root || isInside(root, canonical) || isInside(canonical, root)) {
    const via = canonical === target ? "" : ` (resolves to ${canonical})`;
    throw new Error(`refusing to materialise into ${target}${via}: it overlaps the live worktree ${root} (materialisation is always a separate directory)`);
  }
  if (existsSync(target)) {
    const st = lstatSync(target);
    if (!st.isDirectory() || readdirSync(target).length > 0) {
      throw new Error(`refusing to materialise into ${target}: target exists and is not an empty directory`);
    }
  }
  try {
    git(root, ["cat-file", "-e", `${snap.head}^{commit}`]);
  } catch {
    throw new Error(`recorded commit ${snap.head.slice(0, 12)} is not present in ${root} (fetch it first; fail-closed, nothing created)`);
  }
  git(root, ["worktree", "add", "--detach", target, snap.head]);
  const checkedOut = git(target, ["rev-parse", "HEAD"]).trim();
  if (checkedOut !== snap.head) {
    try { git(root, ["worktree", "remove", "--force", target]); } catch { /* report the mismatch below */ }
    throw new Error(`materialised checkout HEAD ${checkedOut.slice(0, 12)} != recorded ${snap.head.slice(0, 12)}; checkout removed`);
  }
  const warnings: string[] = [];
  if (snap.dirty) {
    warnings.push(
      `recorded snapshot was dirty (${snap.changedFiles} changed file(s)); only hashes were recorded, ` +
      `so uncommitted changes are NOT restored — ${target} is the clean recorded commit`,
    );
  }
  return { targetDir: target, head: snap.head, recordedDirty: snap.dirty, warnings };
}

/**
 * Filesystem (non-git) snapshot checkpoints (ROADMAP Later, folded into
 * the still-unreleased 0.4.0). Same contract as the git variant: record
 * only a hash + counts (no contents, no paths), never modify the tree,
 * fail closed on anything ambiguous. The walk is deterministic (sorted
 * entries, relative POSIX paths in the hashed records) and bounded:
 * too many files or too many bytes to hash is an error, not a partial
 * snapshot. Symlinks are hashed by target and never followed, so a link
 * cannot pull content from outside the tree into the checkpoint.
 * Directories named in `exclude` (default `.git`, `node_modules`) are
 * skipped at any depth — pass `exclude: []` to hash everything.
 */

export interface FsSnapshot {
  kind: "fs";
  /** sha256 over the sorted per-entry records; hash of "" when empty. */
  treeHash: string;
  /** Regular files hashed (symlinks counted separately). */
  files: number;
  symlinks: number;
  /** Total bytes of regular-file content hashed. */
  bytes: number;
  /** Directory names skipped during the walk (sorted). */
  excluded: string[];
}

export interface FsSnapshotCheck {
  status: "match" | "mismatch" | "no-recorded-snapshot";
  matches: boolean;
  recorded?: FsSnapshot;
  current?: FsSnapshot;
  reasons: string[];
}

export interface FsSnapshotOptions {
  /** Directory names to skip at any depth. Default [".git", "node_modules"]. */
  exclude?: string[];
  /** Fail closed above this many entries. Default 100_000. */
  maxFiles?: number;
  /** Fail closed above this many content bytes. Default 256 MiB. */
  maxBytes?: number;
}

export function captureFsSnapshot(dir: string, opts: FsSnapshotOptions = {}): FsSnapshot {
  const excluded = [...(opts.exclude ?? [".git", "node_modules"])].sort();
  const excludeSet = new Set(excluded);
  const maxFiles = opts.maxFiles ?? 100_000;
  const budget = { left: opts.maxBytes ?? MAX_HASH_BYTES };
  const rootStat = lstatSync(dir); // throws ENOENT etc. — fail closed
  if (!rootStat.isDirectory()) throw new Error(`refusing to snapshot: ${dir} is not a directory (fail-closed)`);
  const records: string[] = [];
  let files = 0, symlinks = 0, bytes = 0;
  const walk = (abs: string, rel: string): void => {
    const entries = readdirSync(abs, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      const childAbs = join(abs, entry.name);
      if (entry.isDirectory() && !entry.isSymbolicLink()) {
        if (excludeSet.has(entry.name)) continue;
        records.push(canonical({ path: childRel, type: "dir" }));
        walk(childAbs, childRel);
        continue;
      }
      if (files + symlinks >= maxFiles) {
        throw new Error(`refusing to snapshot: more than ${maxFiles} entries (fail-closed, no partial snapshot)`);
      }
      const st = lstatSync(childAbs);
      if (st.isSymbolicLink()) {
        symlinks += 1;
        records.push(canonical({ path: childRel, type: "symlink", targetHash: sha256(readlinkSync(childAbs)) }));
      } else if (st.isFile()) {
        files += 1;
        bytes += st.size;
        records.push(canonical({
          path: childRel, type: "file",
          mode: (st.mode & 0o777).toString(8), size: st.size,
          contentHash: hashFile(childAbs, budget),
        }));
      } else {
        // FIFOs/sockets/devices: record presence+mode, never open them.
        records.push(canonical({ path: childRel, type: "other", mode: (st.mode & 0o777).toString(8) }));
      }
    }
  };
  walk(dir, "");
  records.sort();
  return { kind: "fs", treeHash: sha256(records.join("\n")), files, symlinks, bytes, excluded };
}

/** Validate an untrusted recorded fs snapshot (e.g. from event data). */
export function parseFsSnapshot(value: unknown): FsSnapshot {
  const v = value as Partial<FsSnapshot> | null;
  const nonNegInt = (n: unknown): n is number =>
    typeof n === "number" && Number.isInteger(n) && n >= 0;
  if (!v || typeof v !== "object" || v.kind !== "fs" ||
      typeof v.treeHash !== "string" || !/^[0-9a-f]{64}$/.test(v.treeHash) ||
      !nonNegInt(v.files) || !nonNegInt(v.symlinks) || !nonNegInt(v.bytes) ||
      !Array.isArray(v.excluded) || !v.excluded.every((x) => typeof x === "string")) {
    throw new Error("invalid recorded fs snapshot (fail-closed)");
  }
  return {
    kind: "fs", treeHash: v.treeHash, files: v.files,
    symlinks: v.symlinks, bytes: v.bytes, excluded: [...v.excluded].sort(),
  };
}

export function compareFsSnapshot(recorded: FsSnapshot, current: FsSnapshot): FsSnapshotCheck {
  const matches = recorded.treeHash === current.treeHash &&
    canonical(recorded.excluded) === canonical(current.excluded);
  const reasons: string[] = [];
  if (canonical(recorded.excluded) !== canonical(current.excluded)) {
    reasons.push(`exclusion sets differ: recorded [${recorded.excluded.join(", ")}], current [${current.excluded.join(", ")}] — hashes are not comparable`);
  } else if (!matches) {
    reasons.push(`tree differs: recorded ${recorded.files} file(s)/${recorded.bytes} byte(s), current ${current.files} file(s)/${current.bytes} byte(s)`);
  } else {
    reasons.push("tree matches the recorded fs snapshot");
  }
  return { status: matches ? "match" : "mismatch", matches, recorded, current, reasons };
}

/** Capture the current tree (with the recorded exclusions) and compare. */
export function verifyFsSnapshot(recorded: unknown, dir: string): FsSnapshotCheck {
  const parsed = parseFsSnapshot(recorded);
  return compareFsSnapshot(parsed, captureFsSnapshot(dir, { exclude: parsed.excluded }));
}
