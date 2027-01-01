# Architecture

```
                ┌─────────────────────────────────────────────┐
 MCP client ───▶│  McpProxy (stdio JSON-RPC)                  │───▶ MCP server
 (Claude Code,  │   policy: allow / deny / require_approval   │
  Codex, …)     │   every call/decision/result → ledger       │
                └──────────────┬──────────────────────────────┘
                               │ append (redacted, hash-chained)
                ┌──────────────▼──────────────────────────────┐
                │  LedgerStore  .agent-ledger/                │
                │    runs/<id>/events.jsonl  (source of truth)│
                │    runs/<id>/meta.json                      │
                │    approvals/<id>.json    (shared queue)    │
                └──────┬──────────┬──────────┬────────────────┘
                  fork │     diff │   replay │   bundle export/import
                ┌──────▼──────────▼──────────▼────────────────┐
                │  CLI            Web console (127.0.0.1)     │
                │  list/show/     runs · timeline · approvals │
                │  diff/resume/…  diff · fork                 │
                └─────────────────────────────────────────────┘
```

## Event log

Each event: `{seq, runId, kind, ts, tool?, data, prevHash, hash}` where
`hash = sha256(canonical(event without hash))` and `prevHash` chains to the
previous event (`"genesis"` for seq 0). `verify` recomputes the whole chain
and cross-checks `meta.json` (`headHash`, `eventCount`), so edits,
truncation and reordering are all detected.

Kinds: `run.started/finished`, `llm.request/response`, `tool.call/result`,
`policy.decision`, `approval.requested/granted/denied`, `checkpoint`,
`fork.created`, `signal`, `note`.

Appends are single-line writes (the WAL unit). Meta is rewritten via
write-temp-then-rename. Payloads are redacted before append under the
run's recorded redaction profile — see `src/redaction.ts`.

## Fork & resume

`fork(runId, atSeq)` copies the event prefix into a new run, re-chains it
honestly (runId changed, so hashes are recomputed) and records provenance in
meta + a `fork.created` event. `resumePlan(events)` reports completed tool
calls (frozen — never re-execute), dangling calls (recorded without a
result: the crash point; check idempotency before re-issuing), and
checkpoints (clean fork points).

## Diff

Observable events (`tool.call/result`, `llm.request/response`) are aligned
by identity with LCS. A call's identity is tool+args-hash; a result's is
tool only, so output drift stays alignable. Unmatched same-tool calls pair
up as `arg-drift`; the rest are `added`/`removed`; same identity at a
different position is `order-drift`. Severity: drift on a write tool is
`fatal` (CI gate), otherwise `warn`. The signal score is
`1 − (fatal + 0.34·warn) / entries`, clamped to `[0,1]`.

## Why not SQLite (yet)?

JSONL is Git-reviewable, append-only by construction, and dependency-free.
SQLite would be an index, not a better source of truth; it's on the roadmap
as an optional `node:sqlite` layer.

## Replay matrix, fan-out, git snapshots (0.4)

`replayMatrix(baseline, variants)` diffs N recorded variants against one
baseline into a single deterministically ranked table (pure, offline).
Tool call/result pairing (`pairToolCalls`) is by explicit `callId` first,
FIFO per tool otherwise, so parallel same-tool calls never cross-wire;
`ReplayEngine.callFanOut` serves a batch as an atomic multiset match.
Git snapshot checkpoints are lite and verify-only: HEAD + dirty-state
hash are recorded at a checkpoint, fork reports (or, with
`requireSnapshotMatch`, enforces) the match, and the worktree is never
modified. See `src/matrix.ts`, `src/replay.ts`, `src/snapshot.ts`.

## Structured query & saved views (0.5)

`src/query.ts` owns the versioned JSON query spec (strict parsing,
`queryHash`) and the saved-views store (`<root>/views.json`, hash-pinned,
overwrite only on explicit request); `LedgerIndex.queryStructured` in
`src/sqlite-index.ts` compiles a validated spec to parameterized SQL over
the derived index (values are only ever bound parameters). Run leaves
filter `runs`; event leaves are separate `EXISTS` subqueries for the runs
target (a `data` matcher's kind/tool bind to its own event) and direct
predicates for the events target, which joins back to `runs` for
status/label leaves. `data` matchers run through a registered
deterministic SQL function reusing the policy arg-matcher code, so
equals/contains/pattern/exists mean the same thing in policy, oracle and
query; expression indexes cover `data.model` and the effective policy
decision. Index freshness is part of the contract: missing → build,
stale → rebuild (chain-verified; tampered runs throw
`IndexVerificationError` and the old index is untouched), or with
`autoRefresh: false` an explicit `IndexStaleError`/`allowStale` choice.
Consumers: CLI `query --spec|--view` and `views …`, simulator traffic
selection (`policy simulate --view|--query`, provenance pinned in the
report), and the console's read-only `/api/views[/:name[/run]]`.

## Redaction profiles (0.5)

`src/redaction.ts` owns the versioned redaction profile
(`{version: 1, name, secretKeyPatterns, secretValuePatterns}`; key
patterns case-insensitive, value patterns case-sensitive), its strict
parser, and its sha256 fingerprint over the canonical profile. The
parameterised redaction core lives in `src/hash.ts`, which also holds
the single definition of the default pattern strings — the legacy
`redact()` and `DEFAULT_REDACTION_PROFILE` compile the same strings, so
they cannot drift. A run records `{profile, fingerprint}` in
`meta.json` and a `{name, version, fingerprint}` ref in `run.started`;
appends redact under the run's profile after re-validating it against
its fingerprint (fail-closed), forks inherit it, and
`checkRedactionConsistency` cross-checks meta against the
`run.started` ref for `verify`, bundle import, the simulator report
(`redactionProfiles`, with pre-profile runs labelled `legacy-default`)
and attestation signing/verification (`redactionFingerprint` in the
signed payload, `null` for legacy runs, absent — and still verifiable —
in pre-profile attestations).

## Store doctor (0.6)

`src/doctor.ts` is a read-only whole-store scan behind `doctor
[--json] [--md]` and the `doctor(root)` library function. It deliberately
constructs neither `LedgerStore` nor `LedgerIndex` — both create
directories/files — and the CLI dispatches `doctor` before store
construction, so checking a missing store does not create it. Each run
is checked in isolation (chain, meta agreement, redaction ref,
unfinished state, append-lock age) so one bad run never aborts the
scan; the SQLite index is opened read-only and its rows are compared
against the live JSONL store, not just its stored fingerprint;
`views.json` goes through the strict hash-pinned parser. Findings are
graded error (tampering/corruption, exit 1) / warning (unfinished run,
stale lock, stale index) / info (absent optional pieces), each with an
executable fix command. Doctor repairs and deletes nothing — the
operator runs the suggested command, or doesn't. The console serves
the same report read-only at `GET /api/doctor` (root path passed to
`doctor()`, nothing constructed or repaired; an unhealthy store is a
200 report with `ok: false`).

## Crash recovery (0.8)

Append is two writes — event line, then meta rewrite — so a killed
writer leaves meta lagging a verified log, or a torn final line.
`LedgerStore.recover` (CLI `recover <runId> [--dry-run] [--json]`)
repairs exactly those shapes under the append lock: the kept prefix
must verify end-to-end and meta must be an exact prefix of it before
anything is written; torn bytes are quarantined to
`recovery-torn-tail.seq<N>.log` before truncation (quarantine →
truncate → meta, so a crash mid-recovery is itself recoverable).
Meta ahead of the log, mid-log corruption and broken chains are
refused unchanged — recovery never rolls meta back over a truncation.
Append guards the invariant from the other side: it reads only the
log tail and fails closed when tail and meta disagree, instead of
allocating a duplicate seq from stale meta and forking the chain.

## Aggregate stats (0.7)

`src/stats.ts` is a read-only whole-store aggregate behind `stats
[--json] [--md] [--since ISO] [--until ISO]` and the `stats(root, opts)`
library function, following doctor's construction discipline: neither
`LedgerStore` nor `LedgerIndex` is constructed, the CLI dispatches
`stats` before store construction, and a missing store reports zeros
without being created. It aggregates only recorded fields (meta
status/createdAt, event kind/ts/tool, tool-result failure shapes,
`llm.request` model, `llm.response` error/status, `run.finished` ok) —
ledger events carry no normalised token/cost field, so none is
reported (`coverage.notRecorded`). Every partial denominator is
coverage-labelled: duration (first `run.started`, `fork.created` for
forks, to last `run.finished`) counts exclusions by reason, per-tool
failure rate divides by recorded `tool.result` events (`null` when
none), and unreadable runs are excluded from all aggregates and listed
with reasons rather than half-counted. The window bounds
`meta.createdAt` inclusively, as run queries do. Stats deliberately
does not verify hash chains; integrity is doctor's job, aggregation is
stats'. The console serves it read-only at
`GET /api/stats?since=&until=` (invalid bounds are a 400, never a
500) and renders it with the doctor verdict in a Store health &
stats panel; all data-derived strings are HTML-escaped before
`innerHTML` (tool names and error messages are attacker-controllable
ledger content), and a failed load shows the error rather than
fabricated numbers. Console-wide, there are no inline event handlers:
clicks are delegated via `addEventListener` and identifiers (view
names, approval ids, runIds) travel only in escaped `data-id`
attributes read back via `dataset`, never in a JS-string context a
crafted identifier could break out of.

## Run comparison (0.7)

`compareRuns(root, a, b)` in `src/diff.ts` extends the trajectory diff
behind `diff <a> <b> [--json] [--md] [--text] [--policy file]
[--fail-on ...]`, following doctor/stats' construction discipline: the
CLI dispatches `diff` before store construction, neither `LedgerStore`
nor `LedgerIndex` is constructed, and comparing runs in a missing store
reports `run not found` without creating anything. The report extends
`RunDiff` — `identical`/`firstFork`/`entries`/`summary`/`signals` stay
top-level, so the JSON output (still the default) is a superset of the
old diff object — and adds per-run summaries (meta name/status/labels,
event/observable counts, duration, tool/LLM/error counts, coverage),
candidate-minus-baseline deltas, per-kind/tool/model comparisons, label
changes, the recorded fork relationship (direct `parentRunId` only;
deeper ancestry is not inferred), and the common prefix: leading events
with equal kind/tool/canonical data, ts/hash/runId excluded so a fork's
re-chained copied prefix still matches its parent. Alignment remains
the LCS over observable events; non-observable events are counted per
kind, not aligned. Duration runs from `run.started` (`fork.created`
for forks) to the last `run.finished` after it, so an unfinished fork
does not inherit its parent's finish from the copied prefix; unusable
durations are `null` with a named reason. A missing or corrupt named
run is an error (exit 2), never a half-report; meta/log disagreement
that still allows a faithful comparison is surfaced as warnings.
Comparison does not verify hash chains — integrity is doctor's job —
and reports no token/cost figures, as no normalised field records
them (`coverage.notRecorded`).
