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
write-temp-then-rename. Payloads are redacted before append — see
`src/hash.ts`.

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
