# Roadmap

## 0.1 — MVP skeleton (this release)
- [x] Hash-chained JSONL event ledger (redaction before disk, verify, fork)
- [x] MCP stdio proxy with allow / deny / require_approval + approval queue
- [x] Frozen-tools replay (fail-closed) + resume plans
- [x] Trajectory diff: first fork point, drift classes, signal score, Markdown
- [x] Replay bundles (export/import, hash-verified)
- [x] Local web console (runs / timeline / approvals / diff / fork)
- [x] CLI, tests, CI, docs

## 0.2 — Make it pleasant to live in
- [ ] `wrapFetch` recorder for OpenAI-compatible / Anthropic endpoints
      (LLM turns into the same ledger, streaming chunk boundaries preserved)
- [ ] Console: live tail (SSE), run search/filter, side-by-side diff view
- [ ] Policy: per-argument JSON-path matchers, rate limits, dry-run mode
      (log what *would* be denied without blocking)
- [ ] `agent-ledger bisect` — binary-search the first drifting checkpoint
      between two runs
- [ ] GitHub Action: diff a candidate run against a committed baseline
      bundle and comment on the PR

## 0.3 — Scale the store
- [ ] Optional SQLite index (`node:sqlite`) over the JSONL log for fast
      queries across thousands of runs; JSONL stays the source of truth
- [ ] Compaction / archival of old runs into bundles
- [ ] Multi-process append safety (lockfile + seq allocation)

## 0.4 — Deeper replay
- [ ] Filesystem/Git snapshot checkpoints (fork = ledger prefix + worktree)
- [ ] Replay matrix: same baseline, N model/prompt variants, one table
- [ ] Deterministic parallel tool-call fan-out handling in replay

## Non-goals
- Hosted SaaS observability (use Langfuse/LangSmith if you want that)
- Claiming absolute determinism of live models
- Snapshotting arbitrary external systems behind tools
