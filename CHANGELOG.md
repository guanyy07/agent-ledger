# Changelog

## 0.1.0 — 2026-12-31
Initial release: local-first agent execution & replay platform.
- Hash-chained JSONL event ledger with pre-disk secret redaction, chain
  verification, and fork-at-seq with recorded provenance.
- MCP stdio proxy enforcing allow / deny / require_approval; approval queue
  shared by proxy, CLI and web console; timeouts fail closed.
- Frozen-tools replay (fail-closed misses with closest candidates) and
  resume plans (completed vs dangling tool calls, checkpoints).
- Trajectory diff with LCS alignment, first-fork headline, drift
  classification, write-drift=fatal severity, signal score, Markdown output.
- Replay bundles: single-file export/import with bundle hash verification.
- Local web console (127.0.0.1): runs, timeline, approvals, diff, fork.
- CLI (`init/demo/list/show/verify/fork/resume/diff/export/import/
  approvals/approve/deny/policy/proxy/serve`), 15 tests, GitHub Actions CI.
