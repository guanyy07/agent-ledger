# Changelog

## 0.2.0 — 2026-12-31
Make it pleasant to live in (ROADMAP 0.2, all boxes):
- `wrapFetch` recorder for OpenAI-compatible / Anthropic endpoints; SSE
  pull passthrough preserves chunk boundaries, caller abort stops upstream.
- Policy: per-argument JSON-path matchers (`$.path` equals/contains/pattern/
  exists, prototype-safe), per-rule + policy-wide rate limits via stateful
  `PolicyEngine`, dry-run mode recording `wouldDecision` without blocking.
- Console: SSE live tail (bounded, Last-Event-ID resume), run search/status
  filter, side-by-side diff.
- `agent-ledger bisect` over recorded runs; `diff-bundle` CLI.
- GitHub Action (`action.yml`): baseline vs candidate bundle diff, sticky
  PR comment + step summary, fail-on gate.
- `Recorder` adapter (`wrapTool`/`wrapLlm`) + observer-only interceptors.
- docs/PROCESS.md: full project process. Tests 15 → 23.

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
