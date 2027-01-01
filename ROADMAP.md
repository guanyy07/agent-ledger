# Roadmap

## 0.1 — MVP skeleton (this release)
- [x] Hash-chained JSONL event ledger (redaction before disk, verify, fork)
- [x] MCP stdio proxy with allow / deny / require_approval + approval queue
- [x] Frozen-tools replay (fail-closed) + resume plans
- [x] Trajectory diff: first fork point, drift classes, signal score, Markdown
- [x] Replay bundles (export/import, hash-verified)
- [x] Local web console (runs / timeline / approvals / diff / fork)
- [x] CLI, tests, CI, docs

## 0.2 — Make it pleasant to live in (this release)
- [x] `wrapFetch` recorder for OpenAI-compatible / Anthropic endpoints
      (LLM turns into the same ledger, streaming chunk boundaries preserved,
      pull passthrough so caller abort stops upstream)
- [x] Console: live tail (SSE, bounded + Last-Event-ID resume), run
      search/filter, side-by-side diff view
- [x] Policy: per-argument JSON-path matchers, rate limits (per-process,
      documented), dry-run mode (log what *would* be denied without blocking)
- [x] `agent-ledger bisect` — binary-search the first drifting checkpoint
      between two *recorded* runs (offline, never re-runs the agent)
- [x] GitHub Action: diff a candidate run against a committed baseline
      bundle and comment on the PR (sticky comment, step summary)
- [x] Plugin/adapter surface: `Recorder.wrapTool/wrapLlm`, observer-only
      interceptors that cannot veto or transform events
- [x] Project process documented in docs/PROCESS.md (requirements →
      architecture → milestones → tests → release → community)

## 0.3 — Scale the store
- [x] Optional SQLite index (`node:sqlite`, Node >= 22.5, lazily loaded so
      Node 20 keeps working) over the JSONL log for fast cross-run queries;
      JSONL stays the source of truth, the index is a deletable derived
      cache, rebuild verifies every chain first and refuses tampered runs
- [x] Compaction / archival of old runs into bundles (`archiveRun`/`archive` CLI:
      finished runs only, never overwrites, `--remove` deletes the live run
      only after the bundle is re-read and hash-checked, under the append lock)
- [x] Multi-process append safety (per-run O_EXCL lockfile around seq/head
      allocation, fail-closed on timeout, stale-lock stealing)

## 0.4 — Deeper replay
- [x] Git snapshot checkpoints, lite: a checkpoint records HEAD + a hash of
      the dirty worktree state (no contents, no paths); fork verifies and
      reports the match in `fork.created`, and `--require-snapshot` fails
      closed on mismatch. The worktree is never modified — materialising a
      separate checkout for a fork is future work (see below), never an
      in-place overwrite
- [x] Replay matrix: same baseline, N model/prompt variants, one table
      (`replayMatrix` + `matrix` CLI, deterministic ranking, Markdown)
- [x] Deterministic parallel tool-call fan-out handling in replay
      (callId pairing, FIFO fallback, atomic order-insensitive
      `callFanOut`, orphan results reported and never served)

## 0.5 — Trust & what-if
- [x] Policy Impact Simulator: replay a candidate policy over recorded
      history through the live `PolicyEngine` (rate limits on event
      timestamps), diff vs recorded decisions or a baseline policy —
      flips, newly blocked/allowed writes, approval-burden delta.
      Fail-closed: tampered runs refused, unknown policy fields throw,
      redacted-arg calls inconclusive when an arg rule could match.
      (`simulatePolicy` + `policy simulate`, `--md`, `--fail-on`)
- [x] Signed attestation & trust: Ed25519 (Node built-in, zero deps)
      sign/verify over run head + policy hash, trust store + revocation,
      offline verification of bundles. No key custody/KMS.
      (`attest keygen/sign/sign-bundle/verify/verify-bundle` + `trust
      add/list/remove/revoke`; signing refuses tampered chains; verification
      distinguishes valid / valid-but-untrusted / mismatch / revoked /
      invalid; attestations embed in bundles without changing bundleHash)
- [x] Run oracle & auto-bisect: structured invariants
      (tool/event required-forbidden-max, sequence, data-match,
      finished-ok, max tool errors / policy denials) judged
      good | bad | indeterminate — never silently good (unfinished runs
      and redaction-hidden evidence are indeterminate; empty specs and
      unknown fields throw). `autoBisectOracle` binary-searches run
      prefixes for the first bad event; fail is sticky by construction
      (prohibitions scan the whole record, requirements are judged at
      the first `run.finished`), so `bad` is monotone and the search is
      sound. (`parseOracleSpec`/`evaluateOracle`/`autoBisectOracle` +
      `oracle check|bisect --spec file [--md]`; chain verified first,
      tampered runs refused; `oracleHash` pins the spec in reports)
- [x] Structured query & saved views over the SQLite index, feeding
      simulator traffic selection and console investigation: versioned
      JSON query spec (`parseQuerySpec`/`queryHash`, strict unknown-field
      rejection, empty query is an error — `"all": true` is explicit,
      limit 1..1000 throws out-of-range) compiled to parameterized SQL
      (`LedgerIndex.queryStructured`/`selectRunIds`; run/event leaves,
      anyOf/allOf/not, model/tool-glob/effective-policy-decision/data
      matchers with policy arg-matcher semantics, deterministic order,
      total/truncated). Saved views in `<root>/views.json`
      (hash-pinned, tamper-evident, overwrite only with `--force`).
      `policy simulate --view NAME | --query file` selects traffic and
      pins the selection in the report; console serves read-only
      `/api/views[/:name[/run]]`. Missing index auto-builds, stale
      auto-refreshes (or refuses with `autoRefresh: false`), tampered
      chains refuse instead of serving stale results
- [x] Redaction profiles: versioned, fingerprinted redaction rules so
      simulator/attestation know exactly what was hidden. A profile
      (`{version: 1, name, secretKeyPatterns, secretValuePatterns}`, key
      patterns case-insensitive, value patterns case-sensitive) is
      strictly parsed (unknown fields/invalid regexes/oversized or
      empty-matching patterns throw; a profile that redacts nothing or
      hides its own identity is refused) and fingerprinted (sha256 over
      the canonical profile). The default profile is built from the same
      pattern strings as the legacy hardcoded redaction, so default
      behaviour is unchanged. Each run records the full profile +
      fingerprint in meta and a `{name, version, fingerprint}` ref in
      `run.started`; appends redact under the run's own profile
      (re-validated against its fingerprint — hand-edited meta fails
      closed), forks inherit it, approvals use their run's profile, and
      bundle import validates it before writing. `verify` cross-checks
      meta against the `run.started` ref. The simulator reports each
      run's profile ref (pre-profile runs labelled `legacy-default`,
      inferred not recorded); attestations sign `redactionFingerprint`
      (null for legacy runs; pre-field attestations still verify, with a
      warning). (`parseRedactionProfile`/`redactionFingerprint`/
      `redactWithProfile` + `./redaction` subpath export;
      `redaction [--profile file]` CLI; `proxy`/`demo`
      `--redaction-profile file`)

## 0.6 — Store health
- [x] Whole-store integrity check: `doctor [--json] [--md]` +
      `doctor(root)`/`doctorToText`/`doctorToMarkdown` library API
      (`src/doctor.ts`, `./doctor` subpath). Scans the entire root
      read-only — it never constructs `LedgerStore`/`LedgerIndex`
      (both create files), never repairs/deletes/auto-refreshes, and
      one bad run never stops the scan. Per run: hash-chain verify
      (seq/runId/prevHash/hash), meta agreement (headHash, eventCount,
      status vs `run.finished`, runId vs directory, schemaVersion),
      redaction profile ref (meta vs `run.started`, legacy runs
      labelled), unfinished runs, orphaned/stale vs active append
      locks (30s staleness, matching the store), stray temp files.
      Store-wide: SQLite index present/fresh/stale/corrupt/unchecked
      (Node < 22.5) — rows compared against the live JSONL store, not
      just the stored fingerprint, opened read-only; `views.json`
      hash-pin validation; disk usage (runs, events, total bytes,
      largest run). Severity grading: tampering/corruption = error
      (exit 1), unfinished run / stale lock / stale index = warning
      (exit 0), absent optional pieces = info; every finding carries
      an executable fix command for the operator. Empty/missing store
      is healthy and is not created by checking it

## 0.7 — Insight
- [x] Aggregate stats: `stats [--json] [--md] [--since ISO] [--until ISO]`
      + `stats(root, opts)`/`statsToText`/`statsToMarkdown` library API
      (`src/stats.ts`, `./stats` subpath). Read-only like doctor — never
      constructs `LedgerStore`/`LedgerIndex`, never creates or modifies
      the store, one bad run never stops the scan. Only recorded fields
      are aggregated (meta status/createdAt, event kind/ts/tool,
      tool-result failure shapes, `llm.request` model, `llm.response`
      error/status, `run.finished` ok); there is no normalised
      token/cost field in ledger events, so none is reported
      (`coverage.notRecorded`). Runs total/by status, duration
      distribution (first `run.started` — `fork.created` for forks — to
      last `run.finished`; min/median/mean/p95/max + buckets, with
      coverage counts by exclusion reason), events by kind, per-tool
      calls/results/failures/denied with failure rate over recorded
      results (null when none), `llm.request` by model, error-event
      ranking grouped by (kind, tool, recorded message — missing
      messages stay null). `--since`/`--until` bound `meta.createdAt`
      inclusive (same basis as run queries) over whole runs; runs with
      unparseable `createdAt` are excluded-and-counted under a window.
      Unreadable runs (corrupt/missing meta or events) are excluded
      from every aggregate and counted with reasons — never
      half-counted; empty/missing store reports zeros without being
      created. Stats does not verify hash chains (doctor does)
- [x] Run comparison: `diff <a> <b> [--json] [--md] [--text]
      [--policy file] [--fail-on fatal|warn|any|never]` +
      `compareRuns(root, a, b, opts)`/`comparisonToText`/
      `comparisonToMarkdown` library API (`src/diff.ts`, existing
      `./diff` subpath). The 0.1 trajectory diff (LCS alignment over
      observable events, first fork point, drift classes) gains a
      run-level layer, read-only like doctor/stats — the CLI dispatches
      `diff` before store construction, so comparing runs in a missing
      store reports `run not found` without creating it. The report
      extends `RunDiff` (identical/firstFork/entries/summary/signals
      stay top-level; JSON remains the default and is a superset of
      the old output) and adds per-run summaries (meta
      name/status/labels, event/observable counts, duration, tool/LLM/
      error counts with coverage), candidate-minus-baseline deltas,
      per-kind/tool/model comparisons, label changes, the recorded
      fork relationship (same run / direct fork either way with
      `forkedAtSeq` / siblings / none recorded — deeper ancestry is
      not inferred), and the common prefix (leading events with equal
      kind/tool/canonical data, ts/hash/runId excluded so a fork's
      re-chained copied prefix matches its parent, ending where
      `fork.created` meets the parent's next event). Only recorded
      fields are compared; no token/cost (`coverage.notRecorded`).
      Duration is first `run.started` (`fork.created` for forks) to
      the last `run.finished` after it — an unfinished fork does not
      inherit its parent's finish from the copied prefix — and is
      `null` with a named reason when unusable. A missing/corrupt
      named run is an error (exit 2), never a half-report; meta/log
      disagreement (runId/eventCount, unknown status, foreign-runId
      events, invalid ts, unnamed tools, model-less llm.requests) is
      surfaced as warnings. Comparison does not verify hash chains
      (doctor does)
- [x] Console stats/doctor surface: read-only `GET /api/stats`
      (`?since=&until=` bound `meta.createdAt` as in the CLI; invalid
      bounds are a 400 with the parser's message, never a 500) and
      `GET /api/doctor` (unhealthy store = 200 report with `ok: false`)
      in `src/server.ts`, plus a Store health & stats panel in the
      console UI (doctor verdict with findings counted by severity and
      error findings highlighted, runs total/by status, events,
      per-tool failure rates, top-error ranking). Both endpoints pass
      the store root path to the existing `stats()`/`doctor()` — no
      store/index is constructed for them, no write or auto-repair
      path is added (POST is 404), and the store is byte-identical
      after. Every data-derived string rendered by the panel (tool
      names, recorded error messages, doctor findings — all
      attacker-controllable via the ledger) is HTML-escaped before
      `innerHTML` and never placed in an attribute/inline-handler
      context, so stored XSS via a crafted tool name or error message
      cannot execute; a failed panel load shows the error rather than
      blank or fabricated numbers
- [x] Console inline-handler hardening: no inline handlers anywhere in
      the console; clicks are delegated (`addEventListener`) and
      ledger-controllable identifiers (view names, approval ids,
      runIds) travel only in HTML-escaped `data-id` attributes read
      back via `dataset`, instead of `onclick="fn('...')"` JS-string
      contexts a crafted identifier could break out of (stored XSS).
      `esc()` also escapes single quotes (safe in either attribute
      quoting); decide/fork/show URL-encode identifiers
- [x] OTLP/JSON trace export: `export <runId> <file> --format otlp` +
      `exportOtlpTrace`/`runToOtlpTrace` (`src/otlp.ts`, `./otlp`
      subpath, hand-written OTLP, zero deps). Run = root span, paired
      tool/LLM/approval events = child spans with recorded timestamps,
      policy/checkpoint/unpaired events = instant spans marked
      `agent_ledger.instant=true`; errors/denials map to ERROR with the
      recorded message, running runs stay UNSET. Deterministic
      sha256-derived trace/span IDs, BigInt unix-nano timestamps,
      metadata-whitelist attributes only (no args/prompts/results,
      redactor re-applied at export), chain verified before export
      (tampered runs refused, exit 1). `export` in both formats now
      refuses to overwrite without `--force`. Structural tests only —
      not yet verified against a live Collector/Jaeger/Tempo
- [x] Console CSP tightening: `GET /` serves a nonce-only CSP
      (`script-src`/`style-src` `'nonce-…'`, fresh per response,
      `Cache-Control: no-store`, plus `base-uri`/`frame-ancestors`/
      `form-action 'none'`) — no `'unsafe-inline'` for script or
      style; former inline `style="…"` attributes moved to CSS
      classes; `consoleHtml(nonce?)`/`consoleCsp(nonce)` reject
      non-charset nonces so a forged nonce cannot break out of the
      tag/header. Header/body tested, not browser-rendered

## 0.8 — Crash recovery
- [x] Interrupted-append recovery: `recover <runId> [--dry-run]
      [--json]` + `store.recover()` repairs exactly the two crash
      shapes append can leave (meta lagging a verified log; torn
      final line, bytes quarantined to
      `recovery-torn-tail.seq<N>.log` before truncation) and refuses
      everything else unchanged — never rolls meta back over a
      truncated log. Append fails closed when meta and the log tail
      disagree instead of allocating a duplicate seq and forking
      the chain; `verify` checks seq continuity + event runId;
      doctor's crash-shaped findings point at `recover --dry-run`

## Later
- [x] Fork worktree materialisation: `fork --materialize DIR` /
      `materializeGitSnapshot` check the recorded commit out into a
      *separate* directory (`git worktree add --detach`, never the live
      worktree; non-empty/overlapping targets and missing commits fail
      closed; dirty snapshots warn that uncommitted changes, recorded as
      hashes only, are not restored)
- [x] Filesystem (non-git) snapshot checkpoints: deterministic tree hash
      (sorted walk, `.git`/`node_modules` excluded by default, symlinks
      hashed by target and never followed, file/byte bounds fail closed);
      `checkpoint --fs-dir`, `snapshot --fs`, `fsSnapshotCheck`

## Non-goals
- Hosted SaaS observability (use Langfuse/LangSmith if you want that)
- Claiming absolute determinism of live models
- Snapshotting arbitrary external systems behind tools
