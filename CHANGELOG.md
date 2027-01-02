# Changelog

## [Unreleased]
- MCP proxy: client chunks are now handled strictly in arrival order
  (correctness). Each chunk used to be processed concurrently, so a
  message arriving while an earlier `require_approval` call was still
  waiting overtook it — an allowed `read_file` sent after an
  approval-gated `write_file` was forwarded to and executed by the
  server before the write was approved, inverting the order the
  client sent them in (reproduced). Chunk handling is serialised on a
  promise queue; the price is head-of-line blocking while an approval
  is pending, inherent to preserving order when approval gates
  forwarding. A chunk whose handling throws is logged to stderr and
  dropped instead of crashing the proxy as an unhandled rejection.
  Tests 188 → 189.
- Materialise: the overlap check now resolves symlinks (security).
  The target was compared lexically (`resolve()`) against the
  realpath'd repo root, so a symlinked parent pointing into the repo
  (`link -> <repo>`, target `link/nested`) passed as "outside" and
  `git worktree add` created the checkout inside the live worktree
  the check exists to protect (reproduced). The target is now
  canonicalised first — longest existing ancestor realpath'd, the
  not-yet-created tail re-appended, dangling symlink ancestors
  followed manually so a link to a not-yet-created dir inside the
  repo is refused too; unresolvable paths fail closed. A symlinked
  parent pointing outside the repo still materialises normally.
  Tests 186 → 188.
- Git snapshot `dirtyHash` now covers the index (data integrity): it
  hashed only the porcelain status code, path and worktree bytes, so
  two states with the same code and worktree but different staged
  content — e.g. `MM` with a different blob staged, or `AM`/`MD` —
  hashed identically, and `verifyGitSnapshot` reported a match (and a
  snapshot-required fork proceeded) against a tree whose staged
  content was not what the agent saw (reproduced). Each changed path's
  record now includes its index entry (mode + blob id per stage, via
  literal pathspecs so glob characters in filenames cannot match a
  different file; unmerged paths contribute every conflict stage),
  and renames/copies record their source path too, so renames from
  different sources to one destination no longer collide. Snapshots
  recorded before this change hash differently and will report a
  mismatch — the fail-closed direction. Tests 185 → 186.
- Default redaction now covers more issuer token prefixes (security):
  the value pattern knew `sk-`, `ghp_`, `github_pat_`, `xox[baprs]-`,
  `AKIA…` and PEM headers, so Hugging Face `hf_…`, npm `npm_…`,
  GitLab `glpat-…`, Google `AIza…` and Stripe `sk_live_…` keys were
  recorded verbatim whenever they appeared under an innocuous key
  (reproduced). Added those plus Stripe `sk_test_/rk_(live|test)_`,
  GitHub `gh[ousr]_` siblings, PyPI `pypi-…` (50-char floor, macaroons
  run long) and DigitalOcean `dop_v1_…`, with length floors that keep
  look-alike identifiers (`hf_model`, `sk_live_demo`, package names)
  readable. The default profile fingerprint changes accordingly; runs
  already recorded keep the profile stored in their meta. Tests
  184 → 185.
- MCP proxy: server→client requests are no longer mistaken for tool
  results (data integrity). JSON-RPC ids are per-direction, but the
  proxy matched any server message whose id was a pending `tools/call`
  — so a server sending `sampling/createMessage` (or elicitation/roots)
  mid-call, reusing the client's small integer id from its own id
  space, had that request recorded as the call's `tool.result: null`,
  the real result was dropped when it arrived, and replay/resume then
  treated the call as completed with a null result (reproduced). Only
  a server message with no `method` is now treated as a response (for
  both tool-result recording and the tools/list note); server
  requests/notifications are forwarded untouched. Tests 180 → 181.
- `fork` refuses a non-integer `atSeq`: the range check only compared,
  so a fractional seq (CLI `--at 1.5`, console POST body) minted a
  child whose `meta.forkedAtSeq` failed `verify()` forever (never
  exportable or forkable), and `NaN` (CLI `--at abc`) passed every
  comparison, sliced an empty prefix, and left a half-created orphan
  run. Non-integer `atSeq` now throws before anything is written.
  Tests 179 → 180.
- Approval decisions are exactly-once across processes (security): the
  approval queue is shared by design — proxy creates/polls, console and
  CLI decide, and the proxy's own timeout decides too — but
  `decideApproval` was an unlocked read-check-write, so two deciders
  racing (e.g. a console grant against the proxy timeout) could both
  succeed: the file kept whichever decision landed last, the ledger
  recorded both `approval.granted` and `approval.denied`, and the
  proxy polling the file could forward a write whose final recorded
  decision was "denied" (reproduced: both deciders won in 21/30
  two-process trials). The whole decide — re-read, status check,
  atomic tmp+rename publish, ledger append — now runs under a
  per-approval O_EXCL lock (same fail-closed timeout / stale-steal
  semantics as the append lock, via a shared `withFileLock`); the
  loser re-reads the winner's decision and gets the "already …"
  error, and exactly one decision event is appended. `createApproval`
  likewise refuses an existing id (atomic tmp+hard-link publish)
  instead of overwriting it — reusing an id used to reset a pending
  approval to different tool/args under the human about to decide it,
  or resurrect a decided one for a second grant. Pollers never see a
  torn approval file from either path. Tests 176 → 179.
- Policy parsing fail-closed (security): `parsePolicy` now validates
  every field's type, not just decisions and regexes. Previously
  malformed types failed open (all reproduced before the fix):
  `dryRun: "false"` (a truthy string) or `dryRun: 1` parsed fine and
  silently disabled enforcement — every verdict became allow — and a
  non-string `argContains`/`argPattern`/`contains` or a string
  `exists` made a deny rule never match, dropping the call through to
  the default. `dryRun`/`exists` must be booleans, `argContains`/
  `argPattern`/`contains`/`pattern`/`reason` strings, `argMatchers` an
  array of matcher objects, `writeTools` an array of strings (a string
  substring-matched in `isWriteTool`), and rate limits a positive
  integer `max` with positive `windowMs` (string/fractional limits
  were coerced). A null rule/matcher is now a clean policy error
  instead of a TypeError. This hardens every path that loads a policy
  through the parser — CLI/proxy `--policy`, simulate's candidate
  validation, and bundle-policy integrity in attestation — and the
  enforcement point itself now only honours the literal
  `dryRun: true`, so an unvalidated JS policy object cannot widen the
  gate either. Tests 171 → 172.
- In-store verify/fork alignment (security/data integrity): `verify()`
  now enforces the same meta/event shape as bundle import and
  attestation (via the shared shape check), and `fork()` verifies the
  parent before copying anything. Previously verify checked only the
  hash chain and fork checked nothing, so a tampered parent forked
  into a freshly verified child carrying the tampered payload, and a
  re-chained run with an unknown event kind, non-object `data`, or a
  bogus status/labels verified "ok", was signable via `signRun`, and
  `archive --remove` deleted the live copy into a bundle restore then
  refused (all reproduced before the fix). Export, archive, signing,
  oracle, simulate, OTLP and the index inherit the stricter verify;
  `recover` refuses malformed (non-crash-shaped) meta/events before
  writing; a null event line or non-object meta is now an `ok: false`
  verdict instead of a thrown TypeError. Creation entry points validate
  runtime shape too — `append` (kind/data/tool), `createRun`
  (name/labels), `createApproval` (tool/args/reason) — so a JS caller
  or malformed MCP message cannot mint a run verify then refuses
  forever; the proxy answers malformed `tools/call` params with
  `-32602`, and batched/non-object/non-JSON client messages are no
  longer forwarded unexamined past the policy layer. Forking a
  crash-shaped parent now requires `recover` first, like append.
  Tests 168 → 171.
- Bundle integrity alignment (security): `verifyBundleIntegrity` (the
  gate for `signBundle` and attestation verification against a bundle)
  now runs the same shape/seq/chain/meta validation as bundle import,
  via one shared check. Previously it re-implemented only the hash
  chain, so a re-chained bundle with a seq gap, an unknown event kind,
  non-object event `data`, or a meta missing name/status/labels
  verified "intact" and was signable — while import refused the same
  bundle (all reproduced before the fix). A malformed embedded policy
  is now an integrity reason, and structurally broken bundles (e.g. a
  null event) yield `mismatch` instead of throwing out of
  verification. Legacy bundles (no `schemaVersion`/`redaction`) and
  unknown extra fields remain acceptable, exactly as on import.
  Tests 167 → 168.
- Bundle import validation (security/data integrity): `importBundle`
  now validates the bundle's shape and source hash chain before
  writing anything. Previously only `bundleHash` (recomputable by
  anyone) and the redaction record were checked, so a crafted bundle
  whose meta was just `{runId}` imported "successfully" and verified
  ok, then crashed `list` (no `status`) and the console (no
  `labels`); wrong-typed labels/status/timestamps, an unknown event
  kind, non-object event `data` and a traversal `parentRunId` were
  stored verbatim; and because import re-chains events under the
  target id without first checking the source chain, garbage
  `prevHash`/`hash` values were laundered into a freshly verified
  run (all reproduced before the fix). A seq gap was caught only by
  the post-write verify, which left the half-imported run in place
  and blocked re-import under the same id. Meta must now match the
  recorded shape (known status, parseable timestamps, string-valued
  labels, valid `parentRunId`, schema ≤ 1), every event must match
  the recorded shape (known kind, parseable `ts`, object `data`,
  contiguous seq, matching runId), the source chain must verify
  as-is, and meta `eventCount`/`headHash` must agree with the log —
  all refused before the run directory is touched, and a post-write
  verification failure now rolls back the files import wrote.
  Unknown extra fields are preserved and legacy bundles (no
  `schemaVersion`/`redaction`) still import. Tests 165 → 167.
- Redaction hardening (security): a value under a secret-matching key is
  now hidden wholesale whatever its type. Previously only strings were
  redacted, so credential objects (`{password: {value: "…"}}`,
  `{credentials: {user, pass}}`, `{cookie: {session: "…"}}`), numeric
  PINs/session ids (`{session_id: 987654321}`) and secret-shaped object
  keys reached `events.jsonl` verbatim, and `containsSecret` reported
  them clean (reproduced before the fix). `redactWithPatterns` in
  `src/hash.ts` now replaces any secret-keyed value that can carry
  secret material with the usual `[REDACTED:<hash8>]` placeholder
  (canonical-form hash for non-strings, so placeholders still
  distinguish different secrets and are key-order independent; string
  placeholders are byte-identical to before), and
  `containsSecretWithPatterns` agrees. Values that cannot carry a
  secret (`null`, booleans, empty object/array — e.g.
  `password_required: true`) stay readable. This applies to the default
  profile and custom profiles alike; profile patterns and fingerprints
  are unchanged, so runs recorded earlier under the same fingerprint
  may already contain such values — redaction cannot rewrite history,
  treat old ledgers accordingly. Tests 162 → 163.
- Crash recovery for interrupted appends: `agent-ledger recover
  <runId> [--dry-run] [--json]` + `store.recover(runId, {dryRun})`
  (`RecoveryReport` exported from the package root). Append writes
  the event line before rewriting meta, so a killed writer leaves
  meta lag (fully-chained events meta does not claim) or a torn
  final line; previously doctor could only suggest restoring a
  backup, and worse, the next append allocated seq/prevHash from the
  stale meta, duplicating a seq and forking the hash chain
  permanently (reproduced: seqs 0,1,1). Recover repairs exactly the
  two crash shapes — meta advanced to the verified log head (status
  follows a recovered `run.finished`), torn bytes preserved
  byte-for-byte in `recovery-torn-tail.seq<N>.log` before truncating
  to the verified prefix, missing trailing newline restored — under
  the append lock, in crash-safe order (quarantine → truncate →
  meta), with post-recovery verification. The kept prefix must
  verify end-to-end and meta must be an exact prefix of it;
  mid-log corruption, broken chains, meta ahead of the log
  (recovery never rolls meta back) and other non-crash damage are
  refused with nothing changed (CLI exit 1; usage errors exit 2;
  `--dry-run` writes nothing, not even a lock file, and refuses to
  judge a run with a fresh append lock). Append now fails closed
  when meta and the log tail disagree, pointing at `recover`; the
  guard reads only the tail (expanding backwards past 64KB final
  events), so it checks tail agreement, not the whole chain.
  `verify` now also checks seq continuity and event runId (doctor
  already did). Doctor's crash-shaped findings (meta head/count
  mismatch, corrupt line, running-vs-finished) suggest
  `recover --dry-run` before restore. Crash shapes are simulated
  by rewinding meta / appending partial lines in tests, not by
  killing a live writer mid-write. Tests 152 → 162.
- OTLP/JSON trace export (0.7 direction): `agent-ledger export <runId>
  <file> --format otlp` + `exportOtlpTrace(store, runId)` /
  `runToOtlpTrace(meta, events)` library API (`src/otlp.ts`, new
  `./otlp` subpath, zero new dependencies — the OTLP structure is
  hand-written). One run becomes one trace in the documented
  `resourceSpans -> scopeSpans -> spans` JSON shape for an OTel
  Collector / Jaeger / Tempo: the run is the root span
  (`run.started`/`run.finished` as span events; OK / ERROR / UNSET by
  recorded outcome), paired `tool.call`+`tool.result` (replay's
  callId/FIFO pairing), `llm.request`+`llm.response` (FIFO) and
  approval request/decision become child spans with recorded
  timestamps, and policy decisions, checkpoints, notes and unpaired
  events are instant spans marked `agent_ledger.instant=true` (a
  dangling call keeps UNSET status and no invented duration). Tool
  errors, policy-denied calls, `deny` decisions, LLM error/HTTP ≥ 400
  and denied approvals map to ERROR with the recorded message; status
  follows the enforced policy decision, so dry-run would-be denies do
  not mark spans ERROR. Trace/span IDs are deterministic (sha256 over
  runId + seq, 32/16 hex, never all-zero); timestamps are
  unix-nanosecond strings via BigInt with sub-millisecond precision
  preserved and invalid dates rejected; clock-skewed pairs are clamped
  and marked. Attributes are a metadata whitelist (tool/model names,
  seq, decision, status codes, error messages) — tool args, prompts
  and results are never exported, and whitelisted strings pass the
  built-in redactor again at export time. The hash chain is verified
  before export; a tampered run is refused (CLI exit 1, nothing
  written), in both formats. Behaviour change: `export` (bundle
  included) no longer silently overwrites an existing file — it
  refuses unless `--force` is passed, matching `attest --out` and
  `views save`; unknown flags / bad `--format` / `--policy` with
  `--format otlp` are usage errors (exit 2). Structural OTLP/JSON
  compatibility is test-asserted; not verified against a live
  Collector/Jaeger/Tempo. Tests 144 → 152.
- Console CSP tightening (security): the console page no longer ships
  `'unsafe-inline'` for scripts or styles. `GET /` mints a fresh
  per-response nonce (`node:crypto` `randomBytes`, base64url) and
  serves `script-src 'nonce-…'; style-src 'nonce-…'` (plus
  `base-uri 'none'; frame-ancestors 'none'; form-action 'none'`)
  with `Cache-Control: no-store`, so a cached page can never replay a
  stale nonce. The page's single inline `<script>`/`<style>` pair
  carries that nonce; the five former inline `style="…"` attributes
  moved into CSS classes, so no `style-src-attr` exception is needed
  either. `consoleHtml(nonce?)` / `consoleCsp(nonce)` validate the
  nonce against a strict charset and throw on anything else, so a
  forged nonce cannot break out of the tag or header. New tests
  assert the served header has no `unsafe-inline`, header and tag
  nonces match and rotate per response, and forged nonces throw;
  the crafted-identifier XSS regressions are unchanged (script
  extraction updated for the nonce attribute only). Header/body
  assertions only — not rendered in a real browser. Tests 140 → 144.
- Console inline-handler hardening (security): the local web console
  (`src/server.ts`) no longer emits any inline event handlers. Ledger-
  controllable identifiers — saved-view names, approval ids, runIds —
  were previously interpolated into `onclick="fn('...')"` JS-string
  contexts (view names only HTML-escaped, approval ids/runIds not
  escaped at all), so a crafted identifier containing a quote could
  break out of the handler and execute arbitrary JS in the console
  page (stored XSS against whoever opens the local console). All
  controls (theme, refresh, search, status filter, diff, run-view,
  approve/deny, timeline, fork) now use `addEventListener` / one
  delegated click handler, with identifiers carried only in
  HTML-escaped `data-id` attributes and read back via `dataset`;
  `esc()` now also escapes single quotes, so it is safe in either
  attribute quoting (badge `class` attributes included), and
  `decide`/`fork`/`show` URL-encode the identifier like the other
  calls already did. UI structure, styling and behaviour are
  unchanged. Regression tests run the emitted script against a stub
  DOM with crafted identifiers (quotes, `<script>`, backticks, `${}`,
  newlines) and assert escaped rendering, delegation and URL
  encoding; not verified in a real browser. Tests 137 → 140.
- Console stats/doctor surface (0.7 direction, third item): the local
  web console gains read-only `GET /api/stats?since=ISO&until=ISO` and
  `GET /api/doctor` endpoints (`src/server.ts`) plus a Store health &
  stats panel in the UI. Both endpoints pass the store root path to
  the existing `stats()`/`doctor()` — neither constructs a
  `LedgerStore`/`LedgerIndex` for the check, creates or modifies
  anything, or auto-repairs; there is no write path (POST returns
  404) and the store is byte-identical after serving them. Invalid
  `since`/`until` (including empty values and since-after-until) is a
  `400` carrying the parser's message, never a `500`; an unhealthy
  store is a successful doctor report (`200`, `ok: false`), not an
  HTTP error. The panel shows the doctor verdict with findings
  counted by severity (error findings highlighted, top non-info
  findings listed), runs total/by status, event and error-event
  counts, unreadable-run coverage, per-tool calls/results/failures
  with failure rate over recorded results, and the top-error
  ranking. Every data-derived string (tool names, recorded error
  messages, doctor finding messages — all attacker-controllable via
  ledger contents) is HTML-escaped before reaching `innerHTML` and
  is never interpolated into an attribute or inline-handler context,
  closing the stored-XSS path through a crafted tool name or error
  message; a failed panel load displays the error instead of blank
  or fabricated numbers. Also fixes a pre-existing console bug found
  while wiring the panel: `\'` inside the HTML template literal
  emitted a bare `'`, so the console's whole inline script was a
  `SyntaxError` in the browser (dead UI); the emitted script is now
  parse-checked by a regression test. Tests 134 → 137.
- Run comparison (0.7 direction, second item): `agent-ledger diff <a>
  <b> [--json] [--md] [--text] [--policy file] [--fail-on
  fatal|warn|any|never]` + `compareRuns(root, a, b, opts)` /
  `comparisonToText` / `comparisonToMarkdown` library API
  (`src/diff.ts`, existing `./diff` subpath). The trajectory diff gains
  a run-level layer and becomes read-only by construction like
  doctor/stats: the CLI dispatches `diff` before `LedgerStore`
  construction (previously diffing created the store layout), neither
  store nor index is constructed, and comparing runs in a missing
  store reports `run not found` (exit 2) without creating anything.
  The report extends `RunDiff` — `identical`/`firstFork`/`entries`/
  `summary`/`signals` stay top-level and JSON stays the default
  output, now a superset of the old diff object — and adds per-run
  summaries (meta name/status/recordedStatus/labels, meta eventCount
  vs events read, observable counts, started/finished/duration with
  named unavailability reasons, finishedOk, tool calls/results/
  failures/denied, LLM requests/responses, error events under the
  stats definition, per-run coverage), candidate-minus-baseline
  deltas (duration delta `null` unless both sides have one),
  per-kind/tool/model comparisons, label changes, the recorded fork
  relationship (same-run / candidate-fork-of-baseline /
  baseline-fork-of-candidate with `forkedAtSeq` / siblings with the
  shared parent / none-recorded; deeper ancestry is not inferred),
  and the common prefix (leading events with equal kind/tool/
  canonical data, ts/hash/runId excluded so a fork's re-chained
  copied prefix matches its parent, with the divergence event on
  each side). Alignment is unchanged (LCS over observable events;
  non-observable events counted per kind, not aligned — a note-only
  difference still reads trajectory-identical, with the kind delta
  shown). Duration is first `run.started` (`fork.created` for forks)
  to the last `run.finished` after it in log order, so an unfinished
  fork does not inherit its parent's finish from the copied prefix.
  Only recorded fields are compared; token usage/cost stay
  `coverage.notRecorded`. A missing/corrupt named run throws (missing
  -> `run not found: <id>`, corrupt events -> `corrupt event log
  <id> line N`, unsupported schemaVersion refused, `.`/`..` ids
  refused) rather than producing a half-report; meta/log disagreement
  that still allows a faithful comparison (meta runId/eventCount vs
  directory/log, unknown status, non-string labels, foreign-runId
  events, unparseable ts, unnamed tool events, model-less
  llm.requests) is listed in `warnings`. `--policy` classifies write
  drift by a policy file (as matrix/bisect already did); `--fail-on`
  gains `never` and is validated (unknown flags/formats exit 2).
  Comparison does not verify hash chains (doctor does). Tests
  127 → 134.
- Aggregate stats (0.7 direction, first item): `agent-ledger stats
  [--json] [--md] [--since ISO] [--until ISO]` + `stats(root, opts)` /
  `statsToText` / `statsToMarkdown` library API (`src/stats.ts`,
  `./stats` subpath export). Read-only by construction like doctor —
  never constructs `LedgerStore`/`LedgerIndex`, creates/modifies
  nothing (the CLI handles `stats` before store construction, so a
  missing store reports zeros without being created), and one bad run
  never stops the scan. Only recorded fields are aggregated: meta
  status/createdAt, event kind/ts/tool, tool-result failure shapes
  (`data.denied` / `data.result.isError` / `data.result.error`, the
  oracle definition), `llm.request` `data.model`, `llm.response`
  `data.error`/`data.status`, `run.finished` `data.ok`. Ledger events
  carry no normalised token-usage or cost field, so stats reports
  neither (`coverage.notRecorded`) rather than parsing provider
  payloads or inventing numbers. Report: runs total/by status (unknown
  statuses bucketed, coverage counted), duration distribution from
  first `run.started` (`fork.created` for forks — the copied prefix
  start is the parent's) to last `run.finished` (min/median/mean/p95
  nearest-rank/max + fixed buckets; runs missing a start/finish, with
  unparseable timestamps, or finishing before starting are excluded
  and counted by reason, with a coverage ratio), events by kind with
  shares, per-tool calls/results/failures/denied with failure rate =
  failures / recorded `tool.result` events (`null` when a tool has no
  results; tool events without a recorded tool name counted in
  coverage, not attributed), `llm.request` by model with
  with/without-model coverage, and an error ranking (failed
  `tool.result`, `llm.response` with recorded error or HTTP status
  >= 400, `run.finished` ok=false; policy denials are decisions, not
  errors) grouped by (kind, tool, recorded message — a missing message
  stays `null`, HTTP failures without a message are labelled by their
  recorded status), top 10 by default (`topErrors` 1..100 in the
  library). `--since`/`--until` bound `meta.createdAt` inclusive (same
  basis as run queries) over whole included runs; under a window, runs
  with unparseable `createdAt` are excluded and counted, never
  guessed. Unreadable runs (missing/corrupt meta, missing/corrupt
  events) are excluded from every aggregate and listed with reasons;
  included + window-excluded + unknown-date + unreadable accounts for
  every run directory scanned. Stats does not verify hash chains
  (doctor does); CLI exits 0 with unreadable runs labelled, 2 on usage
  errors. Tests 119 → 127.
- Whole-store doctor (0.6 direction, first item): `agent-ledger doctor
  [--json] [--md]` + `doctor(root)` / `doctorToText` / `doctorToMarkdown`
  library API (`src/doctor.ts`, `./doctor` subpath export). Read-only by
  construction — it never constructs `LedgerStore`/`LedgerIndex` (both
  create directories/files; the CLI handles `doctor` before store
  construction, so checking a missing store does not create it), never
  repairs, deletes or auto-refreshes the index, and one bad run never
  stops the scan. Per run: hash-chain verification (seq contiguity,
  event runId, prevHash, hash), meta agreement (headHash, eventCount,
  status vs `run.finished` incl. ok flag, meta.runId vs directory,
  schemaVersion, missing/corrupt meta or events, empty log, first event
  not `run.started`), redaction consistency (meta profile vs
  `run.started` ref; pre-profile runs reported as legacy), unfinished
  runs, append locks graded orphaned/stale (>30s, matching the store's
  steal threshold) vs active, stray meta temp files. Store-wide:
  SQLite index reported missing/fresh/stale/corrupt/unchecked (index
  present but Node < 22.5) — opened read-only via `node:sqlite`, rows
  compared against the live JSONL store (run set, event_count,
  head_hash, status, name, per-run event counts/max seq) in addition to
  the stored fingerprint, so row tampering behind a matching
  fingerprint is caught; a stale index is a warning (normal drift,
  queries auto-refresh), a corrupt one an error. `views.json` is
  strictly validated (hash pins; hand edits are errors, never
  half-loaded). Disk usage: runs, events, total bytes under the root,
  largest run, status breakdown. Severity grading is explicit:
  tampering/corruption = `error` (CLI exit 1), unfinished run / stale
  or active lock / stale index = `warning` (exit 0), absent optional
  pieces = `info`; every finding carries a concrete fix command for
  the operator to run. Tests 109 → 119.
- Redaction profiles (0.5 direction, completing the 0.5 milestone):
  versioned, fingerprinted redaction rules (`src/redaction.ts` +
  `./redaction` subpath export). A profile is
  `{version: 1, name, secretKeyPatterns, secretValuePatterns}` — key
  patterns matched case-insensitively, value patterns case-sensitively,
  matching strings replaced wholesale with `[REDACTED:<hash8>]` as
  before. `parseRedactionProfile` is strict and fail-closed (unknown
  fields, wrong version, empty/oversized name, non-array/duplicate/
  invalid/empty-matching patterns throw; ≤32 patterns per list, ≤512
  chars each; a profile with no patterns, or one that would redact its
  own recorded identity, is refused). `redactionFingerprint` is sha256
  over the canonical normalised profile (input field order irrelevant).
  `DEFAULT_REDACTION_PROFILE` is built from the same pattern strings the
  legacy hardcoded `redact()` compiles (single definition in
  `src/hash.ts`, now a parameterised core), so default behaviour is
  unchanged and `redact`/`containsSecret` keep their API.
  `LedgerStore` takes `redactionProfile` in options (validated at
  construction); `createRun` records the full profile + fingerprint in
  meta (`meta.redaction`) and a `{name, version, fingerprint}` ref in
  `run.started`. Appends always redact under the run's recorded profile
  (re-validated against its fingerprint on every append — a hand-edited
  meta throws, never a silent downgrade), forks inherit the parent
  profile (legacy parents stay legacy), approvals redact under their
  run's profile (store profile/default when the run is unknown), and
  `importBundle` validates profile + fingerprint + `run.started`
  agreement before writing anything. `verify` cross-checks meta against
  the `run.started` ref in both directions. Simulator reports carry
  `redactionProfiles` per run (source `meta` / `run.started` /
  `legacy-default` for pre-profile runs, whose inferred default rules
  are labelled as inferred; Markdown gains a `Redaction:` line); CLI
  `policy simulate` passes run meta. Attestation payloads now sign
  `redactionFingerprint` (profile fingerprint, or explicit `null` for
  legacy runs with no recorded rules; taken from the record, no caller
  override) and verification compares it — attestations signed before
  the field existed omit it, still verify over the payload exactly as
  signed (never backfilled), and warn that redaction is not bound.
  CLI: `redaction [--profile file]` prints profile + fingerprint as
  JSON (bad profile/unknown flag exits 2); `proxy` and `demo` accept
  `--redaction-profile file` for the runs they create. Tests 94 → 109.
- Structured query & saved views (0.5 direction): versioned JSON query
  spec (`parseQuerySpec`/`queryHash` + `./query` subpath export) executed
  over the SQLite index (`LedgerIndex.queryStructured`/`selectRunIds`).
  Run/event leaves (status, name, labels, model, tool/tool-glob, event
  kind, effective policy decision incl. dry-run `wouldDecision`, time
  ranges, `data` matchers with policy arg-matcher semantics) compose with
  `anyOf`/`allOf`/`not`; for runs each event leaf is its own EXISTS
  (a data matcher's kind/tool bind to the same event). Strict and
  fail-closed: unknown fields/operators, wrong-target fields, illegal
  enums/timestamps/regexes/paths throw; an empty query is an error
  (`"all": true` selects everything explicitly); `limit` 1..1000 throws
  out-of-range instead of clamping; ordering is deterministic and
  results carry `total`/`count`/`truncated` (zero matches exits 0).
  Saved views in `<root>/views.json` (`views list|show|save|remove|run`,
  `--views file` override): spec validated and hash-pinned on save,
  hand-edited stores rejected wholesale, same-name overwrite refused
  without `--force` (createdAt preserved). `policy simulate --view NAME`
  / `--query file` selects simulator traffic through the index (spec
  limit applies; empty selection and mixing with runId args are errors;
  selection provenance pinned in the report/Markdown). Console gains
  read-only `GET /api/views`, `/api/views/:name`, `/api/views/:name/run`
  plus a Saved views card. Index behaviour: missing file auto-builds,
  stale auto-refreshes, `autoRefresh: false` structured queries throw
  `IndexStaleError` (explicit `allowStale` opt-in), tampered chains
  throw `IndexVerificationError` and leave the previous index untouched
  (CLI exit 1; usage/IO/bad spec exit 2; unknown view exit 1). Legacy
  `query runs|events` flags unchanged, except unknown flags are now
  rejected instead of silently ignored (same for `policy simulate`).
  Tests 84 → 94.
- Run oracle & auto-bisect (0.5 direction): `parseOracleSpec` /
  `evaluateOracle` / `autoBisectOracle` / `oracleHash` /
  `oracleToMarkdown` + `oracle check|bisect <runId> --spec file [--md]`
  (also `./oracle` subpath export; `./attest` subpath export added — it
  was missing while `./simulate` existed). Structured invariants
  (tool/event required-forbidden-max, ordered `sequence`, `data-match`
  with policy arg-matcher semantics, `finished-ok`, `max-tool-errors`,
  `max-policy-denials`) judged per-invariant pass/fail/indeterminate and
  overall good/bad/indeterminate — never silently good: unfinished runs
  and redaction-hidden `data-match` evidence are indeterminate, empty
  specs / unknown fields / duplicate ids throw. Auto-bisect finds the
  first bad event prefix in O(log n) probes; fail is sticky by
  construction (prohibitions scan the whole record, requirements are
  judged at the first `run.finished` and post-finish appends do not
  rescue them), making `bad` monotone over prefixes. CLI verifies the
  hash chain first and refuses tampered runs; exit 0 only for `good`
  (check) / not-bad-and-good (bisect). Tests 72 → 84.
- Signed attestation & trust (0.5 direction): Ed25519 via Node built-in
  crypto, zero new dependencies. `generateKeyFiles` (private PEM 0600,
  refuse-overwrite, never printed/returned), `signRun`/`signBundle`
  (hash chain / bundle integrity verified first — tampered targets refused;
  versioned canonical-JSON payload with runId, head hash, event count,
  policy hash or explicit null, signedAt, full-fingerprint keyId, signer),
  `verifyRunAttestation`/`verifyAttestationAgainstBundle`/
  `verifyBundleAttestations` distinguishing valid / valid-but-untrusted /
  mismatch / revoked / invalid (only valid is ok), and a strictly-parsed
  local trust store (`addTrustedKey`/`removeTrustedKey`/`revokeKey`,
  permanent revocation, tampered stores rejected). Attestations embed in
  replay bundles (`attachAttestation`) without changing `bundleHash`, so
  older builds still import them; the attestation policyHash binds the
  bundle's embedded policy, which bundleHash does not cover. CLI:
  `attest keygen|sign|sign-bundle|verify|verify-bundle`, `trust
  add|list|remove|revoke`. No key custody/KMS. Tests 60 → 72.
- Policy Impact Simulator (0.5 direction): `simulatePolicy` /
  `simulationToMarkdown` + `policy simulate [--baseline-policy old.json]
  [runId...] [--md] [--fail-on loosened|any-flip|inconclusive]`. Replays a
  candidate policy over recorded `tool.call` history through the same
  `PolicyEngine` as the live proxy (rate limits on event timestamps,
  isolated per run) and reports decision flips vs recorded decisions,
  newly blocked/allowed writes, and approval-burden delta. Fail-closed:
  tampered chains refused, unknown policy fields throw, redacted-arg
  calls inconclusive when an argument-dependent rule could match,
  non-monotonic timestamps never simulated against a made-up clock.

## [0.4.0] - Unreleased (0.3 + 0.4 — all ROADMAP boxes done; first npm publish pending Trusted Publishing setup)
- Fork worktree materialisation: `materializeGitSnapshot` /
  `store.materializeSnapshot` + `fork --materialize DIR` check the
  recorded snapshot commit out into a separate directory
  (`git worktree add --detach`); the live worktree is never touched,
  non-empty/overlapping targets and missing commits fail closed (no
  fork created), and a dirty recorded snapshot warns that uncommitted
  changes (hashes only) are not restored. 53 tests.
- Filesystem snapshot checkpoints: `captureFsSnapshot`/`verifyFsSnapshot`
  + `checkpoint --fs-dir` / `snapshot --fs`. Deterministic tree hash for
  non-git directories (hash + counts only, no contents/paths;
  `.git`/`node_modules` excluded by default; symlinks hashed by target,
  never followed; entry/byte bounds fail closed).
- Replay matrix (0.4): `replayMatrix`/`matrixToMarkdown` + `matrix` CLI
  (`label=runId` variants, `--md`, `--fail-on`). One baseline diffed
  against N recorded variants in one ranked table (score/fatal/warn/first
  fork/tool+write counts); ranking is deterministic, duplicate/empty
  labels fail closed. Pure function over recorded runs — never re-runs
  the agent.
- Deterministic parallel fan-out in replay (0.4): `pairToolCalls` pairs
  call/result by explicit `callId` (out-of-order results, same-tool
  batches), FIFO per tool without ids — fixing silent cross-wiring of
  same-tool parallel calls. `ReplayEngine.callFanOut` matches a batch as
  a multiset atomically (any miss consumes nothing); orphan results are
  reported, never served; duplicate in-flight callIds fail closed.
  `resumePlan` gains `parallelGroups` + `orphanResults`.
- Git snapshot checkpoints, lite (0.4): `captureGitSnapshot` /
  `verifyGitSnapshot` + `snapshot`/`checkpoint` CLI. Checkpoints record
  HEAD + dirty-state hash only (no contents/paths); `fork --git-dir`
  reports the match in `fork.created`, `--require-snapshot` refuses to
  fork on mismatch (creating nothing). Worktree is never modified.
  Tests 32 → 42.
- Optional SQLite index: `LedgerIndex` + `index` / `query runs|events` CLI.
  `node:sqlite` (Node >= 22.5) loaded lazily, zero runtime deps preserved,
  Node 20 unaffected. JSONL stays the source of truth; the index is a
  deletable derived cache that auto-refreshes when live metadata drifts.
  Rebuild verifies every hash chain first and refuses tampered runs,
  leaving the previous index untouched. Tests 28 → 32.
- Archival/compaction: `archiveRun` + `archive`/`archives`/`restore` CLI.
  Finished runs archive to `archives/<runId>.bundle.json` (a replay bundle);
  running runs and existing archives are refused, and `--remove` deletes the
  live run only after the bundle is atomically written, re-read and
  hash-checked, under the per-run append lock. Tests 25 → 28.
- Multi-process append safety: per-run O_EXCL lockfile serializes seq/head
  allocation across processes (proxy + CLI + console can append to one run
  concurrently); fail-closed on lock timeout, stale locks (>30s) stolen.
  `LedgerStore` accepts `{ lockTimeoutMs, lockStaleMs }`. Tests 23 → 25,
  including a 4-process × 15-append contention test.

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
