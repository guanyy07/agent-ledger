# agent-ledger

<p align="center"><img src="docs/assets/hero.png" alt="agent-ledger" width="100%"></p>

<p align="center"><a href="https://guanyy07.github.io/agent-ledger/"><b>Website</b></a> · <a href="docs/assets/demo.gif">Demo GIF</a></p>

<p align="center"><img src="docs/assets/console.png" alt="agent-ledger web console" width="100%"></p>

<p align="center"><img src="docs/assets/demo.gif" alt="agent-ledger demo" width="100%"></p>
> **Local-first agent execution & replay platform.** Every LLM/MCP call your
> agent makes is appended to a hash-chained event ledger on your own machine.
> Gate tool calls with policy, fork a run at any checkpoint, resume without
> re-executing writes, replay with frozen tools, and diff two trajectories to
> the **first fork point** — all offline, zero runtime dependencies.

Observability SaaS shows you a trace after the fact. Cassette libraries
replay I/O. Policy proxies block bad calls. **agent-ledger is the local
substrate that does all three over one append-only log**, because they are
the same problem: *what exactly did the agent do, what was it allowed to do,
and where did this run diverge from the last good one?*

## The four layers

| Layer | Idea | Where |
|---|---|---|
| **Ledger** | Append-only, hash-chained JSONL event log per run. Tamper-evident, Git-reviewable, secrets redacted before disk. | `src/store.ts` |
| **Gate** | MCP stdio proxy enforcing `allow` / `deny` / `require_approval` per tool call; approvals queue to the web console or CLI and fail closed on timeout. | `src/proxy.ts`, `src/policy.ts` |
| **Fork / resume / replay** | Fork any run at any seq; resume plans mark completed writes as frozen and dangling calls as check-idempotency-first; frozen-tools replay fails closed on a miss. | `src/store.ts`, `src/replay.ts` |
| **Diff / signals** | LCS trajectory alignment → `arg-drift` / `output-drift` / `added` / `removed` / `order-drift`, first-fork headline, write drift = `fatal` for CI, plus a signal score. | `src/diff.ts` |

Plus a **local web console** (store health & stats panel, run list,
timeline, approval queue, diff) and
**replay bundles** — a single JSON file you can attach to a bug report or a
PR, hash-verified on import.

## Quickstart

```bash
npm install agent-ledger        # not yet published — see Status
# from source:
git clone https://github.com/guanyy07/agent-ledger && cd agent-ledger
npm install && npm run demo
```

Real demo output (no network, no API keys):

```
baseline run_20261231042946_20de9df8: verify={"ok":true,"events":8}
fork     run_20261231042946_a37553a7

## agent-ledger diff

⚠️ First fork: **arg-drift** — tool.call write_file arguments drifted (severity: fatal)

Signal score: **0.8** · fatal: 1 · warn: 0

| kind | severity | tool | baseline seq | candidate seq | detail |
|---|---|---|---|---|---|
| identical | ok | read_file | 2 | 2 | tool.call read_file identical |
| arg-drift | fatal | write_file | 5 | 6 | tool.call write_file arguments drifted |
...
frozen replay correctly failed closed: replay miss (fail-closed): ...
```

## Gate an MCP server

Point your MCP client at the proxy instead of the real server:

```bash
agent-ledger init   # writes agent-ledger.policy.json (reads flow, writes need approval, shell denied)
agent-ledger proxy --policy agent-ledger.policy.json -- npx -y @modelcontextprotocol/server-filesystem /path
agent-ledger serve  # approve/deny require_approval calls at http://127.0.0.1:4317
```

Denied calls never reach the server; the client gets a JSON-RPC error.
Every call, decision, approval and result lands in the run ledger.

## CLI

```
agent-ledger init | demo | list | show <runId> | verify <runId>
agent-ledger fork <runId> [--at N] [--name X] [--git-dir DIR] [--require-snapshot] [--materialize DIR]
agent-ledger checkpoint <runId> [--label X] [--git-dir DIR] [--fs-dir DIR] | snapshot [DIR] [--fs]
agent-ledger matrix <baseline> <label=runId...> [--md] [--fail-on fatal|warn|any]
agent-ledger resume <runId>
agent-ledger diff <a> <b> [--json] [--md] [--text] [--policy file] [--fail-on fatal|warn|any|never]   # run comparison (read-only)
agent-ledger export <runId> <file> [--format bundle|otlp] [--force]   # bundle (default) or OTLP/JSON trace; never overwrites without --force
agent-ledger import <file> [--as ID]
agent-ledger archive <runId> [--remove] | archives | restore <runId> [--as ID]
agent-ledger index | query runs|events [--tool T] [--kind K] [--label k=v] …
agent-ledger query --spec query.json | --view NAME   # structured query (JSON)
agent-ledger views list | show NAME | save NAME --spec query.json [--force] | remove NAME | run NAME
agent-ledger approvals | approve <id> | deny <id>
agent-ledger policy check <tool> [argsJson] [--policy file]
agent-ledger policy simulate [--policy candidate.json] [--baseline-policy old.json] [runId... | --view NAME | --query query.json] [--md] [--fail-on loosened|any-flip|inconclusive]
agent-ledger oracle check <runId> --spec file [--md]   # good|bad|indeterminate, exit 0 only when good
agent-ledger oracle bisect <runId> --spec file [--md]  # first event where the verdict turns bad
agent-ledger attest keygen | sign <runId> [--policy file] [--out file]
agent-ledger attest sign-bundle <bundle.json> [--attach --out file]
agent-ledger attest verify <runId> <attestation.json> [--trust file] [--allow-untrusted]
agent-ledger attest verify-bundle <bundle.json> [attestation.json]
agent-ledger trust add <publicKey.pem> [--label name] | list | remove <keyId> | revoke <keyId> [--reason text]
agent-ledger redaction [--profile file]   # profile + fingerprint as JSON (default: built-in)
agent-ledger doctor [--json] [--md]   # whole-store integrity check (read-only)
agent-ledger recover <runId> [--dry-run] [--json]   # repair a crash-interrupted append
agent-ledger stats [--json] [--md] [--since ISO] [--until ISO]   # aggregate stats (read-only)
agent-ledger proxy [--policy file] [--name X] [--redaction-profile file] -- <mcp server command...>
agent-ledger serve [--port 4317]
```

Exit codes: `0` ok · `1` fatal drift / verification failure · `2` usage/IO error.
Store root defaults to `.agent-ledger/` (`AGENT_LEDGER_HOME` overrides).

## Library

```ts
import { LedgerStore, ReplayEngine, diffRuns, DEFAULT_POLICY, evaluatePolicy } from "agent-ledger";

const store = new LedgerStore();
const run = store.createRun("my-agent");
store.append(run.runId, "tool.call", { args: { path: "README.md" } }, "read_file");
store.append(run.runId, "tool.result", { result: { content: "…" } }, "read_file");
store.append(run.runId, "checkpoint", { label: "after-read" });

const fork = store.fork(run.runId, 3, "prompt v2");     // diverge from the checkpoint
const replay = new ReplayEngine(store.readEvents(run.runId));
replay.callTool("read_file", { path: "README.md" });    // frozen result, no live call
// replay.callTool("write_file", {...})                  // throws ReplayMissError — fail-closed
replay.callFanOut([                                     // parallel batch, atomic:
  { tool: "read_file", args: { path: "a" }, callId: "c1" },  // any order, any miss
  { tool: "read_file", args: { path: "b" }, callId: "c2" },  // consumes nothing
]);
```

**Before you ship a policy change, simulate it against your own history.**
`agent-ledger policy simulate --policy candidate.json --md` replays every
recorded `tool.call` through the candidate policy — the same engine the
live proxy runs, rate limits replayed on event timestamps — and reports
decision flips vs what actually happened: newly blocked writes, newly
allowed writes (loosened writes first), and the approval-burden delta.
Tampered runs are refused and redacted-arg calls come back
`inconclusive` instead of guessed. `--fail-on loosened` makes it a CI gate.

Compare N model/prompt variants against one baseline in a single ranked
table (`agent-ledger matrix <baseline> gpt-x=<runId> claude-y=<runId> --md`),
and pin a checkpoint to the worktree it ran against:
`agent-ledger checkpoint <runId> --git-dir .` records HEAD + a dirty-state
hash (no contents, no paths); `fork --git-dir . --require-snapshot` then
refuses to fork if the tree no longer matches. Fork verifies the parent
first (chain + meta/event shape, the same check bundle import applies)
and refuses an unverified parent — re-chaining the copied prefix must
never launder a tampered or malformed run into a clean child; repair
crash damage with `recover` first. The worktree itself is
never modified — to resume from the recorded code, `fork --git-dir .
--materialize ../fork-wt` checks the recorded commit out into a *separate*
directory (`git worktree add --detach`; refuses non-empty/overlapping
targets; a dirty snapshot materialises as the clean commit with an
explicit warning, since only hashes of uncommitted changes were recorded). Non-git trees work too: `checkpoint --fs-dir DIR` records
a deterministic tree hash (`.git`/`node_modules` excluded by default,
symlinks hashed by target and never followed, bounded and fail-closed).

## Signed attestation & trust

The hash chain proves a run was not edited after the fact — but only to
someone who trusts the copy they hold. An **attestation** binds a run's head
to an Ed25519 key (Node built-in crypto, zero dependencies): *the holder of
this key saw run R with head H, N events, under policy P, at time T.* Anyone
can verify that offline, against the run or a replay bundle, and a local
**trust store** decides whose keys count.

```bash
agent-ledger attest keygen                 # .agent-ledger/keys/ed25519-{private,public}.pem
agent-ledger trust add .agent-ledger/keys/ed25519-public.pem --label ci-signer
agent-ledger attest sign <runId> --policy agent-ledger.policy.json --signer ci --out run.att.json
agent-ledger attest verify <runId> run.att.json          # exit 0 only when valid + trusted
# …or sign a bundle and embed the attestation in it:
agent-ledger export <runId> run.bundle.json
agent-ledger attest sign-bundle run.bundle.json --attach --out run.attested.json
agent-ledger attest verify-bundle run.attested.json      # offline, no store needed
agent-ledger trust revoke <keyId|prefix> --reason "laptop lost"   # permanent
```

The signed payload is versioned (`agent-ledger/attestation` v1) and
canonical-JSON serialised — the same serialisation the hash chain uses. It
carries `runId`, `headHash`, `eventCount`, `policyHash`,
`redactionFingerprint` (the fingerprint of the redaction profile the run
was recorded under, or `null` for pre-profile runs — see Redaction
profiles), `signedAt`, `keyId`
(the full sha256 fingerprint of the public key's DER encoding; a 16-char
short form is shown for humans, comparisons always use the full fingerprint)
and an optional signer note. `policyHash` is the hash of the policy supplied
at signing (or the bundle's embedded policy, or one recorded in the events);
when no policy is known it is signed as explicit `null` — never invented, and
a policy claimed later will not verify against a `null` attestation. Note
`bundleHash` covers `{meta, events}` only; the attestation's `policyHash` is
what binds a bundle's embedded policy, so swapping the policy after signing
fails verification. Embedding attestations does not change `bundleHash`, so
older builds still import attested bundles.

Verification is fail-closed and distinguishes outcomes instead of collapsing
them into pass/fail:

| Status | Meaning |
|---|---|
| `valid` | Signature verifies, target matches, key is trusted (trust store or `--public-key` pin). Only this exits 0. |
| `valid-but-untrusted` | Signature and target verify, but the key is not in the trust store. Exits 1 unless `--allow-untrusted`. |
| `mismatch` | Signature verifies, but the run/bundle moved on (events appended, policy differs) or its chain/bundle hash fails. |
| `revoked` | The signing key is on the trust store's revocation list. Never passes. |
| `invalid` | Malformed attestation, bad signature, or keyId not matching the embedded public key. |

Signing refuses a run or bundle whose hash chain does not verify. The public
key embedded in an attestation is self-asserted — trust comes only from your
trust store (`.agent-ledger/trust.json` by default: trusted keys + revocation
list, strictly parsed; a store edited to swap a key under a trusted `keyId`
is rejected wholesale), so only `trust add` a key you obtained out of band.

**Threat-model boundaries.** A signature proves the key holder attested to
this exact head/event-count/policy at the asserted time; it does **not**
prove the agent's actions were correct or complete, that events were true
when recorded, or that no other run exists. `signedAt` is the signer's clock,
not a trusted timestamp. There is **no key custody or KMS**: the private key
is a PEM file written `0600`, never overwritten and never printed, and
protecting/backing it up is on you — lose it and you cannot sign as that key;
leak it and anyone can, until verifiers' trust stores revoke it. Revocation
is permanent (there is deliberately no un-revoke) and only as current as the
trust store each verifier holds.


## Redaction profiles

Secrets are redacted before anything reaches disk — but under *which*
rules? A **redaction profile** makes that explicit, versioned data instead
of two hardcoded regexes nobody can see:

```json
{
  "version": 1,
  "name": "strict-internal",
  "secretKeyPatterns": ["internal[_-]?id", "api[_-]?key"],
  "secretValuePatterns": ["INT-[0-9]{6}", "sk-[A-Za-z0-9_-]{16,}"]
}
```

`secretKeyPatterns` are regex sources matched **case-insensitively**
against object keys; `secretValuePatterns` are matched
**case-sensitively** against string values (including object keys). A
value under a matching key is replaced wholesale with
`[REDACTED:<hash8>]` whatever its type — credential objects
(`{credentials: {user, pass}}`), numeric PINs/session ids and cookie
jars are hidden whole, not recursed into; only values that cannot carry
a secret (`null`, booleans, empty object/array) stay readable, so
metadata like `password_required: true` survives. The built-in
**default profile** (`agent-ledger redaction` prints it) is built from the
same pattern strings the legacy hardcoded redaction compiled — custom
profiles are for hiding *more* (internal ids, customer references, your
own token formats).

Every run records its rules: the full normalised profile plus its
**fingerprint** (sha256 over the canonical profile; field order
irrelevant, any rule change changes it) in `meta.json`, and a compact
`{name, version, fingerprint}` ref in the `run.started` event. Appends
always redact under the *run's* recorded profile — reopening the store
with different rules never re-rules history — and forks inherit the
parent's profile. Approval-queue entries redact under their run's
profile too. Before each append the stored profile is re-validated
against its fingerprint: a hand-edited meta fails closed instead of
silently downgrading to weaker rules, and `verify` (hence export,
simulate, oracle and signing, which verify first) cross-checks meta
against the `run.started` ref in both directions. Bundle import applies
the same checks before writing anything, so a forged profile is refused
even with a recomputed `bundleHash`.

That record is what the rest of the system reads: the **simulator**
reports each run's profile ref (`redactionProfiles` in JSON, a
`Redaction:` line in Markdown) so `inconclusive`-because-redacted is
attributable to exact rules, and **attestations** sign the profile
fingerprint (`redactionFingerprint` in the payload) alongside the policy
hash. Parsing is strict and fail-closed like policy/oracle: unknown
fields, wrong version, invalid regexes, duplicate/oversized patterns
(≤32 per list, ≤512 chars each, name ≤64), empty-matching patterns and
profiles that redact nothing (or their own recorded identity) all throw.

```ts
import { LedgerStore, parseRedactionProfile } from "agent-ledger";
import { readFileSync } from "node:fs";

const store = new LedgerStore(".agent-ledger", {
  redactionProfile: parseRedactionProfile(readFileSync("profile.json", "utf8")),
});
const run = store.createRun("my-agent"); // profile recorded in meta + run.started
```

```bash
agent-ledger redaction                              # built-in profile + fingerprint (JSON)
agent-ledger redaction --profile profile.json       # validate + fingerprint a profile file
agent-ledger proxy --redaction-profile profile.json -- <mcp server command...>
```

**Legacy runs.** Runs recorded before profiles existed have no recorded
rules; they were redacted by the hardcoded rules that are now the
default profile, and they keep appending under it. The simulator labels
them `legacy-default` — the default ref, explicitly marked *inferred,
not recorded* — and attestations over them sign
`redactionFingerprint: null` rather than inventing a fingerprint.
Attestations signed before the field existed don't carry it at all: they
still verify (the payload is checked exactly as signed, never
backfilled), with a warning that redaction is not bound by that
signature.

**Boundaries.** Redaction is pattern matching, not a proof that no
secret slipped through — a secret in an unanticipated shape or key name
is recorded. Profiles are trusted local configuration like policy
regexes: the size bounds catch accidents, but a pathological pattern can
still be slow, so only load profiles you wrote or reviewed. The profile
itself is not secret — it travels with the run and its bundles so
readers know what was hidden; don't put actual secret values in it.

## Run oracle & auto-bisect

Diff and matrix tell you a run *changed*; an **oracle** tells you whether a
run was *acceptable*. A spec is structured invariants over the record:

```json
{
  "version": 1,
  "name": "safe-refactor",
  "invariants": [
    { "id": "read-before-write", "type": "sequence", "tools": ["read_*", "write_*"] },
    { "id": "no-shell", "type": "tool-forbidden", "tool": "*shell*" },
    { "type": "tool-max-calls", "tool": "write_*", "max": 5 },
    { "type": "data-match", "kind": "tool.call", "tool": "write_*",
      "path": "$.args.path", "pattern": "\\.md$" },
    { "type": "max-tool-errors", "max": 2 },
    { "type": "max-policy-denials", "max": 0 },
    { "type": "finished-ok" }
  ]
}
```

```bash
agent-ledger oracle check <runId> --spec oracle.json --md   # exit 0 only when good
agent-ledger oracle bisect <runId> --spec oracle.json       # first bad event, O(log n) probes
```

Invariant types: `tool-required` / `tool-forbidden` / `tool-max-calls`
(tool globs), `event-required` / `event-forbidden` / `event-max` (event
kind + optional tool glob), `sequence` (ordered subsequence of `tool.call`),
`data-match` (exactly one of `equals` / `contains` / `pattern` / `exists`
at a `$.path` into `event.data`, same matcher semantics as policy arg
matchers), `finished-ok`, `max-tool-errors` (a `tool.result` with
`data.denied === true`, `data.result.isError === true`, or a non-empty
`data.result.error`), and `max-policy-denials` (`policy.decision` whose
effective decision — `wouldDecision` in dry-run — is `deny`). Parsing is
strict and fail-closed: unknown fields/types, duplicate ids, illegal
kinds/numbers/regexes/paths, and empty `invariants` (vacuous truth is not a
judgement) all throw. Ids are optional and auto-generated without colliding
with explicit ones. Reports carry `oracleHash` (sha256 over the canonical
spec) so a verdict can be pinned to exactly the spec that produced it —
e.g. alongside an attestation — without changing the attestation payload.

**Three states, never silently good.** Each invariant is
`pass | fail | indeterminate`; the verdict is `bad` if any fail, else
`indeterminate` if any is indeterminate, else `good`. An unfinished run
cannot earn `good` from prohibitions it merely hasn't violated *yet*, and
an unmet requirement on a running run is indeterminate, not failed. A
`data-match` whose only candidate values were redacted before disk
(`[REDACTED:…]`) is indeterminate even on a finished run — the evidence was
hidden, so the oracle says so instead of guessing. (A spec of only
already-satisfied requirements can pass on a running run; add `finished-ok`
if completion itself is required.) `oracle check` verifies the hash chain
first and refuses to judge a tampered run.

**Auto-bisect** binary-searches the run's own prefixes for the first prefix
whose verdict is `bad` — the exact event where things went wrong, offline.
That is sound because `bad` is monotone over prefixes by construction:
prohibitions scan the whole record (including anything appended after
`run.finished`), so their violation counts only grow; requirements are
judged on the window up to the first `run.finished`, so a requirement
unmet at the finish fails there and later appends don't rescue it (the
first bad prefix for a missing requirement is the `run.finished` event
itself); `finished-ok` reads the first finish only. If the full run is not
bad, bisect reports its verdict honestly instead of inventing a culprit.

Where it fits: `simulate` asks what a *policy* would have done, `matrix` /
`diff` / `bisect` compare runs against each other, and the oracle judges one
run against *your* definition of acceptable — the automatic judgement those
tools' outputs can feed into (a matrix of variants, each oracle-checked; a
bisect between two runs, each side oracle-judged). **Boundary:** the oracle
judges the record, not the real world. A forbidden call that was never
recorded passes `tool-forbidden`; pair it with the proxy/policy layer and
attestation if you need the record itself to be trustworthy.

## Structured query & saved views

Cross-run questions — *"prod runs last week where a write was denied"*,
*"every event where the model was X and args.path ended in .md"* — are a
versioned JSON spec executed over the optional SQLite index
(`node:sqlite`, Node >= 22.5; the JSONL log stays the source of truth):

```json
{
  "version": 1,
  "target": "runs",
  "where": {
    "status": ["finished", "failed"],
    "label": { "key": "env", "value": "prod" },
    "model": "gpt-x",
    "toolGlob": "write_*",
    "policyDecision": "deny",
    "since": "2027-01-01T00:00:00Z",
    "data": { "kind": "tool.call", "toolGlob": "write_*",
              "path": "$.args.path", "pattern": "\\.md$" }
  },
  "limit": 50
}
```

```bash
agent-ledger query --spec query.json            # {total, count, truncated, results, queryHash, …}
agent-ledger views save prod-denied --spec query.json --description "prod runs with a denial"
agent-ledger views list | show prod-denied | run prod-denied | remove prod-denied
agent-ledger query --view prod-denied
agent-ledger policy simulate --policy candidate.json --view prod-denied --md
# …or ad-hoc traffic selection:  policy simulate --query query.json
```

`target` is `runs` or `events`. Leaves in one `where` object are ANDed;
`anyOf` / `allOf` / `not` nest further `where` objects. Run leaves:
`status`, `nameContains`/`nameEquals`, `label`/`labels`, `runId`,
`parentRunId`, `minEvents`/`maxEvents`, `since`/`until` (run `createdAt`;
event `ts` for the events target), `updatedSince`/`updatedUntil`. Event
leaves: `kind`, `tool`/`toolGlob` (`*` glob, case-sensitive), `model` /
`modelContains` (`data.model` on `llm.request`/`llm.response`),
`policyDecision` (the *effective* decision — dry-run `wouldDecision`
counts), `textContains` (literal substring of the redacted data JSON),
`eventSince`/`eventUntil`, `seqMin`/`seqMax` (events target), and `data`
matchers (`path` + exactly one of `equals`/`contains`/`pattern`/`exists`,
same semantics as policy arg matchers and oracle `data-match`). For the
runs target each event leaf is its own EXISTS — `model` + `tool` may be
satisfied by different events — except a data matcher's optional
`kind`/`tool`/`toolGlob`, which bind to the event carrying the data.
For the events target, `status`/`nameContains`/`label(s)` describe the
event's run. `nameContains`/`textContains` are ASCII case-insensitive
(like the legacy `query runs|events` flags, which still work); the rest
are exact. Ordering is deterministic (`created-asc`/`created-desc`/
`name-asc` for runs, `ts-asc`/`ts-desc` for events, explicit
tie-breakers), and results carry `total` vs the `offset`/`limit` window
plus `truncated`.

Fail-closed, like the other specs: unknown fields, fields for the wrong
target, illegal enums/timestamps/regexes/paths all throw; an **empty
query is an error, never silently everything** — say `"all": true`
explicitly; `limit` must be 1..1000 and throws out-of-range instead of
clamping, so a saved view means exactly what it says. Zero matches is a
normal result (`total: 0`, exit 0). A missing index file is built on
first use and a stale one auto-refreshes — rebuild verifies every hash
chain, so a tampered run makes the query refuse (exit 1) and leaves the
previous index untouched rather than serving pre-tamper results. With
`autoRefresh: false` in the library, structured queries throw
`IndexStaleError` unless `allowStale` is passed explicitly.

**Saved views** live in `.agent-ledger/views.json` (next to `trust.json`;
`--views file` overrides). Saving validates the spec and pins its
`queryHash` (sha256 over the canonical spec); loading re-validates and
rejects a hand-edited file whose hash no longer matches. Saving over an
existing name is refused without `--force` (replacement preserves
`createdAt`) — a view name may be pinned in CI, so swapping its meaning
should be explicit. Unknown view names exit 1; usage/IO/bad-spec exit 2.
The console serves views read-only (`GET /api/views`, `/api/views/:name`,
`/api/views/:name/run`, plus a Saved views card); creating/removing
views stays in the CLI/library.

**Simulator traffic selection** is the point: `policy simulate --view
NAME` or `--query file` selects the run set through the index instead of
"all runs" (an events-target spec selects its distinct runs; the spec's
`limit` applies). Mixing selection with explicit runIds, or a selection
matching zero runs, is an error rather than a silent fallback — and the
report pins the selection (`source`, view name, `queryHash`, run ids) so
the evidence set is auditable. Library: `parseQuerySpec`, `queryHash`,
`LedgerIndex.queryStructured` / `selectRunIds`, `loadViewStore` /
`saveView` / `removeView` (also the `agent-ledger/query` subpath).

## Store doctor

`verify <runId>` answers for one run; **`agent-ledger doctor`** answers
for the whole store. It scans every run (hash chain, seq/runId integrity,
meta head/count/status agreement with the log, redaction profile ref in
`meta.json` vs `run.started`), flags unfinished runs and orphaned or
active append locks, checks the optional SQLite index (present? stale?
rows disagreeing with the JSONL truth — even behind a matching
fingerprint), validates `views.json` against its hash pins, and reports
disk usage (runs, events, total bytes, largest run).

Doctor is **read-only by construction**: it never constructs the store
or index (both create files), never repairs, deletes or auto-refreshes
anything, and a single bad run never stops the scan. Findings are graded
— corruption/tampering is an `error` (exit 1), an unfinished run, stale
lock or stale index is a `warning` (exit 0), absent optional pieces (no
index, no saved views, empty store) are `info` — and each finding carries
the concrete command to fix it, for you to run. `--json` for machines,
`--md` for PRs/incident notes. Library: `doctor(root)` /
`doctorToText` / `doctorToMarkdown` (also the `agent-ledger/doctor`
subpath). Honest boundary: doctor proves internal consistency; a chain
rewritten *and* re-meta'd consistently is only caught by an external
anchor — that is what attestation is for. The console exposes the same
report read-only at `GET /api/doctor` (an unhealthy store is a `200`
report with `ok: false`, not an HTTP error; there is no repair
endpoint) and shows the verdict plus findings by severity in its
Store health & stats panel.

## Crash recovery

Append writes the event line first, then rewrites `meta.json` — so a
writer killed mid-append leaves one of two shapes: **meta lag** (the
log holds fully-chained events meta does not claim yet) or a **torn
tail** (the final line is a partial write). **`agent-ledger recover
<runId>`** repairs exactly those two shapes and refuses everything
else unchanged: meta is advanced to the verified log head (status
follows a `run.finished` in the recovered tail), and torn bytes are
preserved byte-for-byte in a `recovery-torn-tail.seq<N>.log`
quarantine file in the run directory before the log is truncated to
the verified prefix — never silently dropped. The kept prefix must
verify end-to-end (seq, runId, prevHash, hash) and meta must be an
exact prefix of it before anything is written; mid-log corruption, a
broken chain, or meta *ahead* of the log (truncation / hand-editing —
recovery never rolls meta back, that would bless a truncation) are
refused with exit 1. `--dry-run` reports the repair and writes
nothing; `--json` for machines. Library: `store.recover(runId,
{dryRun})` returning a `RecoveryReport`.

Append itself now fails closed when meta and the log tail disagree:
seq/prevHash are allocated from meta, so appending onto a
crash-lagged log used to duplicate a seq and fork the hash chain
permanently. The guard reads only the log tail (expanding backwards
for large final events), so recording stays O(tail); it checks tail
agreement, not the whole chain — full-chain proof remains `verify` /
`doctor`, whose crash-shaped findings now point at `recover
--dry-run` first. `verify` also checks seq continuity, event runId,
and the full meta/event shape bundle import enforces (known status and
event kinds, object `data`, string-valued labels, parseable timestamps)
— a re-chained but malformed run no longer verifies, exports, signs, or
archives as if it were sound.

## Aggregate stats

**`agent-ledger stats`** aggregates the whole store, read-only like
doctor (it never constructs the store or index, so reading a missing
store does not create it, and one bad run never stops the scan):
runs by status, duration distribution (first `run.started` —
`fork.created` for forks — to last `run.finished`; min/median/mean/
p95/max plus buckets), events by kind, per-tool calls/results/
failures/denied with a failure rate over *recorded results* (`null`
when a tool has none — unknown, not 0%), `llm.request` counts by
recorded model, and an error ranking grouped by (kind, tool, recorded
message). `--since`/`--until` bound `meta.createdAt` inclusively over
whole runs; `--json` for machines, `--md` for PRs/incident notes.

Only fields the ledger actually records are aggregated, and every
partial denominator carries explicit coverage: runs without both a
start and a finish timestamp are excluded from the duration
distribution and counted by reason, tool events without a recorded
tool name are not attributed to an invented tool, and unreadable runs
(corrupt/missing meta or events) are excluded from every aggregate
and counted with reasons — never half-counted. There is no normalised
token-usage or cost field in ledger events (provider payloads nested
in `data.body` are not parsed), so stats reports neither instead of
inventing numbers (`coverage.notRecorded`). Library: `stats(root,
{since, until})` / `statsToText` / `statsToMarkdown` (also the
`agent-ledger/stats` subpath). Stats does not verify hash chains —
that is doctor's job. The console serves the same report read-only at
`GET /api/stats?since=ISO&until=ISO` (invalid bounds are a `400` with
the parser's message, never a `500`) and renders runs by status,
events, per-tool failure rates and the top-error ranking in its Store
health & stats panel; every data-derived string (tool names, recorded
error messages, doctor findings) is HTML-escaped before it reaches
the DOM, and a failed panel load shows the error instead of blank or
fabricated numbers.

## Run comparison

**`agent-ledger diff <a> <b>`** compares two recorded runs, read-only
like doctor/stats (comparing runs in a missing store reports
`run not found` without creating it). On top of the trajectory diff —
LCS alignment over the observable events (`tool.call`/`tool.result`/
`llm.request`/`llm.response`), first fork point, drift classes, signal
score — it reports a run-level summary of both sides (meta
name/status/labels, event and observable counts, duration, tool/LLM/
error counts), candidate-minus-baseline deltas, per-kind/tool/model
comparisons, label changes, the recorded fork relationship (same run,
direct fork either way with its `forkedAtSeq`, siblings, or none
recorded), and the **common prefix**: leading events with equal kind,
tool and payload, so a fork vs its parent shows exactly where the
copied prefix ends and `fork.created` diverges from whatever the
parent did next. JSON is the default output (a superset of the old
diff object — `identical`/`firstFork`/`entries`/`summary`/`signals`
stay top-level), `--text` for humans, `--md` for PRs, `--policy file`
to classify write drift by your policy, `--fail-on
fatal|warn|any|never` as the CI gate (default `fatal`).

Only recorded fields are compared, with the same honest boundaries as
stats: no token/cost figures (no normalised field records them),
duration from `run.started` (`fork.created` for forks) to the last
`run.finished` after it — an unfinished fork does not inherit its
parent's finish from the copied prefix — `null` with a named reason
when unusable, and meta/log disagreement surfaced as warnings rather
than normalised away. A missing or corrupt named run is an error,
never a half-report. Library: `compareRuns(root, a, b, {policy})` /
`comparisonToText` / `comparisonToMarkdown` (also the
`agent-ledger/diff` subpath). Comparison does not verify hash chains —
that is doctor's job.

## OTLP trace export

**`agent-ledger export <runId> run.otlp.json --format otlp`** writes the
run as an OpenTelemetry trace in OTLP/JSON encoding (`resourceSpans`
shape, hand-written, zero dependencies) for an OTel Collector, Jaeger
or Tempo. The run is the root span; paired tool calls, LLM turns and
approvals become child spans with their recorded timestamps, while
policy decisions, checkpoints and unpaired events are instant spans
marked `agent_ledger.instant=true` — a dangling call never gets an
invented duration. Errors, policy denials and denied approvals map to
`ERROR` status with the recorded message; a still-running run stays
`UNSET`. Trace/span IDs are deterministic (sha256 over runId + seq),
so re-exporting a run yields the same trace identity. Attributes are a
metadata whitelist (tool/model names, seq, decision, status codes,
error messages) — tool args, prompts and results are never exported,
and whitelisted strings pass the redactor again at export time. The
hash chain is verified first: a tampered run is refused (exit 1,
nothing written), and neither export format overwrites an existing
file without `--force`. Library: `exportOtlpTrace(store, runId)` /
`runToOtlpTrace(meta, events)` (`agent-ledger/otlp` subpath). See
[docs/otlp.md](docs/otlp.md). Structural compatibility with the
documented OTLP/JSON shape is test-asserted; not yet verified against
a live Collector/Jaeger/Tempo.

## Design notes & honest boundaries

- **JSONL first, SQLite as a derived index.** One line = one commit
  (WAL-like append), Git-reviewable, no native dependency. The hash chain
  gives tamper evidence. For fast cross-run queries, `agent-ledger index`
  builds an optional SQLite cache (`node:sqlite`, Node >= 22.5, lazily
  loaded — Node 20 keeps working without it); the JSONL log stays the
  source of truth, the index file is deletable, and rebuild refuses
  tampered runs instead of indexing them.
- **Frozen at the I/O boundary.** Replay does not snapshot the world behind
  a tool and does not claim absolute LLM determinism. A live model can still
  fork — that's exactly what diff is for. Parallel tool calls pair by
  `callId` (FIFO fallback) and replay as an atomic, order-insensitive batch.
- **Snapshots are verify-only (lite).** A checkpoint can prove the tree
  still matches what the agent saw (git HEAD + dirty hash, or an fs tree
  hash for non-git directories); it never restores or overwrites files.
- **Secrets never land on disk.** Redaction happens before append, with
  stable `[REDACTED:<hash8>]` placeholders so different tokens still diff.
- **Local-first means local.** The console binds `127.0.0.1`; nothing is
  uploaded. Sharing is explicit: export a replay bundle. Ledger strings
  are HTML-escaped before rendering and the console uses no inline
  event handlers (identifiers travel in escaped `data-id` attributes),
  so a crafted run/view/approval id cannot inject script into the page.
  The page is served with a nonce-only CSP (`script-src`/`style-src`
  `'nonce-…'`, fresh per response, `Cache-Control: no-store`) — no
  `'unsafe-inline'` anywhere.

See [docs/architecture.md](docs/architecture.md),
[docs/policy.md](docs/policy.md),
[docs/replay-bundle.md](docs/replay-bundle.md),
[docs/otlp.md](docs/otlp.md) and
[ROADMAP.md](ROADMAP.md).

## Status

`0.4.0` prepared on `main` (0.3 + 0.4 complete), first npm publish
pending Trusted Publishing setup — ledger,
MCP policy proxy (arg matchers / rate limits / dry-run), `wrapFetch` LLM
recorder, fork/resume/diff/bisect, replay bundles, web console (SSE live
tail, search, side-by-side diff), GitHub Action, CLI, multi-process append
locking, archival/compaction, optional SQLite index, git + filesystem
snapshot checkpoints, replay matrix, deterministic parallel tool-call
fan-out, policy impact simulator, signed attestation & trust store
(Ed25519 sign/verify, revocation, offline bundle verification),
run oracle & auto-bisect (good|bad|indeterminate invariants, first-bad
prefix by binary search), structured query & saved views over the SQLite
index (feeding simulator traffic selection and the console), versioned
redaction profiles (fingerprinted; simulator/attestation know exactly
what was hidden), whole-store doctor (read-only integrity check), aggregate stats
(read-only, coverage-labelled), run comparison (read-only diff with run
summaries, fork relationship and common prefix), console stats/doctor
panel (read-only `/api/stats` + `/api/doctor`, escaped rendering, no
inline handlers, nonce-only CSP), OTLP/JSON trace export
(`export --format otlp`, deterministic IDs, metadata-only attributes),
152 tests, CI. Built by the process in [docs/PROCESS.md](docs/PROCESS.md).
Not yet published to npm. Sibling projects exploring parts of this space:
[agent-forkpoint](https://github.com/guanyy07/agent-forkpoint) (record/replay
+ CI drift gate), [mcp-gatepost](https://github.com/guanyy07/mcp-gatepost)
(MCP policy proxy), [drift-linter](https://github.com/guanyy07/drift-linter),
[oss-signal-gate](https://github.com/guanyy07/oss-signal-gate).
agent-ledger converges those ideas into one platform; it is a new,
independent codebase.

## License

MIT
