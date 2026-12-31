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

Plus a **local web console** (run list, timeline, approval queue, diff) and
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
agent-ledger diff <a> <b> [--md] [--fail-on fatal|warn|any]
agent-ledger export <runId> <file> | import <file> [--as ID]
agent-ledger archive <runId> [--remove] | archives | restore <runId> [--as ID]
agent-ledger index | query runs|events [--tool T] [--kind K] [--label k=v] …
agent-ledger approvals | approve <id> | deny <id>
agent-ledger policy check <tool> [argsJson] [--policy file]
agent-ledger policy simulate [--policy candidate.json] [--baseline-policy old.json] [runId...] [--md] [--fail-on loosened|any-flip|inconclusive]
agent-ledger attest keygen | sign <runId> [--policy file] [--out file]
agent-ledger attest sign-bundle <bundle.json> [--attach --out file]
agent-ledger attest verify <runId> <attestation.json> [--trust file] [--allow-untrusted]
agent-ledger attest verify-bundle <bundle.json> [attestation.json]
agent-ledger trust add <publicKey.pem> [--label name] | list | remove <keyId> | revoke <keyId> [--reason text]
agent-ledger proxy [--policy file] [--name X] -- <mcp server command...>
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
refuses to fork if the tree no longer matches. The worktree itself is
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
carries `runId`, `headHash`, `eventCount`, `policyHash`, `signedAt`, `keyId`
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
  uploaded. Sharing is explicit: export a replay bundle.

See [docs/architecture.md](docs/architecture.md),
[docs/policy.md](docs/policy.md),
[docs/replay-bundle.md](docs/replay-bundle.md) and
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
(Ed25519 sign/verify, revocation, offline bundle verification), 72 tests, CI. Built by the process in [docs/PROCESS.md](docs/PROCESS.md).
Not yet published to npm. Sibling projects exploring parts of this space:
[agent-forkpoint](https://github.com/guanyy07/agent-forkpoint) (record/replay
+ CI drift gate), [mcp-gatepost](https://github.com/guanyy07/mcp-gatepost)
(MCP policy proxy), [drift-linter](https://github.com/guanyy07/drift-linter),
[oss-signal-gate](https://github.com/guanyy07/oss-signal-gate).
agent-ledger converges those ideas into one platform; it is a new,
independent codebase.

## License

MIT
