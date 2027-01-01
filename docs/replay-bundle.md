# Replay bundles

A replay bundle is one JSON file containing a whole run — meta, the full
event log, and optionally the policy that governed it:

```bash
agent-ledger export <runId> bug-report.bundle.json
# …attach it to an issue / PR…
agent-ledger import bug-report.bundle.json          # verifies, then imports
agent-ledger import bug-report.bundle.json --as run_copy   # if the id exists
```

Format:

```json
{
  "format": "agent-ledger/replay-bundle",
  "version": 1,
  "exportedAt": "2026-12-31T04:29:46.000Z",
  "meta":   { "runId": "run_…", "name": "…", "eventCount": 8, "headHash": "…" },
  "events": [ { "seq": 0, "kind": "run.started", "prevHash": "genesis", "hash": "…" } ],
  "policy": { "default": "require_approval", "rules": [] },
  "bundleHash": "sha256 over canonical {meta, events}"
}
```

Guarantees:
- Export refuses a run whose hash chain does not verify.
- Import recomputes `bundleHash` and rejects modified bundles, then
  validates the meta/event shapes and the source hash chain (contiguous
  seq, `prevHash`/`hash` linkage, meta `eventCount`/`headHash` agreeing
  with the log) before writing anything — a recomputed `bundleHash`
  alone cannot smuggle in a malformed meta or launder a broken chain.
  Only then does it re-chain events under the (possibly new) run id and
  verify again; a failed import leaves no half-imported run behind.
- Events were redacted before they were ever written, so bundles do not
  carry live secrets — still, review a bundle before sharing it publicly;
  prompts and file contents are in there by design.
