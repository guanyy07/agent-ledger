# OTLP trace export

A recorded run can be exported as an [OpenTelemetry](https://opentelemetry.io/)
trace in OTLP/JSON encoding — the `resourceSpans` shape an OTel Collector,
Jaeger (via the Collector) or Tempo ingests — so a run recorded locally can
be inspected in the tracing tools you already run:

```bash
agent-ledger export <runId> run.otlp.json --format otlp
# then feed run.otlp.json to your Collector's file/otlp receiver,
# e.g. a filelog-style pipeline or `otelcol` with an otlphttp exporter
# pointed at Jaeger/Tempo. Exact wiring depends on your deployment.
```

`--format bundle` (the default) still exports a replay bundle; see
[replay-bundle.md](replay-bundle.md). Both formats refuse to overwrite an
existing file unless `--force` is passed, and both refuse a run whose hash
chain does not verify (exit 1, nothing written).

## Span model

- The **run is the root span** (named after the run); `run.started` /
  `run.finished` are span events on it. Root status is `OK` for a finished
  run, `ERROR` for a failed one, and `UNSET` while still running — a
  running run's root span ends at its last recorded event and carries
  `agent_ledger.run.status=running`.
- `tool.call`+`tool.result`, `llm.request`+`llm.response` and
  `approval.requested`+`approval.granted|denied` pair into **one child
  span each** with the recorded timestamps (tool pairing uses the same
  deterministic callId/FIFO rules as replay; LLM pairing is FIFO,
  approvals pair by `approvalId`). Span names look like
  `execute_tool read_file`, `llm.request gpt-x`, `approval write_file`.
- Everything else — policy decisions, checkpoints, notes, signals, and
  any unpaired start/end event — is an **instant span** (start == end)
  marked `agent_ledger.instant=true` / `agent_ledger.paired=false`, so a
  dangling call never gets an invented duration. Its status is `UNSET`
  (outcome unknown), never guessed.
- Status mapping: successful tool/LLM/approval spans are `OK`; tool
  errors, policy-denied calls, policy `deny` decisions, LLM
  error/HTTP ≥ 400 responses and denied approvals are `ERROR` with the
  recorded message. A policy `require_approval` decision is `UNSET`
  (decided later by a human); status follows the *enforced* decision,
  so a dry-run would-be deny does not mark the span `ERROR`.
- Clock skew (an end event timestamped before its start) is clamped to
  a zero-duration span and marked `agent_ledger.clock_skew=true`.

## Identity & timestamps

Trace and span IDs are deterministic — sha256 over the runId (and event
seq for children), truncated to the OTLP hex widths (32/16) — so
re-exporting the same run produces the same trace identity, and a fork
gets its own trace (its `parentRunId` is recorded as a root attribute).
Timestamps are unix-nanosecond strings computed with `BigInt`, preserving
sub-millisecond precision when the log carries it.

## Privacy

Attributes are a **whitelist of metadata**: tool/model/provider names,
event seq/kind, policy decision + reason, HTTP status, latency, labels,
recorded error messages. Tool arguments, prompts and results are never
exported. Ledger payloads were redacted before they were written to disk,
and whitelisted strings additionally pass through the built-in redactor
at export time, so even a hand-crafted imported log cannot smuggle a
secret-shaped string out through an error message. Still, treat a trace
file like any other export: tool names, labels and error messages are in
there by design.

## Library

```ts
import { exportOtlpTrace, runToOtlpTrace } from "agent-ledger/otlp";

const trace = exportOtlpTrace(store, runId); // verifies the chain first
// runToOtlpTrace(meta, events) is the pure converter underneath.
```

Zero dependencies: the OTLP/JSON structure is written by hand, no OTel
SDK is involved. Compatibility is asserted by structural tests against
the documented OTLP/JSON shape; it has not been verified against a live
Collector/Jaeger/Tempo deployment.
