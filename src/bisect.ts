import { diffRuns } from "./diff.js";
import type { LedgerEvent, Policy } from "./types.js";

/**
 * Bisect two *recorded* runs for the first drifting checkpoint.
 *
 * This binary-searches prefixes of the two event logs (deterministic,
 * offline — it never re-runs an agent, so non-determinism of live models
 * cannot flip the answer). Prefix identity is monotonic: once prefixes
 * drift, longer prefixes stay drifted. The result is the smallest prefix
 * length at which drift appears, i.e. the first fork, found in O(log n)
 * diffs instead of eyeballing a whole trajectory.
 */

export interface BisectResult {
  identical: boolean;
  /** Smallest prefix length (observable events) where drift appears. */
  firstDriftAt?: number;
  baselineSeq?: number;
  candidateSeq?: number;
  kind?: string;
  detail?: string;
  /** Number of prefix diffs evaluated (log-scale evidence). */
  probes: number;
}

const OBSERVABLE = new Set(["tool.call", "tool.result", "llm.request", "llm.response"]);

export function bisectRuns(baseline: LedgerEvent[], candidate: LedgerEvent[], policy?: Policy): BisectResult {
  const a = baseline.filter((e) => OBSERVABLE.has(e.kind));
  const b = candidate.filter((e) => OBSERVABLE.has(e.kind));
  const max = Math.max(a.length, b.length);
  let probes = 0;
  const driftAt = (n: number): boolean => {
    probes += 1;
    return !diffRuns(a.slice(0, n), b.slice(0, n), policy).identical;
  };
  if (max === 0 || !driftAt(max)) return { identical: true, probes };
  let lo = 1, hi = max; // invariant: drift at hi, no drift below lo
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (driftAt(mid)) hi = mid; else lo = mid + 1;
  }
  const diff = diffRuns(a.slice(0, lo), b.slice(0, lo), policy);
  const fork = diff.firstFork;
  return {
    identical: false,
    firstDriftAt: lo,
    baselineSeq: fork?.baselineSeq,
    candidateSeq: fork?.candidateSeq,
    kind: fork?.kind,
    detail: fork?.detail,
    probes,
  };
}
