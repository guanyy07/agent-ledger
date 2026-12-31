import type { LedgerStore } from "./store.js";
import type { LedgerEvent } from "./types.js";

/**
 * Plugin/adapter surface: wrap plain functions into the ledger without
 * adopting a framework. Interceptors are observers only — they receive a
 * redacted copy after append and cannot veto or transform events, so the
 * fail-closed guarantees of policy/replay cannot be weakened by a plugin.
 */

export interface Interceptor {
  onEvent?: (event: LedgerEvent) => void;
}

export class Recorder {
  constructor(
    readonly store: LedgerStore,
    readonly runId: string,
    private interceptors: Interceptor[] = [],
  ) {}

  private emit(kind: Parameters<LedgerStore["append"]>[1], data: Record<string, unknown>, tool?: string): LedgerEvent {
    const event = this.store.append(this.runId, kind, data, tool);
    for (const i of this.interceptors) {
      try { i.onEvent?.(structuredClone(event)); } catch { /* observer must not break the agent */ }
    }
    return event;
  }

  checkpoint(label: string, data: Record<string, unknown> = {}): LedgerEvent {
    return this.emit("checkpoint", { label, ...data });
  }

  note(data: Record<string, unknown>): LedgerEvent {
    return this.emit("note", data);
  }

  /** Wrap a tool function: call + result (or error) land in the ledger. */
  wrapTool<A extends Record<string, unknown>, R>(name: string, fn: (args: A) => Promise<R> | R): (args: A) => Promise<R> {
    return async (args: A): Promise<R> => {
      const started = Date.now();
      this.emit("tool.call", { args }, name);
      try {
        const result = await fn(args);
        this.emit("tool.result", { result: result ?? null, latencyMs: Date.now() - started }, name);
        return result;
      } catch (err) {
        this.emit("tool.result", {
          result: { error: err instanceof Error ? err.message : String(err) },
          latencyMs: Date.now() - started,
        }, name);
        throw err;
      }
    };
  }

  /** Wrap an LLM call function (any SDK): request + response recorded. */
  wrapLlm<Req, Res>(fn: (req: Req) => Promise<Res>, meta: { provider?: string; model?: string } = {}): (req: Req) => Promise<Res> {
    return async (req: Req): Promise<Res> => {
      const started = Date.now();
      this.emit("llm.request", { ...meta, body: req as Record<string, unknown> });
      try {
        const res = await fn(req);
        this.emit("llm.response", { ...meta, body: res as Record<string, unknown>, latencyMs: Date.now() - started });
        return res;
      } catch (err) {
        this.emit("llm.response", { ...meta, error: err instanceof Error ? err.message : String(err), latencyMs: Date.now() - started });
        throw err;
      }
    };
  }
}
