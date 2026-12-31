import type { LedgerStore } from "./store.js";

/**
 * wrapFetch recorder: LLM turns into the same ledger.
 *
 * Wraps a fetch implementation (global fetch by default) and records
 * OpenAI-compatible / Anthropic request+response pairs as llm.request /
 * llm.response events. Streaming (SSE) responses are passed through with
 * pull semantics — the caller drives consumption, chunk boundaries are
 * preserved in the recorded event, and aborting the caller stream stops
 * upstream generation instead of letting it bill in the background.
 * Non-LLM requests pass through untouched. Recording failures never break
 * the caller's request (the ledger append is best-effort after the fact,
 * except request recording which is synchronous and redacted by the store).
 */

export interface WrapFetchOptions {
  store: LedgerStore;
  runId: string;
  /** Underlying fetch; defaults to globalThis.fetch. */
  fetchImpl?: typeof fetch;
  /** Only record URLs containing one of these substrings. Default: LLM-ish paths. */
  include?: string[];
}

const LLM_HINT = /(chat\/completions|responses|messages|generateContent|completions)/;

export function detectProvider(url: string, body: unknown): "openai" | "anthropic" | "unknown" {
  if (/anthropic\.com|\/messages(\?|$)/.test(url)) return "anthropic";
  if (/openai\.com|chat\/completions|\/responses(\?|$)/.test(url)) return "openai";
  const b = body as Record<string, unknown> | null;
  if (b && typeof b === "object" && "max_tokens" in b && "messages" in b && !("temperature" in b && "stream_options" in b)) return "anthropic";
  return "unknown";
}

function parseBody(init?: RequestInit): unknown {
  if (!init?.body || typeof init.body !== "string") return undefined;
  try { return JSON.parse(init.body); } catch { return init.body; }
}

/** Split an SSE text into its raw event blocks, boundaries preserved. */
export function splitSseChunks(text: string): string[] {
  if (!text) return [];
  const parts = text.split(/\n\n+/);
  return parts.filter((p) => p.trim().length > 0);
}

export function wrapFetch(opts: WrapFetchOptions): typeof fetch {
  const impl = opts.fetchImpl ?? globalThis.fetch;
  const include = opts.include;
  return async (input: Parameters<typeof fetch>[0], init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const isLlm = method === "POST" && (include ? include.some((s) => url.includes(s)) : LLM_HINT.test(url));
    if (!isLlm) return impl(input, init);

    const body = parseBody(init);
    const provider = detectProvider(url, body);
    const model = (body as Record<string, unknown> | undefined)?.model;
    const started = Date.now();
    opts.store.append(opts.runId, "llm.request", {
      provider, url: url.split("?")[0], model: typeof model === "string" ? model : undefined,
      body: body ?? null, stream: Boolean((body as Record<string, unknown> | undefined)?.stream),
    });

    let res: Response;
    try {
      res = await impl(input, init);
    } catch (err) {
      opts.store.append(opts.runId, "llm.response", {
        provider, status: 0, error: err instanceof Error ? err.message : String(err),
        latencyMs: Date.now() - started,
      });
      throw err;
    }

    const contentType = res.headers.get("content-type") ?? "";
    const isSse = contentType.includes("text/event-stream");
    if (!isSse || !res.body) {
      // Clone so the caller still gets an untouched body.
      let payload: unknown = null;
      try {
        const text = await res.clone().text();
        try { payload = JSON.parse(text); } catch { payload = text.slice(0, 8192); }
      } catch { /* body unreadable: record status only */ }
      opts.store.append(opts.runId, "llm.response", {
        provider, status: res.status, body: payload, latencyMs: Date.now() - started,
      });
      return res;
    }

    // Streaming: pull passthrough preserving chunk boundaries.
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const chunks: string[] = [];
    let aborted = false;
    const stream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read();
          if (done) {
            const tail = decoder.decode();
            if (tail) chunks.push(tail);
            opts.store.append(opts.runId, "llm.response", {
              provider, status: res.status, stream: true,
              chunks: splitSseChunks(chunks.join("")),
              latencyMs: Date.now() - started,
            });
            controller.close();
            return;
          }
          chunks.push(decoder.decode(value, { stream: true }));
          controller.enqueue(value);
        } catch (err) {
          opts.store.append(opts.runId, "llm.response", {
            provider, status: res.status, stream: true, aborted,
            chunks: splitSseChunks(chunks.join("")),
            error: err instanceof Error ? err.message : String(err),
            latencyMs: Date.now() - started,
          });
          controller.error(err);
        }
      },
      async cancel(reason) {
        aborted = true;
        opts.store.append(opts.runId, "llm.response", {
          provider, status: res.status, stream: true, aborted: true,
          chunks: splitSseChunks(chunks.join("")),
          latencyMs: Date.now() - started,
        });
        await reader.cancel(reason).catch(() => undefined);
      },
    });
    return new Response(stream, { status: res.status, statusText: res.statusText, headers: res.headers });
  };
}
