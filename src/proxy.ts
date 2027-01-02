import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes } from "node:crypto";
import { PolicyEngine } from "./policy.js";
import type { LedgerStore } from "./store.js";
import type { Policy } from "./types.js";

/**
 * MCP stdio proxy (the "gatepost" interception layer).
 *
 * Sits between an MCP client (Claude Code / Codex / Cursor / …) and a real
 * MCP server, speaking newline-delimited JSON-RPC on both sides:
 *
 *   client ──stdin──▶ [agent-ledger proxy] ──stdin──▶ MCP server
 *          ◀─stdout──  policy + ledger   ◀─stdout──
 *
 * Every `tools/call` is evaluated against the policy and recorded in the
 * run ledger:
 *   allow             → forwarded, result recorded
 *   deny              → JSON-RPC error returned, never forwarded
 *   require_approval  → an approval request is queued in the store and the
 *                       call blocks until a human decides via the web
 *                       console / CLI (or the timeout expires → denied)
 * All other methods (initialize, tools/list, ping, …) pass through and
 * tools/list responses are recorded so schema drift is visible in diffs.
 */

export interface ProxyOptions {
  store: LedgerStore;
  runId: string;
  policy: Policy;
  /** Command + args of the downstream MCP server. */
  command: string;
  args?: string[];
  /** How long require_approval waits before failing closed. Default 120s. */
  approvalTimeoutMs?: number;
  /** Poll interval for approval decisions. Default 250ms. */
  approvalPollMs?: number;
  /** Injected for tests: decide approvals programmatically. */
  approvalHandler?: (tool: string, args: Record<string, unknown>) => Promise<boolean>;
  /** Streams for the client side; default process stdin/stdout. */
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  onStderr?: (chunk: string) => void;
}

interface JsonRpc { jsonrpc?: string; id?: number | string | null; method?: string; params?: Record<string, unknown>; result?: unknown; error?: unknown }

export class McpProxy {
  private child: ChildProcessWithoutNullStreams;
  private pending = new Map<number | string, { tool: string; startedAt: number }>();
  private bufferIn = "";
  private bufferOut = "";
  /** Serialises client-chunk handling; see the input listener below. */
  private clientQueue: Promise<void> = Promise.resolve();
  private opts: ProxyOptions;
  private engine: PolicyEngine;
  readonly stats = { allowed: 0, denied: 0, approved: 0, approvalDenied: 0, passthrough: 0, dryRunWouldBlock: 0 };

  constructor(opts: ProxyOptions) {
    this.opts = opts;
    this.engine = new PolicyEngine(opts.policy);
    this.child = spawn(opts.command, opts.args ?? [], { stdio: ["pipe", "pipe", "pipe"] });
    this.child.stderr.on("data", (d: Buffer) => (opts.onStderr ?? ((s: string) => process.stderr.write(s)))(d.toString()));
    this.child.stdout.on("data", (d: Buffer) => this.onServerData(d.toString()));
    const input = opts.input ?? process.stdin;
    // Chunks must be handled strictly in arrival order. Firing
    // onClientData per chunk without serialising let a later chunk
    // overtake an earlier one parked in waitApproval: an allowed
    // read_file sent after an approval-gated write_file was forwarded
    // to (and executed by) the server *before* the write was approved,
    // inverting the order the client sent them in (reproduced). The
    // price is head-of-line blocking while an approval is pending —
    // inherent to preserving order when approval gates forwarding.
    // A chunk that throws is logged and dropped (its messages were
    // not forwarded past the failure point), never allowed to poison
    // the queue or crash the proxy as an unhandled rejection.
    input.on("data", (d: Buffer | string) => {
      const chunk = d.toString();
      this.clientQueue = this.clientQueue
        .then(() => this.onClientData(chunk))
        .catch((err: unknown) => {
          const line = `agent-ledger proxy: dropping client chunk after error: ${err instanceof Error ? err.message : String(err)}\n`;
          (opts.onStderr ?? ((s: string) => process.stderr.write(s)))(line);
        });
    });
  }

  get childPid(): number | undefined { return this.child.pid; }

  close(): void { this.child.kill(); }

  waitExit(): Promise<number | null> {
    return new Promise((resolve) => this.child.on("exit", (code) => resolve(code)));
  }

  private sendToClient(msg: JsonRpc): void {
    (this.opts.output ?? process.stdout).write(JSON.stringify(msg) + "\n");
  }

  private sendToServer(msg: JsonRpc): void {
    this.child.stdin.write(JSON.stringify(msg) + "\n");
  }

  private async waitApproval(tool: string, args: Record<string, unknown>, reason: string): Promise<boolean> {
    const { store, runId } = this.opts;
    const id = `apr_${randomBytes(6).toString("hex")}`;
    store.createApproval({ id, runId, tool, args, reason });
    store.append(runId, "approval.requested", { approvalId: id, reason }, tool);
    if (this.opts.approvalHandler) {
      const granted = await this.opts.approvalHandler(tool, args);
      store.decideApproval(id, granted, "handler");
      return granted;
    }
    const deadline = Date.now() + (this.opts.approvalTimeoutMs ?? 120_000);
    const poll = this.opts.approvalPollMs ?? 250;
    while (Date.now() < deadline) {
      const req = store.listApprovals().find((a) => a.id === id);
      if (req && req.status !== "pending") return req.status === "granted";
      await new Promise((r) => setTimeout(r, poll));
    }
    // Fail closed on timeout.
    try { store.decideApproval(id, false, "timeout"); } catch { /* already decided */ }
    return false;
  }

  async handleClientMessage(msg: JsonRpc): Promise<void> {
    const { store, runId, policy } = this.opts;
    // A batch array (or any non-object) has no `method`, so it used to
    // fall into passthrough and reach the server with its tools/call
    // members never policy-checked or recorded. Fail closed instead:
    // nothing unexamined is forwarded.
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
      this.stats.denied += 1;
      this.sendToClient({ jsonrpc: "2.0", id: null,
        error: { code: -32600, message: "agent-ledger: batched/non-object JSON-RPC messages are not forwarded (policy cannot examine them)" } });
      return;
    }
    if (msg.method !== "tools/call") {
      this.stats.passthrough += 1;
      this.sendToServer(msg);
      return;
    }
    const params = (msg.params ?? {}) as { name?: unknown; arguments?: unknown };
    // Client-supplied name/arguments are untrusted shapes: a non-string
    // name or non-object arguments used to be recorded verbatim,
    // poisoning the run (verify/export/sign then refuse it forever).
    // Reject as invalid params, forward nothing, record the denial.
    if (typeof params.name !== "string" || params.name.length === 0
      || (params.arguments !== undefined
        && (typeof params.arguments !== "object" || params.arguments === null
          || Array.isArray(params.arguments)))) {
      this.stats.denied += 1;
      const why = "malformed tools/call params (name must be a non-empty string, arguments an object)";
      store.append(runId, "tool.result", { result: { error: why }, denied: true, malformed: true },
        typeof params.name === "string" ? params.name : undefined);
      this.sendToClient({ jsonrpc: "2.0", id: msg.id ?? null, error: { code: -32602, message: `agent-ledger: ${why}` } });
      return;
    }
    const tool = params.name;
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    const verdict = this.engine.evaluate(tool, args);
    if (verdict.dryRun && verdict.wouldDecision !== "allow") this.stats.dryRunWouldBlock += 1;
    store.append(runId, "tool.call", { args, isWrite: verdict.isWrite }, tool);
    store.append(runId, "policy.decision", {
      decision: verdict.decision, ruleIndex: verdict.ruleIndex, reason: verdict.reason,
      ...(verdict.wouldDecision ? { wouldDecision: verdict.wouldDecision, dryRun: true } : {}),
      ...(verdict.rateLimited ? { rateLimited: true } : {}),
    }, tool);

    let allowed = verdict.decision === "allow";
    if (verdict.decision === "require_approval") {
      allowed = await this.waitApproval(tool, args, verdict.reason);
      if (allowed) this.stats.approved += 1; else this.stats.approvalDenied += 1;
    }
    if (!allowed) {
      this.stats.denied += 1;
      const why = verdict.decision === "deny" ? `denied by policy: ${verdict.reason}` : `approval not granted: ${verdict.reason}`;
      store.append(runId, "tool.result", { result: { error: why }, denied: true }, tool);
      this.sendToClient({ jsonrpc: "2.0", id: msg.id ?? null, error: { code: -32001, message: `agent-ledger: ${why}` } });
      return;
    }
    this.stats.allowed += 1;
    if (msg.id !== undefined && msg.id !== null) this.pending.set(msg.id, { tool, startedAt: Date.now() });
    this.sendToServer(msg);
  }

  private async onClientData(chunk: string): Promise<void> {
    this.bufferIn += chunk;
    let idx: number;
    while ((idx = this.bufferIn.indexOf("\n")) >= 0) {
      const line = this.bufferIn.slice(0, idx).trim();
      this.bufferIn = this.bufferIn.slice(idx + 1);
      if (!line) continue;
      let msg: JsonRpc;
      try { msg = JSON.parse(line) as JsonRpc; }
      catch {
        // Not JSON: forwarding it raw would hand the server bytes the
        // policy layer never examined (a lenient downstream parser is
        // all a bypass needs). JSON-RPC parse error, nothing forwarded.
        this.stats.denied += 1;
        this.sendToClient({ jsonrpc: "2.0", id: null,
          error: { code: -32700, message: "agent-ledger: unparseable message not forwarded" } });
        continue;
      }
      await this.handleClientMessage(msg);
    }
  }

  private onServerData(chunk: string): void {
    this.bufferOut += chunk;
    let idx: number;
    while ((idx = this.bufferOut.indexOf("\n")) >= 0) {
      const line = this.bufferOut.slice(0, idx).trim();
      this.bufferOut = this.bufferOut.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line) as JsonRpc;
        // JSON-RPC ids are per-direction: a server->client *request*
        // (sampling/createMessage, elicitation/create, roots/list, …)
        // carries an id from the server's own id space, which routinely
        // collides with the client's small integer ids. Only a message
        // with no `method` is a response to a client request — treating
        // a sampling request whose id matched a pending tools/call as
        // that call's result recorded `tool.result: null`, dropped the
        // real result when it arrived, and left replay/resume believing
        // the call had completed with a null result (reproduced).
        // Server requests/notifications are forwarded untouched below.
        const isResponse = msg.method === undefined;
        if (isResponse && msg.id !== undefined && msg.id !== null && this.pending.has(msg.id)) {
          const { tool, startedAt } = this.pending.get(msg.id)!;
          this.pending.delete(msg.id);
          this.opts.store.append(this.opts.runId, "tool.result",
            { result: msg.result ?? msg.error ?? null, latencyMs: Date.now() - startedAt }, tool);
        } else if (isResponse && msg.result && typeof msg.result === "object" && "tools" in (msg.result as Record<string, unknown>)) {
          const tools = (msg.result as { tools: Array<{ name: string }> }).tools;
          this.opts.store.append(this.opts.runId, "note", { toolsList: tools.map((t) => t.name) });
        }
      } catch { /* non-JSON from server: forward untouched */ }
      (this.opts.output ?? process.stdout).write(line + "\n");
    }
  }
}
