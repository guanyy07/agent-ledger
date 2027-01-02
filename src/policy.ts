import { canonical } from "./hash.js";
import type { ArgMatcher, Policy, PolicyVerdict } from "./types.js";

/**
 * Least-privilege policy engine (the "gatepost" layer).
 * First matching rule wins; no match falls back to `policy.default`.
 * Decisions: allow | deny | require_approval.
 */

const WRITE_HINT = /(write|delete|remove|create|update|send|post|put|patch|exec|run|shell|move|rename|upload|publish|pay|transfer)/i;

export function isWriteTool(tool: string, policy?: Policy): boolean {
  // Array check matters: a string writeTools would substring-match.
  if (Array.isArray(policy?.writeTools) && policy.writeTools.includes(tool)) return true;
  return WRITE_HINT.test(tool);
}

/**
 * Glob where `*` matches any run of characters. Everything else is literal.
 * `[\s\S]*`, not `.*`: dot excludes line terminators, so a tool name
 * containing "\n" (e.g. "x\nshell") slipped past a `*shell*` deny rule
 * and fell through to the default decision.
 */
export function globMatch(pattern: string, value: string): boolean {
  const re = new RegExp("^" + pattern.split("*").map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[\\s\\S]*") + "$");
  return re.test(value);
}

/** Resolve `$.a.b[0].c` into args. Returns {found, value}; never walks prototypes. */
export function resolveArgPath(args: unknown, path: string): { found: boolean; value?: unknown } {
  if (!path.startsWith("$")) return { found: false };
  const parts = path.slice(1).match(/\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\["([^"]+)"\]/g) ?? [];
  if (path.length > 1 && parts.join("") !== path.slice(1)) return { found: false };
  let cur: unknown = args;
  for (const part of parts) {
    const key = part.startsWith(".") ? part.slice(1)
      : part.startsWith('["') ? part.slice(2, -2) : part.slice(1, -1);
    if (key === "__proto__" || key === "constructor" || key === "prototype") return { found: false };
    if (cur === null || typeof cur !== "object") return { found: false };
    if (Array.isArray(cur)) {
      const idx = Number(key);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return { found: false };
      cur = cur[idx];
    } else {
      if (!Object.prototype.hasOwnProperty.call(cur, key)) return { found: false };
      cur = (cur as Record<string, unknown>)[key];
    }
  }
  return { found: true, value: cur };
}

export function matchArg(args: Record<string, unknown>, m: ArgMatcher): boolean {
  const { found, value } = resolveArgPath(args, m.path);
  if (m.exists !== undefined && found !== m.exists) return false;
  if (!found) return m.exists === false && m.equals === undefined && m.contains === undefined && m.pattern === undefined;
  if (m.equals !== undefined && canonical(value) !== canonical(m.equals)) return false;
  if (m.contains !== undefined && !(typeof value === "string" && value.includes(m.contains))) return false;
  if (m.pattern !== undefined && !(typeof value === "string" && new RegExp(m.pattern).test(value))) return false;
  return true;
}

function verdict(policy: Policy, tool: string, decision: PolicyVerdict["decision"], ruleIndex: number, reason: string): PolicyVerdict {
  const base: PolicyVerdict = { decision, ruleIndex, reason, isWrite: isWriteTool(tool, policy) };
  // Only the literal boolean true disables enforcement: a truthy
  // non-boolean ("false", 1) from an unvalidated JS policy object must
  // not silently turn every verdict into allow. parsePolicy rejects
  // such policies outright; this keeps the enforcement point fail-closed
  // even for callers who bypass the parser.
  if (policy.dryRun === true) {
    return { ...base, decision: "allow", wouldDecision: decision, dryRun: true, reason: `[dry-run] would ${decision}: ${reason}` };
  }
  return base;
}

export function evaluatePolicy(policy: Policy, tool: string, args: Record<string, unknown> = {}): PolicyVerdict {
  const argJson = canonical(args);
  for (let i = 0; i < policy.rules.length; i++) {
    const rule = policy.rules[i];
    if (!globMatch(rule.tool, tool)) continue;
    if (rule.argContains !== undefined && !argJson.includes(rule.argContains)) continue;
    if (rule.argPattern !== undefined && !new RegExp(rule.argPattern).test(argJson)) continue;
    if (rule.argMatchers && !rule.argMatchers.every((m) => matchArg(args, m))) continue;
    return verdict(policy, tool, rule.decision, i, rule.reason ?? `matched rule #${i} (${rule.tool})`);
  }
  return verdict(policy, tool, policy.default ?? "allow", -1, `no rule matched; default=${policy.default ?? "allow"}`);
}

/**
 * Stateful policy engine: evaluatePolicy + rate limits.
 * Rate limits are per-process (documented boundary: multi-process
 * deployments need an external counter; the ledger records every verdict
 * so limits are auditable after the fact).
 */
export class PolicyEngine {
  private hits = new Map<string, number[]>();
  constructor(readonly policy: Policy, private now: () => number = Date.now) {}

  evaluate(tool: string, args: Record<string, unknown> = {}): PolicyVerdict {
    const v = evaluatePolicy(this.policy, tool, args);
    const effective = v.wouldDecision ?? v.decision;
    if (effective === "deny") return v;
    const rule = v.ruleIndex >= 0 ? this.policy.rules[v.ruleIndex] : undefined;
    const limits: Array<{ key: string; max: number; windowMs: number }> = [];
    if (rule?.rateLimit) limits.push({ key: `rule:${v.ruleIndex}`, ...rule.rateLimit });
    if (this.policy.rateLimit) limits.push({ key: "policy", ...this.policy.rateLimit });
    const t = this.now();
    for (const lim of limits) {
      const arr = (this.hits.get(lim.key) ?? []).filter((x) => t - x < lim.windowMs);
      this.hits.set(lim.key, arr);
      if (arr.length >= lim.max) {
        const denied = verdict(this.policy, tool, "deny", v.ruleIndex,
          `rate limit exceeded (${lim.max} per ${lim.windowMs}ms, ${lim.key})`);
        return { ...denied, rateLimited: true };
      }
    }
    for (const lim of limits) this.hits.get(lim.key)!.push(t);
    return v;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkRateLimit(limit: unknown, where: string): void {
  if (!isPlainObject(limit)
    || !Number.isInteger(limit.max) || (limit.max as number) <= 0
    || typeof limit.windowMs !== "number"
    || !Number.isFinite(limit.windowMs) || limit.windowMs <= 0) {
    throw new Error(`${where} rateLimit needs a positive integer max and positive windowMs`);
  }
}

/**
 * Parse + validate a policy file. Every field's type is checked, not
 * just decisions and regexes: malformed types used to fail *open* —
 * `dryRun: "false"` (truthy string) disabled enforcement entirely, and
 * a non-string `argContains`/`argPattern`/`contains` or a string
 * `exists` made a deny rule silently never match, dropping the call
 * through to the default (all reproduced before this check). A policy
 * that cannot be read exactly as written is refused, never guessed at.
 */
export function parsePolicy(json: string): Policy {
  const raw = JSON.parse(json) as Policy;
  if (!isPlainObject(raw) || !Array.isArray(raw.rules)) {
    throw new Error("policy must be an object with a rules array");
  }
  const valid = new Set(["allow", "deny", "require_approval"]);
  if (raw.default !== undefined && !valid.has(raw.default)) throw new Error(`invalid default decision: ${raw.default}`);
  if (raw.dryRun !== undefined && typeof raw.dryRun !== "boolean") {
    throw new Error(`policy dryRun must be a boolean, got ${JSON.stringify(raw.dryRun)}`);
  }
  if (raw.writeTools !== undefined
    && (!Array.isArray(raw.writeTools)
      || !raw.writeTools.every((t) => typeof t === "string"))) {
    throw new Error("policy writeTools must be an array of tool-name strings");
  }
  raw.rules.forEach((r, i) => {
    if (!isPlainObject(r)) throw new Error(`rule #${i}: must be an object`);
    if (typeof r.tool !== "string" || !r.tool) throw new Error(`rule #${i}: tool is required`);
    if (!valid.has(r.decision)) throw new Error(`rule #${i}: invalid decision ${r.decision}`);
    if (r.argContains !== undefined && typeof r.argContains !== "string") {
      throw new Error(`rule #${i}: argContains must be a string`);
    }
    if (r.argPattern !== undefined) {
      if (typeof r.argPattern !== "string") throw new Error(`rule #${i}: argPattern must be a string`);
      new RegExp(r.argPattern); // validate early
    }
    if (r.argMatchers !== undefined && !Array.isArray(r.argMatchers)) {
      throw new Error(`rule #${i}: argMatchers must be an array`);
    }
    for (const m of r.argMatchers ?? []) {
      if (!isPlainObject(m)) throw new Error(`rule #${i}: argMatcher must be an object`);
      if (typeof m.path !== "string" || !m.path.startsWith("$")) {
        throw new Error(`rule #${i}: argMatcher path must start with $`);
      }
      if (m.contains !== undefined && typeof m.contains !== "string") {
        throw new Error(`rule #${i}: argMatcher contains must be a string`);
      }
      if (m.pattern !== undefined) {
        if (typeof m.pattern !== "string") throw new Error(`rule #${i}: argMatcher pattern must be a string`);
        new RegExp(m.pattern);
      }
      if (m.exists !== undefined && typeof m.exists !== "boolean") {
        throw new Error(`rule #${i}: argMatcher exists must be a boolean`);
      }
    }
    if (r.reason !== undefined && typeof r.reason !== "string") {
      throw new Error(`rule #${i}: reason must be a string`);
    }
    if (r.rateLimit !== undefined) checkRateLimit(r.rateLimit, `rule #${i}:`);
  });
  if (raw.rateLimit !== undefined) checkRateLimit(raw.rateLimit, "policy");
  return raw;
}

/** A sensible starting point: reads flow, writes need a human, shell is denied. */
export const DEFAULT_POLICY: Policy = {
  default: "require_approval",
  rules: [
    { tool: "read_*", decision: "allow", reason: "read-only tools flow freely" },
    { tool: "list_*", decision: "allow" },
    { tool: "get_*", decision: "allow" },
    { tool: "search_*", decision: "allow" },
    { tool: "*shell*", decision: "deny", reason: "shell execution is denied by default policy" },
    { tool: "*exec*", decision: "deny", reason: "command execution is denied by default policy" },
    { tool: "write_*", decision: "require_approval", reason: "writes need a human" },
    { tool: "delete_*", decision: "require_approval", reason: "deletes need a human" },
  ],
};
