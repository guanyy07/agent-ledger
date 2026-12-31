import { canonical } from "./hash.js";
import type { ArgMatcher, Policy, PolicyVerdict } from "./types.js";

/**
 * Least-privilege policy engine (the "gatepost" layer).
 * First matching rule wins; no match falls back to `policy.default`.
 * Decisions: allow | deny | require_approval.
 */

const WRITE_HINT = /(write|delete|remove|create|update|send|post|put|patch|exec|run|shell|move|rename|upload|publish|pay|transfer)/i;

export function isWriteTool(tool: string, policy?: Policy): boolean {
  if (policy?.writeTools?.includes(tool)) return true;
  return WRITE_HINT.test(tool);
}

/** Glob where `*` matches any run of characters. Everything else is literal. */
export function globMatch(pattern: string, value: string): boolean {
  const re = new RegExp("^" + pattern.split("*").map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$");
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
  if (policy.dryRun) {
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

export function parsePolicy(json: string): Policy {
  const raw = JSON.parse(json) as Policy;
  if (!raw || !Array.isArray(raw.rules)) throw new Error("policy must be an object with a rules array");
  const valid = new Set(["allow", "deny", "require_approval"]);
  if (raw.default !== undefined && !valid.has(raw.default)) throw new Error(`invalid default decision: ${raw.default}`);
  raw.rules.forEach((r, i) => {
    if (typeof r.tool !== "string" || !r.tool) throw new Error(`rule #${i}: tool is required`);
    if (!valid.has(r.decision)) throw new Error(`rule #${i}: invalid decision ${r.decision}`);
    if (r.argPattern !== undefined) new RegExp(r.argPattern); // validate early
    for (const m of r.argMatchers ?? []) {
      if (!m.path?.startsWith("$")) throw new Error(`rule #${i}: argMatcher path must start with $`);
      if (m.pattern !== undefined) new RegExp(m.pattern);
    }
    if (r.rateLimit && (!(r.rateLimit.max > 0) || !(r.rateLimit.windowMs > 0))) {
      throw new Error(`rule #${i}: rateLimit needs positive max and windowMs`);
    }
  });
  if (raw.rateLimit && (!(raw.rateLimit.max > 0) || !(raw.rateLimit.windowMs > 0))) {
    throw new Error("policy rateLimit needs positive max and windowMs");
  }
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
