import { canonical } from "./hash.js";
import type { Policy, PolicyVerdict } from "./types.js";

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

export function evaluatePolicy(policy: Policy, tool: string, args: Record<string, unknown> = {}): PolicyVerdict {
  const argJson = canonical(args);
  for (let i = 0; i < policy.rules.length; i++) {
    const rule = policy.rules[i];
    if (!globMatch(rule.tool, tool)) continue;
    if (rule.argContains !== undefined && !argJson.includes(rule.argContains)) continue;
    if (rule.argPattern !== undefined && !new RegExp(rule.argPattern).test(argJson)) continue;
    return {
      decision: rule.decision,
      ruleIndex: i,
      reason: rule.reason ?? `matched rule #${i} (${rule.tool})`,
      isWrite: isWriteTool(tool, policy),
    };
  }
  return {
    decision: policy.default ?? "allow",
    ruleIndex: -1,
    reason: `no rule matched; default=${policy.default ?? "allow"}`,
    isWrite: isWriteTool(tool, policy),
  };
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
  });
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
