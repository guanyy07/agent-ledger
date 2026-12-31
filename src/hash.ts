import { createHash } from "node:crypto";

/** Deterministic JSON: object keys sorted recursively. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
}

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function hashValue(value: unknown): string {
  return sha256(canonical(value));
}

/**
 * The built-in redaction rules, as regex *sources*. This is the single
 * definition: `redact`/`containsSecret` compile them directly, and
 * `DEFAULT_REDACTION_PROFILE` in redaction.ts is built from the same
 * strings, so the default profile can never drift from the legacy
 * behaviour. Key patterns are matched case-insensitively; value patterns
 * are case-sensitive (see redaction.ts).
 */
export const DEFAULT_SECRET_KEY_PATTERN =
  "(api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|authorization|bearer|private[_-]?key|credential|session[_-]?id|cookie)";
export const DEFAULT_SECRET_VALUE_PATTERN =
  "(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)";

const SECRET_KEY = new RegExp(DEFAULT_SECRET_KEY_PATTERN, "i");
const SECRET_VALUE = new RegExp(DEFAULT_SECRET_VALUE_PATTERN);

/**
 * Parameterised redaction core shared by the legacy `redact` and by
 * redaction profiles. Patterns must not use the `g`/`y` flags (stateful
 * `lastIndex`); profile parsing compiles without them.
 *
 * Redact secrets *before* anything reaches disk. Placeholders keep a short
 * hash suffix (`[REDACTED:ab12cd34]`) so two different tokens still diff as
 * different, without revealing either. A string is replaced wholesale when
 * its key matches a key pattern or its content matches a value pattern.
 */
export function redactWithPatterns(
  value: unknown,
  keyPatterns: readonly RegExp[],
  valuePatterns: readonly RegExp[],
  keyHint = "",
): unknown {
  if (typeof value === "string") {
    if (keyPatterns.some((re) => re.test(keyHint)) || valuePatterns.some((re) => re.test(value))) {
      return `[REDACTED:${sha256(value).slice(0, 8)}]`;
    }
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => redactWithPatterns(v, keyPatterns, valuePatterns, keyHint));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactWithPatterns(v, keyPatterns, valuePatterns, k);
    }
    return out;
  }
  return value;
}

/** Parameterised `containsSecret` core; see `redactWithPatterns`. */
export function containsSecretWithPatterns(
  value: unknown,
  keyPatterns: readonly RegExp[],
  valuePatterns: readonly RegExp[],
): boolean {
  if (typeof value === "string") return valuePatterns.some((re) => re.test(value));
  if (Array.isArray(value)) return value.some((v) => containsSecretWithPatterns(v, keyPatterns, valuePatterns));
  if (value !== null && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>).some(
      ([k, v]) => (keyPatterns.some((re) => re.test(k)) && typeof v === "string" && v.length > 0 && !v.startsWith("[REDACTED:"))
        || containsSecretWithPatterns(v, keyPatterns, valuePatterns),
    );
  }
  return false;
}

/** Redact with the built-in rules — exactly the default redaction profile. */
export function redact(value: unknown, keyHint = ""): unknown {
  return redactWithPatterns(value, [SECRET_KEY], [SECRET_VALUE], keyHint);
}

/** True if a value still contains something that looks like a live secret. */
export function containsSecret(value: unknown): boolean {
  return containsSecretWithPatterns(value, [SECRET_KEY], [SECRET_VALUE]);
}
