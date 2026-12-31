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

const SECRET_KEY = /(api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|authorization|bearer|private[_-]?key|credential|session[_-]?id|cookie)/i;
const SECRET_VALUE = /(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

/**
 * Redact secrets *before* anything reaches disk. Placeholders keep a short
 * hash suffix (`[REDACTED:ab12cd34]`) so two different tokens still diff as
 * different, without revealing either.
 */
export function redact(value: unknown, keyHint = ""): unknown {
  if (typeof value === "string") {
    if (SECRET_KEY.test(keyHint) || SECRET_VALUE.test(value)) {
      return `[REDACTED:${sha256(value).slice(0, 8)}]`;
    }
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => redact(v, keyHint));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redact(v, k);
    }
    return out;
  }
  return value;
}

/** True if a value still contains something that looks like a live secret. */
export function containsSecret(value: unknown): boolean {
  if (typeof value === "string") return SECRET_VALUE.test(value);
  if (Array.isArray(value)) return value.some(containsSecret);
  if (value !== null && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>).some(
      ([k, v]) => (SECRET_KEY.test(k) && typeof v === "string" && v.length > 0 && !v.startsWith("[REDACTED:")) || containsSecret(v),
    );
  }
  return false;
}
