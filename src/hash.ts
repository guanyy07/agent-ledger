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
// Value alternatives, by issuer prefix: OpenAI-style `sk-`, Stripe
// `sk_/rk_(live|test)_`, GitHub `gh[pousr]_` + fine-grained
// `github_pat_`, GitLab `glpat-`, Hugging Face `hf_`, npm `npm_`,
// PyPI `pypi-` (macaroons run long — the 50-char floor keeps package
// names like `pypi-some-package` readable), DigitalOcean `dop_v1_`,
// Google API keys `AIza…` (39 chars total), Slack `xox[baprs]-`, AWS
// access key ids `AKIA…`, and PEM private-key headers. Length floors
// sit well above the bare prefixes so ordinary words/identifiers that
// merely start alike (`hf_model`, `sk_live_demo`) stay readable.
export const DEFAULT_SECRET_VALUE_PATTERN =
  "(sk-[A-Za-z0-9_-]{16,}|(sk|rk)_(live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[0-9a-f]{32,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)";

const SECRET_KEY = new RegExp(DEFAULT_SECRET_KEY_PATTERN, "i");
const SECRET_VALUE = new RegExp(DEFAULT_SECRET_VALUE_PATTERN);

/**
 * Parameterised redaction core shared by the legacy `redact` and by
 * redaction profiles. Patterns must not use the `g`/`y` flags (stateful
 * `lastIndex`); profile parsing compiles without them.
 *
 * Redact secrets *before* anything reaches disk. Placeholders keep a short
 * hash suffix (`[REDACTED:ab12cd34]`) so two different tokens still diff as
 * different, without revealing either. A value under a key matching a key
 * pattern is replaced wholesale *whatever its type* — credential objects
 * (`{credentials: {user, pass}}`), numeric PINs/session ids and cookie
 * jars are secrets too, and recursing into them with the inner keys as
 * hints leaked them verbatim. Only values that cannot carry a secret
 * (null/undefined, booleans, empty object/array) stay readable under a
 * secret key, so metadata like `password_required: true` survives. A
 * string matching a value pattern is replaced wherever it appears,
 * including as an object key.
 */

/** True when `value` could carry secret material (see above). */
function carriesSecret(value: unknown): boolean {
  if (value === null || value === undefined || typeof value === "boolean") return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "object") return Object.keys(value).length > 0;
  return true; // string (even empty, as before), number, bigint, …
}

function placeholder(value: unknown): string {
  // Strings keep the historical hash input, so existing placeholders for
  // string secrets are unchanged. Other types hash their canonical form
  // (key-order independent); unhashable shapes (circular, …) still fail
  // closed with a fixed placeholder instead of leaking or crashing here.
  let input: string;
  if (typeof value === "string") input = value;
  else if (typeof value === "bigint") input = `bigint:${value}`;
  else {
    try { input = canonical(value); }
    catch { input = "agent-ledger:unhashable-secret"; }
  }
  return `[REDACTED:${sha256(input).slice(0, 8)}]`;
}

export function redactWithPatterns(
  value: unknown,
  keyPatterns: readonly RegExp[],
  valuePatterns: readonly RegExp[],
  keyHint = "",
): unknown {
  if (keyPatterns.some((re) => re.test(keyHint)) && carriesSecret(value)) {
    return placeholder(value);
  }
  if (typeof value === "string") {
    return valuePatterns.some((re) => re.test(value)) ? placeholder(value) : value;
  }
  if (Array.isArray(value)) return value.map((v) => redactWithPatterns(v, keyPatterns, valuePatterns, keyHint));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const key = valuePatterns.some((re) => re.test(k)) ? placeholder(k) : k;
      out[key] = redactWithPatterns(v, keyPatterns, valuePatterns, k);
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
      ([k, v]) => valuePatterns.some((re) => re.test(k))
        || (keyPatterns.some((re) => re.test(k)) && carriesSecret(v)
          && !(typeof v === "string" && (v.length === 0 || v.startsWith("[REDACTED:"))))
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
