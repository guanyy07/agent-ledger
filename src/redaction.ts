import {
  DEFAULT_SECRET_KEY_PATTERN, DEFAULT_SECRET_VALUE_PATTERN,
  containsSecretWithPatterns, hashValue, redactWithPatterns,
} from "./hash.js";

/**
 * Redaction profiles (ROADMAP 0.5).
 *
 * Redaction used to be two hardcoded regexes: effective, but invisible —
 * a reader of a run (the simulator, an attestation verifier, a human)
 * could not tell *exactly* what had been hidden before disk, so
 * "inconclusive because redacted" was as precise as it got. A redaction
 * profile makes the rules explicit, versioned data:
 *
 *   { version: 1, name: "default",
 *     secretKeyPatterns: ["(api[_-]?key|…)"],       // matched case-insensitively
 *     secretValuePatterns: ["(sk-[A-Za-z0-9_-]{16,}|…)"] }  // case-sensitive
 *
 * Every run created by this build records its full normalised profile in
 * `meta.json` (`meta.redaction = { profile, fingerprint }`) and a compact
 * reference `{ name, version, fingerprint }` in its `run.started` event.
 * The fingerprint is sha256 over the canonical profile, so any change to
 * the rules changes the fingerprint; appends re-validate the stored
 * profile against its fingerprint and fail closed on mismatch instead of
 * silently falling back to weaker rules. The simulator reports each
 * run's profile reference and attestations sign the fingerprint, so both
 * know exactly what was hidden.
 *
 * `DEFAULT_REDACTION_PROFILE` is built from the same pattern strings the
 * legacy `redact()` compiles (see hash.ts), so the default behaviour is
 * byte-for-byte what it was before profiles existed. Runs recorded before
 * profiles (no `meta.redaction`) were redacted by those same hardcoded
 * rules; they keep appending under the default profile and are reported
 * as `legacy-default` — inferred, not recorded, and labelled as such.
 *
 * Fail-closed parsing, mirroring policy/oracle/attestation: unknown
 * fields, wrong version, empty name, non-array patterns, invalid regexes
 * and out-of-bounds sizes all throw. A profile with no patterns at all
 * (redacts nothing) is refused — that is almost certainly a typo, and
 * the safe direction is to say so. Patterns that match the empty string
 * are refused too (they would redact every string). Pattern sources are
 * trusted local configuration, like policy regexes: length/count bounds
 * limit accidents, but a deliberately pathological regex can still be
 * slow — only load profiles you wrote or reviewed.
 */

export interface RedactionProfile {
  version: 1;
  name: string;
  /** Regex sources matched (case-insensitively) against object keys. */
  secretKeyPatterns: string[];
  /** Regex sources matched (case-sensitively) against string values. */
  secretValuePatterns: string[];
}

/** Compact, loggable identity of a profile. The fingerprint pins the rules. */
export interface RedactionProfileRef {
  name: string;
  version: 1;
  fingerprint: string;
}

/** What a run's meta stores: the full profile plus its fingerprint. */
export interface RedactionRecord {
  profile: RedactionProfile;
  fingerprint: string;
}

/** Bounds: generous for real rule sets, small enough to catch accidents. */
export const REDACTION_NAME_MAX = 64;
export const REDACTION_PATTERNS_MAX = 32;
export const REDACTION_PATTERN_MAX_LENGTH = 512;

const FINGERPRINT_RE = /^[0-9a-f]{64}$/;

/**
 * The built-in rules as a profile. Exactly equivalent to the legacy
 * hardcoded `redact()`/`containsSecret()` — same pattern strings, same
 * flags (keys case-insensitive, values case-sensitive).
 */
export const DEFAULT_REDACTION_PROFILE: RedactionProfile = {
  version: 1,
  name: "default",
  secretKeyPatterns: [DEFAULT_SECRET_KEY_PATTERN],
  secretValuePatterns: [DEFAULT_SECRET_VALUE_PATTERN],
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function parsePatterns(raw: unknown, field: string, flags: string): string[] {
  if (!Array.isArray(raw)) {
    throw new Error(`redaction profile ${field} must be an array of regex strings`);
  }
  if (raw.length > REDACTION_PATTERNS_MAX) {
    throw new Error(`redaction profile ${field} has ${raw.length} patterns (max ${REDACTION_PATTERNS_MAX})`);
  }
  const seen = new Set<string>();
  return raw.map((p, i) => {
    if (typeof p !== "string" || p.length === 0) {
      throw new Error(`redaction profile ${field}[${i}] must be a non-empty regex string`);
    }
    if (p.length > REDACTION_PATTERN_MAX_LENGTH) {
      throw new Error(`redaction profile ${field}[${i}] is ${p.length} chars (max ${REDACTION_PATTERN_MAX_LENGTH})`);
    }
    if (seen.has(p)) throw new Error(`redaction profile ${field} contains a duplicate pattern: ${p}`);
    seen.add(p);
    let re: RegExp;
    try {
      re = new RegExp(p, flags);
    } catch (err) {
      throw new Error(`redaction profile ${field}[${i}] is not a valid regex: ${p} (${err instanceof Error ? err.message : String(err)})`);
    }
    if (re.test("")) {
      throw new Error(`redaction profile ${field}[${i}] matches the empty string and would redact everything: ${p}`);
    }
    return p;
  });
}

/**
 * Parse + strictly validate a redaction profile (object or JSON string).
 * Returns a normalised copy — fresh arrays, exactly the four known
 * fields — so what gets stored/fingerprinted is canonical regardless of
 * input field order or extra whitespace. Throws on anything malformed;
 * never guesses, never partially honours.
 */
export function parseRedactionProfile(input: unknown): RedactionProfile {
  const raw: unknown = typeof input === "string" ? JSON.parse(input) : input;
  if (!isRecord(raw)) throw new Error("redaction profile must be a JSON object");
  for (const k of Object.keys(raw)) {
    if (!["version", "name", "secretKeyPatterns", "secretValuePatterns"].includes(k)) {
      throw new Error(`redaction profile: unknown field "${k}" (refusing to ignore it)`);
    }
  }
  if (raw.version !== 1) {
    throw new Error(`unsupported redaction profile version: ${String(raw.version)} (this build reads 1)`);
  }
  if (typeof raw.name !== "string" || raw.name.trim().length === 0) {
    throw new Error("redaction profile name must be a non-empty string");
  }
  if (raw.name !== raw.name.trim() || /[\u0000-\u001f\u007f]/.test(raw.name)) {
    throw new Error("redaction profile name must not have surrounding whitespace or control characters");
  }
  if (raw.name.length > REDACTION_NAME_MAX) {
    throw new Error(`redaction profile name is ${raw.name.length} chars (max ${REDACTION_NAME_MAX})`);
  }
  const secretKeyPatterns = parsePatterns(raw.secretKeyPatterns, "secretKeyPatterns", "i");
  const secretValuePatterns = parsePatterns(raw.secretValuePatterns, "secretValuePatterns", "");
  if (secretKeyPatterns.length + secretValuePatterns.length === 0) {
    throw new Error("redaction profile has no patterns — it would redact nothing (refusing; add rules or use the default profile)");
  }
  // A profile must not hide its own identity: the { name, version,
  // fingerprint } ref is recorded in run.started through the same
  // redaction path as everything else, so rules matching those fields
  // (or the profile's own name) would destroy the very record that says
  // what was hidden.
  const keyRes = secretKeyPatterns.map((p) => new RegExp(p, "i"));
  for (const field of ["redaction", "name", "version", "fingerprint"]) {
    if (keyRes.some((re) => re.test(field))) {
      throw new Error(`redaction profile secretKeyPatterns match "${field}" — a profile must not redact its own recorded identity`);
    }
  }
  if (secretValuePatterns.some((p) => new RegExp(p).test(raw.name as string))) {
    throw new Error("redaction profile secretValuePatterns match its own name — a profile must not redact its own recorded identity");
  }
  return { version: 1, name: raw.name, secretKeyPatterns, secretValuePatterns };
}

/**
 * sha256 over the canonical (key-sorted) normalised profile. Input field
 * order is irrelevant; pattern order is part of the identity, so
 * reordering rules is a different profile with a different fingerprint.
 */
export function redactionFingerprint(profile: RedactionProfile): string {
  return hashValue(parseRedactionProfile(profile));
}

/** `{ name, version, fingerprint }` — what `run.started` and reports carry. */
export function profileRef(profile: RedactionProfile): RedactionProfileRef {
  const parsed = parseRedactionProfile(profile);
  return { name: parsed.name, version: 1, fingerprint: hashValue(parsed) };
}

/** The record stored in run meta: normalised profile + its fingerprint. */
export function redactionRecord(profile: RedactionProfile): RedactionRecord {
  const parsed = parseRedactionProfile(profile);
  return { profile: parsed, fingerprint: hashValue(parsed) };
}

/**
 * Validate a stored `{ profile, fingerprint }` record (from run meta or a
 * bundle). The profile must parse strictly *and* hash to the stored
 * fingerprint — a hand-edited meta whose rules no longer match its
 * fingerprint throws here, so callers fail closed instead of redacting
 * with silently weakened rules.
 */
export function parseRedactionRecord(input: unknown): RedactionRecord {
  if (!isRecord(input)) throw new Error("redaction record must be an object { profile, fingerprint }");
  for (const k of Object.keys(input)) {
    if (!["profile", "fingerprint"].includes(k)) {
      throw new Error(`redaction record: unknown field "${k}" (refusing to ignore it)`);
    }
  }
  const profile = parseRedactionProfile(input.profile);
  if (typeof input.fingerprint !== "string" || !FINGERPRINT_RE.test(input.fingerprint)) {
    throw new Error("redaction record fingerprint must be a sha256 hex digest");
  }
  const fingerprint = hashValue(profile);
  if (fingerprint !== input.fingerprint) {
    throw new Error(
      `redaction profile fingerprint mismatch: stored ${input.fingerprint.slice(0, 12)}…, ` +
      `profile hashes to ${fingerprint.slice(0, 12)}… (meta was hand-edited; refusing to redact with unverified rules)`);
  }
  return { profile, fingerprint };
}

/** Validate a `{ name, version, fingerprint }` reference (e.g. from run.started). */
export function parseRedactionProfileRef(input: unknown): RedactionProfileRef {
  if (!isRecord(input)) throw new Error("redaction profile ref must be an object { name, version, fingerprint }");
  for (const k of Object.keys(input)) {
    if (!["name", "version", "fingerprint"].includes(k)) {
      throw new Error(`redaction profile ref: unknown field "${k}" (refusing to ignore it)`);
    }
  }
  if (input.version !== 1) {
    throw new Error(`unsupported redaction profile ref version: ${String(input.version)} (this build reads 1)`);
  }
  if (typeof input.name !== "string" || input.name.trim().length === 0 || input.name.length > REDACTION_NAME_MAX) {
    throw new Error("redaction profile ref name must be a non-empty string");
  }
  if (typeof input.fingerprint !== "string" || !FINGERPRINT_RE.test(input.fingerprint)) {
    throw new Error("redaction profile ref fingerprint must be a sha256 hex digest");
  }
  return { name: input.name, version: 1, fingerprint: input.fingerprint };
}

// Compiled-pattern cache keyed by fingerprint: appends re-validate the
// stored profile every time (cheap) but should not recompile its regexes
// for every event. Bounded; profiles are few in practice.
const compiledCache = new Map<string, { key: RegExp[]; value: RegExp[] }>();
const COMPILED_CACHE_MAX = 64;

function compiled(profile: RedactionProfile): { key: RegExp[]; value: RegExp[] } {
  const parsed = parseRedactionProfile(profile);
  const fingerprint = hashValue(parsed);
  let hit = compiledCache.get(fingerprint);
  if (!hit) {
    hit = {
      key: parsed.secretKeyPatterns.map((p) => new RegExp(p, "i")),
      value: parsed.secretValuePatterns.map((p) => new RegExp(p)),
    };
    if (compiledCache.size >= COMPILED_CACHE_MAX) {
      compiledCache.delete(compiledCache.keys().next().value as string);
    }
    compiledCache.set(fingerprint, hit);
  }
  return hit;
}

/** Redact a value under a profile. The profile is validated first (throws). */
export function redactWithProfile(value: unknown, profile: RedactionProfile, keyHint = ""): unknown {
  const { key, value: valuePatterns } = compiled(profile);
  return redactWithPatterns(value, key, valuePatterns, keyHint);
}

/** True if a value still contains something the profile would have hidden. */
export function containsSecretWithProfile(value: unknown, profile: RedactionProfile): boolean {
  const { key, value: valuePatterns } = compiled(profile);
  return containsSecretWithPatterns(value, key, valuePatterns);
}

/**
 * Cross-check a run's recorded redaction profile against its log: meta
 * and the `run.started` profile ref must agree, in both directions.
 * Legacy runs (neither present) are consistent by definition. Returns
 * the validated record when present, or an error string — callers fail
 * closed (verify reports not-ok, import refuses) rather than trusting a
 * meta that may have been hand-edited to weaken the rules.
 */
export function checkRedactionConsistency(
  meta: { redaction?: unknown } | null | undefined,
  events: ReadonlyArray<{ kind: string; data: Record<string, unknown> }>,
): { record?: RedactionRecord; error?: string } {
  if (!meta || typeof meta !== "object" || !Array.isArray(events)) {
    return { error: "run meta/events missing — cannot check redaction profile" };
  }
  const started = events.find((e) => e.kind === "run.started");
  const refRaw = started?.data?.redaction;
  if (meta.redaction === undefined) {
    if (refRaw !== undefined) {
      return { error: "run.started records a redaction profile but meta has none (meta may have been hand-edited)" };
    }
    return {};
  }
  let record: RedactionRecord;
  try {
    record = parseRedactionRecord(meta.redaction);
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
  if (refRaw === undefined) {
    return { error: "meta records a redaction profile but run.started carries no profile ref (meta may have been hand-edited)" };
  }
  let ref;
  try {
    ref = parseRedactionProfileRef(refRaw);
  } catch (err) {
    return { error: `run.started redaction ref is malformed: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (ref.fingerprint !== record.fingerprint || ref.name !== record.profile.name) {
    return { error: `meta redaction profile (${record.profile.name} ${record.fingerprint.slice(0, 12)}…) does not match run.started ref (${ref.name} ${ref.fingerprint.slice(0, 12)}…)` };
  }
  return { record };
}
