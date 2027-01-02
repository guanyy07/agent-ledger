import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
  sign as cryptoSign, verify as cryptoVerify, type KeyObject,
} from "node:crypto";
import {
  chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync,
  renameSync, unlinkSync, writeFileSync, writeSync,
} from "node:fs";
import { dirname } from "node:path";
import { canonical, hashValue } from "./hash.js";
import { parsePolicy } from "./policy.js";
import { checkRedactionConsistency } from "./redaction.js";
import { bundleShapeProblem, type LedgerStore } from "./store.js";
import type { LedgerEvent, Policy, ReplayBundle } from "./types.js";

/**
 * Signed attestation & trust (ROADMAP 0.5).
 *
 * The hash chain already proves a run was not edited *after the fact* —
 * but only to someone who trusts the copy they are holding. An attestation
 * binds a run's head to a key: "the holder of this Ed25519 key saw run R
 * with head H, N events, under policy P (or no recorded policy), at time T".
 * Anyone can verify that offline against the run or a replay bundle, and a
 * local trust store decides whose keys count — including revocation when a
 * key is lost or compromised.
 *
 * Fail-closed throughout, mirroring the rest of the ledger:
 * - Signing refuses a run/bundle whose hash chain does not verify.
 * - Verification distinguishes `invalid` (bad signature / malformed),
 *   `revoked`, `mismatch` (signature fine, but the run moved on or differs),
 *   `valid-but-untrusted` (signature fine, key not in the trust store) and
 *   `valid` (signature fine, target matches, key trusted). Only `valid`
 *   is `ok`. A signature from an unknown key is never silently "valid".
 * - The public key embedded in an attestation is self-asserted; trust comes
 *   only from the trust store (or an explicitly pinned public key), matched
 *   by full keyId fingerprint, never by the short display form.
 * - Unknown fields in attestations / trust stores throw on parse instead of
 *   being ignored, so nothing can be smuggled past a reader.
 *
 * Honest boundaries: there is no key custody or KMS — the private key is a
 * PEM file you protect yourself (written 0600, never overwritten, never
 * printed). `signedAt` is the signer's asserted clock, not a trusted
 * timestamp. A signature proves the key holder attested to this exact head;
 * it does not prove the agent's actions were correct, complete, or that the
 * events were true when recorded. See README "Signed attestation".
 */

export const ATTESTATION_FORMAT = "agent-ledger/attestation";
export const TRUST_STORE_FORMAT = "agent-ledger/trust-store";

const KEY_ID_RE = /^[0-9a-f]{64}$/;
const HASH_RE = /^[0-9a-f]{64}$/;

// ---- types ----

export interface AttestationPayload {
  format: typeof ATTESTATION_FORMAT;
  version: 1;
  runId: string;
  /** Head hash of the run at signing time ("genesis" for an empty run). */
  headHash: string;
  eventCount: number;
  /**
   * sha256 over the canonical policy, or null when no policy was recorded
   * for the run / supplied at signing. Null is explicit: never invented.
   */
  policyHash: string | null;
  /**
   * Fingerprint of the redaction profile the run was recorded under
   * (see redaction.ts), or null when the run predates profiles and has
   * no recorded rules — explicit, never invented. Optional in the type
   * only for backward compatibility: attestations signed before this
   * field existed do not carry it, and verification must not add it
   * before checking the signature (the payload is what's signed). New
   * signatures always include it (string or null). When present, it is
   * compared against the target run/bundle; when absent, redaction is
   * simply not bound by that attestation (reported as a warning).
   */
  redactionFingerprint?: string | null;
  /** ISO-8601, asserted by the signer's clock (not a trusted timestamp). */
  signedAt: string;
  /** Full sha256 fingerprint of the public key's DER (SPKI) encoding. */
  keyId: string;
  /** Optional free-text signer note (name/team), or null. */
  signer: string | null;
}

export interface Attestation {
  payload: AttestationPayload;
  algorithm: "ed25519";
  /** Signer's public key, SPKI PEM. Self-asserted — see trust store. */
  publicKey: string;
  /** Base64 Ed25519 signature over canonical(payload), UTF-8. */
  signature: string;
}

/** A replay bundle carrying one or more attestations (bundleHash unchanged:
 *  it covers {meta, events}; attestations are verified separately). */
export interface AttestedReplayBundle extends ReplayBundle {
  attestations: Attestation[];
}

export type AttestationStatus =
  | "valid" | "valid-but-untrusted" | "invalid" | "revoked" | "mismatch";

export interface AttestationResult {
  status: AttestationStatus;
  /** True only for status "valid" — everything else fails closed. */
  ok: boolean;
  reasons: string[];
  warnings: string[];
  /** Present when the attestation parsed far enough to identify the key. */
  keyId?: string;
  shortKeyId?: string;
  payload?: AttestationPayload;
}

export interface VerifyAttestationOptions {
  /** Trust store to consult. Without one (and no pinned key) a good
   *  signature is `valid-but-untrusted`, never `valid`. */
  trustStore?: TrustStore;
  /** Explicitly pinned public key (SPKI PEM). Counts as trusted only when
   *  its full fingerprint equals the attestation's keyId. */
  publicKey?: string;
  /** Policy the run is expected to have been governed by. Compared against
   *  payload.policyHash; see resolvePolicyHash for the null rules. */
  policy?: Policy;
}

export interface SignOptions {
  /** Policy governing the run; hashed into the payload. When omitted, a
   *  policy recorded in the events is used if present, else policyHash is
   *  null (explicitly unattested, never invented). */
  policy?: Policy;
  signer?: string;
  /** Override the signing time (tests / reproducible fixtures). */
  signedAt?: string;
}

// ---- keys ----

/** Full fingerprint: sha256 hex of the public key's DER (SPKI) encoding. */
export function keyIdForPublicKey(publicKey: string | KeyObject): string {
  const key = typeof publicKey === "string" ? createPublicKey(publicKey) : publicKey;
  if (key.type !== "public") throw new Error("expected a public key");
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`unsupported key type ${key.asymmetricKeyType ?? "unknown"} (attestation keys are Ed25519)`);
  }
  const der = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

/** Short display fingerprint. Display only — always compare full keyIds. */
export function shortKeyId(keyId: string): string {
  if (!KEY_ID_RE.test(keyId)) throw new Error(`invalid keyId: ${keyId}`);
  return keyId.slice(0, 16);
}

export interface GeneratedKeyFiles {
  keyId: string;
  shortKeyId: string;
  privateKeyPath: string;
  publicKeyPath: string;
  publicKeyPem: string;
}

/**
 * Generate an Ed25519 key pair and write it to disk. The private key PEM is
 * created with O_EXCL and mode 0600 and is never returned or printed; an
 * existing private (or public) key file is refused, never overwritten — if
 * the public half cannot be written, the private half is rolled back so a
 * mismatched pair is never left behind.
 */
export function generateKeyFiles(privateKeyPath: string, publicKeyPath: string): GeneratedKeyFiles {
  if (privateKeyPath === publicKeyPath) {
    throw new Error("private and public key paths must differ");
  }
  for (const p of [privateKeyPath, publicKeyPath]) {
    if (existsSync(p)) throw new Error(`refusing to overwrite existing key file: ${p}`);
  }
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  const publicPem = publicKey.export({ type: "spki", format: "pem" }) as string;

  mkdirSync(dirname(privateKeyPath), { recursive: true });
  const fd = openSync(privateKeyPath, "wx", 0o600);
  try {
    writeSync(fd, privatePem);
  } finally {
    closeSync(fd);
  }
  chmodSync(privateKeyPath, 0o600); // umask-proof: exactly owner read/write
  try {
    mkdirSync(dirname(publicKeyPath), { recursive: true });
    writeFileSync(publicKeyPath, publicPem, { flag: "wx", mode: 0o644 });
  } catch (err) {
    try { unlinkSync(privateKeyPath); } catch { /* best-effort rollback */ }
    throw err;
  }
  const keyId = keyIdForPublicKey(publicKey);
  return { keyId, shortKeyId: shortKeyId(keyId), privateKeyPath, publicKeyPath, publicKeyPem: publicPem };
}

/** Load and validate an Ed25519 private key PEM file. Contents never logged. */
export function loadPrivateKey(path: string): KeyObject {
  let pem: string;
  try {
    pem = readFileSync(path, "utf8");
  } catch {
    throw new Error(`private key not found: ${path} (run: agent-ledger attest keygen)`);
  }
  return parsePrivateKey(pem);
}

export function parsePrivateKey(pem: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error("could not parse private key PEM");
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`unsupported private key type ${key.asymmetricKeyType ?? "unknown"} (attestation keys are Ed25519)`);
  }
  return key;
}

export function loadPublicKey(path: string): string {
  let pem: string;
  try {
    pem = readFileSync(path, "utf8");
  } catch {
    throw new Error(`public key not found: ${path}`);
  }
  return parsePublicKeyPem(pem);
}

/** Validate a public key PEM and return it normalised (SPKI PEM). */
export function parsePublicKeyPem(pem: string): string {
  let key: KeyObject;
  try {
    key = createPublicKey(pem);
  } catch {
    throw new Error("could not parse public key PEM");
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`unsupported public key type ${key.asymmetricKeyType ?? "unknown"} (attestation keys are Ed25519)`);
  }
  return key.export({ type: "spki", format: "pem" }) as string;
}

function publicKeyOf(privateKey: KeyObject): { pem: string; keyId: string } {
  const pub = createPublicKey(privateKey);
  return { pem: pub.export({ type: "spki", format: "pem" }) as string, keyId: keyIdForPublicKey(pub) };
}

// ---- policy hash ----

/** sha256 over the canonical form of a validated policy. */
export function policyHash(policy: Policy): string {
  // Round-trip through parsePolicy so a malformed policy fails closed here
  // instead of being hashed into an attestation nobody can reproduce.
  return hashValue(parsePolicy(JSON.stringify(policy)));
}

/**
 * The policy hash a run attests to: an explicitly supplied policy wins;
 * otherwise the latest policy recorded in the events (`data.policyHash` or
 * `data.policy` on any event) if one exists; otherwise null. Runs recorded
 * without a policy attest policyHash=null — the absence is signed, so a
 * policy cannot be retro-attached later and still verify.
 */
export function recordedPolicyHash(events: LedgerEvent[]): string | null {
  let found: string | null = null;
  for (const e of events) {
    if (typeof e.data.policyHash === "string" && HASH_RE.test(e.data.policyHash)) {
      found = e.data.policyHash;
    } else if (e.data.policy !== undefined) {
      found = policyHash(e.data.policy as Policy);
    }
  }
  return found;
}

function resolvePolicyHash(events: LedgerEvent[], policy?: Policy): string | null {
  return policy ? policyHash(policy) : recordedPolicyHash(events);
}

/**
 * The redaction fingerprint a run/bundle attests to: its recorded
 * profile's fingerprint (meta cross-checked against `run.started`), or
 * null for a legacy run with no recorded profile. An inconsistent meta
 * is an error, never a silent null — signing/verifying fail closed.
 * There is deliberately no caller override: the fingerprint comes from
 * the record, not from whoever is signing.
 */
function recordedRedactionFingerprint(
  meta: { redaction?: unknown }, events: LedgerEvent[],
): { fingerprint: string | null; error?: string } {
  const check = checkRedactionConsistency(meta, events);
  if (check.error) return { fingerprint: null, error: check.error };
  return { fingerprint: check.record?.fingerprint ?? null };
}

// ---- signing ----

function buildAttestation(
  fields: {
    runId: string; headHash: string; eventCount: number;
    policyHash: string | null; redactionFingerprint: string | null;
  },
  privateKey: KeyObject,
  opts: SignOptions,
): Attestation {
  const { pem, keyId } = publicKeyOf(privateKey);
  const signedAt = opts.signedAt ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(signedAt))) throw new Error(`invalid signedAt: ${signedAt}`);
  const signer = opts.signer?.trim() ? opts.signer.trim() : null;
  if (signer !== null && signer.length > 200) throw new Error("signer note too long (max 200 chars)");
  const payload: AttestationPayload = {
    format: ATTESTATION_FORMAT, version: 1,
    runId: fields.runId, headHash: fields.headHash, eventCount: fields.eventCount,
    policyHash: fields.policyHash, redactionFingerprint: fields.redactionFingerprint,
    signedAt, keyId, signer,
  };
  const signature = cryptoSign(null, Buffer.from(canonical(payload), "utf8"), privateKey);
  return { payload, algorithm: "ed25519", publicKey: pem, signature: signature.toString("base64") };
}

/**
 * Sign a run in the store. The hash chain is verified first — a tampered
 * run is refused, never attested (fail-closed).
 */
export function signRun(
  store: LedgerStore, runId: string, privateKey: KeyObject, opts: SignOptions = {},
): Attestation {
  const check = store.verify(runId);
  if (!check.ok) {
    throw new Error(
      `refusing to sign run ${runId}: hash chain does not verify (${check.reason ?? "broken"}${check.badSeq !== undefined ? ` at seq ${check.badSeq}` : ""})`);
  }
  const meta = store.readMeta(runId);
  const events = store.readEvents(runId);
  const redaction = recordedRedactionFingerprint(meta, events);
  if (redaction.error) {
    throw new Error(`refusing to sign run ${runId}: ${redaction.error}`);
  }
  return buildAttestation(
    {
      runId, headHash: meta.headHash, eventCount: events.length,
      policyHash: resolvePolicyHash(events, opts.policy),
      redactionFingerprint: redaction.fingerprint,
    },
    privateKey, opts,
  );
}

/**
 * Verify a bundle's integrity (format, bundleHash, shape, chain, meta,
 * embedded policy, redaction record) — the precondition for signing it
 * or trusting an attestation against it. Never throws on a malformed
 * bundle: it is untrusted input, so every defect is a reason, not an
 * exception.
 *
 * Shape/chain/meta use the exact check import uses
 * (`bundleShapeProblem`): previously this function re-implemented only
 * the hash chain, so a re-chained bundle with a seq gap, an unknown
 * event kind, non-object event `data`, or a meta missing
 * name/status/labels verified "intact" and was signable — while import
 * refused the same bundle. One definition of well-formed, shared.
 * Legacy bundles without `schemaVersion`/`redaction` and unknown extra
 * fields remain acceptable, exactly as on import.
 */
export function verifyBundleIntegrity(bundle: ReplayBundle): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (!bundle || typeof bundle !== "object") return { ok: false, reasons: ["bundle is not an object"] };
  if (bundle.format !== "agent-ledger/replay-bundle" || bundle.version !== 1) {
    return { ok: false, reasons: ["unsupported bundle format/version"] };
  }
  if (typeof bundle.bundleHash !== "string") {
    return { ok: false, reasons: ["bundle is missing bundleHash"] };
  }
  if (hashValue({ meta: bundle.meta, events: bundle.events }) !== bundle.bundleHash) {
    reasons.push("bundle hash mismatch — bundle was modified after export");
  }
  const shape = bundleShapeProblem(bundle);
  if (shape) reasons.push(shape);
  if (bundle.policy !== undefined) {
    try {
      parsePolicy(JSON.stringify(bundle.policy));
    } catch (err) {
      reasons.push(`embedded policy is malformed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  // Redaction consistency reads meta/events fields, so it only runs on
  // a well-formed shape (a malformed bundle already failed above).
  if (!shape) {
    const redaction = checkRedactionConsistency(bundle.meta, bundle.events);
    if (redaction.error) reasons.push(redaction.error);
  }
  return { ok: reasons.length === 0, reasons };
}

/**
 * Sign a replay bundle offline. Bundle integrity is verified first; the
 * policy hash comes from an explicitly supplied policy, else the bundle's
 * embedded policy, else a policy recorded in the events, else null. An
 * explicit policy that disagrees with the bundle's embedded policy is
 * refused rather than silently choosing one.
 */
export function signBundle(bundle: ReplayBundle, privateKey: KeyObject, opts: SignOptions = {}): Attestation {
  const integrity = verifyBundleIntegrity(bundle);
  if (!integrity.ok) {
    throw new Error(`refusing to sign bundle: ${integrity.reasons.join("; ")}`);
  }
  let ph: string | null;
  if (opts.policy && bundle.policy) {
    if (policyHash(opts.policy) !== policyHash(bundle.policy)) {
      throw new Error("refusing to sign bundle: supplied policy does not match the bundle's embedded policy");
    }
    ph = policyHash(bundle.policy);
  } else if (bundle.policy) {
    ph = policyHash(bundle.policy);
  } else {
    ph = resolvePolicyHash(bundle.events, opts.policy);
  }
  const redaction = recordedRedactionFingerprint(bundle.meta, bundle.events);
  if (redaction.error) {
    throw new Error(`refusing to sign bundle: ${redaction.error}`);
  }
  return buildAttestation(
    {
      runId: bundle.meta.runId, headHash: bundle.meta.headHash,
      eventCount: bundle.events.length, policyHash: ph,
      redactionFingerprint: redaction.fingerprint,
    },
    privateKey, opts,
  );
}

/**
 * Attach an attestation to a bundle (returns a new bundle; the input is not
 * mutated). The attestation must actually match this bundle — attaching a
 * signature for some other head is refused. `bundleHash` is unchanged (it
 * covers {meta, events}), so older builds still import the bundle and simply
 * ignore the extra field.
 */
export function attachAttestation(bundle: ReplayBundle, attestation: Attestation): AttestedReplayBundle {
  const existing = (bundle as Partial<AttestedReplayBundle>).attestations ?? [];
  const check = verifyAttestationAgainstBundle(bundle, attestation, {});
  if (check.status === "invalid" || check.status === "mismatch") {
    throw new Error(`refusing to attach attestation: ${check.reasons.join("; ")}`);
  }
  return { ...bundle, attestations: [...existing, attestation] };
}

// ---- parsing (strict, fail-closed) ----

function assertNoUnknownFields(obj: Record<string, unknown>, allowed: string[], what: string): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) throw new Error(`${what}: unknown field "${k}" (refusing to ignore it)`);
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** Parse + structurally validate an attestation. Throws on anything
 *  malformed; signature validity is checked by the verify functions. */
export function parseAttestation(input: unknown): Attestation {
  const raw: unknown = typeof input === "string" ? JSON.parse(input) : input;
  if (!isRecord(raw)) throw new Error("attestation must be a JSON object");
  assertNoUnknownFields(raw, ["payload", "algorithm", "publicKey", "signature"], "attestation");
  if (raw.algorithm !== "ed25519") throw new Error(`unsupported attestation algorithm: ${String(raw.algorithm)}`);
  if (typeof raw.publicKey !== "string") throw new Error("attestation publicKey must be a PEM string");
  const publicKey = parsePublicKeyPem(raw.publicKey);
  if (typeof raw.signature !== "string") throw new Error("attestation signature must be base64");
  const sig = Buffer.from(raw.signature, "base64");
  if (sig.length !== 64 || sig.toString("base64") !== raw.signature) {
    throw new Error("attestation signature is not a canonical base64 Ed25519 signature (64 bytes)");
  }
  if (!isRecord(raw.payload)) throw new Error("attestation payload must be an object");
  const p = raw.payload;
  assertNoUnknownFields(p,
    ["format", "version", "runId", "headHash", "eventCount", "policyHash", "redactionFingerprint", "signedAt", "keyId", "signer"],
    "attestation payload");
  if (p.format !== ATTESTATION_FORMAT) throw new Error(`unsupported attestation format: ${String(p.format)}`);
  if (p.version !== 1) throw new Error(`unsupported attestation version: ${String(p.version)} (this build reads 1)`);
  if (typeof p.runId !== "string" || !p.runId) throw new Error("attestation payload runId must be a non-empty string");
  if (typeof p.headHash !== "string" || (p.headHash !== "genesis" && !HASH_RE.test(p.headHash))) {
    throw new Error("attestation payload headHash must be \"genesis\" or a sha256 hex digest");
  }
  if (!Number.isInteger(p.eventCount) || (p.eventCount as number) < 0) {
    throw new Error("attestation payload eventCount must be a non-negative integer");
  }
  if (p.policyHash !== null && (typeof p.policyHash !== "string" || !HASH_RE.test(p.policyHash))) {
    throw new Error("attestation payload policyHash must be null or a sha256 hex digest");
  }
  // Optional for backward compatibility (pre-profile attestations omit
  // it). When present it must be null or a fingerprint; when absent the
  // payload is left exactly as signed — never backfilled before verify.
  if (p.redactionFingerprint !== undefined && p.redactionFingerprint !== null
    && (typeof p.redactionFingerprint !== "string" || !HASH_RE.test(p.redactionFingerprint))) {
    throw new Error("attestation payload redactionFingerprint must be null or a sha256 hex digest");
  }
  if (typeof p.signedAt !== "string" || Number.isNaN(Date.parse(p.signedAt))) {
    throw new Error("attestation payload signedAt must be an ISO-8601 timestamp");
  }
  if (typeof p.keyId !== "string" || !KEY_ID_RE.test(p.keyId)) {
    throw new Error("attestation payload keyId must be a full sha256 fingerprint (64 hex chars)");
  }
  if (p.signer !== null && typeof p.signer !== "string") {
    throw new Error("attestation payload signer must be a string or null");
  }
  const payload = p as unknown as AttestationPayload;
  if (keyIdForPublicKey(publicKey) !== payload.keyId) {
    throw new Error("attestation keyId does not match the embedded public key fingerprint");
  }
  return { payload, algorithm: "ed25519", publicKey, signature: raw.signature };
}

// ---- verification ----

interface TargetState {
  runId: string;
  headHash: string;
  eventCount: number;
  /** Policy hash resolved from the target + caller-supplied policy. */
  policyHash: string | null;
  /** True when the caller/target provided a policy to compare against. */
  policyKnown: boolean;
  /** Recorded redaction profile fingerprint of the target, or null for a
   *  legacy run with no recorded profile. */
  redactionFingerprint: string | null;
  /** Integrity failures of the target itself (broken chain / bundle hash). */
  integrityReasons: string[];
}

/**
 * Shared verification core. Precedence (strongest alarm first):
 * invalid (malformed / bad signature) > revoked > mismatch (target differs
 * or its chain/bundle integrity fails) > valid-but-untrusted > valid.
 */
function verifyCore(attestation: unknown, target: TargetState, opts: VerifyAttestationOptions): AttestationResult {
  let att: Attestation;
  try {
    att = parseAttestation(attestation);
  } catch (err) {
    return { status: "invalid", ok: false, reasons: [err instanceof Error ? err.message : String(err)], warnings: [] };
  }
  const { payload } = att;
  const base = { keyId: payload.keyId, shortKeyId: shortKeyId(payload.keyId), payload };
  const warnings: string[] = [];
  if (Date.parse(payload.signedAt) > Date.now() + 5 * 60_000) {
    warnings.push(`signedAt ${payload.signedAt} is in the future — signer clock is asserted, not trusted`);
  }

  const sigOk = cryptoVerify(
    null, Buffer.from(canonical(payload), "utf8"),
    createPublicKey(att.publicKey), Buffer.from(att.signature, "base64"),
  );
  if (!sigOk) {
    return { ...base, status: "invalid", ok: false, warnings,
      reasons: ["signature does not verify over the payload (payload or signature was modified)"] };
  }

  if (opts.trustStore && isRevoked(opts.trustStore, payload.keyId)) {
    const entry = opts.trustStore.revoked.find((r) => r.keyId === payload.keyId)!;
    return { ...base, status: "revoked", ok: false, warnings,
      reasons: [`key ${shortKeyId(payload.keyId)}… was revoked at ${entry.revokedAt}${entry.reason ? `: ${entry.reason}` : ""}`] };
  }

  const mismatches: string[] = [...target.integrityReasons];
  if (payload.runId !== target.runId) {
    mismatches.push(`attestation is for run ${payload.runId}, not ${target.runId}`);
  }
  if (payload.headHash !== target.headHash) {
    mismatches.push(
      `head hash mismatch: attested ${payload.headHash.slice(0, 12)}…, current ${target.headHash.slice(0, 12)}… (run changed after signing)`);
  }
  if (payload.eventCount !== target.eventCount) {
    mismatches.push(`event count mismatch: attested ${payload.eventCount}, current ${target.eventCount}`);
  }
  if (payload.policyHash !== null && !target.policyKnown) {
    mismatches.push("attestation binds a policy hash but no policy was supplied/recorded to compare — pass the policy to verify");
  } else if (payload.policyHash !== target.policyHash) {
    mismatches.push(payload.policyHash === null
      ? "attestation was signed with no policy (policyHash=null) but a policy is now claimed for this run"
      : "policy hash mismatch: the supplied/recorded policy is not the attested policy");
  }
  if (payload.redactionFingerprint === undefined) {
    // Signed before redaction profiles were bound into attestations: the
    // signature is still checked over the payload exactly as signed, but
    // what was hidden is not attested. Say so; don't fail a valid old
    // signature, and don't pretend it binds the rules.
    warnings.push("attestation predates redaction profiles — redaction rules are not bound by this signature");
  } else if (payload.redactionFingerprint !== target.redactionFingerprint) {
    mismatches.push(payload.redactionFingerprint === null
      ? "attestation was signed for a run with no recorded redaction profile (redactionFingerprint=null) but the target now records one"
      : target.redactionFingerprint === null
        ? "attestation binds a redaction profile fingerprint but the target records no redaction profile"
        : `redaction profile fingerprint mismatch: attested ${payload.redactionFingerprint.slice(0, 12)}…, current ${target.redactionFingerprint.slice(0, 12)}…`);
  }
  if (mismatches.length) {
    return { ...base, status: "mismatch", ok: false, warnings, reasons: mismatches };
  }

  // Signature + target are good. Trust is a separate question.
  let trusted = false;
  let trustReason = "key is not in the trust store";
  if (opts.trustStore) {
    const entry = opts.trustStore.keys.find((k) => k.keyId === payload.keyId);
    if (entry) {
      // parseTrustStore already proved entry.publicKey hashes to entry.keyId;
      // the embedded key hashes to payload.keyId too, so they are the same key.
      trusted = true;
      trustReason = `trusted key ${shortKeyId(payload.keyId)}…${entry.label ? ` (${entry.label})` : ""}`;
    }
  }
  if (!trusted && opts.publicKey) {
    const pinnedId = keyIdForPublicKey(parsePublicKeyPem(opts.publicKey));
    if (pinnedId === payload.keyId) {
      trusted = true;
      trustReason = `matches pinned public key ${shortKeyId(pinnedId)}…`;
    } else {
      trustReason = `signed by ${shortKeyId(payload.keyId)}…, not the pinned key ${shortKeyId(pinnedId)}…`;
    }
  }
  if (!trusted) {
    return { ...base, status: "valid-but-untrusted", ok: false, warnings,
      reasons: [`signature and run state verify, but ${trustReason} — add the key with \`trust add\` only if you obtained it out of band`] };
  }
  return { ...base, status: "valid", ok: true, warnings, reasons: [trustReason] };
}

/**
 * Verify an attestation against a run in the store, offline. The run's own
 * chain must verify too — an attestation matching a tampered log's meta is
 * a mismatch, never a pass. Throws only when the run does not exist.
 */
export function verifyRunAttestation(
  store: LedgerStore, runId: string, attestation: unknown, opts: VerifyAttestationOptions = {},
): AttestationResult {
  const meta = store.readMeta(runId);
  const events = store.readEvents(runId);
  const check = store.verify(runId);
  const resolved = resolvePolicyHash(events, opts.policy);
  const redaction = recordedRedactionFingerprint(meta, events);
  return verifyCore(attestation, {
    runId, headHash: meta.headHash, eventCount: events.length,
    policyHash: resolved, policyKnown: resolved !== null,
    redactionFingerprint: redaction.fingerprint,
    integrityReasons: [
      ...(check.ok ? [] : [`run hash chain does not verify (${check.reason ?? "broken"})`]),
      ...(redaction.error ? [redaction.error] : []),
    ],
  }, opts);
}

/**
 * Verify an attestation against a replay bundle, offline. Bundle integrity
 * (bundleHash + hash chain + meta) is checked first; any failure is a
 * mismatch, fail-closed. Note bundleHash does not cover the embedded
 * policy — the attestation's policyHash is what binds it, so a bundle whose
 * policy was swapped after signing fails here.
 */
export function verifyAttestationAgainstBundle(
  bundle: ReplayBundle, attestation: unknown, opts: VerifyAttestationOptions = {},
): AttestationResult {
  const integrity = verifyBundleIntegrity(bundle);
  if (!isRecord(bundle?.meta) || !Array.isArray(bundle?.events)) {
    return { status: "mismatch", ok: false, warnings: [], reasons: integrity.reasons };
  }
  // The bundle is untrusted: when its shape is malformed, integrity
  // already carries the reason and the verdict will be mismatch — but
  // building the target must not throw on the way there (null events,
  // non-object data, malformed embedded policy). Read defensively;
  // only well-formed events contribute policy/redaction state.
  const events = bundle.events.filter(
    (e): e is LedgerEvent => isRecord(e) && isRecord(e.data));
  let embeddedPolicyHash: string | null = null;
  if (bundle.policy) {
    try { embeddedPolicyHash = policyHash(bundle.policy); } catch { /* integrity reason already recorded */ }
  }
  let resolved: string | null;
  if (opts.policy && embeddedPolicyHash !== null && policyHash(opts.policy) !== embeddedPolicyHash) {
    resolved = policyHash(opts.policy); // differs from embedded: payload check decides
  } else if (embeddedPolicyHash !== null) {
    resolved = embeddedPolicyHash;
  } else {
    try {
      resolved = resolvePolicyHash(events, opts.policy);
    } catch (err) {
      // A malformed policy recorded in the events is a defect of the
      // bundle, reported as mismatch — not an exception to the caller.
      resolved = null;
      integrity.reasons.push(
        `policy recorded in events is malformed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return verifyCore(attestation, {
    runId: typeof bundle.meta.runId === "string" ? bundle.meta.runId : "",
    headHash: typeof bundle.meta.headHash === "string" ? bundle.meta.headHash : "",
    eventCount: bundle.events.length,
    policyHash: resolved, policyKnown: resolved !== null,
    // Bundle integrity already includes the redaction consistency check;
    // the fingerprint itself is read from the (validated) record.
    redactionFingerprint: recordedRedactionFingerprint(bundle.meta, events).fingerprint,
    integrityReasons: integrity.reasons,
  }, opts);
}

/**
 * Verify every attestation embedded in a bundle. A bundle with no embedded
 * attestations yields an empty array — callers must not read that as "ok".
 */
export function verifyBundleAttestations(
  bundle: ReplayBundle, opts: VerifyAttestationOptions = {},
): AttestationResult[] {
  const atts = (bundle as Partial<AttestedReplayBundle>).attestations;
  if (atts === undefined) return [];
  if (!Array.isArray(atts)) {
    return [{ status: "invalid", ok: false, warnings: [], reasons: ["bundle attestations field is not an array"] }];
  }
  return atts.map((a) => verifyAttestationAgainstBundle(bundle, a, opts));
}

// ---- trust store ----

export interface TrustedKey {
  keyId: string;
  publicKey: string;
  label: string | null;
  addedAt: string;
}

export interface RevokedKey {
  keyId: string;
  revokedAt: string;
  reason: string | null;
}

export interface TrustStore {
  format: typeof TRUST_STORE_FORMAT;
  version: 1;
  keys: TrustedKey[];
  revoked: RevokedKey[];
}

export function emptyTrustStore(): TrustStore {
  return { format: TRUST_STORE_FORMAT, version: 1, keys: [], revoked: [] };
}

/** Strictly parse a trust store. Every stored public key must hash to its
 *  stored keyId — a store edited to swap a key under a trusted id is
 *  rejected wholesale, never partially honoured. */
export function parseTrustStore(input: unknown): TrustStore {
  const raw: unknown = typeof input === "string" ? JSON.parse(input) : input;
  if (!isRecord(raw)) throw new Error("trust store must be a JSON object");
  assertNoUnknownFields(raw, ["format", "version", "keys", "revoked"], "trust store");
  if (raw.format !== TRUST_STORE_FORMAT) throw new Error(`unsupported trust store format: ${String(raw.format)}`);
  if (raw.version !== 1) throw new Error(`unsupported trust store version: ${String(raw.version)} (this build reads 1)`);
  if (!Array.isArray(raw.keys) || !Array.isArray(raw.revoked)) {
    throw new Error("trust store keys and revoked must be arrays");
  }
  const keys: TrustedKey[] = raw.keys.map((k, i) => {
    if (!isRecord(k)) throw new Error(`trust store keys[${i}] must be an object`);
    assertNoUnknownFields(k, ["keyId", "publicKey", "label", "addedAt"], `trust store keys[${i}]`);
    if (typeof k.keyId !== "string" || !KEY_ID_RE.test(k.keyId)) {
      throw new Error(`trust store keys[${i}].keyId must be a full sha256 fingerprint`);
    }
    if (typeof k.publicKey !== "string") throw new Error(`trust store keys[${i}].publicKey must be a PEM string`);
    const publicKey = parsePublicKeyPem(k.publicKey);
    if (keyIdForPublicKey(publicKey) !== k.keyId) {
      throw new Error(`trust store keys[${i}]: public key does not hash to its keyId (store was tampered with)`);
    }
    if (k.label !== null && typeof k.label !== "string") throw new Error(`trust store keys[${i}].label must be a string or null`);
    if (typeof k.addedAt !== "string" || Number.isNaN(Date.parse(k.addedAt))) {
      throw new Error(`trust store keys[${i}].addedAt must be an ISO-8601 timestamp`);
    }
    return { keyId: k.keyId, publicKey, label: k.label as string | null, addedAt: k.addedAt };
  });
  const seen = new Set<string>();
  for (const k of keys) {
    if (seen.has(k.keyId)) throw new Error(`trust store contains duplicate keyId ${shortKeyId(k.keyId)}…`);
    seen.add(k.keyId);
  }
  const revoked: RevokedKey[] = raw.revoked.map((r, i) => {
    if (!isRecord(r)) throw new Error(`trust store revoked[${i}] must be an object`);
    assertNoUnknownFields(r, ["keyId", "revokedAt", "reason"], `trust store revoked[${i}]`);
    if (typeof r.keyId !== "string" || !KEY_ID_RE.test(r.keyId)) {
      throw new Error(`trust store revoked[${i}].keyId must be a full sha256 fingerprint`);
    }
    if (typeof r.revokedAt !== "string" || Number.isNaN(Date.parse(r.revokedAt))) {
      throw new Error(`trust store revoked[${i}].revokedAt must be an ISO-8601 timestamp`);
    }
    if (r.reason !== null && typeof r.reason !== "string") {
      throw new Error(`trust store revoked[${i}].reason must be a string or null`);
    }
    return { keyId: r.keyId, revokedAt: r.revokedAt, reason: r.reason as string | null };
  });
  return { format: TRUST_STORE_FORMAT, version: 1, keys, revoked };
}

/** Load a trust store file. A missing file is an empty store (verification
 *  then yields valid-but-untrusted — the safe direction); a malformed file
 *  throws rather than being partially honoured. */
export function loadTrustStore(path: string): TrustStore {
  if (!existsSync(path)) return emptyTrustStore();
  return parseTrustStore(readFileSync(path, "utf8"));
}

/** Atomically write a trust store (tmp + rename, like run meta). */
export function saveTrustStore(path: string, store: TrustStore): void {
  const validated = parseTrustStore(store);
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(validated, null, 2) + "\n");
  renameSync(tmp, path);
}

export function isRevoked(store: TrustStore, keyId: string): boolean {
  return store.revoked.some((r) => r.keyId === keyId);
}

export function trustStatus(store: TrustStore, keyId: string): "trusted" | "revoked" | "unknown" {
  if (isRevoked(store, keyId)) return "revoked";
  return store.keys.some((k) => k.keyId === keyId) ? "trusted" : "unknown";
}

/**
 * Add a trusted public key. Returns a new store (input unmutated). Adding
 * an already-trusted key is idempotent (label updated when supplied);
 * adding a revoked key is refused — revocation is permanent in this format,
 * there is deliberately no un-revoke.
 */
export function addTrustedKey(
  store: TrustStore, publicKeyPem: string, opts: { label?: string; addedAt?: string } = {},
): { store: TrustStore; key: TrustedKey; alreadyTrusted: boolean } {
  const publicKey = parsePublicKeyPem(publicKeyPem);
  const keyId = keyIdForPublicKey(publicKey);
  if (isRevoked(store, keyId)) {
    throw new Error(`refusing to trust revoked key ${shortKeyId(keyId)}… (revocation is permanent)`);
  }
  const label = opts.label?.trim() ? opts.label.trim() : null;
  const existing = store.keys.find((k) => k.keyId === keyId);
  if (existing) {
    const key = label !== null ? { ...existing, label } : existing;
    return {
      store: { ...store, keys: store.keys.map((k) => (k.keyId === keyId ? key : k)) },
      key, alreadyTrusted: true,
    };
  }
  const key: TrustedKey = { keyId, publicKey, label, addedAt: opts.addedAt ?? new Date().toISOString() };
  return { store: { ...store, keys: [...store.keys, key] }, key, alreadyTrusted: false };
}

/** Remove a key from the trusted list (revocations are kept). */
export function removeTrustedKey(
  store: TrustStore, keyId: string,
): { store: TrustStore; removed: boolean } {
  const keys = store.keys.filter((k) => k.keyId !== keyId);
  return { store: { ...store, keys }, removed: keys.length !== store.keys.length };
}

/**
 * Revoke a key by full keyId (works for keys never trusted — pre-emptive
 * revocation of a compromised key you only know by fingerprint). The key
 * stays in `keys` for audit history; verification checks revocation first.
 * Re-revoking keeps the original time/reason.
 */
export function revokeKey(
  store: TrustStore, keyId: string, opts: { reason?: string; revokedAt?: string } = {},
): { store: TrustStore; entry: RevokedKey; alreadyRevoked: boolean } {
  if (!KEY_ID_RE.test(keyId)) throw new Error(`invalid keyId: ${keyId} (expected full 64-hex fingerprint)`);
  const existing = store.revoked.find((r) => r.keyId === keyId);
  if (existing) return { store, entry: existing, alreadyRevoked: true };
  const entry: RevokedKey = {
    keyId,
    revokedAt: opts.revokedAt ?? new Date().toISOString(),
    reason: opts.reason?.trim() ? opts.reason.trim() : null,
  };
  return { store: { ...store, revoked: [...store.revoked, entry] }, entry, alreadyRevoked: false };
}

/**
 * Resolve a full keyId or an unambiguous short prefix (>= 8 hex chars)
 * against the keys/revocations in a store, for CLI convenience. Ambiguous
 * or unknown prefixes throw — a prefix is never guessed into trust.
 */
export function resolveKeyId(store: TrustStore, idOrPrefix: string): string {
  const needle = idOrPrefix.toLowerCase();
  if (!/^[0-9a-f]{8,64}$/.test(needle)) {
    throw new Error(`invalid key id/prefix: ${idOrPrefix} (expected >= 8 hex chars of the fingerprint)`);
  }
  const all = [...store.keys.map((k) => k.keyId), ...store.revoked.map((r) => r.keyId)];
  const matches = [...new Set(all.filter((id) => id.startsWith(needle)))];
  if (matches.length === 0) {
    if (KEY_ID_RE.test(needle)) return needle; // full id of an unknown key: still resolvable (e.g. revoke)
    throw new Error(`no key in trust store matches prefix ${needle}`);
  }
  if (matches.length > 1) throw new Error(`key prefix ${needle} is ambiguous (${matches.length} keys match)`);
  return matches[0];
}
