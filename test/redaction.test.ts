import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { sign as cryptoSign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore, eventHash } from "../src/store.js";
import {
  DEFAULT_SECRET_KEY_PATTERN, DEFAULT_SECRET_VALUE_PATTERN,
  canonical, containsSecret, hashValue, redact,
} from "../src/hash.js";
import {
  DEFAULT_REDACTION_PROFILE, containsSecretWithProfile, parseRedactionProfile,
  profileRef, redactWithProfile, redactionFingerprint, redactionRecord,
  type RedactionProfile,
} from "../src/redaction.js";
import { simulatePolicy, simulationToMarkdown } from "../src/simulate.js";
import {
  addTrustedKey, emptyTrustStore, generateKeyFiles, loadPrivateKey,
  parseAttestation, signBundle, signRun, verifyAttestationAgainstBundle,
  verifyRunAttestation, type Attestation,
} from "../src/attest.js";
import type { Policy, RunMeta } from "../src/types.js";

const fresh = (profile?: RedactionProfile) =>
  new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-redact-")),
    profile ? { redactionProfile: profile } : {});

const CUSTOM: RedactionProfile = {
  version: 1,
  name: "strict-internal",
  secretKeyPatterns: ["internal[_-]?id", "api[_-]?key"],
  secretValuePatterns: ["INT-[0-9]{6}", "sk-[A-Za-z0-9_-]{16,}"],
};

/** Hand-craft a pre-profile run: meta without `redaction`, run.started without a ref. */
function legacyRun(store: LedgerStore, runId = "run_legacy1"): RunMeta {
  const dir = join(store.root, "runs", runId);
  mkdirSync(dir, { recursive: true });
  const now = new Date().toISOString();
  const base = {
    seq: 0, runId, kind: "run.started" as const, ts: now,
    data: { name: "legacy-agent", labels: {} }, prevHash: "genesis",
  };
  const started = { ...base, hash: eventHash(base) };
  writeFileSync(join(dir, "events.jsonl"), JSON.stringify(started) + "\n");
  const meta: RunMeta = {
    schemaVersion: 1, runId, name: "legacy-agent", status: "running",
    createdAt: now, updatedAt: now, eventCount: 1, headHash: started.hash, labels: {},
  };
  writeFileSync(join(dir, "meta.json"), JSON.stringify(meta, null, 2) + "\n");
  return meta;
}

function editMeta(store: LedgerStore, runId: string, edit: (meta: RunMeta) => void): void {
  const path = join(store.root, "runs", runId, "meta.json");
  const meta = JSON.parse(readFileSync(path, "utf8")) as RunMeta;
  edit(meta);
  writeFileSync(path, JSON.stringify(meta, null, 2) + "\n");
}

test("redaction: default profile is exactly the legacy hardcoded rules", () => {
  assert.deepEqual(DEFAULT_REDACTION_PROFILE.secretKeyPatterns, [DEFAULT_SECRET_KEY_PATTERN]);
  assert.deepEqual(DEFAULT_REDACTION_PROFILE.secretValuePatterns, [DEFAULT_SECRET_VALUE_PATTERN]);
  const samples: unknown[] = [
    { apiKey: "plain-value", nested: { Authorization: "Bearer abc", deep: [{ password: "hunter2" }] } },
    { args: { path: "README.md", count: 3, ok: true, nothing: null } },
    ["sk-testtesttesttesttest", "ordinary string", { cookie: "session=abc" }],
    { note: "token is ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa end" },
    { list: [{ sessionId: "abc123" }, { label: "keep me" }] },
    "AKIAIOSFODNN7EXAMPLE",
    42,
    null,
  ];
  for (const sample of samples) {
    assert.deepEqual(
      redactWithProfile(sample, DEFAULT_REDACTION_PROFILE), redact(sample),
      `default profile diverged from legacy redact for ${JSON.stringify(sample)}`);
    assert.equal(containsSecretWithProfile(sample, DEFAULT_REDACTION_PROFILE), containsSecret(sample));
  }
  // Non-secrets are untouched, secrets become distinguishing placeholders.
  const out = redactWithProfile(
    { path: "x", apiKey: "value-one" }, DEFAULT_REDACTION_PROFILE) as Record<string, string>;
  assert.equal(out.path, "x");
  assert.match(out.apiKey, /^\[REDACTED:[0-9a-f]{8}\]$/);
});

test("redaction: default value rules cover common issuer token prefixes", () => {
  // Fake samples shaped like the real formats (never real credentials).
  // Each of these used to slip past the value pattern and land on disk
  // verbatim whenever it appeared under an innocuous key.
  const secrets = [
    "hf_" + "Ab3dEf6h".repeat(5),                    // Hugging Face
    "npm_" + "Ab3dEf6h".repeat(5),                   // npm
    "glpat-" + "Ab3dEf6h-_".repeat(2),               // GitLab PAT
    "AIzaSy" + "Ab3dEf6h-_".repeat(3) + "Ab3",       // Google API key (39 chars)
    "sk_live_" + "Ab3dEf6h".repeat(3),               // Stripe secret
    "sk_test_" + "Ab3dEf6h".repeat(3),               // Stripe test secret
    "rk_live_" + "Ab3dEf6h".repeat(3),               // Stripe restricted
    "pypi-" + "AgEIcHlwaS5vcmc".repeat(4),           // PyPI macaroon
    "dop_v1_" + "a1b2c3d4".repeat(8),                // DigitalOcean
    "gho_" + "Ab3dEf6h".repeat(5),                   // GitHub OAuth (ghp_ siblings)
    "ghu_" + "Ab3dEf6h".repeat(5),
    "ghs_" + "Ab3dEf6h".repeat(5),
    "ghr_" + "Ab3dEf6h".repeat(5),
  ];
  for (const s of secrets) {
    assert.equal(containsSecret(s), true, `not detected: ${s.slice(0, 12)}…`);
    assert.match(redact(s) as string, /^\[REDACTED:[0-9a-f]{8}\]$/, `not redacted: ${s.slice(0, 12)}…`);
    // Embedded in prose / under an innocuous key it must still hide.
    const wrapped = redact({ note: `deploy used ${s} yesterday` }) as { note: string };
    assert.match(wrapped.note, /^\[REDACTED:[0-9a-f]{8}\]$/);
    assert.equal(containsSecret({ note: `deploy used ${s} yesterday` }), true);
  }
  // Look-alikes stay readable: bare prefixes, short suffixes, ordinary
  // identifiers and package names must not be redacted.
  const innocent = [
    "hf_model", "npm_package_name", "sk_live_demo", "glpat-short",
    "pypi-some-package-name", "dop_v1_draft", "AIzaSyShort",
    "the hf_ and npm_ prefixes denote tokens",
    "gho_story", "rk_test_fixture",
  ];
  for (const s of innocent) {
    assert.equal(containsSecret(s), false, `false positive: ${s}`);
    assert.equal(redact(s), s, `false positive: ${s}`);
  }
});

test("redaction: parse is strict and fail-closed", () => {
  const good = { version: 1, name: "p", secretKeyPatterns: ["token"], secretValuePatterns: [] };
  assert.deepEqual(parseRedactionProfile(JSON.stringify(good)), good);
  assert.throws(() => parseRedactionProfile({ ...good, extra: 1 }), /unknown field/);
  assert.throws(() => parseRedactionProfile({ ...good, version: 2 }), /version/);
  assert.throws(() => parseRedactionProfile({ ...good, version: "1" }), /version/);
  assert.throws(() => parseRedactionProfile({ ...good, name: "" }), /name/);
  assert.throws(() => parseRedactionProfile({ ...good, name: " padded " }), /name/);
  assert.throws(() => parseRedactionProfile({ ...good, name: "x".repeat(65) }), /name/);
  assert.throws(() => parseRedactionProfile({ ...good, secretKeyPatterns: "token" }), /array/);
  assert.throws(() => parseRedactionProfile({ ...good, secretKeyPatterns: [42] }), /non-empty/);
  assert.throws(() => parseRedactionProfile({ ...good, secretKeyPatterns: [""] }), /non-empty/);
  assert.throws(() => parseRedactionProfile({ ...good, secretKeyPatterns: ["("] }), /valid regex/);
  assert.throws(() => parseRedactionProfile({ ...good, secretValuePatterns: ["a*"] }), /empty string/);
  assert.throws(() => parseRedactionProfile({ ...good, secretKeyPatterns: ["token", "token"] }), /duplicate/);
  assert.throws(
    () => parseRedactionProfile({ ...good, secretKeyPatterns: Array.from({ length: 33 }, (_, i) => `k${i}`) }),
    /max 32/);
  assert.throws(
    () => parseRedactionProfile({ ...good, secretKeyPatterns: ["x".repeat(513)] }), /max 512/);
  assert.throws(
    () => parseRedactionProfile({ version: 1, name: "empty", secretKeyPatterns: [], secretValuePatterns: [] }),
    /redact nothing/);
  // A profile may not hide its own recorded identity.
  assert.throws(() => parseRedactionProfile({ ...good, secretKeyPatterns: ["fingerprint"] }), /own recorded identity/);
  assert.throws(
    () => parseRedactionProfile({ version: 1, name: "INT-123456", secretKeyPatterns: [], secretValuePatterns: ["INT-[0-9]{6}"] }),
    /own recorded identity/);
  assert.throws(() => parseRedactionProfile(null), /object/);
  assert.throws(() => parseRedactionProfile([good]), /object/);
  // Store construction validates eagerly too.
  assert.throws(
    () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-redact-")),
      { redactionProfile: { ...good, version: 2 } as unknown as RedactionProfile }),
    /version/);
});

test("redaction: fingerprint is stable, field-order independent, rule-sensitive", () => {
  const a = redactionFingerprint(CUSTOM);
  assert.match(a, /^[0-9a-f]{64}$/);
  const reordered = JSON.parse(
    `{"secretValuePatterns":${JSON.stringify(CUSTOM.secretValuePatterns)},` +
    `"name":"strict-internal","version":1,` +
    `"secretKeyPatterns":${JSON.stringify(CUSTOM.secretKeyPatterns)}}`) as RedactionProfile;
  assert.equal(redactionFingerprint(reordered), a);
  assert.notEqual(redactionFingerprint({ ...CUSTOM, name: "other" }), a);
  assert.notEqual(
    redactionFingerprint({ ...CUSTOM, secretKeyPatterns: [...CUSTOM.secretKeyPatterns, "ssn"] }), a);
  assert.notEqual(
    redactionFingerprint({ ...CUSTOM, secretKeyPatterns: [...CUSTOM.secretKeyPatterns].reverse() }), a);
  assert.deepEqual(profileRef(CUSTOM), { name: "strict-internal", version: 1, fingerprint: a });
  assert.deepEqual(redactionRecord(CUSTOM), { profile: CUSTOM, fingerprint: a });
});

test("redaction: custom profile hides custom keys (case-insensitive) and values", () => {
  const out = redactWithProfile({
    Internal_ID: "emp-42",
    nested: [{ note: "badge INT-123456 issued" }, { note: "badge INT-12 issued" }],
    path: "README.md",
  }, CUSTOM) as { Internal_ID: string; nested: Array<{ note: string }>; path: string };
  assert.match(out.Internal_ID, /^\[REDACTED:/);
  assert.match(out.nested[0].note, /^\[REDACTED:/);
  assert.equal(out.nested[1].note, "badge INT-12 issued");
  assert.equal(out.path, "README.md");
  assert.equal(containsSecretWithProfile({ internalId: "emp-42" }, CUSTOM), true);
  assert.equal(containsSecretWithProfile(out, CUSTOM), false);
  // The default profile does not know the custom rules.
  assert.equal(containsSecretWithProfile({ internalId: "emp-42" }, DEFAULT_REDACTION_PROFILE), false);
});

test("redaction: store records profile in meta + run.started and redacts by it", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  const meta = s.readMeta(run.runId);
  assert.deepEqual(meta.redaction, redactionRecord(CUSTOM));
  const started = s.readEvents(run.runId)[0];
  assert.equal(started.kind, "run.started");
  assert.deepEqual(started.data.redaction, profileRef(CUSTOM));
  s.append(run.runId, "tool.call",
    { args: { internalId: "emp-42", note: "badge INT-123456", path: "x" } }, "lookup");
  const raw = readFileSync(join(s.root, "runs", run.runId, "events.jsonl"), "utf8");
  assert.ok(!raw.includes("emp-42") && !raw.includes("INT-123456"));
  assert.ok(raw.includes("[REDACTED:"));
  assert.equal(s.verify(run.runId).ok, true);
  // Default store: default profile recorded, behaviour unchanged.
  const d = fresh();
  const drun = d.createRun("plain");
  assert.deepEqual(d.readMeta(drun.runId).redaction, redactionRecord(DEFAULT_REDACTION_PROFILE));
});

test("redaction: appends follow the run's profile, not the store instance's", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  const reopened = new LedgerStore(s.root); // default-profile store
  reopened.append(run.runId, "note", { internalId: "emp-99" });
  const other = new LedgerStore(s.root, {
    redactionProfile: { version: 1, name: "other", secretKeyPatterns: ["zzz"], secretValuePatterns: [] },
  });
  other.append(run.runId, "note", { note: "INT-654321" });
  const raw = readFileSync(join(s.root, "runs", run.runId, "events.jsonl"), "utf8");
  assert.ok(!raw.includes("emp-99") && !raw.includes("INT-654321"));
  assert.equal(reopened.verify(run.runId).ok, true);
});

test("redaction: tampered meta profile fails closed on append and verify", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  const before = s.readMeta(run.runId).eventCount;
  // Weaken the rules, keep the fingerprint: append must refuse.
  editMeta(s, run.runId, (meta) => {
    meta.redaction!.profile.secretKeyPatterns = ["nothing-matches-this"];
  });
  assert.throws(() => s.append(run.runId, "note", { internalId: "emp-1" }), /fingerprint mismatch/);
  assert.equal(s.readMeta(run.runId).eventCount, before); // nothing was written
  assert.equal(s.verify(run.runId).ok, false);
  // Recompute a consistent fingerprint for weakened rules: the run.started
  // ref still disagrees, so verify (and therefore export/sign) refuses.
  editMeta(s, run.runId, (meta) => {
    meta.redaction = redactionRecord(meta.redaction!.profile);
  });
  const v = s.verify(run.runId);
  assert.equal(v.ok, false);
  assert.match(v.reason!, /does not match run\.started/);
  assert.throws(() => s.exportBundle(run.runId), /refusing to export/);
  // Deleting the record entirely is also caught (run.started still has the ref).
  editMeta(s, run.runId, (meta) => { delete meta.redaction; });
  assert.equal(s.verify(run.runId).ok, false);
});

test("redaction: fork inherits the parent profile; legacy fork stays legacy", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  s.append(run.runId, "tool.call", { args: { path: "x" } }, "read_file");
  const fork = s.fork(run.runId);
  assert.deepEqual(s.readMeta(fork.runId).redaction, redactionRecord(CUSTOM));
  const forkCreated = s.readEvents(fork.runId).at(-1)!;
  assert.deepEqual(forkCreated.data.redaction, profileRef(CUSTOM));
  s.append(fork.runId, "note", { internalId: "emp-7" });
  const raw = readFileSync(join(s.root, "runs", fork.runId, "events.jsonl"), "utf8");
  assert.ok(!raw.includes("emp-7"));
  assert.equal(s.verify(fork.runId).ok, true);

  const legacy = legacyRun(s, "run_legacyfork");
  s.append(legacy.runId, "note", { text: "hi" });
  const legacyFork = s.fork(legacy.runId);
  assert.equal(s.readMeta(legacyFork.runId).redaction, undefined);
  assert.equal(s.verify(legacyFork.runId).ok, true);
});

test("redaction: legacy runs keep appending under the default profile", () => {
  const s = fresh(CUSTOM); // store profile must not re-rule a legacy run
  const legacy = legacyRun(s);
  s.append(legacy.runId, "tool.call",
    { args: { apiKey: "value-one", internalId: "emp-42" } }, "call_api");
  const event = s.readEvents(legacy.runId).at(-1)!;
  const args = event.data.args as Record<string, string>;
  assert.match(args.apiKey, /^\[REDACTED:/); // default rule applied
  assert.equal(args.internalId, "emp-42"); // custom rule NOT applied to legacy run
  assert.equal(s.verify(legacy.runId).ok, true);
});

test("redaction: approvals redact under the run's profile", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  const approval = s.createApproval({
    id: "appr_1", runId: run.runId, tool: "lookup",
    args: { internalId: "emp-42" }, reason: "test",
  });
  assert.match(approval.args.internalId as string, /^\[REDACTED:/);
  // Unknown run: the store's profile applies.
  const orphan = s.createApproval({
    id: "appr_2", runId: "run_missing", tool: "lookup",
    args: { note: "INT-123456" }, reason: "test",
  });
  assert.match(orphan.args.note as string, /^\[REDACTED:/);
  // Tampered run meta: fail closed rather than queue a plaintext approval.
  editMeta(s, run.runId, (meta) => { meta.redaction!.fingerprint = "0".repeat(64); });
  assert.throws(() => s.createApproval({
    id: "appr_3", runId: run.runId, tool: "lookup", args: {}, reason: "test",
  }), /fingerprint mismatch/);
});

test("redaction: bundle import validates the profile before writing anything", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  s.append(run.runId, "run.finished", { ok: true });
  const bundle = s.exportBundle(run.runId);
  assert.deepEqual(bundle.meta.redaction, redactionRecord(CUSTOM));

  const target = fresh();
  const imported = target.importBundle(bundle);
  assert.deepEqual(imported.redaction, redactionRecord(CUSTOM));
  target.append(imported.runId, "note", { internalId: "emp-5" });
  const raw = readFileSync(join(target.root, "runs", imported.runId, "events.jsonl"), "utf8");
  assert.ok(!raw.includes("emp-5"));

  // Forged profile with a recomputed bundleHash: still refused, nothing written.
  const forged = JSON.parse(JSON.stringify(bundle)) as typeof bundle;
  forged.meta.redaction = redactionRecord({
    version: 1, name: "weak", secretKeyPatterns: ["nothing"], secretValuePatterns: [],
  });
  forged.bundleHash = hashValue({ meta: forged.meta, events: forged.events });
  const target2 = fresh();
  assert.throws(() => target2.importBundle(forged), /refusing to import bundle/);
  assert.equal(existsSync(join(target2.root, "runs", run.runId, "meta.json")), false);

  // Malformed record (fingerprint not matching profile): refused too.
  const broken = JSON.parse(JSON.stringify(bundle)) as typeof bundle;
  broken.meta.redaction!.fingerprint = "f".repeat(64);
  broken.bundleHash = hashValue({ meta: broken.meta, events: broken.events });
  assert.throws(() => fresh().importBundle(broken), /fingerprint mismatch/);
});

const CANDIDATE: Policy = { default: "allow", rules: [{ tool: "write_*", decision: "deny" }] };

test("redaction: simulator reports each run's profile ref, legacy labelled", () => {
  const s = fresh(CUSTOM);
  const run = s.createRun("custom-agent");
  s.append(run.runId, "tool.call", { args: { path: "x" } }, "write_file");
  const legacy = legacyRun(s);
  s.append(legacy.runId, "tool.call", { args: { path: "y" } }, "write_file");

  const report = simulatePolicy([
    { runId: run.runId, events: s.readEvents(run.runId), meta: s.readMeta(run.runId) },
    { runId: legacy.runId, events: s.readEvents(legacy.runId), meta: s.readMeta(legacy.runId) },
  ], CANDIDATE);
  assert.deepEqual(report.redactionProfiles, [
    { runId: run.runId, ...profileRef(CUSTOM), source: "meta" },
    { runId: legacy.runId, ...profileRef(DEFAULT_REDACTION_PROFILE), source: "legacy-default" },
  ]);
  const md = simulationToMarkdown(report);
  assert.ok(md.includes("strict-internal") && md.includes("legacy-default"));

  // Events only: ref comes from run.started; legacy events stay legacy.
  const eventsOnly = simulatePolicy([
    { runId: run.runId, events: s.readEvents(run.runId) },
    { runId: legacy.runId, events: s.readEvents(legacy.runId) },
  ], CANDIDATE);
  assert.equal(eventsOnly.redactionProfiles[0].source, "run.started");
  assert.equal(eventsOnly.redactionProfiles[0].fingerprint, redactionFingerprint(CUSTOM));
  assert.equal(eventsOnly.redactionProfiles[1].source, "legacy-default");

  // Misattributed or tampered meta throws instead of being reported.
  assert.throws(
    () => simulatePolicy([{ runId: legacy.runId, events: [], meta: s.readMeta(run.runId) }], CANDIDATE),
    /misattribute/);
  editMeta(s, run.runId, (meta) => { meta.redaction!.fingerprint = "0".repeat(64); });
  assert.throws(
    () => simulatePolicy(
      [{ runId: run.runId, events: s.readEvents(run.runId), meta: s.readMeta(run.runId) }], CANDIDATE),
    /fingerprint mismatch/);
});

function attestSetup(profile?: RedactionProfile) {
  const dir = mkdtempSync(join(tmpdir(), "aledger-redact-attest-"));
  const store = new LedgerStore(join(dir, "store"), profile ? { redactionProfile: profile } : {});
  const keys = generateKeyFiles(join(dir, "signing.key.pem"), join(dir, "signing.pub.pem"));
  const privateKey = loadPrivateKey(keys.privateKeyPath);
  const trusted = addTrustedKey(emptyTrustStore(), keys.publicKeyPem, { label: "ci" }).store;
  return { dir, store, keys, privateKey, trusted };
}

test("redaction: attestation signs the profile fingerprint (null for legacy)", () => {
  const { store, privateKey, trusted } = attestSetup(CUSTOM);
  const run = store.createRun("custom-agent");
  store.append(run.runId, "run.finished", { ok: true });
  const att = signRun(store, run.runId, privateKey);
  assert.equal(att.payload.redactionFingerprint, redactionFingerprint(CUSTOM));
  assert.equal(verifyRunAttestation(store, run.runId, att, { trustStore: trusted }).status, "valid");

  const bundle = store.exportBundle(run.runId);
  const bundleAtt = signBundle(bundle, privateKey);
  assert.equal(bundleAtt.payload.redactionFingerprint, redactionFingerprint(CUSTOM));
  assert.equal(
    verifyAttestationAgainstBundle(bundle, bundleAtt, { trustStore: trusted }).status, "valid");

  // Default-profile run: the default fingerprint is signed, explicitly.
  const plain = attestSetup();
  const plainRun = plain.store.createRun("plain");
  assert.equal(
    signRun(plain.store, plainRun.runId, plain.privateKey).payload.redactionFingerprint,
    redactionFingerprint(DEFAULT_REDACTION_PROFILE));

  // Legacy run: null — no recorded rules, none invented.
  const legacy = legacyRun(store, "run_legacyatt");
  store.append(legacy.runId, "run.finished", { ok: true });
  const legacyAtt = signRun(store, legacy.runId, privateKey);
  assert.equal(legacyAtt.payload.redactionFingerprint, null);
  assert.equal(
    verifyRunAttestation(store, legacy.runId, legacyAtt, { trustStore: trusted }).status, "valid");
});

test("redaction: pre-profile attestation (no field) still verifies, with warning", () => {
  const { store, keys, privateKey, trusted } = attestSetup(CUSTOM);
  const run = store.createRun("custom-agent");
  store.append(run.runId, "run.finished", { ok: true });
  const meta = store.readMeta(run.runId);
  // Sign exactly the old payload shape — no redactionFingerprint key at all.
  const payload = {
    format: "agent-ledger/attestation" as const, version: 1 as const,
    runId: run.runId, headHash: meta.headHash, eventCount: meta.eventCount,
    policyHash: null, signedAt: new Date().toISOString(), keyId: keys.keyId, signer: null,
  };
  const oldAtt: Attestation = {
    payload, algorithm: "ed25519", publicKey: keys.publicKeyPem,
    signature: cryptoSign(null, Buffer.from(canonical(payload), "utf8"), privateKey).toString("base64"),
  };
  const parsed = parseAttestation(JSON.stringify(oldAtt));
  assert.ok(!("redactionFingerprint" in parsed.payload)); // never backfilled
  const result = verifyRunAttestation(store, run.runId, oldAtt, { trustStore: trusted });
  assert.equal(result.status, "valid");
  assert.ok(result.warnings.some((w) => /predates redaction profiles/.test(w)));

  // A signature binding the *wrong* fingerprint is a mismatch, not a pass.
  const wrongPayload = { ...payload, redactionFingerprint: "a".repeat(64) };
  const wrongAtt: Attestation = {
    payload: wrongPayload, algorithm: "ed25519", publicKey: keys.publicKeyPem,
    signature: cryptoSign(null, Buffer.from(canonical(wrongPayload), "utf8"), privateKey).toString("base64"),
  };
  const wrong = verifyRunAttestation(store, run.runId, wrongAtt, { trustStore: trusted });
  assert.equal(wrong.status, "mismatch");
  assert.ok(wrong.reasons.some((r) => /redaction profile fingerprint mismatch/.test(r)));

  // Malformed fingerprint values are rejected at parse.
  assert.throws(
    () => parseAttestation({ ...oldAtt, payload: { ...payload, redactionFingerprint: "nope" } }),
    /redactionFingerprint/);
});

test("redaction CLI: default/custom profile JSON, bad input exits 2, demo flag", () => {
  const dir = mkdtempSync(join(tmpdir(), "aledger-redact-cli-"));
  const home = join(dir, "store");
  const cli = join(process.cwd(), "dist/src/cli.js");
  const env = { ...process.env, AGENT_LEDGER_HOME: home };
  const run = (...argv: string[]) => spawnSync("node", [cli, ...argv], { env, encoding: "utf8" });

  const def = run("redaction");
  assert.equal(def.status, 0, def.stderr);
  const defJson = JSON.parse(def.stdout) as { profile: RedactionProfile; fingerprint: string };
  assert.deepEqual(defJson.profile, DEFAULT_REDACTION_PROFILE);
  assert.equal(defJson.fingerprint, redactionFingerprint(DEFAULT_REDACTION_PROFILE));

  const profileFile = join(dir, "profile.json");
  writeFileSync(profileFile, JSON.stringify(CUSTOM));
  const custom = run("redaction", "--profile", profileFile);
  assert.equal(custom.status, 0, custom.stderr);
  assert.equal(JSON.parse(custom.stdout).fingerprint, redactionFingerprint(CUSTOM));

  const badFile = join(dir, "bad.json");
  writeFileSync(badFile, JSON.stringify({ version: 1, name: "x", secretKeyPatterns: ["("], secretValuePatterns: [] }));
  assert.equal(run("redaction", "--profile", badFile).status, 2);
  assert.equal(run("redaction", "--bogus").status, 2);
  assert.equal(run("redaction", "extra").status, 2);
  assert.equal(run("proxy", "--bogus", "--", "node", "-e", "").status, 2);

  // demo creates its run under the given profile.
  const demo = run("demo", "--redaction-profile", profileFile);
  assert.equal(demo.status, 0, demo.stderr);
  const baselineId = /baseline: (\S+)/.exec(demo.stdout)![1];
  const meta = JSON.parse(
    readFileSync(join(home, "runs", baselineId, "meta.json"), "utf8")) as RunMeta;
  assert.deepEqual(meta.redaction, redactionRecord(CUSTOM));
  assert.equal(run("demo", "--bogus").status, 2);
});

test("redaction: secret-keyed non-string values are hidden wholesale, not leaked", () => {
  // Real shapes from tool args: credential objects, numeric PINs/session
  // ids, cookie jars. The key says "secret"; the value's type must not
  // decide whether it reaches disk.
  const secret = {
    password: { value: "hunter2-plain" },
    api_key: { nested: "plain-secret-value" },
    credentials: { user: "alice", pass: "hunter2" },
    cookie: { session: "abc123plain" },
    pin_password: 12345678,
    session_id: 987654321,
    authorization: ["Bearer", "plain-token"],
  };
  const out = redact(secret) as Record<string, unknown>;
  for (const [k, v] of Object.entries(out)) {
    assert.match(v as string, /^\[REDACTED:[0-9a-f]{8}\]$/, `${k} not redacted: ${JSON.stringify(v)}`);
  }
  const raw = JSON.stringify(out);
  for (const leak of ["hunter2", "plain-secret-value", "alice", "abc123plain", "12345678", "987654321", "plain-token"]) {
    assert.ok(!raw.includes(leak), `leaked ${leak}`);
  }
  // containsSecret agrees before, and is clean after.
  assert.equal(containsSecret(secret), true);
  assert.equal(containsSecret(out), false);
  // Default profile == legacy, custom profile hides its own keys the same way.
  assert.deepEqual(redactWithProfile(secret, DEFAULT_REDACTION_PROFILE), out);
  assert.equal(containsSecretWithProfile(secret, DEFAULT_REDACTION_PROFILE), true);
  const custom = redactWithProfile({ internal_id: { value: 42 } }, CUSTOM) as Record<string, unknown>;
  assert.match(custom.internal_id as string, /^\[REDACTED:[0-9a-f]{8}\]$/);
  // Placeholders still distinguish different secrets, and are stable
  // regardless of object key order.
  assert.notEqual(redact({ password: { a: 1 } }), redact({ password: { a: 2 } }));
  assert.deepEqual(
    redact({ password: { a: 1, b: 2 } }), redact({ password: { b: 2, a: 1 } }));
  // Non-secret-bearing values under a secret key stay readable, and
  // ordinary nested data is untouched.
  assert.deepEqual(
    redact({ password: null, secret_required: true, cookie: {}, authorization: [],
      nested: { user: "alice", count: 3 }, token_count: 1234 }),
    { password: null, secret_required: true, cookie: {}, authorization: [],
      nested: { user: "alice", count: 3 }, token_count: 1234 });
  assert.equal(containsSecret({ password: null, secret_required: true }), false);
  // A secret-shaped object *key* is itself a secret and must not land.
  const keyed = { ["sk-" + "a".repeat(24)]: "v" };
  assert.equal(containsSecret(keyed), true);
  assert.ok(!JSON.stringify(redact(keyed)).includes("sk-"));
  assert.equal(containsSecret(redact(keyed)), false);
  // End to end: nothing secret-shaped reaches events.jsonl.
  const s = fresh();
  const run = s.createRun("nested-secret-agent");
  s.append(run.runId, "tool.call", { args: secret }, "login");
  const disk = readFileSync(join(s.root, "runs", run.runId, "events.jsonl"), "utf8");
  for (const leak of ["hunter2", "plain-secret-value", "abc123plain", "12345678", "plain-token"]) {
    assert.ok(!disk.includes(leak), `on disk: ${leak}`);
  }
  assert.equal(s.verify(run.runId).ok, true);
});
