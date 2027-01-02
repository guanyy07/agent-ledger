import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore, eventHash } from "../src/store.js";
import { canonical, hashValue } from "../src/hash.js";
import {
  addTrustedKey, attachAttestation, emptyTrustStore, generateKeyFiles,
  keyIdForPublicKey, loadPrivateKey, loadTrustStore, parseAttestation,
  parseTrustStore, policyHash, removeTrustedKey, resolveKeyId, revokeKey,
  saveTrustStore, shortKeyId, signBundle, signRun, trustStatus,
  verifyAttestationAgainstBundle, verifyBundleAttestations, verifyBundleIntegrity, verifyRunAttestation,
  type Attestation, type TrustStore,
} from "../src/attest.js";
import type { Policy } from "../src/types.js";

const POLICY: Policy = { default: "require_approval", rules: [{ tool: "read_*", decision: "allow" }] };

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "aledger-attest-"));
  const store = new LedgerStore(join(dir, "store"));
  const run = store.createRun("attested-agent");
  store.append(run.runId, "tool.call", { args: { path: "README.md" } }, "read_file");
  store.append(run.runId, "tool.result", { result: { ok: true } }, "read_file");
  store.append(run.runId, "run.finished", { ok: true });
  const keys = generateKeyFiles(join(dir, "signing.key.pem"), join(dir, "signing.pub.pem"));
  const privateKey = loadPrivateKey(keys.privateKeyPath);
  const trusted = addTrustedKey(emptyTrustStore(), keys.publicKeyPem, { label: "ci-signer" }).store;
  return { dir, store, runId: run.runId, keys, privateKey, trusted };
}

test("attest keygen: 0600 private key, refuses overwrite, never returns private material", () => {
  const { dir, keys } = setup();
  assert.equal(statSync(keys.privateKeyPath).mode & 0o777, 0o600);
  assert.match(keys.keyId, /^[0-9a-f]{64}$/);
  assert.equal(shortKeyId(keys.keyId), keys.keyId.slice(0, 16));
  assert.equal(keyIdForPublicKey(keys.publicKeyPem), keys.keyId);
  assert.equal(keyIdForPublicKey(readFileSync(keys.publicKeyPath, "utf8")), keys.keyId);
  // The API result must not carry the private key anywhere.
  assert.ok(!JSON.stringify(keys).includes("PRIVATE KEY"));
  assert.throws(
    () => generateKeyFiles(keys.privateKeyPath, join(dir, "other.pub.pem")),
    /refusing to overwrite/);
  assert.throws(
    () => generateKeyFiles(join(dir, "other.key.pem"), keys.publicKeyPath),
    /refusing to overwrite/);
  // A refused keygen leaves the original pair untouched.
  assert.equal(keyIdForPublicKey(readFileSync(keys.publicKeyPath, "utf8")), keys.keyId);
});

test("attest: sign then verify valid with a trusted key; policyHash null is explicit", () => {
  const { store, runId, keys, privateKey, trusted } = setup();
  const att = signRun(store, runId, privateKey, { signer: "release-bot" });
  assert.equal(att.payload.format, "agent-ledger/attestation");
  assert.equal(att.payload.version, 1);
  assert.equal(att.payload.runId, runId);
  assert.equal(att.payload.headHash, store.readMeta(runId).headHash);
  assert.equal(att.payload.eventCount, store.readEvents(runId).length);
  assert.equal(att.payload.policyHash, null); // no policy recorded: signed as null, not invented
  assert.equal(att.payload.keyId, keys.keyId);
  assert.equal(att.payload.signer, "release-bot");
  const r = verifyRunAttestation(store, runId, att, { trustStore: trusted });
  assert.equal(r.status, "valid");
  assert.equal(r.ok, true);
  // JSON round-trip (as read back from a file) verifies identically.
  assert.equal(verifyRunAttestation(store, runId, JSON.stringify(att), { trustStore: trusted }).status, "valid");
});

test("attest: policy hash binds the governing policy in both directions", () => {
  const { store, runId, privateKey, trusted } = setup();
  const att = signRun(store, runId, privateKey, { policy: POLICY });
  assert.equal(att.payload.policyHash, policyHash(POLICY));
  assert.equal(verifyRunAttestation(store, runId, att, { trustStore: trusted, policy: POLICY }).status, "valid");
  // Signed with a policy, verified without one: cannot confirm -> mismatch.
  assert.equal(verifyRunAttestation(store, runId, att, { trustStore: trusted }).status, "mismatch");
  // A different policy is not the attested policy.
  const other: Policy = { default: "allow", rules: [] };
  assert.equal(verifyRunAttestation(store, runId, att, { trustStore: trusted, policy: other }).status, "mismatch");
  // Signed with no policy, a policy claimed later does not verify either.
  const bare = signRun(store, runId, privateKey);
  assert.equal(verifyRunAttestation(store, runId, bare, { trustStore: trusted, policy: POLICY }).status, "mismatch");
});

test("attest: signing a tampered run is refused (fail-closed)", () => {
  const { store, runId, privateKey } = setup();
  const eventsPath = join(store.root, "runs", runId, "events.jsonl");
  writeFileSync(eventsPath, readFileSync(eventsPath, "utf8").replace("README.md", "SECRETS.md"));
  assert.equal(store.verify(runId).ok, false);
  assert.throws(() => signRun(store, runId, privateKey), /refusing to sign.*hash chain/);
});

test("attest: appending after signing is a mismatch, not a pass", () => {
  const { store, runId, privateKey, trusted } = setup();
  const att = signRun(store, runId, privateKey);
  store.append(runId, "note", { text: "one more thing" });
  const r = verifyRunAttestation(store, runId, att, { trustStore: trusted });
  assert.equal(r.status, "mismatch");
  assert.equal(r.ok, false);
  assert.match(r.reasons.join(" "), /head hash mismatch/);
  assert.match(r.reasons.join(" "), /event count mismatch/);
});

test("attest: tampered payload / signature / unknown fields are invalid", () => {
  const { store, runId, privateKey, trusted } = setup();
  const att = signRun(store, runId, privateKey);
  const clone = (): Attestation => JSON.parse(JSON.stringify(att)) as Attestation;

  const forgedPayload = clone();
  forgedPayload.payload.eventCount = 999;
  assert.equal(verifyRunAttestation(store, runId, forgedPayload, { trustStore: trusted }).status, "invalid");

  const forgedSig = clone();
  const sig = Buffer.from(forgedSig.signature, "base64");
  sig[0] ^= 0xff;
  forgedSig.signature = sig.toString("base64");
  assert.equal(verifyRunAttestation(store, runId, forgedSig, { trustStore: trusted }).status, "invalid");

  const smuggled = clone() as unknown as Record<string, unknown>;
  smuggled.extra = "trust me";
  assert.equal(verifyRunAttestation(store, runId, smuggled, { trustStore: trusted }).status, "invalid");
  assert.throws(() => parseAttestation(smuggled), /unknown field/);

  // Swapping in another key's public key breaks the keyId fingerprint check.
  const other = generateKeyFiles(
    join(mkdtempSync(join(tmpdir(), "aledger-attest-other-")), "k.pem"),
    join(mkdtempSync(join(tmpdir(), "aledger-attest-other-")), "k.pub.pem"));
  const swapped = clone();
  swapped.publicKey = other.publicKeyPem;
  assert.equal(verifyRunAttestation(store, runId, swapped, { trustStore: trusted }).status, "invalid");
});

test("attest: unknown key is valid-but-untrusted, distinct from invalid and valid", () => {
  const { store, runId, keys, privateKey, trusted } = setup();
  const att = signRun(store, runId, privateKey);
  // No trust store at all.
  assert.equal(verifyRunAttestation(store, runId, att).status, "valid-but-untrusted");
  // Empty trust store.
  assert.equal(verifyRunAttestation(store, runId, att, { trustStore: emptyTrustStore() }).status,
    "valid-but-untrusted");
  // Pinned public key counts as trust; a different pinned key does not.
  assert.equal(verifyRunAttestation(store, runId, att, { publicKey: keys.publicKeyPem }).status, "valid");
  const dir2 = mkdtempSync(join(tmpdir(), "aledger-attest-pin-"));
  const other = generateKeyFiles(join(dir2, "k.pem"), join(dir2, "k.pub.pem"));
  const r = verifyRunAttestation(store, runId, att, { publicKey: other.publicKeyPem });
  assert.equal(r.status, "valid-but-untrusted");
  assert.match(r.reasons.join(" "), /not the pinned key/);
  assert.equal(trustStatus(trusted, keys.keyId), "trusted");
  assert.equal(trustStatus(trusted, other.keyId), "unknown");
});

test("attest: revocation overrides trust and cannot be undone by re-adding", () => {
  const { store, runId, keys, privateKey, trusted } = setup();
  const att = signRun(store, runId, privateKey);
  const { store: afterRevoke, entry } = revokeKey(trusted, keys.keyId, { reason: "laptop lost" });
  assert.equal(entry.reason, "laptop lost");
  assert.equal(trustStatus(afterRevoke, keys.keyId), "revoked");
  const r = verifyRunAttestation(store, runId, att, { trustStore: afterRevoke });
  assert.equal(r.status, "revoked");
  assert.equal(r.ok, false);
  assert.match(r.reasons.join(" "), /laptop lost/);
  // Re-adding a revoked key is refused; re-revoking keeps the original record.
  assert.throws(() => addTrustedKey(afterRevoke, keys.publicKeyPem), /revoked/);
  const again = revokeKey(afterRevoke, keys.keyId, { reason: "different" });
  assert.equal(again.alreadyRevoked, true);
  assert.equal(again.entry.reason, "laptop lost");
  // Pre-emptive revocation of a never-trusted key by full fingerprint works.
  const preemptive = revokeKey(emptyTrustStore(), keys.keyId).store;
  assert.equal(verifyRunAttestation(store, runId, att, { trustStore: preemptive }).status, "revoked");
  // Removing trust (without revoking) drops back to valid-but-untrusted.
  const removed = removeTrustedKey(trusted, keys.keyId);
  assert.equal(removed.removed, true);
  assert.equal(verifyRunAttestation(store, runId, att, { trustStore: removed.store }).status,
    "valid-but-untrusted");
});

test("trust store: round-trip, prefix resolution, tampered store rejected", () => {
  const { dir, keys, trusted } = setup();
  const path = join(dir, "trust.json");
  saveTrustStore(path, trusted);
  const loaded = loadTrustStore(path);
  assert.equal(loaded.keys[0].keyId, keys.keyId);
  assert.equal(loaded.keys[0].label, "ci-signer");
  assert.equal(resolveKeyId(loaded, keys.keyId.slice(0, 12)), keys.keyId);
  assert.equal(resolveKeyId(loaded, keys.keyId), keys.keyId);
  assert.throws(() => resolveKeyId(loaded, "deadbeef"), /no key/);
  assert.throws(() => resolveKeyId(loaded, "xyz"), /invalid key id/);
  // Missing file = empty store (verification then fails closed as untrusted).
  assert.deepEqual(loadTrustStore(join(dir, "nope.json")).keys, []);
  // A store edited to swap the public key under a trusted keyId is rejected.
  const dir2 = mkdtempSync(join(tmpdir(), "aledger-attest-swap-"));
  const other = generateKeyFiles(join(dir2, "k.pem"), join(dir2, "k.pub.pem"));
  const tampered: TrustStore = JSON.parse(JSON.stringify(trusted)) as TrustStore;
  tampered.keys[0].publicKey = other.publicKeyPem;
  assert.throws(() => parseTrustStore(tampered), /does not hash to its keyId/);
  assert.throws(() => parseTrustStore("{not json"));
  assert.throws(() => parseTrustStore({ format: "x", version: 1, keys: [], revoked: [] }), /format/);
});

test("attest bundle: embedded attestation verifies offline; tampering fails closed", () => {
  const { store, runId, privateKey, trusted } = setup();
  const bundle = store.exportBundle(runId, POLICY);
  const att = signBundle(bundle, privateKey, { signer: "ci" });
  assert.equal(att.payload.policyHash, policyHash(POLICY)); // from the bundle's embedded policy
  const attested = attachAttestation(bundle, att);
  assert.equal(attested.bundleHash, bundle.bundleHash); // hash scope unchanged: old readers still import
  const results = verifyBundleAttestations(attested, { trustStore: trusted });
  assert.equal(results.length, 1);
  assert.equal(results[0].status, "valid");
  // Importing an attested bundle still works (extra field ignored by import).
  const store2 = new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-attest-import-")));
  assert.equal(store2.importBundle(attested).runId, runId);

  // Tamper an event: bundle hash + chain both break -> mismatch, never valid.
  const tamperedEvent = JSON.parse(JSON.stringify(attested)) as typeof attested;
  (tamperedEvent.events[1].data as { args: { path: string } }).args.path = "SECRETS.md";
  assert.equal(verifyBundleAttestations(tamperedEvent, { trustStore: trusted })[0].status, "mismatch");
  assert.throws(() => signBundle(tamperedEvent, privateKey), /refusing to sign bundle/);

  // Swap the embedded policy (bundleHash does not cover it): the attestation
  // policyHash is what catches this.
  const swappedPolicy = JSON.parse(JSON.stringify(attested)) as typeof attested;
  swappedPolicy.policy = { default: "allow", rules: [] };
  const r = verifyBundleAttestations(swappedPolicy, { trustStore: trusted })[0];
  assert.equal(r.status, "mismatch");
  assert.match(r.reasons.join(" "), /policy hash mismatch/);

  // An attestation for a different run cannot be attached or verified here.
  const otherRun = store.createRun("other");
  const foreign = signRun(store, otherRun.runId, privateKey);
  assert.throws(() => attachAttestation(bundle, foreign), /refusing to attach/);
  assert.equal(verifyAttestationAgainstBundle(bundle, foreign, { trustStore: trusted }).status, "mismatch");
  // No embedded attestations = empty result, which callers must not read as ok.
  assert.deepEqual(verifyBundleAttestations(bundle, { trustStore: trusted }), []);
});

test("attest bundle integrity: shape/seq defects import refuses are not intact or signable", () => {
  const { store, runId, privateKey, trusted } = setup();
  const good = store.exportBundle(runId, POLICY);
  const att = signBundle(good, privateKey);
  assert.equal(verifyBundleIntegrity(good).ok, true);

  // Re-chain + recompute bundleHash after each mutation, so only the
  // shape defect remains — bundleHash is recomputable by anyone.
  type Bundle = typeof good;
  const recraft = (mutate: (b: Bundle) => void): Bundle => {
    const b = JSON.parse(JSON.stringify(good)) as Bundle;
    mutate(b);
    let prev = "genesis";
    for (const e of b.events) {
      e.prevHash = prev;
      const { hash: _hash, ...rest } = e;
      e.hash = eventHash(rest);
      prev = e.hash;
    }
    b.meta.headHash = prev;
    b.meta.eventCount = b.events.length;
    b.bundleHash = hashValue({ meta: b.meta, events: b.events });
    return b;
  };

  // Seq gap: previously verified intact and signable, while import
  // refused the same bundle.
  const gap = recraft((b) => { b.events[1].seq = 5; });
  assert.equal(verifyBundleIntegrity(gap).ok, false);
  assert.match(verifyBundleIntegrity(gap).reasons.join(" "), /seq must be contiguous/);
  assert.throws(() => signBundle(gap, privateKey), /refusing to sign bundle/);
  assert.equal(verifyAttestationAgainstBundle(gap, att, { trustStore: trusted }).status, "mismatch");

  // Meta stripped to the fields the old chain check read.
  const bareMeta = recraft((b) => {
    b.meta = { runId, eventCount: b.events.length, headHash: b.meta.headHash } as Bundle["meta"];
  });
  assert.equal(verifyBundleIntegrity(bareMeta).ok, false);
  assert.match(verifyBundleIntegrity(bareMeta).reasons.join(" "), /meta\.name/);
  assert.throws(() => signBundle(bareMeta, privateKey), /refusing to sign bundle/);

  // Unknown event kind / non-object data.
  const badKind = recraft((b) => {
    (b.events[1] as { kind: string }).kind = "evil.kind";
    (b.events[1] as { data: unknown }).data = "not-an-object";
  });
  assert.equal(verifyBundleIntegrity(badKind).ok, false);
  assert.throws(() => signBundle(badKind, privateKey), /refusing to sign bundle/);

  // Malformed embedded policy: a reason, not an exception, and the
  // attestation verdict is mismatch rather than a throw.
  const badPolicy = recraft((b) => { (b as { policy: unknown }).policy = { default: "maybe" }; });
  assert.equal(verifyBundleIntegrity(badPolicy).ok, false);
  assert.match(verifyBundleIntegrity(badPolicy).reasons.join(" "), /embedded policy is malformed/);
  assert.equal(verifyAttestationAgainstBundle(badPolicy, att, { trustStore: trusted }).status, "mismatch");

  // Structurally broken entries never throw out of verification.
  const nullEvent = { ...good, events: [null] } as unknown as Bundle;
  assert.equal(verifyBundleIntegrity(nullEvent).ok, false);
  assert.equal(verifyAttestationAgainstBundle(nullEvent, att, { trustStore: trusted }).status, "mismatch");

  // Compatibility: a legacy bundle (no schemaVersion, no redaction
  // record/ref) with an unknown extra meta field still verifies and
  // signs, exactly as it still imports.
  const legacy = recraft((b) => {
    delete (b.meta as { schemaVersion?: number }).schemaVersion;
    delete (b.meta as { redaction?: unknown }).redaction;
    delete (b.events[0].data as { redaction?: unknown }).redaction;
    (b.meta as unknown as Record<string, unknown>).futureField = { nested: true };
  });
  assert.deepEqual(verifyBundleIntegrity(legacy), { ok: true, reasons: [] });
  assert.equal(signBundle(legacy, privateKey).payload.runId, runId);
});

test("attest: canonical serialisation is order-independent and signing is deterministic", () => {
  const { store, runId, privateKey, trusted } = setup();
  const signedAt = "2027-01-01T00:00:00.000Z";
  const a = signRun(store, runId, privateKey, { signedAt, signer: "bot" });
  const b = signRun(store, runId, privateKey, { signedAt, signer: "bot" });
  assert.equal(a.signature, b.signature); // Ed25519 is deterministic
  // Reordering payload keys (e.g. another JSON writer) changes nothing.
  const reordered = JSON.parse(
    `{"signature":${JSON.stringify(a.signature)},"publicKey":${JSON.stringify(a.publicKey)},` +
    `"algorithm":"ed25519","payload":{${Object.entries(a.payload).reverse()
      .map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(",")}}}`,
  ) as Attestation;
  assert.equal(canonical(reordered.payload), canonical(a.payload));
  assert.equal(verifyRunAttestation(store, runId, reordered, { trustStore: trusted }).status, "valid");
});

test("attest CLI: keygen/sign/verify/trust/revoke exit codes, private key never printed", () => {
  const dir = mkdtempSync(join(tmpdir(), "aledger-attest-cli-"));
  const home = join(dir, "store");
  const cli = join(process.cwd(), "dist/src/cli.js");
  const env = { ...process.env, AGENT_LEDGER_HOME: home };
  const run = (...argv: string[]) => spawnSync("node", [cli, ...argv], { env, encoding: "utf8" });

  assert.equal(run("demo").status, 0);
  const list = run("list");
  const runId = list.stdout.trim().split(/\s+/)[0];
  assert.match(runId, /^run_/);

  const keygen = run("attest", "keygen");
  assert.equal(keygen.status, 0, keygen.stderr);
  assert.match(keygen.stdout, /keyId: [0-9a-f]{64}/);
  assert.ok(!keygen.stdout.includes("PRIVATE KEY"));
  // Second keygen refuses to overwrite.
  assert.notEqual(run("attest", "keygen").status, 0);
  const privatePem = readFileSync(join(home, "keys", "ed25519-private.pem"), "utf8");
  assert.ok(!keygen.stdout.includes(privatePem.trim().split("\n")[1]));

  const attFile = join(dir, "att.json");
  const sign = run("attest", "sign", runId, "--signer", "cli-test", "--out", attFile);
  assert.equal(sign.status, 0, sign.stderr);
  assert.ok(!sign.stdout.includes("PRIVATE KEY"));

  // Untrusted: exit 1; --allow-untrusted: exit 0, status still reported honestly.
  const untrusted = run("attest", "verify", runId, attFile);
  assert.equal(untrusted.status, 1);
  assert.match(untrusted.stdout, /valid-but-untrusted/);
  assert.equal(run("attest", "verify", runId, attFile, "--allow-untrusted").status, 0);

  // Trust the key, then verification passes; list shows it.
  assert.equal(run("trust", "add", join(home, "keys", "ed25519-public.pem"), "--label", "me").status, 0);
  assert.match(run("trust", "list").stdout, /trusted/);
  const ok = run("attest", "verify", runId, attFile);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /"status": "valid"/);

  // Bundle path: export -> sign-bundle --attach -> verify-bundle offline.
  const bundleFile = join(dir, "run.bundle.json");
  const attestedFile = join(dir, "run.attested.json");
  assert.equal(run("export", runId, bundleFile).status, 0);
  assert.equal(run("attest", "sign-bundle", bundleFile, "--attach", "--out", attestedFile).status, 0);
  const vb = run("attest", "verify-bundle", attestedFile);
  assert.equal(vb.status, 0, vb.stdout + vb.stderr);
  // A bundle without attestations verifies nothing and exits non-zero.
  assert.equal(run("attest", "verify-bundle", bundleFile).status, 1);

  // Revoke by short prefix: verification now fails as revoked.
  const short = /keyId: ([0-9a-f]{16})/.exec(keygen.stdout)![1];
  assert.equal(run("trust", "revoke", short, "--reason", "test revocation").status, 0);
  const revoked = run("attest", "verify", runId, attFile);
  assert.equal(revoked.status, 1);
  assert.match(revoked.stdout, /"status": "revoked"/);
  assert.match(run("trust", "list").stdout, /revoked/);
});
