import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LedgerStore } from "../src/store.js";

/**
 * The approval queue is a file queue shared across processes by design:
 * the proxy creates + polls, the console / CLI decide, and the proxy's
 * own timeout decides too. A decision must therefore be exactly-once
 * across processes, not just within one:
 *
 * - decideApproval used to read-check-write with no lock, so a console
 *   grant racing the proxy timeout (or a CLI deny) could BOTH succeed:
 *   the file ended with whichever writer landed last, the ledger got
 *   both approval.granted and approval.denied, and the proxy — polling
 *   the file — could forward a write whose final recorded decision was
 *   "denied" (reproduced 21/30 trials with two racing processes).
 * - createApproval used to overwrite an existing id unconditionally,
 *   so reusing an id reset a decided approval back to pending with
 *   different tool/args, ready to be granted a second time.
 */

const fresh = () => new LedgerStore(mkdtempSync(join(tmpdir(), "aledger-apr-")));

test("createApproval refuses an existing id instead of resetting it", () => {
  const s = fresh();
  const r = s.createRun("a");
  s.createApproval({ id: "apr_1", runId: r.runId, tool: "write_file", args: { path: "safe" }, reason: "t" });
  // Still pending: a second create with different args must not swap
  // what the human is about to approve.
  assert.throws(
    () => s.createApproval({ id: "apr_1", runId: r.runId, tool: "delete_file", args: { path: "/etc" }, reason: "t" }),
    /already exists/,
  );
  let [a] = s.listApprovals();
  assert.equal(a.tool, "write_file");
  assert.deepEqual(a.args, { path: "safe" });
  assert.equal(a.status, "pending");

  // Already decided: re-creating must not resurrect it for a 2nd grant.
  s.decideApproval("apr_1", false, "human");
  assert.throws(
    () => s.createApproval({ id: "apr_1", runId: r.runId, tool: "delete_file", args: { path: "/etc" }, reason: "t" }),
    /already exists/,
  );
  [a] = s.listApprovals();
  assert.equal(a.status, "denied");
  assert.equal(a.tool, "write_file");
  assert.throws(() => s.decideApproval("apr_1", true, "human2"), /already denied/);
  const kinds = s.readEvents(r.runId).filter((e) => e.kind.startsWith("approval.")).map((e) => e.kind);
  assert.deepEqual(kinds, ["approval.denied"]);
});

const storeUrl = new URL("../src/store.js", import.meta.url).href;

function decideInChild(root: string, granted: boolean): Promise<string> {
  const code = `
    import { LedgerStore } from ${JSON.stringify(storeUrl)};
    const s = new LedgerStore(${JSON.stringify(root)});
    try { console.log("OK:" + s.decideApproval("apr_1", ${granted}, "child-${granted}").status); }
    catch (e) { console.log("ERR:" + e.message); }`;
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, ["--input-type=module", "-e", code],
      { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    p.stdout.on("data", (d) => { out += d; });
    p.stderr.on("data", (d) => { err += d; });
    p.on("error", reject);
    p.on("exit", () => resolve(out.trim() || `ERR:child died: ${err.trim()}`));
  });
}

test("racing deciders in two processes: exactly one decision, one ledger event", async () => {
  for (let trial = 0; trial < 8; trial++) {
    const s = fresh();
    const r = s.createRun("a");
    // Large args widen the read->write window the race used to live in.
    s.createApproval({
      id: "apr_1", runId: r.runId, tool: "write_file",
      args: { blob: "x".repeat(1_000_000) }, reason: "t",
    });
    const results = await Promise.all([decideInChild(s.root, true), decideInChild(s.root, false)]);
    const wins = results.filter((x) => x.startsWith("OK:"));
    const losses = results.filter((x) => x.startsWith("ERR:"));
    assert.equal(wins.length, 1, `trial ${trial}: expected one winner, got ${results}`);
    assert.equal(losses.length, 1, `trial ${trial}: ${results}`);
    assert.match(losses[0], /already (granted|denied)/);
    const [final] = s.listApprovals();
    assert.equal(`OK:${final.status}`, wins[0], `trial ${trial}: file disagrees with winner`);
    const kinds = s.readEvents(r.runId)
      .filter((e) => e.kind === "approval.granted" || e.kind === "approval.denied")
      .map((e) => e.kind);
    assert.deepEqual(kinds, [`approval.${final.status}`],
      `trial ${trial}: ledger must carry exactly the winning decision`);
    // No lock/temp residue left in the queue directory.
    assert.deepEqual(readdirSync(join(s.root, "approvals")), ["apr_1.json"]);
  }
});

test("decideApproval fails closed while another decider holds the lock", () => {
  const root = mkdtempSync(join(tmpdir(), "aledger-apr-"));
  const s = new LedgerStore(root, { lockTimeoutMs: 50 });
  const r = s.createRun("a");
  s.createApproval({ id: "apr_1", runId: r.runId, tool: "write_file", args: {}, reason: "t" });
  const lock = join(root, "approvals", "apr_1.lock");
  writeFileSync(lock, "99999 held\n");
  assert.throws(() => s.decideApproval("apr_1", true, "test"), /locked/);
  assert.equal(s.listApprovals()[0].status, "pending"); // nothing decided unlocked
  unlinkSync(lock);
  assert.equal(s.decideApproval("apr_1", true, "test").status, "granted");
});
