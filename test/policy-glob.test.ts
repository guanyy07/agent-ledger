import assert from "node:assert/strict";
import test from "node:test";
import { DEFAULT_POLICY, evaluatePolicy, globMatch } from "../src/policy.js";
import type { Policy } from "../src/types.js";

// Regression: `*` used to compile to `.*`, which does not match line
// terminators. A tool name containing "\n" therefore slipped past deny
// rules like `*shell*` and fell through to the default decision.

test("globMatch: * spans line terminators", () => {
  for (const sep of ["\n", "\r", "\r\n", "\u2028", "\u2029"]) {
    assert.equal(globMatch("*shell*", `x${sep}shell`), true, JSON.stringify(sep));
    assert.equal(globMatch("*shell*", `shell${sep}x`), true, JSON.stringify(sep));
    assert.equal(globMatch("*", `a${sep}b`), true, JSON.stringify(sep));
    assert.equal(globMatch("read_*", `read_${sep}file`), true, JSON.stringify(sep));
  }
});

test("policy: newline in tool name does not bypass a deny rule", () => {
  // Default policy: *shell* / *exec* deny, default require_approval.
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "run_shell", {}).decision, "deny");
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "x\nshell", {}).decision, "deny");
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "shell\nx", {}).decision, "deny");
  assert.equal(evaluatePolicy(DEFAULT_POLICY, "x\nexec", {}).decision, "deny");

  // Worst case: permissive default, deny is the only guard.
  const policy: Policy = {
    default: "allow",
    rules: [{ tool: "*shell*", decision: "deny" }],
  };
  assert.equal(evaluatePolicy(policy, "x\nshell", {}).decision, "deny");
  assert.equal(evaluatePolicy(policy, "shell\r\nx", {}).decision, "deny");
  assert.equal(evaluatePolicy(policy, "read_file", {}).decision, "allow");
});

test("globMatch: other semantics unchanged (only * is special)", () => {
  assert.equal(globMatch("read_*", "read_file"), true);
  assert.equal(globMatch("read_*", "xread_file"), false); // anchored
  assert.equal(globMatch("read_*", "read"), false); // literal prefix incl. _
  assert.equal(globMatch("read_*", "READ_file"), false); // case-sensitive
  assert.equal(globMatch("fs.write_file", "fs.write_file"), true);
  assert.equal(globMatch("fs.write_file", "fsXwrite_file"), false); // dot is literal
  assert.equal(globMatch("a?c", "a?c"), true); // ? is literal, not single-char
  assert.equal(globMatch("a?c", "abc"), false);
  assert.equal(globMatch("[abc]", "[abc]"), true); // no character classes
  assert.equal(globMatch("[abc]", "a"), false);
  assert.equal(globMatch("**", "anything\nat all"), true); // ** behaves as *
  assert.equal(globMatch("*", ""), true);
  assert.equal(globMatch("", ""), true);
  assert.equal(globMatch("", "x"), false);
  assert.equal(globMatch("a\nb", "a\nb"), true); // literal newline in pattern
  assert.equal(globMatch("a\nb", "a b"), false);
});
