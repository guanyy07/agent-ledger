# Policy

A policy is JSON. First matching rule wins; no match → `default`
(`allow` if omitted). Run `agent-ledger init` for the default policy:
reads flow, writes/deletes need approval, shell/exec denied, everything
else needs approval.

```json
{
  "default": "require_approval",
  "writeTools": ["publish_post"],
  "rules": [
    { "tool": "read_*",  "decision": "allow" },
    { "tool": "*shell*", "decision": "deny", "reason": "no shell" },
    { "tool": "write_file", "decision": "deny", "argContains": ".env",
      "reason": "never write env files" },
    { "tool": "write_*", "decision": "require_approval" }
  ]
}
```

- `tool`: glob over the tool name (`*` = any run of characters).
- `decision`: `allow` | `deny` | `require_approval`.
- `argContains`: only match when the canonical JSON of the arguments
  contains this substring.
- `argPattern`: only match when the canonical JSON of the arguments matches
  this regex.
- `writeTools`: extra tool names treated as writes for diff severity
  (built-in hints — write/delete/send/exec/… — always apply).

Test a decision without running anything:

```bash
agent-ledger policy check write_file '{"path":".env"}' --policy agent-ledger.policy.json
```

## Approvals

`require_approval` queues a request in `.agent-ledger/approvals/` and blocks
the call. Decide it in the web console (`agent-ledger serve`) or with
`agent-ledger approve <id>` / `deny <id>`. If nobody decides within the
timeout (default 120s in the proxy), the call is **denied** — approvals fail
closed, always.
