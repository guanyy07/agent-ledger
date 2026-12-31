# Contributing

```bash
npm install
npm test        # build + node:test suite
npm run demo    # end-to-end demo, no network needed
```

Ground rules:
- Zero runtime dependencies is a feature. Dev dependencies only.
- Secrets must never reach disk: anything appended goes through redaction.
- Replay and approvals fail closed. A miss or a timeout is a denial, never
  a fall-through to a live call.
- New event kinds / policy matchers need a test and a docs line.
