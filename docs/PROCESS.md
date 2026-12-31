# Project process

How agent-ledger is built, so work proceeds by process — not by prompting.
Every milestone follows the same loop; no step waits for a reminder.

## 1. Requirements
- Problem statement in one paragraph: who hurts, what they do today, what
  "better" means measurably.
- Scope / non-goals written before code (see ROADMAP non-goals).
- Acceptance criteria as testable statements, not adjectives.
- Prior-art check: search GitHub/npm for the same idea; record how this
  differs or why it still should exist.

## 2. Architecture
- Design note in `docs/` for any new subsystem: data model, failure modes,
  security boundary, what is deliberately not handled.
- Invariants that never break: secrets redacted before disk; replay and
  approval timeouts fail closed; JSONL log is the source of truth; zero
  runtime dependencies; console binds 127.0.0.1 by default.
- Multi-AI review for directional decisions: DeepSeek drafts options and
  boundary cases, Antigravity Gemini critiques architecture, Muse decides
  and records the decision + dissent in the milestone notes.

## 3. Roadmap & milestones
- ROADMAP.md is the contract: each version is a theme with checkboxes.
- A milestone is done only when every box is checked or explicitly deferred
  with a reason in the changelog.
- Versioning: semver; pre-1.0 minor = feature milestone, patch = fixes.
  Breaking API changes need a migration note.

## 4. Implementation
- Small, reviewable commits; each feature lands with its tests in the same
  commit. No feature without a failing-then-passing test.
- TypeScript strict, zero runtime deps; new deps need written justification.
- Public API changes update `src/index.ts` exports, README and docs together.

## 5. Testing
- Unit tests per subsystem (`node --test`), including adversarial cases:
  secret leakage, tampered logs, approval timeout, replay miss, XSS in
  console rendering, malformed policy/bundle input.
- Demo must run offline with no keys (`npm run demo`) and assert its claims.
- CI on Node 20 + 22 for every push; red CI blocks release.

## 6. Release
- Bump version, update CHANGELOG + ROADMAP checkboxes, tag, GitHub Release.
- npm publish via Trusted Publishing (OIDC) from GitHub Actions — no
  long-lived tokens. Package name claimed early; provenance on.
- Verify the published artifact: fresh install, run demo, check exports.

## 7. Community
- Issue templates for bug / false-positive / feature; honest limitations in
  README; respond to issues with reproduction first, fix second.
- Promotion in waves (X → HN → Reddit → V2EX), one project per wave,
  numbers and real output up front, no star begging, no borrowed metrics.
- Contribution path: CONTRIBUTING.md, good-first-issues from real gaps,
  credit contributors in changelog.
- Owner-authorized community presence (GitHub / X accounts managed by the
  agent): lurk in large open-source communities, apply to real contributor
  programs (OSPP 开源之夏, GSoC) when recruiting, study good projects'
  direction, and promote our projects — always truthful, within community
  rules, no spam, no fake engagement, contribution boundaries stated
  plainly (the anti-酥神 rule: borrowed halo gets audited).

## 8. Cadence (autonomous)
- Daily optimization pass: pick the next ROADMAP box or the highest-value
  issue, implement + test + push, report only substantive progress.
- Weekly: review issues/stars/downloads, prune roadmap, plan next milestone.
- Decisions that need the owner (spending, accounts, public posts under
  their name) are batched into one short ask with options prepared.
