# auth

neozp's authentication package: sign-in flows, sessions, devices and
permissions (`auth/access`).

- Read [docs/roadmap.md](docs/roadmap.md), then the newest entry of
  [docs/status.md](docs/status.md). The design is
  [ADR 0001](docs/adr/0001-one-flow.md), the contract
  [docs/interface.md](docs/interface.md); [docs/brief.md](docs/brief.md) is
  the history before them.
- Claude owns this repository until v1.0.0, on the terms of
  [docs/ownership.md](docs/ownership.md) (delegated 2026-11-14). Only API
  design is epistemer's; the interface was locked by epistemer on
  2026-11-14. Security rules and merges are Claude's (told 2026-11-15).
- Additive API (a new function, option, field or key that changes nothing
  an app already uses) is this package's call, recorded as an amendment in
  interface §10; epistemer can overturn it (neozp D19, 2026-12-11).
  Breaking changes and interface locks stay epistemer's.
- Load the `cfgx`, `i18n` and `errors` skills before touching config, keys
  or errors.
- This is security code. A change to a rule of interface §5 needs a test
  that fails without it, and a review by the other model family before it
  merges. Never log, record in an event or return a secret: a password, a
  code, a token, a key.
- Randomness comes from `crypto/rand` only. Secrets are compared in constant
  time.
- zp (`/home/epistemer/zp`) is private and read-only. Keep its names and the
  detail of its weaknesses out of this repository, which is public: examples
  and tests use a toy shop.
- Every working session adds an entry to docs/status.md.

## Skills

- This package's skill is `auth` and neozp's design rules are the `neozp` skill: `.claude/skills/<name>/SKILL.md` for Claude Code, with identical copies at `.agents/skills/<name>/SKILL.md` for Gemini and agy. Read both before you write or review code here.
- Update this package's skill in the same pull request as any exported API change, in both copies, and add each new release tag to its line "Release tags this skill is written for:". CI fails otherwise (neozp's `tools/agents/check`); before pushing a tag, run `<neozp checkout>/tools/agents/check -release <tag> .` from this repository.
- `.claude/skills/neozp/`, `.agents/skills/neozp/` and `.agents/rules/neozp.md` are vendored from epistemer/neozp with its `tools/skills/sync`: change them there.
- The skills of the neozp packages this one uses are in their own repositories: [cfgx](https://github.com/epistemer/cfgx/blob/main/.claude/skills/cfgx/SKILL.md), [errors](https://github.com/epistemer/errors/blob/main/.claude/skills/errors/SKILL.md), [i18n](https://github.com/epistemer/i18n/blob/main/.claude/skills/i18n/SKILL.md). Read the ones your change touches.

@.agents/rules/neozp.md
