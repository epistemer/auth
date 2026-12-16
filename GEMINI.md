# auth: notes for Gemini

This repository is `github.com/epistemer/auth`, a package of the neozp Go framework.

Before you write or review anything here:

1. Read `CLAUDE.md` in this folder. Its rules bind you as they bind Claude.
2. Read the skill for this package, `.agents/skills/auth/SKILL.md`, and neozp's design rules, `.agents/skills/neozp/SKILL.md`. They are
   identical copies of the files under `.claude/skills/`.
3. The skills of the neozp packages this one uses are in their own repositories: [cfgx](https://github.com/epistemer/cfgx/blob/main/.claude/skills/cfgx/SKILL.md), [errors](https://github.com/epistemer/errors/blob/main/.claude/skills/errors/SKILL.md), [i18n](https://github.com/epistemer/i18n/blob/main/.claude/skills/i18n/SKILL.md). Read the ones your change touches.

The neozp design rules, in short (the full text is the `neozp` skill):

- Declarations, not strings: every permission, route, label, settings key,
  job, action, kind, scope or state is declared once as a Go value and used
  by identifier, so a typo fails the build, not a review.
- Business and page code use the typed values the framework declares and
  generates (route builders, labels, typed permissions, message kinds); they
  don't re-implement framework logic.
- Permissions are declared in code; groups (roles) are made by admins at
  runtime and never named in code.
- What admins can decide at runtime, they decide at runtime; what can come
  from settings, comes from settings.

When you change the public API, update the skill in the same change and copy it to both `.claude/skills/auth/` and `.agents/skills/auth/`. CI fails when the copies differ.
