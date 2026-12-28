# neozp: standing decisions

Vendored from https://github.com/epistemer/neozp/blob/main/.agents/rules/neozp.md
by `tools/skills/sync`. Don't edit a copy: change it in neozp and sync again.
CI fails when a copy differs from neozp's.

These are epistemer's standing decisions, with the day each was made. They
bind every session in every neozp repository and every app built on neozp,
whichever model runs it. Claude reads this file through `CLAUDE.md`, Gemini
through `GEMINI.md` and agy natively; all three read the same text. Any
other tool is pointed at `AGENTS.md`. Where any other note, memory, design record, skill or
earlier default disagrees with this file, this file wins, and the other text
gets fixed in the same pull request.

## Design

1. **Declarations, not strings.** "The whole point of neozp is type-safe,
   no magic-strings, declarations! It's all about catching these bugs in the
   compile/build phase, not in code-reviews." (2026-12-16) Every permission,
   route, label, settings key, job, action, kind, scope or state is declared
   once as a Go value and used by identifier.
   **Shown text is one of them.** No Arabic letter is written in the code, its
   tests or its docs, and the English text written beside one goes with it:
   "When removed they should take their English counterparts with them."
   (2026-12-22) Nor is any other letter outside ASCII (2026-12-23): a test that
   needs one writes an escape, such as `\u00e9`, and symbols such as § and •
   may stay. Other languages are data that people enter in the running app; a
   test makes the Arabic it needs. `tools/agents/check` enforces all but the
   English half.
2. **Apps use the framework's typed values; they don't do its job.**
   "Business holds no framework code" means business "doesn't implement
   framework logic". Business and page code should use the typed values the
   framework declares and generates: route builders, path getters, labels,
   locales, typed permissions. (2026-12-16)
3. **Permissions.** Business declares its own typed permissions. Every
   handler gets its own typed permission by default; directives only share
   one across handlers, opt a route out as public, or import a permission
   already declared. Gated links and actions are hidden, and permissions are
   searchable at runtime. (2026-12-16)
4. **Roles live at runtime.** "roles are runtime behavior of groups! They
   are not set in code. Only permissions are!!!!" (2026-12-14) No role, group
   or bundle of permissions is named in code, seeds or docs.
5. **Decide at runtime.** "any decision that *can* be delegated for admins
   to make at runtime, *should* be delegated for admins to make at runtime!
   Any hardcoded value that *can* be injected from settings, *should* be
   injected from settings" (2026-12-12)
6. **Tools, not jobs.** "The job of the system is to provide the operators
   the necessary tools to do their jobs, not to do it for them." (2026-12-13)
7. **Settings live in `cfgx`, never in the database. An app runs as one
   process;** running it as several is out of scope. (2026-12-11)
8. **Private apps stay private.** Keep the names and details of private apps
   out of these public repositories; examples and tests use a toy shop. That
   goes for commit messages, branches, pull requests and issues too, and for
   what tells something without a name: how such an app is built, whom it
   serves, what was wrong with it. "An app needs it" is enough. Run
   `tools/agents/check -base origin/main` before you push, not after: it looks
   for the names from a list that isn't public (`tools/agents/README.md`).

## How work is done

9. **Every bug gets a postmortem,** not only a fix: how it got in and why
   nothing caught it, with the check that now would. (2026-12-16)
10. **Cross-model review.** A pull request is reviewed by the other model
    family before it merges, both ways: "Claude should review all the code
    Gemini writes similar to how Gemini reviews claude's code! ... Neon's
    review of hellium implementation doesn't count as cross-model!!"
    (2026-12-20) Two Gemini models, or two Claude models, are one family.
    No CI check enforces this: the session that merges confirms the review
    happened. Framework fixes then merge without waiting for
    epistemer: "There is a real loss of productivity when you wait for my
    confirmation to fix a bug, tag the release, push the fix/tag, or merge
    the fix." (2026-12-14) API design, breaking changes and interface locks
    stay epistemer's; additive API is the package's call, recorded as an
    amendment (2026-12-11).
11. **Skills stay current.** "make sure that the skills are up-to-date now
    and after any framework package release" (2026-12-16). A pull request
    that changes a package's exported API changes its skill too, and a
    release names its version in the skill. `tools/agents/check` enforces
    both.
12. **One memory for every model.** "I want yours and Gemini's memory in
    sync" (2026-12-16). Standing decisions and repository rules live only in
    `AGENTS.md` and this file. `CLAUDE.md` and `GEMINI.md` hold nothing but
    the import of `AGENTS.md` and notes on their own tools; CI fails when
    either grows rules of its own.

## Recording a new decision

When epistemer makes a decision that should outlast the session, the session
that hears it writes it, in epistemer's words with the date, to the
repository's `AGENTS.md` (or, when it binds every repository, to this file in
neozp, then syncs it) in the same pull request as the work it shapes. A note
in one model's private memory is not enough: the other model never sees it.
If the decision contradicts something already written, the same pull request
removes or rewrites the old text.
