---
name: neozp
description: neozp's framework-wide design rules and a map of its package skills. Use it before writing, reviewing or briefing code in any neozp package (cfgx, i18n, genx, models, errors, auth, handlers, ui, messages, files, jobs, audit, htmz) or in an app built on neozp, and whenever you are about to write a string literal for a permission, route, path, label, settings key, job name, audit action, message kind, scope or state; when declaring permissions or deciding which permission a handler or route needs; when using generated route builders, labels or permissions from business or page code; when a group or role seems to belong in code; or when unsure which neozp package or skill covers a task.
---

# neozp: the design rules

neozp is a Go framework built as separate libraries, each in its own
repository under https://github.com/epistemer, with its own skill at
`.claude/skills/<package>/SKILL.md`. This skill holds what binds all of them
and every app built on them. Load the package skills for the packages you
touch; this one tells you how to use them.

## Rule 1: declarations, not strings

The owner's words: "The whole point of neozp is type-safe, no magic-strings,
declarations! It's all about catching these bugs in the compile/build phase,
not in code-reviews."

- Every name is **declared once**, as a Go value, in the package that owns it,
  and everything else refers to it **by identifier**. A typo must fail
  `go build`, `go vet` or the generator, never a review or a request.
- Prefer the value the framework declares or **generates**:
  - routes and paths: the route builders `handlers` generates
    (`adminroutes.Order(id).URL()`), never `"/orders/" + id`;
  - which route a request is on: `handlers.From(ctx)` compared with a
    builder's `.Route().Key`, never with a key literal;
  - labels and texts: the `L10n…` variables `i18n`, `models`, `handlers`
    and `cfgx` generate, never `L10n("some.path")` or `T(ctx, "key")`;
  - permissions: `*access.Perm` values (`access.Permission(...)` at package
    level, or the `Perm…` values `handlers` generates), never a key string
    passed to `Lookup`, `Require` or a test helper;
  - settings: the getters `cfgx` generates, never a key string;
  - message kinds: the `messages.Declare` value, compared with `.Key()`;
  - errors: the declared error values with `errors.Is`, never message text.
    Answer with a refusal only for the error that means it, and return any
    other: a database that is gone isn't "you may not" (`neozp-lint`'s
    `faults`);
  - enums and states: sqlc's or the package's constants of a named type,
    never `state == "open"`.
- A constant needs a **type of its own**. `const AisleTools = "tools"` is a
  string with a name: every field and parameter that takes it takes any other
  text too. Give it a type, and give the fields and parameters that type.
- Text a person reads is an `i18n.Key`, or an `errors.Key` for a refusal,
  never a literal, in one language or in several.
  A test that needs another language makes its text from the declared one, and
  no letter outside ASCII is written in any file: a test writes `\u00e9`, and
  an Arabic letter not even so (`tools/agents/check` refuses both).
- `neozp-lint` (`tools/lint`) reports all of these. Fix a finding with a
  declaration that has a type, not by giving the string a name. With `-tests`
  it reads the tests: a test compares with the constant, and takes a page's
  words from their key.
- Where a neozp API still takes a plain `string` for a name (job names,
  audit actions and subject types, files scopes, listing columns, some
  `cfgx` store calls), the package skill says so. Declare the name once as a
  const or var of a **named type** in the owning package and pass that:

  ```go
  type JobName string

  const SettleDay JobName = "settlement.day" // the only place this text appears

  // where the API takes a plain string, pass string(SettleDay)
  ```

  Then report the gap: each such string is a candidate for a typed form in
  the package's next amendment.

## Rule 2: business uses the framework's typed values; it doesn't do the framework's job

"Business holds no framework code" means business code **doesn't implement
framework logic** (routing, guards, sessions, outboxes, translation lookup,
permission storage). It does **not** mean business code avoids the
framework's types. Business and page code **should** use the typed values
the framework declares and generates: route builders and path getters,
labels, locales, typed permissions, declared message kinds. Writing a
mirror type, a port or an adapter only to avoid importing a framework value
re-creates by hand what the generator already guarantees, and brings back
the strings Rule 1 removes.

## Rule 3: permissions are declared in code; groups live at runtime

- **Business declares its own typed permissions**, at package level, next
  to the rules they guard.
- **Every handler gets its own typed permission by default.** Directives
  only adjust that default: share one permission across handlers (a form's
  GET and POST), opt a route out as public, or import a permission that is
  already declared. The import form is one directive,
  `//h:perm <Name> from <package>`, naming an exported permission variable
  of a package the handler's file imports, so the build fails when it
  doesn't exist (handlers v0.7.0; until that is released, follow the
  `handlers` skill for what main does).
- Permissions are **searchable at runtime** by their translated names,
  links and actions to a route the reader may not use are **hidden**, and
  the same typed permission is what business code checks.
- **Roles are runtime behaviour of groups.** Admins make groups and grant
  permissions to them while the app runs. No role, group or grouping of
  permissions is named in code, seeds or docs; code and pages name
  permissions only.

## Rule 4: decide at runtime what admins can decide

Any decision that can be delegated to admins at runtime is delegated to them
at runtime, and any value that can be injected from settings is injected from
settings (`cfgx`), not hardcoded. The app gives its operators the tools to do
their jobs; it doesn't do their jobs for them.

## Which skill to load

| Package | Load its skill when you touch |
|---|---|
| `cfgx` | settings schemas, generated getters, the settings store, sealed fields |
| `i18n` | keys and labels, translators, locales, white-labelling |
| `genx` | `genx.yaml`, generators and producers, `go generate` |
| `models` | sqlc models, labels, enums, listings, column sets, migrations, seeds, counters |
| `errors` | errors with a log message and a person's message, kinds, mapping to HTTP |
| `auth` | sign-in flows, sessions, devices, passkeys, PINs, confirmations, `auth/access` permissions and groups, API keys |
| `handlers` | `//h:` directives, OpenAPI routes, route builders, labels, permissions, authguard, route search |
| `ui` | forms, tables, actions, components, palette, theme, uploads, CSV export |
| `messages` | email, SMS, Web Push, the outbox, the in-app inbox |
| `files` | uploads, storage, private links |
| `jobs` | background and scheduled jobs |
| `audit` | the audit trail in the app's transaction |
| `htmz` | the htmx fork that `ui` serves |

Each package skill names the other skills it needs.

## Where the skills live

- A package's skill is in its repository at `.claude/skills/<package>/`,
  with an identical copy at `.agents/skills/<package>/` for Gemini (agy),
  and its `GEMINI.md` points Gemini to it. CI fails when the copies differ.
- Each package skill has a line "Release tags this skill is written for:"
  listing the git tags it describes. neozp's `tools/agents/check` fails a
  pull request that changes the exported API without changing the skill,
  and a release whose tag the line doesn't name; in an app it fails when
  go.mod requires a newer version than the vendored skill describes.
- Rules for every model live in `AGENTS.md` and the vendored
  `.agents/rules/neozp.md` (epistemer's standing decisions, with dates);
  `CLAUDE.md` and `GEMINI.md` only import `AGENTS.md`.
- An app vendors the skills it uses with this repository's
  `tools/skills/sync` (see its README). Never edit a vendored copy: fix the
  package's own skill and sync again.
- This skill lives in https://github.com/epistemer/neozp at
  `.claude/skills/neozp/`.

## Before you finish

- Search your diff for string literals that name a permission, route, path,
  label key, settings key, job, action, kind, scope or state. Each one is
  either a declaration (written once) or a bug.
- If you had to write such a literal because a package API takes a string,
  say so in the pull request, and name the package and call.
- When a package's public API changes, update its skill in the same pull
  request. When you prepare a release, add its tag to the skill's tag line.
- When epistemer makes a standing decision, write it in his words with the
  date to `AGENTS.md` (or neozp's `.agents/rules/neozp.md` when it binds
  every repository) in the same pull request, so every model reads it.
