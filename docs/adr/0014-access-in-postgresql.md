# ADR 0014: access's groups in the app's PostgreSQL

- Status: accepted 2026-12-11 (amendment A40; additive, this package's call
  under neozp D19)
- Source: [neozp#30](https://github.com/epistemer/neozp/issues/30)

## Context

`auth/access` keeps groups, grants and memberships in bbolt (neozp D3). Some
apps must change power atomically with their own PostgreSQL data. A payments
app, once two admins exist, makes a membership of the admin group wait for a
second admin's approval: the approval, the membership and the audit line
must commit together. bbolt can't join that transaction, so such an app kept
its own groups in PostgreSQL and checked permissions itself, which is
exactly the code a framework should own.

neozp#30 offered two ways: a PostgreSQL store whose writes join the app's
transaction, or the app's transaction as the source of truth with
`auth/access` updated after commit and a reconcile step for a crash between
the two.

## Decision

A nested module, `github.com/epistemer/auth/accesspg`, with the same model
and rules as `auth/access` over three tables in the app's database.

- **Permissions are still declared with `auth/access`.** One registry, one
  `*Perm` type, one `Root`, `Group` and `GroupID`. The core gains two
  accessors a second store needs: `(*Perm).Level()` and `access.Lookup(key)`.
- **Every method takes the `Querier` it runs on**: the app's `pgx.Tx`, or the
  pool for a statement on its own. The transaction is explicit, as in
  `jobs/pgx.Enqueue`, not hidden in a context: a reader sees which writes
  share a transaction. `Can` and `CanOn` read through the pool `New` was
  given, since a requirement has no transaction.
- **The tables are the app's.** `Schema` is the SQL; the app applies it with
  its own migrations (neozp D17). `New` checks the tables and makes root, and
  returns `ErrSchema` when they are missing.
- **A refusal runs no failing statement.** A missing group, root's last
  member, an undeclared permission, or an id PostgreSQL can't store (a zero
  byte, not UTF-8) is answered before any statement that would fail, because
  a failed statement aborts the caller's transaction. The app decides whether
  to roll back.
- **Root keeps a member, unless the app says otherwise (A49).** An app
  with its own rule for who stays in charge passes `WithLastMember`, and its
  check, run in the same transaction, decides for root's last member.
- **Root keeps a member under concurrency.** A removal from root writes
  root's row first, then counts. Under read committed a second removal waits
  and then counts what the first left; under repeatable read it fails with a
  serialization error instead of counting from an old snapshot. A write that
  needs a group takes `FOR KEY SHARE` on its row, so a concurrent delete
  either waits for it or is seen as no group, never as a foreign-key error.
- **Reads take no lock**, so they run in a read-only transaction.

## Rejected

- **Updating bbolt after commit with a reconcile step.** Two stores of one
  truth: between the commit and the reconcile a revoked admin still passes
  `Check`, and the reconcile is code every app must schedule and get right.
  For permissions, a stale "yes" is the failure that matters.
- **A `Store` interface inside `auth/access`.** A transaction's type differs
  per database, so a shared interface would carry it as `any`, or make every
  method generic. Two small concrete types are clearer, and the rules are
  tested on each.
- **The transaction in the context.** It hides which writes share a
  transaction, and a forgotten context silently writes outside it.
- **pgx in the core module.** ADR 0004 keeps the core's module graph small;
  apps on bbolt alone don't download a PostgreSQL driver.

## Consequences

- A new dependency, `github.com/jackc/pgx/v5`, in `accesspg` only.
- An app picks one store for its groups. The two don't share data, and
  `accesspg` doesn't read bbolt.
- Auditing a change of power is the app's, in the same transaction it passes
  here. accesspg records nothing of its own, so it waits on no audit package.
- Tests need PostgreSQL. They run where `AUTH_TEST_DATABASE_URL` names one (CI
  starts the runner's PostgreSQL on Linux) and skip elsewhere.
