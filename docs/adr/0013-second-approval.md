# ADR 0013: Second approval

- Status: accepted 2026-12-11 (amendment A39, additive: this package's call
  under neozp D19, which epistemer can overturn)
- Source: [neozp#24](https://github.com/epistemer/neozp/issues/24), from a
  payments app built on neozp that wrote its own proposals table

## Context

Some changes must wait for a second person: changing who holds power,
publishing a policy, adjusting a balance, changing a global setting once an
organisation has two administrators. One person proposes, a different
person approves or rejects, and only then does the change happen. No neozp
package offered this, so each app wrote a proposals table and the "not the
same person" check itself.

The approval, the change it lets through and its line in the app's audit
trail must commit or roll back together. That means the app's PostgreSQL
transaction, not auth's bbolt file.

## Decision

A nested module, `auth/approval`, that keeps proposals in the app's
database and enforces one rule: whoever approves is never whoever proposed.

- **Where.** In auth, because "not the same person" is a rule about who may
  do what, beside `auth/access` and the step-up an approver often needs. As
  a nested module it imports no other part of auth, and auth's core gains
  no PostgreSQL dependency (ADR 0004).
- **The transaction.** Every write takes the app's `pgx.Tx`, so it can't
  happen outside the transaction that carries the action out; reads take a
  `Querier` (the transaction, a pool or sqlc's `DBTX`). The package holds no
  connection.
- **The audit trail.** neozp ADR 0003's seam: the package declares a
  `Recorder`, hands it each proposal and decision (`approval.propose`,
  `approval.approve`, `approval.reject`, `approval.withdraw`) in the same
  transaction, and fails the call when it fails. It imports no audit
  package; the app's recorder writes the trail.
- **Who and what.** `Actor{Kind, ID}` and `Subject{Type, ID}` are strings
  the app chooses, so staff, customers, jobs and any id type fit. Two
  actors are the same person when both parts are equal.
- **The rule, twice.** `Approve` refuses the proposer (`ErrSamePerson`), and
  the table's check refuses the row too, so a bug elsewhere in the app
  can't approve one's own proposal.
- **Final decisions.** A trigger refuses any update of a closed proposal
  and any change to what an open one proposes. Deleting is left to the app
  (to keep the table short): history is the audit trail's.
- **One decision at a time.** `Approve` and `Reject` lock the row; the
  second of two decisions waits and then finds the proposal closed.
- **The table is the app's.** `Schema` is SQL the app copies into one of
  its migrations: migrations stay the app's files (neozp D17). The table is
  `approval_proposals`.
- **What stays the app's.** Which actions need a second person, who may
  approve each, a fresh proof before approving, and carrying the action out.
  `Approve` returns the proposal as proposed; the app checks its action and
  carries it out in the same transaction, or rolls back and the proposal
  still waits.
- **Only what an app uses** (neozp D19's "used or cut"): `Propose`,
  `Approve`, `Reject`, `Waiting` (a second proposal for the same subject)
  and `Open` (a staff work list). No history reader: the audit trail is
  where an app reads what happened.

## Options not taken

- **A neozp package of its own** (`epistemer/approval`). Cleaner to name,
  but a new repository, release line and CI for about 200 lines, and the
  rule sits beside access anyway. Moving it later is a rename of the import
  path. This is the choice most worth epistemer's eye.
- **In models.** models owns migrations and generated queries, not rules
  about people.
- **In auth's bbolt file.** It couldn't commit with the app's change.
