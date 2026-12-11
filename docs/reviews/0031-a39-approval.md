# A39 (`auth/approval`, a second person's approval)

Pre-tag review of the module as merged in #45 (ac76781), on 2026-12-11, by
**MAI Code 2 Flash** (high effort, through the Copilot CLI with shell and
writes denied). It was the cheaper model asked for. It is not a Claude
model, so it is another model family than the author's, as the
repository's rule asks.

**Setup**
- The run saw only `approval.go`, `schema.sql`, `approval_test.go` and the
  rules of interface §5.17, in a scratch folder.
- For every rule it had to quote the line that enforces it, the attack it
  tried, and the test that would fail without it.
- One fatal bug was planted without telling it: `close` without
  `for update` (rule 4).

**Result**
- It found the planted bug as its top finding, with the fix. That
  calibrates it.
- The module's tests ran against PostgreSQL 16 here, and all 14 passed.
- Breaking each enforcement in turn failed its test, every time: the
  proposer check in Go and in the table, the trigger's two checks, the row
  lock, the withdrawal's kind, and `Open`'s `except`.

| # | Finding | Severity | Outcome |
|---|---|---|---|
| 1 | `close` reads without a lock, so two decisions at once race | High | **The planted bug.** The merged code locks the row; `TestConcurrent` fails without it |
| 2 | Names, ids and reasons accepted C1 control characters, such as U+0085 and U+009B (an 8-bit CSI, which some terminals act on), against rule 1's "no control character" | Medium | **Fixed.** `text` refuses every Unicode control character (Cc); a reason still takes a line break and a tab. `TestProposeNeeds` and `TestReason` fail without it |
| 3 | An actor with a kind and an empty id passed: a decision by `{staff, ""}` was accepted, so an app that lost who is asking could approve as no one | Medium | **Fixed.** An actor needs both a kind and an id, proposing or deciding. Rule 1 says so; `TestProposeNeeds` fails without it |
| 4 | The table has no constraints for control characters or a reason's length, so SQL that bypasses the package can store them | Low | **Not taken.** Rule 1 is the package's, not the table's. PostgreSQL's `[[:cntrl:]]` depends on the database's locale. The table does enforce what it must, whatever code writes: the proposer check and a final decision |
| 5 | An update without `closed_at is null` turns a lost race into a trigger error rather than `ErrNotWaiting` | Low | **Not taken.** It is reachable only without the row lock; with it, the second decision reads no row and answers `ErrNotWaiting` |

**Also weighed, not taken**
- **Bidi marks** (U+200F, U+202E) pass in reasons and names. They are
  format characters, not control ones. Arabic text uses them
  legitimately, and rule 1 names control characters.
- **A race in `Waiting`:** it is a read, and two concurrent proposals for
  one subject both pass it. That breaks no rule: each is still approved by
  a second person. An app that must have one lock the subject itself, as
  rule 6 implies.

**The fix's own review:** the same model, given the fix's diff and rules
1 and 5, found nothing. It confirmed that each new test fails under the
old code.
