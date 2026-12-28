# Status log

Newest first. Every working session adds an entry: what landed, the decisions
taken for you, what's next, and what's waiting on you.

## 2026-12-28: v0.14.0

- **In it:** A54 (#71) to A59 (#78), below, in the root module alone.
- **Next:** the tag on the merge commit.

## 2026-12-28: more hints make no password dearer to guess (A54)

- **Found by the third look at A54 (#71),** proved with a failing test, then
  fixed. None was released. `HashPassword` with one hint more than the user's
  own judged a password as good that `SetPassword` refuses, and
  `SetHashedPassword` set it.
- **How it got in:** zxcvbn's search for the cheapest way to cover a password
  drops a part that is dearer so far. What follows multiplies one side of the
  sum and not the other, so the part it kept can end up the dearer one. The
  port took that over, where it was harmless: a password was only ever judged
  once. A54 judges it with two lists of hints and counts on more of them letting
  no more through.
- **Why nothing caught it:** that the search isn't exact was known after the fix
  below, and left, as the score never changed in a million tries. Those tries had
  one word and a few symbols, and it takes three pieces. A known gap was measured
  where it is smallest.
- **Now:** the search keeps every part that can still win, so it is exact.
  `TestNoCoveringIsCheaper` holds it against trying every covering, and
  `TestAHashedPasswordIsJudgedAsSetPasswordJudges` has the case. 130,000 more
  passwords of several pieces, each with and without more hints, found none.
- **For an app:** a few passwords of three pieces or more are refused now that
  passed before, by `CheckPassword` too. It costs the same time.
- **Next:** a look at this fix, then a tag of the root module.

## 2026-12-27: one reading of a hint, for judging and for comparing (A54)

- **Found by the second look at A54 (#71),** each proved with a failing test,
  then fixed. None was released. `SetHashedPassword` compared hints in a way of
  its own, so it took two for one that a password is judged by differently:
  - with a space at an end, a hint wasn't matched whole (`Al Li `), and a password
    that holds a name of two short words was set;
  - a hint over 1024 bytes was dropped or cut before it was put into NFKC and
    trimmed, and compared after. So a name behind a thousand spaces, or in letters
    of full width, wasn't judged at all, and counted as judged.
- **Found beside them:** a hint's place in the list set how soon an attacker was
  thought to try it, as in zxcvbn. An app that gives more hints than the name and
  the addresses made the user's own name dearer to guess, so a password passed
  that `SetPassword` refuses.
- **How they got in:** the first fix below wrote down which differences judging
  overlooks, and wrote them a second time, next to the comparison. Judging itself
  read a hint in two places, each with its own order of steps and its own answer
  to a long one.
- **Why nothing caught them:** the tests put one form of a hint beside another,
  and never one that is long, or a password that only the estimate refuses.
- **Now:** `password.ReadHint` reads a hint, once, and judging sees nothing else of
  it. `SetHashedPassword` compares what it returns. Every hint is an attacker's
  first guess (ADR 0006). `TestAHashedPasswordIsJudgedAsSetPasswordJudges` has the
  five cases, and `TestMoreHintsLetNoMoreThrough` tries thousands of passwords.
- **For an app:** a few passwords that hold a name or an address are refused now
  that passed before, by `CheckPassword` too.
- **Next:** done; see the entry above.

## 2026-12-27: `SetHashedPassword` refuses what `SetPassword` would (A54)

- **Found by the review of A54 (#71),** each proved with a failing test, then
  fixed. None was released:
  - a phone number given to `HashPassword` in other groups than the `Directory`
    has counted as the same, but its groups are what a password is judged
    by, so one that held the number was set;
  - a password judged before an admin asked for longer or better ones, or by
    another `Auth`, was set all the same;
  - one `HashedPassword` could be set for two users, who then had one salt.
- **How they got in:** A54 cut `SetPassword` in two and asked what the second half
  needs to know about the user. What the first half knew besides (the settings,
  the `Auth`, that a hash is made for one) wasn't written down as something that
  has to still hold. The comparison took the rule for counting tries by address,
  where grouping means nothing, in place of the one that judging uses.
- **Why nothing caught them:** the tests gave the hints right or left one out. The
  one with a phone in another form asserted that it was accepted. No test put
  the two halves beside `SetPassword` with the same password.
- **Now:** `TestAHashedPasswordIsJudgedAsSetPasswordJudges` does, and
  `TestAHashedPasswordIsForWhatItWasJudgedFor` changes what it was judged by.
- **For an app:** give each address as the `Directory` will. Another form is an
  error of the app's, and nothing is set.
- **Decided for you:** a new year between the two halves is let through. It only
  changes which years are guessed first.
- **Next:** done; see the entry above.

## 2026-12-26: flows of their own (A59)

- **Landed:** each use of a recovery link or an invitation has a flow of its own, so
  a second factor is proved by whoever finishes. A recovery counts as under way for a
  new user only once its first proof is made. `Finish` refuses a proof by a recovery
  code or a PIN that was replaced since. `RevokeUser` also ends sign-ins that are
  under way.
- **Records:** a PIN and a set of recovery codes have an `edition`, new with each, and
  a proof names it. A record from before has none, and a proof by it stands until it is
  replaced. `Link.flow_token` is reserved. Nobody is signed out, and a flow under way
  goes on.
- **Tests:** `apart_test.go`. `TestRecoverByLink`, `TestLinkLifecycle`,
  `TestInviteAccept` and `TestAcceptRecover` held that a second use returns the same
  flow, and hold now that it doesn't; `TestLinkNotNew`'s recovery makes its first proof.

## 2026-12-26: two refresh records a session (A58, ADR 0015)

- **Landed:** Refresh keeps two records a session, whatever its age. A refresh
  token names its session, so a replaced one is known, and ends the session,
  without a record. `Sweep` reads first and removes 500 records to a write
  transaction, judging each again.
- **Tests:** `TestRefreshKeepsTwoRecords`, `TestAnyReplacedTokenEndsTheSession` (a
  refresh, a sign-out, after a step-up, after two changes of the secret),
  `TestAMadeUpRefreshTokenEndsNothing`, `TestRefreshTokensFromBefore`,
  `TestSweepWritesALittleAtATime`, `TestSweepStopped`, `TestSweepJudgesAgain` and
  `TestAPurposeWithoutAKey`. `TestRefreshTokensEnd` counts one record after a
  step-up, where it counted two.
- **In numbers:** beside a sweep over 550,000 records another write waits for 24 ms
  at most.
- **Learned:** a planted fault showed that the new key purpose wasn't in the list of
  those derived, so its MAC had an empty key and every test passed. The list is one
  now, for the code and its test, and a purpose without a key panics.
- **Next:** a review by Gemini.

## 2026-12-26: one proof a method (A57)

- **Landed:** a session keeps one proof a method, the newest. A proof that says
  `Verified` is kept apart, so an old one neither lends its mark to a new one nor
  goes for it. A device's label is cleaned as a factor's is, and a client's name
  is cut.
- **Tests:** `TestASessionKeepsTheNewestProof`, `TestNewestProofs` (also a proof
  older than the one kept, and one of the future after the clock was set back),
  `TestADevicesLabelIsCleaned` and `TestAClientsNameIsCut`. `TestStepUp` counts
  one proof of the password after a step-up, where it counted two.
- **In numbers:** a session's record stays under a kilobyte whatever its age.
- **Next:** a review by Gemini.

## 2026-12-26: what bounds the tries at a code (A56)

- **Landed:** tries at a code are bounded by the code, its sends, the address
  and the pair, and no longer by a counter of the user's. A proof that had no
  code to compare isn't counted. Passwords, authenticator apps, recovery codes
  and modules' methods keep the user's counter.
- **Tests:** `TestCountersOfACode` (which counters, also for a login that nobody
  has and without an address), `TestCodesOfTwoClients` (a recovery, a sign-in and
  the proof of an address, with one long wait and with one that doubles) and
  `TestAProofWithNoCodeToCompare`.
- **In numbers:** at the defaults a code gives five tries and an address gets
  `code.hourly` codes, as before.
- **Next:** a review by Gemini.

## 2026-12-26: a user's address that changes (A55)

- **Asked by you:** "Add both to auth" (2026-12-26): a code is refused once its
  address is no longer the user's, and one call for an app to make when an
  address changes.
- **Found by** reading what an app can do today when a user's phone changes: end
  the sessions, and forget the devices one by one. It had no call to cancel a
  recovery on its way to the old number, and auth let that one set a password.
- **Landed:** rule 8 of §5.3, in every flow that sends to an address the
  `Directory` gives, and `AddressChanged(ctx, id, keep)`, rule 9.
- **Decided for you:**
  - The refusals are the ones an expired code, link or flow gets.
  - A flow already past its code is refused too, and the address is asked for
    again after the password was hashed.
  - The kept session stays as fresh as it was: whoever changes an address has
    just proved who they are, and may change the PIN next.
  - Rule 8 goes by channel; the call cancels both channels.
  - Every release since v0.1.0 has written the address's hash with each code,
    link and invitation, so there is no migration and nobody is signed out. A
    code or link without one is refused, and an invitation without one was sent
    nowhere and stands.
- **Found while testing it:** with an emailed code as a first method, a code to
  the old address and one to the new counted as two factors and verified the
  session. Two proofs of one method are one factor now (§5.7.2).
- **Tests:** `changed_test.go`. Each check was taken out in turn, and a test
  failed each time.
- **How it got in:** the records have held the address's hash since M2, but only
  to tell two mailboxes apart (§5.7.2). The rules said when a code ends by time,
  by tries and by a newer one, and left out the address itself; the calls to
  manage a user were written one by one (a session, a device, a deleted user),
  and none for this event. Every test's directory kept its addresses still, so
  none could fail. `moves` in `changed_test.go` changes one, for the flows to
  come.
- **Next:** the review by Gemini, then a tag of the root module: v0.14.0, with
  A54 (#71). A53 (#69) was dropped. The nested modules don't change.
- **Waiting on you:** nothing.

## 2026-12-25: a password hashed before the lock (A54)

- **Found by** a review of an app that sets a new member's password in the
  transaction that makes them: it hashed while it held its lock on the staff.
- **Landed:** `HashPassword` and `SetHashedPassword`, the two halves of
  `SetPassword`, which is made of them now.
- **Tests:** `hashed_test.go`: the same refusals, a change that ends the sessions
  and sends the notice, what prints, and a password that was judged without the
  user's name or phone, or never.
- **How it got in:** `SetPassword` was made for seeding and admin tools, where
  nobody waits for it.
- **Decided by you (2026-12-26):** locked, and on its own. A53 (`With`, #69) is
  dropped: a message for something that a transaction records goes out from a
  job that the transaction queues, which starts the recovery itself.
- **What it doesn't do:** the `Directory` has to find the user, so a member that a
  transaction makes gets the password once that has committed.
- **Next:** a review by Gemini, then a tag of the root module.

## 2026-12-25: v0.13.0 and authschema/v0.5.0

- **In them:** A52 (#68), the first wait, below.
- **Next:** the two tags on the merge commit.

## 2026-12-25: the first wait is the app's to set (A52)

- **Why:** an app may want one long wait after a few wrong passwords. auth
  doubled its waits from a second, so the long one came only after many more
  failures.
- **Landed:** `throttle.first`, an optional key, 1s by default. A user's and a
  pair's waits start there. An address's still start at a second: with a carrier's
  NAT, five wrong passwords of one person would have shut out everyone else on it.
- **Tests:** `TestTheFirstWaitIsTheAppsToSet`: each kind of counter for four first
  waits, the wait itself to the second, and somebody else at the same address.
- **How it got in:** the interface fixed the start at a second (§5.8.2) and gave
  keys to the rest. Nobody asked whether an app might want one wait.
- **Next:** a review by Gemini, then a tag of the root module and of `authschema`.

## 2026-12-25: v0.12.0

- **In it:** A51 (#67), what a password alone may change, below.
- **The nested modules** have no change of their own, so no tag.
- **Next:** the tag `v0.12.0` on the merge commit.

## 2026-12-23: what a password alone may change (A51)

- **Why:** where an app with bearer sessions takes a password alone, its user
  could sign in and then neither set a PIN nor change the password, and a
  confirmation signed the client out.
- **Landed:** `Policy.ChangeUnverified`, read with `AllowUnverified`: an
  unverified session may change the password or the PIN, on the same fresh proof
  as a verified one. Off by default. `KeepTokens()` holds also for a session
  that the step-up leaves unverified; one that verifies it still rotates (A41).
- **Tests:** `TestAPasswordAloneChangesPasswordAndPIN` (the step-up, the PIN, a
  confirmation and the password with the tokens kept, and the refusals), and
  `TestAPasswordAloneChangesNothingElse` (a user with a factor, and a policy
  that changed between the start of a change and its end).
- **Review (Copilot, gpt-5.3-codex, standing in for Gemini Neon):** no fault in
  the code. The comment on `KeepTokens` in interface §4 still told A41's rule
  alone, and rule 23 of §5.16, a copied refresh token after a kept change, had no
  test: `TestACopiedRefreshTokenAfterAKeptChange`.
- **How it got in:** `AllowUnverified` was designed for reading and for simple
  orders, with changes behind a second proof. Nothing said what an app does
  whose users have no second proof at all: §5.1.9 refused them for ever.
  `KeepTokens` (A41) was made for a session already verified, and no test
  finished a step-up with it on one that isn't.
- **Second review (Gemini Neon):** nothing holds. The warning of rule 23, that
  whoever copied the kept tokens gains what the step-up proved, was in the
  interface and not in `KeepTokens`' comment nor whole in the skill. Both say it now.
- **Next:** v0.12.0.

## 2026-12-23: v0.11.0

- **In it:** A50 (#65), `ReplaceFactors()`: a new factor in place of the old, in one transaction.
- **The nested modules** have no change of their own, so no tag.
- **Next:** the tag `v0.11.0` on the merge commit.

## 2026-12-23: a new factor in place of the old (A50)

- **Why:** to replace an authenticator, an app had to call `Finish`, then
  `RemoveFactor` for the old one. When the proof aged past `fresh.window`
  between the two, the second call was refused and the old authenticator went
  on signing in.
- **Landed:** `ReplaceFactors()`, a `FinishOption` of an `Enroll`: the old ones
  go in the transaction that stores the new one. `TestReplaceFactors` covers an
  authenticator app and a module's method, a refusal that replaces nothing,
  the recovery codes, the messages and the events.
- **How it got in:** the interface had an operation to add a factor and one to
  remove a factor, and none for the change that people make most, so an app
  could only write it in two steps. The skill says to use the option now.
- **Review (Copilot, gpt-5.3-codex, standing in for Gemini Neon):** no fault in
  the code. One rule had no test: a `Finish` that a module's method refuses
  removes nothing. The test there was refused earlier, at `Prove`.
  `TestReplaceFactorsRefused` fails without the guard now.
  `TestReplaceFactorsAtOnce` runs two replacements side by side, and
  `TestReplaceFactorsElsewhere` gives the option to flows that ignore it.
- **Next:** Neon's look, then a release tag of the root module.

## 2026-12-22: no Arabic written in the repository

- **Asked by you:** no Arabic letter in the code, and the English written
  beside one goes with it (2026-12-22).
- **Landed:** fifteen lines. Tests take their passwords, names and PINs in
  Arabic letters and digits from `internal/testtext`, which makes them from
  another text. `normalizePIN` finds the two runs of Arabic digits in Unicode's
  own tables, where it had their first and last characters written as escapes.
  It accepts the same digits as before (interface §5.16.6), and `TestPINDigits`
  now checks every one, and that another script's are refused.
- **How it got in:** each test that needed text in another script wrote some
  by hand, and nothing looked for it. neozp's `tools/agents/check` has that
  check now.
- No change to the exported API.

## 2026-12-20: A48 review fixes

- **Review (Gemini 4 Neon (High), 34,098 tokens):** no finding opened a
  hole; four were about what the test proved and what the doc said.
- **Fixed:**
  - `TestPooled` passed with `Pooled.Can` made to admit everyone: it tried
    `Can` once, on an allow. Now it denies a permission the group lacks, a
    user in no group and no session, and a member who left (no stale read).
    With `Can` mutated to admit, three of those fail.
  - The doc of `Pooled.Check` said "nil, or ErrForbidden"; it also returns
    the database's error, which a guard treats as the store being
    unavailable. The doc says so and a cancelled context pins it.
  - The zero `Pooled` panics in `Check` as `Access.Can` does at wiring.
  - The test's setup dropped three errors, so a failed setup made the
    denials pass for the wrong reason.
- **Postmortem:** the test was written to show the method set matched what
  a guard asks, with one success per method; nothing asked whether it would
  fail if a method let everyone in, which is the question for security code.
  The doc comment was copied from `Access.Check`'s first line and not read
  against what the query returns.
- **Not a finding:** a zero `Pooled` already panics at `Can` (wiring time).
- **Waiting on you:** nothing.

## 2026-12-19: A48, accesspg for authguard

- **Why:** authguard took only `auth/access`'s own store, so no route or API
  key of an app with its groups in accesspg could go through it.
- **Landed** (pull request, not merged): A48, `(*Access).Pooled()`, whose
  `Can` and `Check(ctx, id, p)` read through the pool. handlers/authguard
  takes it beside `*access.Access` in its own pull request.
- **Decided for you (defaults):** a value type with the two methods, not an
  interface in `auth/access`, so accesspg still requires auth v0.7.0 and
  needs no root release; `Check` reads on the pool, as `Can` already does.
- **Review:** Gemini 4 Neon (High), 2026-12-20, 34,098 tokens: nothing
  opens a hole; the fixes below came from it (see the entry of 2026-12-20).
- **Release:** `accesspg/v0.2.0` once merged.
- **Waiting on you:** nothing.

## 2026-12-16: project skills for Claude and Gemini (docs and CI only)

- **Asked by you:** "Add skills to the repos" (2026-12-16): the neozp skills
  lived only in `~/.claude/skills` on one computer, so cloud sessions and agy
  never loaded them.
- **Landed:** `.claude/skills/auth/SKILL.md`, brought up to this repository's
  current release, plus neozp's design rules (`.claude/skills/neozp/`,
  vendored from epistemer/neozp); identical copies in `.agents/skills/` for
  agy; `AGENTS.md` with a Skills section, which `CLAUDE.md` and
  `GEMINI.md` import; a `Skills` CI job running neozp's `tools/agents/check`
  (copies identical, the skill changed with the API, release tags listed).
- **Next:** update the skill in the same pull request as any public API
  change.

## 2026-12-16: A45–A47, typed acts, typed key scopes, permission search

- **Asked for by:** epistemer, 2026-12-16: no magic strings where a
  declaration can stand, and permissions searchable at run time.
- **Landed** (pull request, not merged): A45, `DeclareAct` and
  `ConfirmAct`/`SpendAct`; A46, `apikey.CreateFor`, `Key.Grants`,
  `Key.Perms`; A47, `access.Search`.
- **Decided for you (defaults):** the string forms are deprecated, not
  removed, so this stays additive (staticcheck flags each use); an act
  carries its instance in `detail` (the purpose is the name, a space and the
  detail), so pending confirmations made with the old call still spend;
  stored key scopes stay keys and an undeclared one grants nothing;
  `apikey` checks a handle against `access.Permissions()` so it still
  requires auth v0.5.0; `ScopedPermission`'s resource kind stays a string
  for now (no app uses it).
- **Review:** Reviewed by `mai-code-2-flash` through Copilot: no blocking findings (Claude
  also read the diff). Dated for release; auth v0.10.0 and `apikey/v0.2.0`
  are tagged on the merge.
- **Waiting on you:** nothing.

## 2026-12-14: A44, Forget

- **Why:** at `session.max` an app signs in with `Replace(sessionID)` and
  then calls `ForgetDevice` for the replaced session's device after
  `Finish`. A failure on that second write would leave the replaced device
  trusted.
- **Landed** (interface §4.14, §5.16.14a, amendment A44): `Forget(id DeviceID)`,
  a `FinishOption` for `SignIn`. `Finish` forgets that registered device
  of the flow's user in the same bbolt `Update` transaction unless it is
  `sess.DeviceId`, and records `device.removed` with reason `forgotten`
  after the commit. It does not depend on `Replace` or on any session
  being live, so an app making room passes the `Device` of the session
  it replaces and still forgets it if that session is revoked or expires
  between `FlowSessions` and `Finish`. Empty, unknown, or other-user IDs
  do nothing, other flows ignore it, and a refused or failed `Finish`
  writes nothing.
- **Tests:** `TestForget` in `a34_test.go`, covering forgotten device
  rejection with and without `Replace`, forgetting when the replaced
  session is revoked before `Finish`, no change without `Forget`,
  rollback on `ErrSessionLimit` and failed `Finish`, keeping the device
  when it is `sess.DeviceId` (used or remembered again), and no-op for
  empty, unknown, another user's device, or non-`SignIn` flows.
- **Review** (other model family): the first shape, `ForgetReplaced()`,
  missed a replaced session ended before `Finish`; `Forget(id)` closes it.
- **Waiting on you:** nothing.

## 2026-12-14: v0.8.0 tagged

- **Released** `v0.8.0` on `fa7a92d` (A41, A42, A43), and dated its entry
  in the changelog. #52's notes merged after the tag.
- **Waiting on you:** nothing.

## 2026-12-14: A41 and A42 merged; notes from the second review

- **Merged** #50 (A41) and #51 (A42, A43) after a second review by the
  other model family found nothing blocking. Next: the `v0.8.0` tag on
  the merge of #51.
- **Wrote down** the review's notes, with no change to behaviour:
  - Rule 23 now says a password or PIN change that only keeps a working
    client signed in may keep its tokens; one meant to lock someone out
    must not. A copied access token works until it expires.
  - Rule 21 now says new claims and a device the step-up trusts apply to
    the kept tokens, and that of two confirmations finished side by side
    only the later can be spent (`TestKeepTokensLaterConfirmationReplaces`).
  - `Link`'s rule and `newToAuthTx`'s comment said an ended session makes
    a user not new; an ended session leaves the index they read, so only
    a session not ended (an expired one too) counts, as rule 26 says.
- **Waiting on you:** nothing.

## 2026-12-14: A42 and A43 after review; A41's rules 21 and 23

- **Reviewed** by Gemini on PRs #50 and #51, eight findings, all taken.
  A41 (rules 21 and 23) is in its own entry below.
- **Fixed in `SignUp`** (interface §5.16.24–27, amendment A42), each with
  a test that fails without it:
  - A carrier other than `Cookie()` or `Bearer()` was accepted; it is now
    refused before anything is read or written.
  - A disabled user was reported before the address was checked, so a
    proof of one address told whether a user at another was disabled. The
    address comes first now.
  - "New to auth" ignored expired sessions, an unused invitation (which
    `Accept` could later use to set a password over the sign-up's) and a
    `Recover` flow under way. It is now the test `Link` already uses.
  - The password was hashed before newness was known. A read-only check
    comes first, and the write lock judges it again.
  - The session's proofs are dated when the code was proved, so an
    `Enroll` of the PIN after a long sign-up form could need a
    step-up the client has no screen for. `SignUp` now takes `NewPIN`
    and sets the PIN in the same write (`pin.set`, no `MsgPINChanged`);
    rule 27 says why.
- **Tests:** `TestSignUpRefuses` (two new cases and the empty carrier),
  `TestSignUpNotNewAnyTrace`, `TestSignUpWithPIN`.
- **Waiting on you:** nothing. Another look by the other model family at
  these commits before #50 and #51 merge.

## 2026-12-14: A43, CheckPIN

- **Why:** an app that enrolls the PIN after it commits a sign-up would find
  a weak PIN too late, and leave a user who thinks the PIN was set.
- **Landed** (interface §4.14, amendment A43): `CheckPIN`, the judge
  `setPIN` uses, exported. It reads no user and changes nothing.
- **Decided for you** (additive, under neozp D19): no new rule; §5.16.6 is
  unchanged.

## 2026-12-14: A42, signing up from a proved address

- **Why:** an app that proves a phone with a code while someone signs up
  wants them signed in at the end. A `ProveAddress` proof made no session,
  and a `SignIn` afterwards would have sent a second code to the same phone.
- **Landed** (interface §5.16.24–30, amendment A42): `SignUp(id, c)`, a
  `FinishOption` for `ProveAddress`, and `ErrNotNew`. The `Finish` checks
  that the `Directory`'s address for the user is the proved one and that
  auth holds nothing for the user, then sets the first password and makes
  a verified session in one transaction.
- **Decided for you** (additive, under neozp D19): an option on the
  existing flow rather than a new purpose, so the code and its throttles
  are `ProveAddress`'s own; the session is verified, since a new user has
  no second method to prove (rule 27); "new" means no credential, device
  or live session, judged under the write lock. The cost, rule 30: a code
  read at the address makes its reader the user, so the app passes
  `SignUp` only for a user it made for that address.
- **Tests:** `TestSignUp`, `TestSignUpCookie`, `TestSignUpRefuses`,
  `TestSignUpOnlyOnce` and `TestSignUpConcurrent`; none compiles without
  the change.
- **Waiting on you:** the review by the other model family before it
  merges (a §5 rule), then a tag after `v0.8.0`.

## 2026-12-14: A41, a confirmation that keeps a client's tokens

- **Asked by you:** a client may not be able to take new tokens in the answer
  to a confirmation, a PIN change or a password change. Every step-up rotated
  a bearer session's tokens, so such a client would be signed out by
  confirming an action. You picked changing auth over changing the client.
- **Landed** (interface §5.16.21–23, amendment A41): `KeepTokens()`, a
  `FinishOption` for `StepUp` and `Confirm`. On a bearer session that was
  verified before the flow, `Finish` adds the proofs and the confirmation
  and leaves the token, generation and token records alone; `Result`
  carries no tokens. On a cookie session, or a bearer session the step-up
  verifies, it changes nothing.
- **Decided for you** (additive, under neozp D19): an opt-in per `Finish`,
  not a setting, so only the call that needs it pays for it; verification
  never happens without new tokens. The cost, written in rule 23: the kept
  tokens gain the step-up's §5.1.9 freshness, so a stolen token gains it
  too.
- **Tests:** `TestBearerStepUpKeepsTokens`, which fails without the change:
  an unverified session still rotates; a verified one keeps working
  tokens, gets an empty `Result`, and spends its confirmation once.
- **Reviewed** by Gemini on the PR, two findings, both taken:
  - Rule 21 said "verified before the flow started"; the code looks when
    `Finish` runs. That is safe (the step-up that verified the session
    rotated its tokens), so rule 21 now says so, and
    `TestKeepTokensJudgesTheSessionAtFinish` pins it.
  - A password or PIN change after a kept step-up leaves a copied refresh
    token working. Rule 23 now says such a change must not use
    `KeepTokens()`; refresh reuse still ends a copied session.
- **Waiting on you:** a second look by the other model family at these
  fixes before it merges, then the `v0.8.0` tag.

## 2026-12-11: A39 reviewed; `approval/v0.1.0`

- **Asked by you:** the second-model review `auth/approval` owed, on one of
  Copilot's cheaper models; fix what's real; tag if it passes.
- **Reviewed** by MAI Code 2 Flash. It was calibrated with a bug planted
  in the row lock, and found it. The tests ran against PostgreSQL 16, and
  breaking each enforcement fails one of them
  ([review 0031](reviews/0031-a39-approval.md)).
- **Fixed** (rule 1 now says so):
  - C1 control characters got through as names, ids and reasons.
  - An actor with an empty id could propose or decide.
- **Not taken:** text constraints in the table, a guard on the update,
  and refusing bidi marks. The review record gives why.
- **Released:** `approval/v0.1.0`, once this PR merges.
- **Next:** an app moves onto it.

## 2026-12-11: A40, access in PostgreSQL (M11.1)

- **Asked by you:** [neozp#30](https://github.com/epistemer/neozp/issues/30),
  under your rule that work not blocked on a business or API decision gets
  done. A change of power must commit with its approval and audit line,
  which bbolt can't join.
- **Landed** ([ADR 0014](adr/0014-access-in-postgresql.md), interface §4.16,
  §5.10.11–14): a nested module `auth/accesspg`, the same groups and rules
  over three tables in the app's database, every method on the `Querier` it
  is given. Permissions are still declared with `auth/access`, which gains
  `(*Perm).Level()` and `access.Lookup`.
- **Decided for you** (additive, under neozp D19, so yours to overturn):
  a PostgreSQL store rather than bbolt updated after commit, because a
  reconcile window leaves a revoked admin passing checks; the transaction
  passed explicitly, not in the context; `Schema` applied by the app's own
  migrations.
- **Tests:** against PostgreSQL 16 here and on CI's Linux runners. Each rule
  of §5.10.11–14 was checked by breaking the code that keeps it: without
  root's row write two racing removals empty root; with only a row lock they
  empty it under repeatable read; without the key share a racing delete
  aborts the joiner's transaction.
- **Reviewed** by GitHub's Copilot reviewer on the PR, since no Gemini or
  Copilot CLI runs in this session ([review 0030](reviews/0030-a40.md)). One
  of its three findings was real and is fixed: a write given the pool, not
  a transaction, ran its lock and its change as separate statements, so
  racing removals could empty root. Writes now open their own transaction.
- **Released** (M11.2): you tagged v0.7.0 on #46's merge and
  `accesspg/v0.1.0` on #48's, where it requires v0.7.0 with no replace.
- **Next:** an app moves its groups onto `accesspg`.
- **Waiting on you:** nothing.


## 2026-12-11: A39, second approval (`auth/approval`)

- **Asked by you:** build neozp#24, a second person's approval of an
  action; additive, so this package's call under D19.
- **Landed** ([ADR 0013](adr/0013-second-approval.md), interface §4.15 and
  §5.17): a nested module, `auth/approval`, in the app's PostgreSQL
  transaction. `Propose`, `Approve` (never the proposer), `Reject` (the
  proposer's own is a withdrawal), `Waiting`, `Open`, a `Recorder` for the
  app's audit trail (neozp ADR 0003's seam), and `Schema` for the
  app's migration, whose check and trigger keep the rule and keep a
  decision final.
- **Tests:** every rule of §5.17 has one, against PostgreSQL
  (`AUTH_TEST_DATABASE_URL`; CI starts the Linux runner's own). Removing
  the proposer check, or the row lock, fails them.
- **Not reviewed by the other model family:** this session had neither agy
  nor copilot. A review is owed before the module is tagged.
- **Decided for you:** that it lives in auth, not in a package of its own
  (ADR 0013 gives both).
- **Next:** tag `approval/v0.1.0` once reviewed; an app moves onto it.

## 2026-12-11: A34-A38, confirmations, PINs, session caps, sign-out, addresses (v0.6.0)

- **Asked by you:** neozp D18, the five gaps below, each as its default and
  as additive amendments. Under D19 (same day), additive API is this
  package's call, and CLAUDE.md and ownership.md now say so.
- **Landed** ([ADR 0012](adr/0012-a34-a38.md), interface §4.14 and §5.16):
  - A34: `Confirm` and `Spend`, one confirmation of one purpose, spent once.
  - A35: a PIN built into the core. It is offered only in a step-up, is
    no factor, locks in its own transaction, and is an HMAC under a key
    derived for PINs.
  - A36: `session.max`, `FlowSessions`, `Replace` and `Flow.NewDevice`.
  - A37: `SignOutRefresh`.
  - A38: `ProveAddress`, an address with no user behind it. It is capped
    per address and per client and makes nothing.
  - `authschema` gains the four keys; `authtest.Values` its fields.
- **Tests:** every rule of §5.16 has a test that fails without the code
  that keeps it, each checked by breaking that code and running the test.
- **Reviewed** by GPT-5.3 Codex, because every Gemini model was out of quota
  for about 69 hours. It was calibrated with a planted bug in each half and
  found both ([review 0029](reviews/0029-a34-a38.md)). Fixed after the pass:
  Sweep dropped a client's send counter before its hour.
- **Released:** v0.6.0 on #43's merge commit (f687acf); authschema
  requires it with no replace (#44) and is tagged authschema/v0.4.0.
- **Next:** in messages, `authmessages` must render `MsgAddressCode` (no
  `User`) and `MsgPINChanged`; that is a board item.
- **Waiting on you:** nothing.

## 2026-12-11: what an app with a mobile client needs from auth (analysis only)

- **Asked by you:** say what an app with a mobile client still has to write
  itself, and whether that belongs to the framework. Nothing in this
  repository changed but this entry.
- **Found:** most of it is already here (phone login, SMS codes, rotating
  refresh tokens, remembered devices, throttle with a wait, recovery,
  staff with `Policy{}`, step-up and `Within`, sessions and devices listed
  and ended, events).
- **Gaps, each an API decision for you:** a confirmation bound to one
  operation and spent once; a PIN (likely a module through
  `WithMethods`); a cap on devices signed in at once; signing a bearer
  client out with its refresh token alone; proving a phone or email before
  a user exists or before it replaces the old one.
- **Next:** nothing here until you rule on the gaps.

## 2026-12-02: A31-A33, resource scope, the passkey script and API keys (v0.5.0)

- **Asked by you:** neozp D13 (2026-12-02): Confab's F47, F54 and F56,
  each as its default. The StepUp-with-no-session question was answered
  "keep as is"; A30 stands.
- **Landed:**
  - A31: `access.ScopedPermission`, `CanOn`, `CheckOn`, `WithOwner`, `auth.Resource`.
    [ADR 0010](adr/0010-resource-scope.md). Tests refuse another speaker's talk,
    an unowned talk, root on a talk it doesn't own, a zero byte in an id, and
    an `Owner` error answers as an error, not a refusal. Without the ownership
    check six of them fail.
  - A32: `passkey.Script`, the script and its contract (§5.13.14).
  - A33: the module `auth/apikey` and `apikeytest`.
    [ADR 0011](adr/0011-api-keys.md).
- **Reviewed** by Gemini 4 Carbon (High), diff only, in a scratch folder, on
  the access check, the keys and the script. Fixed after it, each with a test:
  `Key.Can` refused a scoped permission it can't judge (`Key.CanOn` added);
  `Revoke` could cross owners (`RevokeOwned`), and `List` and `RevokeOwner`
  took an empty owner (they refuse it; `ListAll` for an admin page);
  `CheckOn` panicked on a mistake only for a user who got past the grant check;
  resource ids and key names are now checked for length, UTF-8 and control
  characters; `Used` is gated in memory and survives a clock stepped back; the
  script sends only to this origin, sends `X-Passkey`, locks against a second
  click and writes errors as text. Not changed, with reasons: a scope the
  owner doesn't hold is inert until granted (the key is the least of the two at
  each request); `Can(p)` on a scoped permission still asks only for the grant
  (A31's decision: it answers "may open the page").
- **Released:** v0.5.0 (root), `passkey/v0.4.0`, `apikey/v0.1.0`.
- **What handlers' authguard needs (not done here, handlers' work):** an
  option, for example `authguard.WithAPIKeys(keys *apikey.Store, ac *access.Access, header string)`,
  that on the routes that name an API (the openapi routes, not the admin's)
  reads the header, calls `keys.Verify` (an `ErrInvalid` is a 401; any
  other error is a 503), then for the route's permission `p` calls
  `key.Can(ctx, ac, p)` (an `ErrForbidden` is a 403), calls `keys.Used`, and
  puts the key's owner in the request's context; never on a route that
  takes a session; a key sent to a public route is ignored, not refused. Rate
  limiting wrong keys belongs there too (Confab answers 429 after ten wrong
  keys from one client). `authguard.Admit` for ui's actions answers the same
  for a key's owner.
- **Next:** handlers adds the option; Confab drops its own key code and uses
  `CanOn` in its portal.
- **Waiting on you:** nothing.

## 2026-12-01: A30, an Enroll or StepUp flow is bound at Prove too (F68)

- **Asked by you:** nothing; Confab's security review (F68) said an
  enrolment's flow cookie isn't bound to the session that began it.
- **Found:** `Finish` already refused another session or none, and the flow
  died with its session (`view` needs it live), so the signed-out scenario of
  the finding was already refused. `Prove` and `Challenge` only checked that
  the flow's own session was live, so another live session could add a proof
  to the flow.
- **Decided for you:** A30, a clarification of §5.1.12 under ownership.md:
  they refuse another session with `ErrFlowExpired`; an Enroll flow's
  proofs bring in a credential, so they also need the session
  (`ErrNoSession`), as `Finish` does. A StepUp flow still takes a proof with
  no session, as the tests of §7 do (its proofs are the user's own factors).
  The cross-model review (Gemini 4 Carbon High) asked for the session on
  StepUp too; that would change what the §7 tests, and so callers, may rely
  on, so it stays a Decision (default: keep).
- **Landed:** `bound` in flow.go, two tests, v0.4.1.
- **Waiting on you:** whether a StepUp `Prove` and `Challenge` should need a
  session (default: no).

## 2026-11-30: A29, the D9 answers and Message's Label and Client

- **Decided by epistemer** (neozp D10, D12): A1 strict at low severity, A2
  as D9's one exception, `Message` gains `Label` and `Client`. No `Peek`.
- **Landed:** A29 in interface.md (§4.1, §5.3.6, §5.9.4, §5.14, §6.4);
  `useLink` reads before it writes; `notify` carries the label and the
  client; tests for both fields; the shop's callback sets its headers
  first; the skill.
- **Next:** v0.4.0 (root only). messages' `authmessages` can then name
  the device or factor in its notices.
- **Waiting on you:** nothing.

## 2026-11-29: waiting on epistemer (docs only)

- **Nothing landed.** This entry brings the log up to date with the neozp
  board.
- **Waiting on you:**
  - the D9 audit's A1 and A2 (2026-11-28): `Follow` and `Accept` write the
    store, yet interface.md calls them safe on a GET; the shop's OIDC
    callback signs in on the GET. Defaults: a POST form behind each link,
    and a same-origin POST bridge after the provider;
  - `Message` gaining `Label` and `Client`, so notices say which device or
    factor (messages' ADR 0004, F3). Default: yes, additive.
- **Next:** once those are answered, one minor release for both. Confab's
  iteration 3 (neozp roadmap I3) is what exercises the rest of auth.

## 2026-11-18: v0.3.0 (M8.5)

- **Landed:** the tag `v0.3.0` on main (f14dcb8); `passkey`, `oidc` and
  `authschema` require it with no `replace`; once that merges, the tags
  `authschema/v0.3.0`, `passkey/v0.3.0` and `oidc/v0.3.0`, and a copy of
  the shop with no `replace` is tested against them. The skill
  `~/.claude/skills/auth/` describes v0.3.0 with a section on providers,
  and your global CLAUDE.md names the release.
- **Decided for you:** nothing.
- **Next:** the roadmap has no milestone after v0.3.0: what interface §9
  leaves out, as apps ask for it, and v1.0.0, which is yours to call.
- **Waiting on you:** nothing.

## 2026-11-17: the security review of v0.3.0 (M8.4)

- **Review:** [review 0027](reviews/0027-m8.4-security.md) of everything
  since v0.2.0, by Gemini 4 Hydrogen (XHigh), about 505k tokens (a first
  call was cut off). Twelve findings: nine fixed, two in part, one
  declined. The serious ones: an attacker's own device let a sign-in with
  no login escape the address's counter; a silent sign-in at a provider
  met `Within`; a flow could finish on a credential removed since its
  proof (passkeys and authenticator apps too); `Unlink` could panic; the
  shop's sign-in button was a GET any page could trigger.
- **Decided for you:** amendment A28. Private-address blocking for
  provider endpoints declined again: company providers live there.
- **Next:** M8.5, the tags `v0.3.0`, `authschema/v0.3.0`,
  `passkey/v0.3.0` and `oidc/v0.3.0`.
- **Waiting on you:** nothing.

## 2026-11-17: OIDC in the schema and the shop (M8.3)

- **Landed:** `authschema.OIDC()`, one provider's keys with pinned getter
  names; the test app checks they meet `oidc.Config`. The shop declares a
  provider, offers it as a first proof, and has `GET /sign-in/oidc` and
  its callback; an unlinked identity signs up a new customer through
  `Link`, with the email only when the provider verified it. Its
  end-to-end test runs the whole round trip against a provider of its
  own: a new customer signed up and in, the same user again, a provider
  email equal to Omar's signing no one in as Omar, another `state`
  refused.
- **Docs:** README (OpenID Connect, what's not in v0.3), CHANGELOG,
  `docs/api-review.md` for every identifier added since v0.2.0: §4's
  word for word.
- **Decided for you:** nothing.
- **Next:** M8.4, the security review of M8.1–M8.3.
- **Waiting on you:** nothing.

## 2026-11-17: the OIDC module (M8.2)

- **Landed:** `auth/oidc`, a nested module on go-oidc v3.21.0 (its
  verifier, with a key set of our own) and x/oauth2 v0.38.0: `New` with
  §4.12's checks, its own discovery (issuer and https endpoints checked),
  one HTTP client with a timeout, no redirects and a 1 MiB cap, PKCE,
  `state` and `nonce`, the callback checks in §5.14.3's order, the ID
  token's, identities keyed by issuer and subject. CI runs the module.
  The core's module graph holds no OIDC module.
- **Tests:** against a provider of the tests' own (discovery, keys, a
  token endpoint checking PKCE and the client); 58 mutations, every one
  caught once redundant checks were removed; under `-race` too.
- **Review:** [review 0026](reviews/0026-m8.2-oidc.md), Gemini 4
  Hydrogen (XHigh), about 281k tokens. The serious one: go-oidc hides a
  key-set outage's error, so an outage was answered as a bad token; it is
  now caught per call. Also fixed: locks across the network, key rotation
  under one `kid`, a future `auth_time`, and gaps in the tests.
- **Decided for you:** amendment A27, where §5.14 was silent.
- **Next:** M8.3, `authschema.OIDC()` and the shop.
- **Waiting on you:** nothing.

## 2026-11-17: identities in the core (M8.1)

- **Landed:** an identity a module proves that no user holds waits in a
  `SignInWithout` flow (`Flow.Unlinked`) until `Link` names a user new to
  auth; `Identities` and `Unlink` (which refuses the last way in);
  `MethodResult.Address`, so a provider's mailbox and a code to it are
  one factor; `AddressOnly` replaces the core's list, and `auth/passkey`
  implements it (built against the core beside it again until v0.3.0).
- **Tests:** a fake identity provider drives each rule; 31 mutations,
  every one caught. All modules pass under `-race`.
- **Review:** [review 0025](reviews/0025-m8.1-core.md), Gemini 4
  Hydrogen (High), about 76k tokens. Five findings: a race between two
  proofs on one flow (fixed), the cost of the new-to-auth scan (stops at
  the first match), two smaller ones fixed, one declined.
- **Decided for you:** amendment A26, where A25 was silent.
- **Next:** M8.2, the `auth/oidc` module.
- **Waiting on you:** nothing.

## 2026-11-17: OIDC locked (M8.0 done)

- **Landed:** you locked the OIDC section with every default. It is folded
  into [interface.md](interface.md) as amendment A25: O1–O9 are D37–D45 of
  §3, the module is §4.12 and §5.14, the example §6.7, and the changes to
  §4.3, §4.5, §4.9, §5.5, §5.7.2, §7 and §9 are made in place.
  interface-oidc.md now only points there.
- **Decided for you:** nothing.
- **Next:** M8.1, the core.
- **Waiting on you:** nothing.

## 2026-11-17: v0.2.0 released, and the OIDC design (M7.5, M8.0)

- **Landed:** v0.2.0 is released: `v0.2.0` (ce7fe00), then
  `authschema/v0.2.0` and `passkey/v0.2.0` (f7c043b), each requiring the
  core's tag with no `replace`. A copy of the shop with no `replace`
  builds and passes its end-to-end test against the three tags. The skill
  `~/.claude/skills/auth/` describes v0.2.0, and your global CLAUDE.md
  names it.
- **Landed (M8.0):** the roadmap's M8 for `v0.3.0`;
  [ADR 0009](adr/0009-oidc.md); the draft
  [interface-oidc.md](interface-oidc.md).
- **Review:** [review 0024](reviews/0024-oidc-draft.md), Gemini 4
  Hydrogen (XHigh), about 93k tokens. Twelve findings, all accepted; the
  draft was rewritten: the sign-up became `Flow.Unlinked` and `Link`,
  identities moved out of `Factors`, discovery is checked against SSRF,
  and a mail provider plus a code to its mailbox count as one factor.
- **Decided for you:** the library (go-oidc), PKCE with `state` and
  `nonce`, discovery on first use, no `amr`, provider tokens discarded,
  `Link` only for a user new to auth.
- **Waiting on you: lock the OIDC section.** Nine API choices, O1–O9 at
  the top of interface-oidc.md, each with a default; a row you don't
  answer takes it. The ones worth your eye:
  - **O3:** getters for one provider (default, your rule) or a struct
    (the reviewer's preference, simpler with several providers).
  - **O6:** `Flow.Unlinked` and `Link` (default) or a sign-up hook.
  - **O8:** `Identities` and `Unlink` (default) or reusing `Factors`.
  - **O9:** `MethodResult.Address`, so one mailbox can't be two factors.
- **Next:** once you lock it, M8.1 (the core).

## 2026-11-17: the security review of v0.2.0 (M7.4)

- **Review:** [review 0023](reviews/0023-m7.4-security.md) of everything
  since v0.1.0, by Gemini 4 Hydrogen (XHigh) at the highest effort
  available (about 419k tokens). Argon, which the roadmap means for this,
  is out of quota for about four more days; nothing waits for a quota.
  Four findings, none high: a `Challenge` racing the first proof could
  keep stale options, an RSA key had no upper size, the shop's passkey
  routes didn't check a flow's purpose, `passkey.New` panicked on a typed
  nil. All fixed, the shop's rate limit left to apps; each fix has a test
  that fails without it.
- **Decided for you:** amendment A24 (a stale `Challenge` is refused; RSA
  keys at most 4096 bits). Not sending the fixes back for a check: they
  are small and mutation-tested, and a check costs about 700k tokens.
- **Next:** M7.5, the tags `v0.2.0`, `authschema/v0.2.0` and
  `passkey/v0.2.0`, the skill and your global CLAUDE.md.
- **Waiting on you:** nothing.

## 2026-11-17: passkeys in the schema and the shop (M7.3)

- **Landed:** `authschema.Group` takes nested groups, and
  `authschema.Passkey()` declares `auth.passkey.domain` (required) and
  `.origins`; the test app checks the generated settings meet
  `passkey.Config`'s getters. The shop declares passkeys, builds the
  method, offers it as a first proof, and has routes to sign in by
  passkey alone, to answer a passkey as the second proof or a step-up,
  and to add one. Its end-to-end test enrolls a passkey through
  `passkeytest`, signs in by passkey alone (verified, and approves a
  payout), signs in by password and is asked for the passkey, steps up
  by passkey, and refuses a stranger's.
- **Docs:** README (passkeys, what's not in v0.2), CHANGELOG,
  `docs/api-review.md` for every identifier added since v0.1.0: they are
  §4.11's and §4.3's word for word.
- **Decided for you:** nothing.
- **Next:** M7.4, the security review of M7.1–M7.3 at the highest effort.
- **Waiting on you:** nothing.

## 2026-11-17: the passkey module (M7.2)

- **Landed:** `auth/passkey`, a nested module on go-webauthn v0.18.2
  (protocol package only; no type of it in the API): `New` with §4.11's
  checks of the domain and origins, options built as WebAuthn Level 3's
  JSON, registration and assertion with every rule of §5.13 and its
  reason, records as versioned protobuf. `passkey/passkeytest` signs real
  ES256 assertions for an app's tests; an internal authenticator with
  knobs drives the refusals. CI runs vet, staticcheck, the tidy check,
  the generated-code check and the tests in `passkey/`. The core's
  module graph still holds no WebAuthn module.
- **Tests:** each rule of §5.13 has a test that fails without it: 66
  mutations, every one caught once redundant checks were removed. ES256,
  EdDSA and RS256 register and sign in, through the engine too.
- **Review:** [review 0022](reviews/0022-m7.2-passkey.md), Gemini 4
  Hydrogen (XHigh) (about 388k tokens), the fixes checked by Hydrogen
  (High) (about 695k). The serious one: with attestation `none` the
  library never parses the key, so a broken key could have been enrolled
  as a factor; it is now parsed and checked.
- **Decided for you:** where §5.13 was silent, amendment A23 (usable keys,
  RSA's minimum, the attested ID, options bound to a known user, exact
  origins).
- **Next:** M7.3, `authschema.Passkey()` and the shop example.
- **Waiting on you:** nothing.

## 2026-11-17: the engine drives modules (M7.1)

- **Landed:** `New` accepts `WithMethods`; `Challenge` calls a module's
  `Start` and `Prove` its `Verify` under §5.5's rules 6–11; `Enroll` and
  `Finish` store a module's credential; `SignInWithout`; a passkey is an
  enrolled second factor; `FactorLabel` (authenticator apps too),
  `Refuse`, `MethodPasskey`, `MethodInput.Now`. The engine is
  `module.go`; `module_test.go` drives it with a fake method, so no real
  passkey is needed. The core's module graph is unchanged.
- **Tests:** every new rule has a test that fails without it: 53
  mutations of the new code, each caught. The whole suite passes under
  `-race`, and so do authschema and the shop example.
- **Review:** [review 0021](reviews/0021-m7.1-engine.md). Argon is still
  out (about 110 hours), so Gemini 4 Hydrogen (XHigh) reviewed (about
  345k tokens) and Hydrogen (High) checked the fixes (about 550k, with
  the session's context). Ten findings: five fixed, one fixed in part,
  one documented, three declined.
- **Decided for you:** where A21 was silent, amendment A22: a proof
  that loses a race for its state has its count taken back; a
  `SignInWithout` counts toward the address (or a trusted device's pair)
  until the proof names the user, so it must only serve methods with
  nothing to guess; a factor whose module isn't given is offered nowhere
  and still keeps address codes from counting; a method told no user must
  name one; the limit's reason is `limit`; labels are cleaned whoever
  gives them.
- **For you, when you next look at the API:** `SignInWithout` takes no
  `StartOption`, as locked, so a bearer client can't present its stored
  device to it (the cookie carrier reads its own). Adding
  `opts ...StartOption` would be compatible. Nothing waits on it.
- **Next:** M7.2, the `auth/passkey` module on go-webauthn.
- **Waiting on you:** nothing.

## 2026-11-17: passkeys locked (M7.0 done)

- **Landed:** you locked the passkey section with every default. It is
  folded into [interface.md](interface.md) as amendment A21: P1–P10 are
  decisions D27–D36 of §3, the module is §4.11 and §5.13, the example
  §6.6, and the changes to §4.2, §4.3, §4.9, §5.1.3, §5.5, §7 and §9 are
  made in place. interface-passkey.md now only points there.
- **Fixed:** the shop example's end-to-end test started its clock on
  2026-11-16, while the cookie jar expires cookies by the real clock, so
  from today it dropped the flow cookie and every sign-in failed with
  `ErrFlowExpired`. The test's clock now starts at the real time. Only
  the test changed.
- **Decided for you:** nothing.
- **Next:** M7.1, the engine drives modules.
- **Waiting on you:** nothing.

## 2026-11-17: the passkey design (M7.0)

- **Landed:** the roadmap's M7 for `v0.2.0` (M7.0–M7.5), with what the
  engine must change; [ADR 0008](adr/0008-passkeys.md), which decides the
  library (go-webauthn v0.18.2), discoverable credentials with the
  `UserID` as user handle, `Challenge.Options` as WebAuthn's JSON,
  attestation `none`, counters as WebAuthn §7.2 says, and every passkey
  proof as two factors; and the draft
  [interface-passkey.md](interface-passkey.md): §4.11, §5.13 and the
  changes to §4.2, §4.3, §4.9, §5.1.3, §5.5 and §9.
- **Review:** [review 0020](reviews/0020-passkey-draft.md). Argon's quota
  is out for about 113 hours, so Gemini 4 Hydrogen (XHigh) reviewed
  (about 94k tokens) and Hydrogen (High) checked the fixes (about 59k).
  Fourteen findings, twelve accepted and two in part; it moved P3 and P6
  to their other options. Nine points from the check, eight accepted.
- **Decided for you** (each can be overturned): the library; UV
  required; a passkey as an enrolled second factor that can change
  factors alone, as §5.7.2 already says (the reviewer would have wanted a
  second proof for that; declined, see review 0020); throttling of
  passkeys by address, or by a registered device's pair, never by user;
  at most 20 passkeys a user.
- **Waiting on you: lock the passkey section.** Ten API choices, P1–P10
  at the top of interface-passkey.md, each with a default; a row you
  don't answer takes it. The ones the reviewer argued:
  - **P1:** `auth.MethodPasskey` in the core (default) or `passkey.Name`.
  - **P3:** an opt-in fragment `authschema.Passkey()`, with
    `authschema.Group` made variadic (default).
  - **P6:** a starter of its own, `SignInWithout(ctx, c)` (default),
    rather than `SignIn` with an empty login.
  The others: `passkey.New(cfg) (auth.Method, error)`,
  `passkey.Response(json)`, `Challenge.Options` as a `json.RawMessage`,
  `auth.FactorLabel`, `auth.Refuse`, `passkey/passkeytest`, and
  `MethodInput.Now`.
- **Next:** once you lock it, the draft is folded into interface.md as
  amendment A21 and M7.1 starts (the engine drives modules). Nothing of
  the module is written before.

## 2026-11-16: v0.1.0 (M6.4)

- **Released:** `v0.1.0` of the core is tagged on PR #21's merge, and
  `authschema/v0.1.0` on PR #22's, which drops the `replace` and requires
  the tagged core (ADR 0004). Both resolve through the module proxy. A
  copy of `examples/shop` with no `replace` builds and passes its
  end-to-end test against them, which is M6.4's done-when.
- **Skill:** `~/.claude/skills/auth/` covers wiring, routes, flows,
  managing, permissions, errors, the rules an app must keep, and tests.
  Your global CLAUDE.md names it, beside the release.
- **v0.1 is done:** every milestone of the roadmap through M6 is ticked.
- **For you:**
  - **v1.0.0 is your call.** It promises the API, the stored formats and
    the rules won't break.
  - **Three API notes, still open:** `authschema.ValidSecret`,
    `authtest.NewWith`, and `access.New(db, opts...)` with `WithRecorder`.
- **Next:** the roadmap's "after v0.1.0" items. First is `auth/passkey`
  (v0.2.0), with its own interface section; your lock of that section
  comes first.

## 2026-11-16: the security review (M6.3)

- **Landed** (this PR): [review 0019](reviews/0019-m6.3-security.md).
  Gemini 4 Argon (High) reviewed the whole package, about 739k tokens,
  ten times a milestone review: it read every source file. Argon (Medium)
  then checked the fixes, about 112k tokens. Of 14 findings, 11 were
  accepted. Three were serious:
  - **A mailbox could stand in for an app.** A code to an address still
    counted as a second factor after the user enrolled an app. Two ways in:
    a step-up adding the password to a session that signed in by code, or
    a sign-in proved before the enrolment and finished after.
  - **A known password unlocked endless guesses at the app.** Each right
    password cleared the counters the app's wrong codes had raised, so
    guessing never met a wait. Each kind of secret now has counters of its
    own.
  - **Two races** let a recovery set a password past a factor enrolled
    meanwhile, or an old password prove a sign-in while it was being
    changed. Both are checked inside the transactions now.
- **Decided:** amendment A20 records every behaviour change. Declined: the
  `code.hourly` lockout, which is the rules' deliberate trade against inbox
  floods; `SignOut` ending a bearer session; and when the first wait
  starts.
- **For you:** nothing new.
- **Next:** M6.4. Tag v0.1.0 (the core, then `authschema`), write the
  `auth` skill, and add auth to your global CLAUDE.md.

## 2026-11-16: docs, examples and the API review (M6.2)

- **Landed** (this PR):
  - [docs/api-review.md](api-review.md): every exported identifier of the
    four packages against interface §4, with the test that pins it. The
    API is §4's, with two exceptions, both fixed here:
    - **`DeleteUser` was missing.** §4.5 declares it but no milestone named
      it. It now removes everything auth holds for a user in one
      transaction (A19). The app removes or disables the user in its
      directory first.
    - **`WithMethods` took modules the engine never drives.** `New` refuses
      them until v0.2.0 (A19), so no flow offers a method it can't prove.
  - Runnable godoc examples: signing in, `Require`, a step-up through
    handlers, recovery, and `auth/access`.
  - README with a quickstart, CHANGELOG (Unreleased until M6.4 tags
    v0.1.0), and a package doc that describes the package as built.
  - [Review 0018](reviews/0018-m6.2-docs.md) by Gemini 4 Argon (High),
    about 86k tokens, and a check of the fixes by Argon (Medium), about
    190k: seven findings, six accepted and one in part, plus one from the
    re-check. The one that mattered: `DeleteUser`'s doc allowed the
    directory to keep the user afterwards, which let a recovery started in
    between set a password again.
- **Decided:** amendment A19.
- **For you (API, not blocking):** nothing new. The earlier notes stand:
  `authschema.ValidSecret`, `authtest.NewWith`, and `access.New(db,
  opts...)` with `WithRecorder`.
- **Next:** M6.3, a security review of the whole package by Gemini at its
  highest effort.

## 2026-11-16: the example shop (M6.1)

- **Landed** (this PR): `examples/shop`, a module of its own, which CI
  tests, vets and keeps tidy like the others.
  - A toy shop on cfgx settings (`authschema.Group()` in its schema): web
    sign-in with a cookie, a password and an emailed code, a step-up before
    approving a payout (`Within(5m)`), reports behind an `Unverified`
    permission; an API that signs in with a flow token and returns bearer
    tokens, and refreshes them.
  - Customers may sign in unverified; whoever can approve payouts always
    proves two factors (§6.1's policy).
  - The end-to-end test runs it over TLS with a cookie jar and a clock it
    moves: sign-in, step-up, stale proofs, forbidden and unverified
    refusals, a cross-origin sign-in, refresh-token reuse.
  - [Review 0017](reviews/0017-m6.1-example.md) by Gemini 4 Argon (High),
    about 54k tokens, and a check of the fixes by Argon (Medium), about 118k
    (a follow-up carries the whole session): nine of ten findings accepted.
    The ones that mattered were patterns an app would copy: a step-up that
    asked only for the password, staff allowed unverified sessions, and API
    routes outside `Load`, so the throttle saw no client address.
- **Waiting on you:** nothing new; the three API notes above still stand.
- **Next:** M6.2, README, godoc examples, CHANGELOG and the API review.

## 2026-11-16: permissions (M5.1, M5.2)

- **Landed** (PR #17): `auth/access` (§4.7, §5.10), both M5 items in one
  PR, since `Can`, `root` and `Stale` are the same few lines.
  - Permissions declared in code, each the i18n key `permission.<key>`;
    groups, grants and memberships in the bucket `auth_access`.
  - `Can(p)` needs a session, `p`'s level and `p`; `root` holds every
    declared permission, can't be deleted or renamed, and keeps its last
    member; `Stale` lists grants of keys no longer declared.
  - [Review 0016](reviews/0016-m5-access.md) by Gemini 4 Argon (High),
    about 112k tokens: six findings, all accepted. The one that mattered was
    in `auth.Check`: one requirement naming its level dropped the Verified
    default for every other requirement on the route.
- **Decided:** amendment A18.
- **Not done:** §7's "a credential whose key belongs to another user isn't
  stored" is about modules' credentials (§5.5.4), which `Enroll` doesn't
  take before v0.1.0 (A15); it comes with the first module.
- **For you (API, not blocking):** `access.New(db)` takes no `Recorder`,
  so grants and memberships record no event (§5.11 asks for one). I'd add
  `access.New(db, opts ...Option)` with `access.WithRecorder(auth.Recorder)`.
  Default: leave it out of v0.1.0.
- **Next:** M6.1, the example app.

## 2026-11-16: the merge queue cleared

- You fixed the ruleset: it now requires all six CI jobs from GitHub
  Actions. #9 to #15 merged in order, each retargeted to `main` with its
  checks green; `main` is the M4.3 branch's tree, and every test passes on
  it in both modules.
- Auto-merge acts only when a check completes, so a PR already green when a
  rule changes waits for a hand merge; and a PR stacked on another branch
  gets none. From here PRs branch from `main`.
- **Waiting on you:** nothing.
- **Next:** M5.1, `auth/access`.

## 2026-11-16: recovery codes (M4.3)

- **Landed** (PR #15, on top of #14 and those under it): recovery codes
  (§5.4.6). Ten codes of sixteen base32 characters come with the first
  factor, stored as SHA-256, each used once; a new set cancels the old; a
  code is a second proof in a sign-in, a step-up and a recovery, and
  survives any rotation of the secret.
  - [Review 0015](reviews/0015-m4.3-recovery-codes.md) by Gemini 4 Argon
    (High), about 91k tokens: six findings, five accepted. Its critical one
    was wrong (spending the last code leaves the sign-in verified); a test
    now shows it. The one that mattered: a code could be burnt on a flow a
    racing TOTP proof had already verified.
- **Decided:** amendment A17.
- M4 is done: §7's factor lines all pass.
- **Waiting on you:** the ruleset "CI check" requires `Go 1.26.x
  (ubuntu-latest)` from app 1236702, while CI runs on GitHub Actions (app
  15368): the required check never arrives, so #9 and the six PRs stacked
  on it (#10–#15) can't merge. Set the required check's source to GitHub
  Actions, or any source, and they merge in order.
- **Next:** M5.1, `auth/access`.

## 2026-11-16: authenticator apps (M4.2)

- **Landed** (PR #14, on top of #13 and those under it): TOTP (§5.4).
  - `internal/totp` passes RFC 6238's SHA-1 vectors and RFC 4226's.
  - `Enroll(..., MethodTOTP)`, `Challenge` for the secret and its `otpauth`
    URI, one `Prove` to store it; then the app is the second proof, and a
    code to an address no longer is.
  - A code from the step before or after is accepted, never at or before
    the credential's last step, compared and moved in one transaction.
  - Secrets are sealed under the user's ID; `Rekey` seals every one under
    the current secret, those of enrollments in progress too.
  - [Review 0014](reviews/0014-m4.2-totp.md) by Gemini 4 Argon (High),
    about 83k tokens: eight findings, all accepted. The two that mattered:
    racing proofs in an enrollment could store a step that let the
    enrolling code be used again, and an enrollment begun before a key
    rotation was never sealed again, so its app could be lost.
- **Decided:** amendment A16.
- **Still waiting on you:** the ruleset's required check (#9 and six PRs
  stacked on it).
- **Next:** M4.3, recovery codes.

## 2026-11-16: changing factors (M4.1)

- **Landed** (PR #13, on top of #12 and those under it): `Enroll`,
  `Factors`, `RemoveFactor`, `ResetFactors`, and changing a password
  through `Enroll` (§5.1.9–10).
  - A change needs a verified session and a proof within `fresh.window`;
    for a user with an enrolled factor, of a second method: never a device,
    a password or an emailed code.
  - Changing the password keeps the session that made it, ends the others,
    forgets devices and sends `MsgPasswordChanged`.
  - [Review 0013](reviews/0013-m4.1-enroll.md) by Gemini 4 Argon (High),
    about 82k tokens: eleven findings, ten accepted in full or in part. The
    two that mattered: §5.1.9 was checked before the password was hashed
    but not in the transaction after, so a factor enrolled meanwhile was
    missed; and a first password set from a session ended no other session.
- **Decided:** amendment A15.
- **Still waiting on you:** the ruleset's required check, which holds #9
  and the PRs stacked on it (now five).
- **Next:** M4.2, TOTP.

## 2026-11-16: refresh tokens (M3.2)

- **Landed** (PR #12, on top of #11, #10 and #9): `Refresh` and `Reissue`
  (§5.6.8–11).
  - `Refresh` rotates the refresh token and issues an access token with the
    `Claimer`'s claims now. A token used again ends its session and records
    `refresh.reused`; within `refresh.grace` a client that lost the answer
    gets the same successor, while that successor is unused.
  - `Reissue` refreshes a session's claims: a new access token for a bearer
    session, new `Session.Claims` for a cookie one.
  - [Review 0012](reviews/0012-m3.2-refresh.md) by Gemini 4 Argon (High),
    about 72k tokens: nine findings, three critical, all fixed. The grace
    could hand out a successor already used, letting a thief walk the
    chain; a step-up's old refresh tokens were deleted rather than kept to
    catch their reuse; and reuse was judged after the `Claimer`, so its
    failing spared a session.
- **Decided:** amendment A14.
- **Still waiting on you:** the ruleset's required check, which holds #9
  and the four PRs stacked on it.
- **Next:** M4.1, `Enroll` and factors.

## 2026-11-16: the access token (M3.1)

- **Landed** (PR #11, on top of #10 and #9): the bearer carrier (§5.6.5–6).
  - `SignIn(Bearer())`; `Finish` returns an access token and a refresh
    token; a step-up issues both again at the new generation, so older
    access tokens stop working.
  - `Load(Bearer())` checks the token: the header's bytes, the signature in
    constant time, `exp`, `iat`, `iss`, `aud`, then the session `sid` names,
    which must be a live bearer session of `sub` at generation `gen`.
    Whether a request is verified comes from the session; its claims from
    the token.
  - [Review 0011](reviews/0011-m3.1-access.md) by Gemini 4 Argon (High),
    about 74k tokens: eight findings, seven accepted, one in part.
- **Decided:** amendment A13.
- **Still waiting on you:** the ruleset's required check (see 2026-11-15),
  which holds #9, and with it #10 and #11.
- **Next:** M3.2, `Refresh`, `Reissue` and the `Claimer`.

## 2026-11-15: devices (M2.3)

- PR #9 (M2.2) is green but blocked: the ruleset "CI check" requires
  `Go 1.26.x (ubuntu-latest)` from app 1236702, while CI runs on GitHub
  Actions (app 15368), so the required check never arrives. **Waiting on
  you:** set the required check's source to GitHub Actions (or any source).
  M2.3 is stacked on M2.2's branch meanwhile; I didn't use `--admin` to
  bypass your rule.
- **Landed** (PR #10, on top of #9): registered devices (§5.7).
  - `RememberDevice` registers the device in a sign-in or step-up that
    proved a second method, and sends `MsgNewDevice`. The cookie carrier
    keeps the token in `__Host-device`.
  - A registered device of the user stands for the second proof when the
    policy has `TrustDevices`; its token is replaced at the `Finish` of the
    sign-in that used it, not before.
  - `Devices` and `ForgetDevice`; a recovery or a password change forgets
    them all; `Sweep` removes expired ones.
  - A request with the user's device is throttled by the pair's counter
    alone (§5.8.6), the last of §7's throttling tests.
- **Decided:** amendment A12.
- **Next:** M3.1, the access token.

## 2026-11-15: links, recovery and invitations (M2.2)

- PR #8 (M2.1) merged on green. `main` now has a ruleset requiring
  `Go 1.26.x (ubuntu-latest)`, and every PR gets auto-merge when it opens.
- **Landed** (PR #9):
  - `Recover`, the same for every login: a link or a code to an address,
    then, for a user with an enrolled factor, that factor. `Finish` sets the
    password and makes no session; it ends every session and sends
    `MsgPasswordChanged`.
  - Links and `Follow`: holding the link is the proof, `Follow` is safe on a
    GET, and twice returns the same flow.
  - `Invite` and `Accept`, held to the same rules.
  - [Review 0009](reviews/0009-m2.2-recover.md) by Gemini 4 Argon (High),
    about 95k tokens: twelve findings, nine accepted. The one that mattered:
    `Follow` proved the flow `Recover` had started, so anyone who started a
    recovery for someone else could finish it once the link was followed,
    by its owner or by a mail scanner. The first use of a link now moves
    the flow to a token only the link's holder learns.
- **Decided:** amendment A11.
- **Not done:** forgetting the user's devices on recovery comes with
  devices (M2.3).
- **Next:** M2.3, devices and verified sessions.

## 2026-11-15: codes (M2.1)

- PR #7 (M1.6) merged on green. You're allowing auto-merge in the repo;
  from M2.1 on, PRs merge themselves once CI passes.
- **Landed** (PR #8): codes sent by email or SMS (§5.3).
  - `Challenge` sends a code, answering alike whatever happened (§5.1.5):
    an unknown login, no address, a directory error, a failed send, inside
    `code.resend`, past `code.hourly`. What happened is an event.
  - `EmailCode` and `SMSCode` proofs: a try is counted before the code is
    compared, in one transaction; a code is bound to its flow, its purpose
    and its method, and burnt by its last try or its first use. Wrong codes
    count toward throttling too.
  - With no factor enrolled, a code to each address the directory has is a
    second proof, and two proofs through one address count as one (§5.7.2).
    `WithFirst` may name the code methods, for sign-in by code.
  - [Review 0008](reviews/0008-m2.1-codes.md) by Gemini 4 Argon (High),
    about 90k tokens: twelve findings, six accepted and two in part. The one
    that mattered was mine: a code that was never sent had a real MAC, so it
    could be guessed with every new flow.
- **Decided:** amendment A10. Links and `Follow` move to M2.2 with
  `Recover`, the only flow that sends a link.
- **Next:** M2.2, links, `Recover`, `Invite` and `Accept`.

## 2026-11-15: authschema, authtest and the acceptance tests (M1.6)

- PR #6 (M1.5) merged on green.
- **Landed** (PR #7):
  - `auth/authschema`, a module of its own: the cfgx group `auth` with
    §4.8's keys, defaults and ranges. A toy shop's generated settings
    satisfy `auth.Config`, load §4.8's defaults, refuse every range on both
    sides, and pass `auth.New`.
  - `auth/authtest` as §4.10 has it, with cheap hashing through an internal
    hook only auth's module can reach.
  - `acceptance_test.go`: §7's lines so far, black-box through `authtest`,
    with a check that no event holds a secret the suite used.
  - Events: `session.ended` when a password change or a new sign-in ends a
    session. The errors of §4.6 are pinned, key and kind, by a test.
  - [Review 0007](reviews/0007-m1.6-authtest.md) by Gemini 4 Argon (High),
    about 79k tokens: eleven findings, six accepted, three in part. Most were
    acceptance tests that would have passed with their rule broken.
- **Decided:** amendment A9 (what the schema can and can't check, the zero
  `refresh.grace`, concurrency's default, `authtest` outside `go test`).
- **Recommendations for you (API, not blocking):**
  1. A validator the generated code can call, so cfgx refuses a short secret
     when it loads, not only `auth.New`: `authschema.ValidSecret(cfgx.Secret)
     error`, used with `.Validate` on both secrets. Default: leave it to
     `New`, as now.
  2. A way to give a kit a config. `authtest.New(tb, opts...)` takes only
     `auth.Option`s, so a test can't change `throttle.free` or
     `trusted_origins` on a kit. I'd add `authtest.NewWith(tb, cfg
     auth.Config, opts ...auth.Option) *Kit`, used with `authtest.Config`'s
     edits. Default: leave it out until an app needs it.
- **Next:** M2.1, codes and links.

## 2026-11-15: sessions and the cookie carrier (M1.5)

- **Landed** (PR #6): `Load` with the cookie carrier, `Require`, `Check`,
  the levels and `Within`, `SignOut`, `Revoke`, `RevokeUser`, `Sessions`
  and `Sweep`.
  - `Load` checks every request without a bearer token with
    `http.CrossOriginProtection` and `trusted_origins`, a sign-in without a
    session too; reads the client from `WithClientAddr` or the peer; and
    writes a session's `Seen` at most once a minute with `Batch`.
  - `Sweep` removes expired flows, dead sessions with their indexes, and
    counters past their window.
  - [Review 0006](reviews/0006-m1.5-sessions.md) by Gemini 4 Argon (High),
    about 77k tokens: twelve findings, nine accepted and two in part. The
    two that mattered: a session revoked while `Load` wrote its `Seen` was
    still admitted, and a request with a bearer header didn't end the
    cookie session it carried when signing in or out.
- **Decided:** amendment A8, the behaviour the contract left open (the
  refusal of a forged request, a bearer header beside a cookie, nested
  `Load`, unknown levels, `Require(nil)`, `SignOut` on error).
- **Not done:** `Load(Bearer())` attaches no session until M3.1, when bearer
  sessions exist; §7's `RevokeUser` test on the bearer carrier moves there.
  Codes, links, devices and refresh tokens join `Sweep` with their
  milestones.
- **Next:** M1.6, events, errors, `auth/authschema` and `auth/authtest`.

## 2026-11-15: ownership terms

- PR #5 (M1.4) merged on green.
- epistemer dropped the extra term of [ownership.md](ownership.md):
  loosening a security rule no longer comes back to them. Only API design
  does, and merges on green are Claude's. A change to a rule of §5 still
  needs a test that fails without it, the other model family's review and
  an amendment, so it can be overturned.
- **Next:** M1.5, sessions and the cookie carrier.

## 2026-11-15: throttling (M1.4)

- **Landed** (PR #5): throttling (interface §5.8), with i18n bumped to
  v0.3.1, whose protobuf file no longer clashes with anyone's.
  - Every password proof, in `SignIn` and `StepUp`, is counted against the
    user, the client address and the pair in one `Batch` transaction
    before it is checked. A refused attempt does no hashing and returns
    `ErrTooManyAttempts`; `RetryAfter` says how long.
  - How the counters count is [ADR 0007](adr/0007-throttle-counters.md).
  - [Review 0005](reviews/0005-m1.4-throttle.md) by Gemini 4 Argon (High),
    about 83k tokens: ten findings, seven accepted and two in part. The one
    that mattered: the doubling overflowed after about 39 failures, and the
    negative wait let a few guesses through in a row.
- **Decided for you:** amendment A6.
  - The address's counter counts failures: a success takes back its own
    attempt's count, and never clears the counter. Read literally, §5.8
    counted successes too, so an office would wait after five sign-ins.
  - An IPv6 address is counted by its /64.
  - A counter in a wait doesn't decay before the wait ends.
  - Only an accepted proof clears counters: a disabled user's right
    password stays counted.
- **Not done:** §7's throttling test for a registered device waits for
  devices; the roadmap adds it to M2.3. `Sweep`, which removes old
  counters, comes with M1.5.
- **Your choice:** a refused attempt changes no counter (amendment A7,
  review 0005 finding 2). An address in a wait can no longer push other
  users' counters, and the wait doubles with each failure let through.
- **Waiting on you:** nothing.
- **Next:** M1.5, sessions and the cookie carrier.

## 2026-11-15: the flow engine (M1.3)

- **Landed** (PR #4): the root package.
  - The types of interface §4.1, `New` with the config's ranges checked,
    the options, and the errors of §4.6.
  - `SignIn`, `StepUp`, `Flow`, `Prove` and `Finish`. The password proof
    does one hash for every login: known, unknown, without a password,
    disabled. `Finish` makes a cookie session, ending any session the
    request carried; a step-up upgrades its own session in place with a
    new token and generation.
  - `CheckPassword` and `SetPassword`; replacing a password ends the
    user's sessions, makes older proofs in flows stale, and sends
    `MsgPasswordChanged`.
  - Events through a `Recorder`, or `log/slog`.
  - [Review 0004](reviews/0004-m1.3-flows.md) by Gemini 4 Argon (High),
    about 101k tokens: twelve findings, ten accepted. The two that
    mattered: a flow proved with an old password could finish after a
    change, and a rehash at sign-in could undo a change made meanwhile.
- **Fixed on the way:** `internal/storepb/records.proto` is now
  `auth_records.proto`. i18n registers a protobuf file of the same name,
  so any program with both panicked at start. i18n's own file has the same
  problem for anyone else who names theirs so.
- **Decided for you:**
  - Amendment A5: what `Ready` and `Offers` mean for a step-up, and its
    errors when finished from the wrong session.
  - What waits for its milestone: the bearer carrier (`SignIn` with
    `Bearer()` returns `ErrUnsupported` until M3), devices (`Device` and
    `RememberDevice` do nothing until M2.3, as §5.7.5 allows while no flow
    can prove a second method), throttling (M1.4), `Load` (M1.5).
  - A session cookie without `Remember` ends with the browser's session.
- **Not done:** §7's enumeration tests for `Recover` and `Challenge` need
  codes; the roadmap moves them to M2.1. The tests are in the package, not
  yet `acceptance_test.go` over `authtest` (M1.6).
- **Next:** M1.4, throttling.
- **Waiting on you:** nothing.

## 2026-11-14: passwords (M1.2)

- **Landed** (PR #3): `internal/password`.
  - argon2id at ADR 0003's defaults, the bound on hashes at once on every
    hashing path, rehash on new parameters, the dummy hash, NFKC with no
    trimming, the 1024-byte limit. A benchmark prints ADR 0003's table.
  - Password strength by zxcvbn's estimate, on your choice:
    [ADR 0006](adr/0006-password-strength.md) and amendment A3. zxcvbn's
    matchers and scoring are ported, with its lists and keyboard graphs
    from a pinned commit (MIT) and its own tests. `CheckPassword` checks the
    length, the hints' words, whole-password patterns, then the estimate
    against the new key `password.min_score`.
  - [Review 0003](reviews/0003-m1.2-passwords.md) by Gemini 4 Argon
    (High), about 115k tokens: twelve findings, nine accepted. The one
    that mattered: estimating only the first 100 characters could pass a
    long password made of a unit typed twice.
- **Decided for you:**
  - `password.min_score` defaults to 4, not the 3 I proposed: zxcvbn's
    length term gives any password of three pieces score 3, however cheap
    (`Summer2024!!`). The range is 3 to 4, so 3 is a config change away.
  - The old hint check and whole-password patterns stay in front of the
    estimate: dropping them would loosen §5.2.4.
  - Amendment A4: `password.memory` and `password.time` get upper bounds
    (4096 MiB, 64 passes), the bounds a stored hash is read with.
  - The port departs from zxcvbn only where it finds more (l33t subsets,
    every copy of a repeat, years past 2019, joined hint words).
- **Not done:** comparing every estimate against zxcvbn's JavaScript on a
  corpus. Running the downloaded script was blocked by the session's
  permissions; ported tests and zxcvbn's demo results stand in.
  §7's password tests pass at the package level; their
  `acceptance_test.go` versions come once `SignIn` exists (M1.3).
- **Next:** M1.3, the flow engine.
- **Waiting on you:** nothing.

## 2026-11-14: the store (M1.1)

- **Landed** (PR #2): PR #1 merged after CI passed on the lock commit. Then
  the first code:
  - `internal/storepb`: the protobuf records, generated as i18n's are, with
    a CI step that fails when they are stale.
  - `internal/secrets`: HKDF keys per purpose, MACs that verify under the
    current and previous secret, AES-256-GCM sealing that reports a value
    needing a reseal, tokens and IDs.
  - `internal/store`: the buckets, a layout version that refuses a newer
    store, and typed reads and writes.
  - [ADR 0005](adr/0005-store-layout.md) for the layout, and two
    clarifying amendments to the interface: A1 (no key is derived for
    recovery codes, which review 0001 already moved to SHA-256) and A2 (the
    bucket list lives in ADR 0005).
  - [Review 0002](reviews/0002-m1.1-store.md) by Gemini 3.8 Flash (High),
    about 170k tokens: ten findings, six accepted. The two that mattered:
    a passkey ID with a zero byte would have crashed the store, and
    `SignKey` could hand out any purpose's key.
- **Decided for you:** amendments A1 and A2; `go-cmp` as a test-only
  dependency.
- **Next:** M1.2, passwords.
- **Waiting on you:** nothing.

## 2026-11-14: the interface is locked (M0.4)

- **Landed:** you locked [interface.md](interface.md) as it stood in PR #1,
  with Claude's calls D4, D10 and D22–D26. M0 is complete.
- **Decided for you:** nothing.
- **Next:** M1.1, the store and key derivation.
- **Waiting on you:** nothing.

## 2026-11-14: the repository starts (M0.1–M0.3, M0.4 drafted)

- **Landed** (PR #1, open):
  - The module, CI like errors', `CLAUDE.md`, and
    [ownership.md](ownership.md), which you delegated today.
  - [brief.md](brief.md) from the design session, [ADR 0001](adr/0001-one-flow.md)
    and the [roadmap](roadmap.md).
  - Three spikes, each an ADR with its measurements:
    - [0002](adr/0002-throttle-writes.md): a counter written with `db.Update`
      tops out near 400 writes a second and stalls other writers for 640 ms
      under a flood; with `db.Batch` it reaches 12,800 and they don't notice.
    - [0003](adr/0003-argon2-cost.md): argon2id at 64 MiB and two passes costs
      about 130 ms here; sixteen at once passed 2 GiB, so hashing is bounded.
    - [0004](adr/0004-methods-as-modules.md): a real passkey and OIDC method
      compile against the core's plug-in interface as nested modules, and
      the core's module graph stays free of their 24 and 6 dependencies.
  - [interface.md](interface.md), drafted for the lock. Its whole API
    compiles as stubs.
  - [Review 0001](reviews/0001-design.md) by Gemini 4 Hydrogen (High), about
    72k tokens (Argon was cooling down): fifteen findings, eleven accepted
    and four in part, all folded into the interface.
- **Decided for you** (each can be overturned at the lock):
  - From the brief's open questions: `UserID` is a string (D22); the access
    token is HS256 under a derived key, encoded in the core (D23); five flow
    starters (D4). Whether a registered device verifies a session became a
    per-user policy field, `TrustDevices`, instead of one answer (D10).
  - After the review: `Recover` and `Accept` set a password and make no
    session (D25); once a user enrols a factor, a code sent to their address
    stops counting as a second proof (D26); `SignIn` takes the carrier and
    `Finish` doesn't; `Revoke` and `ForgetDevice` take the user.
  - One addition to the ownership terms: loosening a security rule comes
    back to you, however small.
- **Next:** M1 (the store, passwords, the flow engine, throttling, sessions
  and the cookie carrier), once the interface is locked.
- **Waiting on you:** the lock of [interface.md](interface.md) (M0.4). The
  decisions most worth your eye are D4, D10 and D22–D26 in its §3.
