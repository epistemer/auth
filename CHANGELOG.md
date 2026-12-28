# Changelog

All notable changes to this module and its nested modules (`authschema`, `approval`, `accesspg`).
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [v0.14.0] - 2026-12-28

Amendments A54, A55, A56, A57, A58 and A59, in the root module.

### Added

- `HashPassword`, `SetHashedPassword` and `HashedPassword` (A54): the slow half
  of `SetPassword`, done before the app takes a lock or makes the user.
- `(*Auth).AddressChanged(ctx, id, keep)` (A55): for an app to call when a user's
  email or phone changes. In one transaction it ends the user's sessions but
  `keep`, forgets the devices and cancels every flow, link and invitation under
  way. Events: `address.changed`, and `session.ended` and `device.removed` with
  reason `address_changed`.

### Changed

- Each use of a recovery link or an invitation has a flow of its own, so a second
  factor is proved by whoever finishes (A59). An app that called `Follow` or
  `Accept` again to get its flow back keeps the flow's token instead.
- A recovery counts as under way for a new user only once its first proof is made
  (A59), for `Link` and `SignUp`.
- `Finish` refuses a proof by a recovery code or a PIN that was replaced since
  (A59), with `ErrNotReady`.
- `RevokeUser` also ends sign-ins that are under way (A59).
- Tries at a code are bounded by the code, its sends, the address and the pair,
  and no longer by a counter of the user's (A56).
- A proof that had no code to compare isn't counted (A56). An app that answers for a
  login nobody has by proving a code on a flow of its own calls `Challenge` first, or
  that try isn't counted.
- A session keeps one proof a method, the newest, so `Session.Factors` holds no
  two of a method, unless one of them says `Verified` (A57). A session made
  earlier keeps what it has until its next step-up.
- A device's label is cleaned as a factor's is: 64 characters, no control
  characters. A client's name (`Client.UserAgent`) is cut at 256 bytes, and
  control characters and bytes that are no text are dropped (A57).
- Refresh keeps two records a session, whatever its age (A58). A refresh token is
  110 characters long, where it was 43: an app that keeps it in a column or checks
  its length needs room for it. Tokens from before go on working.
- `Sweep` removes a few hundred records to a write transaction. Stopped half way,
  it leaves the rest to the next (A58).
- Every hint of `CheckPassword` counts as an attacker's first guess, whatever its
  place in the list, and one over 1024 bytes is judged by its first 1024. A few
  passwords that hold a hint are refused now that passed before.
- The estimate of a password's guesses is the cheapest covering there is. The
  search left some out, so a few passwords of three pieces or more are refused
  now that passed before.

### Security

- A code, a recovery link or an invitation is refused once the address it was
  sent to is no longer the user's (A55), as an expired one is, and a flow already
  past it can't set a password or make a session. Nothing to change in an app.
  The `Directory` is asked for an address at more steps than before.
- Two proofs of one method make one factor (A55). With an emailed code as a first
  method, a code to the old address and one to the new counted as two and
  verified the session.

## [v0.13.0] - 2026-12-25

Amendment A52, in the root module and `authschema`, released together with
`authschema/v0.5.0`.

### Added
- The key `throttle.first` (A52), 1s by default and 1s to 24h, as an optional
  getter `AuthThrottleFirst`: the first wait of a user after `throttle.free`
  failures, which then doubles up to `throttle.ceiling`. With both the same there
  is one wait. An address's waits still start at a second, since many people can
  share one.
- `authtest.Values.ThrottleFirst`.

## [v0.12.0] - 2026-12-25

Amendment A51, in the root module.

### Added
- `Policy.ChangeUnverified` (A51): with `AllowUnverified`, a session that isn't
  verified may change the user's password or PIN on a fresh proof. For an app
  that takes a password alone. Off by default, and never for a factor or an
  identity; a user with an enrolled second factor still has to prove it.

### Changed
- `KeepTokens()` (A51) also keeps the tokens of a bearer session that isn't
  verified and that the step-up leaves so. A step-up that verifies a session
  still gives new tokens.

## [v0.11.0] - 2026-12-23

Amendment A50, in the root module.

### Added
- `ReplaceFactors()`, a `FinishOption` (A50): the factor an `Enroll` adds
  takes the place of the user's others of its method, in one transaction, so
  the old one can't outlive the new. Each is told by `MsgFactorRemoved` and a
  `factor.removed` event with reason `replaced`. Without it nothing changes.

## [accesspg/v0.3.0] - 2026-12-22

Amendment A49.

### Added
- `accesspg`: `WithLastMember(check)` and the type `LastMember` (A49). An app
  with its own rule for who stays in charge decides whether root's last
  member may leave root or be removed; its check runs in the same
  transaction, in place of the refusal, and is told which groups the member
  leaves, sorted by bytes. Without it nothing changes.

### Fixed
- `accesspg`: a `Join` to root now writes root's row, as a removal from
  root does, so a `Leave` or `RemoveUser` racing it waits and counts the
  new member instead of deleting it once the join commits.

## [accesspg/v0.2.0] - 2026-12-20

### Added
- `accesspg`: `(*Access).Pooled()`, with `Can` and `Check(ctx, id, p)`
  through the pool, so `handlers/authguard` can check permissions held in
  PostgreSQL (A48).

## [v0.10.0] - 2026-12-16

Amendments A45–A47. The root module and `apikey/v0.2.0` are tagged.

### Added
- `DeclareAct(name)`, `Act`, `Acts()`, `ConfirmAct` and `SpendAct` (A45): a
  confirmation's act is declared once in code; the call passes the declared
  value and the instance's detail.
- `access.Search(ctx, tr, q)` (A47): declared permissions by key or text in
  the request's locale.
- `apikey`: `Store.CreateFor` with declared permissions, `Key.Grants(p)` and
  `Key.Perms()` (A46).

### Deprecated
- `Auth.Confirm` and `Auth.Spend` with a purpose string: use `ConfirmAct` and
  `SpendAct` (A45).
- `apikey`: `Store.Create` and `Key.Allows` with permission keys: use
  `CreateFor` and `Grants` (A46).

## [v0.9.0] - 2026-12-14

Only the root module is tagged. Amendment A44.

### Added
- `Forget(id DeviceID)` (A44), a `FinishOption` for `SignIn`: forgets
  the user's registered device in the same `Finish` transaction, unless
  the new session uses it, and records `device.removed` with reason
  `forgotten`. Independent of `Replace` and session liveness, so an app
  making room passes the replaced session's `Device` (interface §5.16.14a).

## [v0.8.0] - 2026-12-14

Only the root module is tagged; `authschema` stays at v0.4.0. Amendments
A41–A43, reviewed before the tag.

### Added
- `CheckPIN(pin)` (A43) judges a new PIN as `NewPIN`'s `Finish` does, so
  an app can refuse a weak PIN before it commits what the PIN goes with.
- `KeepTokens()` (A41), a `FinishOption`: the `Finish` of a `StepUp` or
  `Confirm` of a bearer session that was verified before it keeps the
  session's tokens and generation, and returns no new ones. A mobile
  client whose API can't take new tokens mid-call isn't signed out by
  confirming an action. Cookie sessions, and a bearer session the step-up
  verifies, still get new tokens (interface §5.16.21–23).
- `SignUp(id, c)` (A42), a `FinishOption` for a `ProveAddress` flow: a user
  the `Directory` knows, with nothing in auth yet, whose own address the
  flow proved, gets a first password (`NewPassword`) and a verified
  session in one `Finish`, with `RememberDevice` if asked. `ErrNotNew`
  refuses a user auth already holds anything for; `ErrBadAddress` one
  whose address isn't the proved one (interface §5.16.24–30).

## [approval/v0.1.0] - 2026-12-11

Only the nested module `approval` is tagged; the root is v0.7.0.
Reviewed before the tag ([review 0031](docs/reviews/0031-a39-approval.md)).

### Added
- `auth/approval` (A39, neozp#24), a nested module: an action that waits
  for a second person, in the app's PostgreSQL transaction. `Propose`,
  `Approve` (refused to the proposer, `ErrSamePerson`), `Reject` (the
  proposer's own is a withdrawal), `Waiting`, `Open`, and a `Recorder`
  that hears each event for the app's audit trail (neozp ADR 0003); `Schema` is the
  table for one of the app's migrations, with a check and a trigger that
  keep the proposer from approving and a decision final.

### Fixed (before the tag, from the review)
- Names, ids and reasons refuse every Unicode control character, C1
  included; a reason still takes a line break and a tab.
- An actor, proposing or deciding, needs an id as well as a kind.

## [v0.7.0] - 2026-12-11

The root module, tagged on #46's merge. `accesspg/v0.1.0` is tagged on
#48's merge, where it requires v0.7.0 with no replace.

### Added
- `auth/accesspg` (A40), a nested module: `auth/access`'s groups, grants and
  memberships in the app's PostgreSQL, every method on the `Querier` it is
  given (the app's `pgx.Tx`, or the pool), so a change of power commits with
  the app's own data. `Schema`, `ErrSchema`, `Querier`, `New`, `WithOwner`,
  and the methods of `auth/access` ([ADR 0014](docs/adr/0014-access-in-postgresql.md)).
- `access`: `(*Perm).Level()` and `Lookup(key)`, which a second store needs.

## [v0.6.0] - 2026-12-11

Amendments A34 to A38, from neozp decision D18 (epistemer, 2026-12-11): what
an app with a mobile client needs. The root module is v0.6.0 and `authschema` is
v0.4.0; `passkey`, `oidc` and `apikey` are unchanged. Everything here is
additive: `auth.Config` is unchanged, and the new keys are read through
interfaces of their own ([ADR 0012](docs/adr/0012-a34-a38.md)).

### Added
- Confirmations (A34): `Confirm(ctx, sess, purpose)` is a `StepUp` whose
  `Finish` leaves the session holding one confirmation for that purpose,
  which `Spend(ctx, sess, purpose)` uses up once, within `confirm.lifetime`
  (2m). `Flow.Confirms`, `ErrNotConfirmed`.
- A PIN (A35), built into the core: `MethodPIN`, `PIN`, `NewPIN`,
  `PINState`, `PINInfo`, `MsgPINChanged`, `ErrPINRequired`, `ErrPINWeak`,
  `ErrPINLocked`; keys `pin.length` (6) and `pin.tries` (5). It is offered
  only in a step-up, counts as no factor, locks after `pin.tries` wrong
  PINs in a row, and is kept as an HMAC under a key derived for PINs.
  Arabic-Indic digits are read as their values. Biometrics are passkeys.
- A cap on live sessions (A36): `session.max` (0, no cap), `ErrSessionLimit`,
  `FlowSessions`, the finish option `Replace`, and `Flow.NewDevice`.
- `SignOutRefresh(ctx, refresh)` (A37): ends a bearer session with its
  refresh token alone.
- `ProveAddress(ctx, channel, address)` (A38): proves an address no user
  need hold; its `Finish` returns `Result.Address` and `Result.Channel` and
  makes nothing. `PurposeAddress`, `MsgAddressCode`, `ErrBadAddress`. Its
  sends are capped per address and per client.
- `authschema` v0.4.0: the keys `session.max`, `confirm.lifetime`,
  `pin.length` and `pin.tries` (the group `pin` pinned as `PIN`).
- `authtest.Values`: `SessionMax`, `ConfirmLifetime`, `PINLength`, `PINTries`.

## [v0.5.0] - 2026-12-02

Amendments A31, A32 and A33, from neozp decision D13 (epistemer, 2026-12-02;
Confab's findings F47, F54 and F56). The root module is v0.5.0, `passkey` is
v0.4.0 and the new module `apikey` is v0.1.0; `authschema` and `oidc` stay at
v0.3.0. Everything here is additive.

### Added
- Permissions scoped to a resource (A31): `auth.Resource`,
  `access.ScopedPermission`, `Perm.Kind`, `access.WithOwner` (an option on
  `New`, with an app-supplied `Owner` func), `Access.CanOn` and
  `Access.CheckOn`. A user passes when they hold the permission and the
  app's `Owner` names them as the resource's owner. auth keeps no ownership
  data; `Can` and `Check` are as before.
- `passkey.Script` and `passkey.ScriptName` (A32): the browser script that
  makes the WebAuthn calls, with a documented data-attribute and JSON
  contract. An app serves the file instead of writing about 70 lines.
- The module `auth/apikey` (A33): API keys for partners, with `Create`,
  `Verify`, `Used`, `Revoke`, `RevokeOwner`, `List`, `Key.Can` and
  `apikeytest`. A key is `<prefix>_<id>_<secret>`; only a SHA-256 of the
  secret is stored, as a protobuf record; a key is never stronger than its
  owner.

## [v0.4.1] - 2026-12-01

Amendment A30, a clarification found by Confab's F68. Only the root module
is tagged.

### Fixed
- `Challenge` and `Prove` on a `StepUp` or `Enroll` flow refuse a request made
  by a session other than the flow's (`ErrFlowExpired`), as `Finish` always
  did (§5.1.12). Before, another live session holding the flow's cookie
  could add a proof to the flow, such as a provider identity it then waited
  for the enroller to finish. An `Enroll` flow's `Challenge` and `Prove` need
  the session too (`ErrNoSession`), because its proofs bring in a new
  credential; a `StepUp` flow still takes a proof with no session. No
  exported name or signature changes.

## [v0.4.0] - 2026-11-30

Amendment A29, from neozp decisions D10 and D12 (epistemer, 2026-11-30).
Only the root module is tagged; `authschema`, `passkey` and `oidc` stay at
v0.3.0.

### Added
- `Message.Label`: the device or factor a notice is about (`MsgNewDevice`,
  `MsgFactorAdded`, `MsgFactorRemoved`), as `Devices` and `Factors` show
  it. `Message.Client`: the request that caused it, from `WithClient`.
  Both are additive (messages ADR 0004 F3).

### Changed
- `Follow` and `Accept` (contract, D9 A1): they write the store, so they
  belong in a POST. A link's GET renders a POST form holding the link and
  writes nothing. A wrong, spent or expired link is now refused in a read
  transaction, without the write lock.
- An OIDC callback is D9's one exception (D9 A2): it may finish the
  sign-in on its GET. The example shop sets `Cache-Control: no-store` and
  `Referrer-Policy: no-referrer` before it proves anything.

## [v0.3.0] - 2026-11-17

OpenID Connect: signing in with an identity provider, identities linked
to one user and never found by email, and sign-up of new users through
`Link`, as locked by epistemer on 2026-11-17 (amendments A25–A28,
[docs/interface.md](docs/interface.md) §10). Released with
`authschema/v0.3.0`, `passkey/v0.3.0` and `oidc/v0.3.0`.

### Added

- Identities from modules (amendments A25, A26): `Flow.Unlinked` and
  `Link`, so an identity no user holds can sign up a new user;
  `Identities`, `IdentityInfo` and `Unlink`.
- `MethodResult.Address`: a proof that shows control of an address and a
  code sent there are one factor.
- `AddressOnly`, the optional interface of a method whose attempts count
  by address alone.
- The nested module `github.com/epistemer/auth/oidc`: signing in with an
  OpenID Connect provider (authorization code with PKCE) on go-oidc and
  x/oauth2, with `oidc.New` and `oidc.Callback` (amendments A25, A27).
- `authschema.OIDC()`, the group of one provider's keys.
- `examples/shop` signs in through a provider, signing up new customers.

### Changed

- `examples/shop`: `shop.New` takes the shop's own `*Directory`, which
  creates the users a provider signs up.

### Changed

- The core no longer names passkeys for address-only throttling;
  `auth/passkey` implements `AddressOnly`.
- `Finish` refuses a flow whose proof's credential (a passkey, an
  authenticator app, an identity) was removed since (A28).

## [v0.2.0] - 2026-11-17

Passkeys: the engine drives methods from modules, and `auth/passkey` is
the first, as locked by epistemer on 2026-11-17 (amendments A21–A24,
[docs/interface.md](docs/interface.md) §10). Released with
`authschema/v0.2.0` and `passkey/v0.2.0`.

### Added

- Methods from modules are driven (amendments A21, A22): `New` accepts
  `WithMethods`, `Challenge` calls a method's `Start`, `Prove` its
  `Verify`, and `Enroll` and `Finish` store its credentials.
- `SignInWithout`, a sign-in that names no login, for a method that finds
  the user from its proof.
- `MethodPasskey`: a passkey is an enrolled second factor.
- `FactorLabel`, the label of the factor an `Enroll` adds, for
  authenticator apps too.
- `Refuse`, for a module's `Verify` to refuse a proof with a reason.
- `MethodInput.Now`, the engine's clock.
- The nested module `github.com/epistemer/auth/passkey`: passkeys
  (WebAuthn Level 3) on go-webauthn, with `passkey.New`, `passkey.Response`
  and `passkey/passkeytest`, a software authenticator for an app's tests
  (amendments A21, A23).
- `authschema.Passkey()`, the group of passkey keys, nested with
  `authschema.Group(authschema.Passkey())`.
- `examples/shop` signs in and steps up with passkeys, and enrolls them.

### Changed

- `New` no longer refuses `WithMethods` (A19's refusal is withdrawn).
- `authschema.Group` takes nested groups (`members ...dsl.Member`); every
  existing call compiles unchanged.

## [v0.1.0] - 2026-11-16

The first release: the whole of the interface locked on 2026-11-14, with
amendments A1–A20 ([docs/interface.md](docs/interface.md) §10).

### Added

- `New` over the app's bbolt store, config, `Directory` and `Sender`, with
  options for claims, an event recorder, a per-user policy, the first
  methods, the client's address behind proxies, how refusals are answered,
  and a clock for tests. The module API (`Method`, `WithMethods`) is
  declared for `auth/passkey`; `New` refuses modules until v0.2.0 drives
  them.
- Flows: `SignIn`, `StepUp`, `Recover`, `Accept` and `Enroll`, driven by
  `Challenge`, `Prove`, `Follow` and `Finish`.
- Proofs: passwords (argon2id, with zxcvbn's strength estimate and
  `CheckPassword`), emailed and texted codes, emailed links, authenticator
  apps (RFC 6238) and recovery codes.
- Sessions on two carriers: a cookie, and a JWT access token with a rotating
  refresh token (`Refresh`, `Reissue`). `Load`, `Require`, `Check`, `From`,
  `Within`, and the levels `Verified` and `Unverified`.
- Management: `SignOut`, `Revoke`, `RevokeUser`, `Sessions`, `Devices`,
  `ForgetDevice`, `SetPassword`, `Invite`, `Factors`, `RemoveFactor`,
  `ResetFactors`, `DeleteUser`, `Sweep` and `Rekey`.
- Throttling by user, address and pair, with `RetryAfter`.
- Errors people can read, each an i18n key under `errors.auth.`.
- `auth/access`: permissions declared in code, groups, grants and
  memberships, the group `root`, `Can` for routes and `Check` for code.
- `auth/authtest`: a kit for tests, with a fake clock, a directory, an
  outbox and an event log.
- `authschema`: the cfgx group `auth`, with every key's range.
- `examples/shop`: a toy shop with web and API sign-in.

[v0.3.0]: https://github.com/epistemer/auth/releases/tag/v0.3.0
[v0.2.0]: https://github.com/epistemer/auth/releases/tag/v0.2.0
[v0.1.0]: https://github.com/epistemer/auth/releases/tag/v0.1.0
