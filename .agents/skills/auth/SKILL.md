---
name: auth
description: How to use auth (github.com/epistemer/auth), neozp's authentication package, with sign-in flows, sessions on a cookie or bearer tokens, devices, passkeys (auth/passkey), OpenID Connect providers (auth/oidc), and permissions in auth/access (also scoped to one resource: access.ScopedPermission, CanOn, WithOwner), and API keys (auth/apikey), a second person's approval of an action in the app's PostgreSQL transaction (auth/approval: Propose, Approve, Reject, ErrSamePerson), plus one-time confirmations of a declared act (DeclareAct, ConfirmAct, SpendAct), searching declared permissions (access.Search), API keys scoped to declared permissions (CreateFor, Grants, Perms), a PIN (MethodPIN, NewPIN, PINState), a cap on live sessions (session.max, FlowSessions, Replace, Flow.NewDevice), SignOutRefresh and proving an address no user holds (ProveAddress). Use it when wiring auth into an app (auth.New, Directory, Sender, Policy, authschema in the cfgx schema), writing sign-in, step-up, recovery, invitation or enroll handlers (SignIn, SignInWithout, Prove, Challenge, Follow, Finish), adding passkeys (passkey.New, passkey.Response, authschema.Passkey, passkeytest), signing in with a provider (oidc.New, oidc.Callback, authschema.OIDC, Flow.Unlinked, Link, Identities, Unlink), protecting routes (Load, Require, Within, Access.Can), building an API with access and refresh tokens, managing sessions, devices, factors or users (Revoke, ForgetDevice, RemoveFactor, ResetFactors, DeleteUser, Sweep, Rekey), a user whose email or phone changes (AddressChanged), declaring permissions and groups, answering auth's errors, or testing with authtest.
---

# Using auth

Written for **auth v0.14.0** (2026-12-28), with `authschema/v0.5.0`, `approval/v0.1.0`,
`passkey/v0.4.0`, `oidc/v0.3.0` and `apikey/v0.2.0`, cfgx, i18n and errors. Look
at the version in the app's go.mod; if it's newer, read the repo's
CHANGELOG.md. The source is `https://github.com/epistemer/auth`; docs/interface.md is the
full contract, §6 its examples, and `examples/shop` a whole app with an
end-to-end test. Load the `cfgx` and `errors` skills too.

Release tags this skill is written for: `v0.14.0`, `accesspg/v0.2.0`, `accesspg/v0.3.0`, `apikey/v0.2.0`, `approval/v0.1.0`, `authschema/v0.5.0`, `oidc/v0.3.0`, `passkey/v0.4.0`.

## The model

- **The app owns its users; auth owns how they prove who they are.** The
  app gives a `Directory` (find by login, get by ID, an address per
  channel) and a `Sender` (it renders and delivers `Message`s: auth sends
  nothing itself). A notice's `Message.Label` names the device or factor
  (`MsgNewDevice`, `MsgFactorAdded`, `MsgFactorRemoved`) and
  `Message.Client` the request that caused it (v0.4.0). auth keeps credentials, sessions, devices, flows and
  throttle counters in the app's bbolt file, as protobuf.
- **Every way in is a flow** that collects proofs until the user's
  `Policy` is met: `SignIn`, `StepUp`, `Recover`, `Accept` (an
  invitation), `Enroll` (a new factor). `Challenge` sends a code or a link,
  `Prove` takes a proof, `Finish` ends it. A flow's token is a secret.
- **A session is verified (two factors, or a trusted device) or
  unverified**, and records when each proof was made. Routes need a
  verified session unless they name a level.
- **Two carriers.** `Cookie()` for browsers (an opaque `__Host-` cookie);
  `Bearer()` for API clients (a short HS256 access token refused the
  moment its session ends, plus a rotating refresh token).

## Wiring

```go
// schema: the auth group from authschema, pinned with GoName("Auth")
var Auth = authschema.Group()
var Serve = dsl.Command("Serve").Uses(Auth, Server)

// main
var _ auth.Config = (*settings.Serve)(nil) // put this in a test
ac, err := access.New(db)
a, err := auth.New(db, cfg, dir, mailer,
	auth.WithPolicy(func(ctx context.Context, u auth.User) auth.Policy {
		// StaffSignIn: a permission every staff group holds, not one job's
		if errors.Is(ac.Check(ctx, u.ID, StaffSignIn), auth.ErrForbidden) {
			return auth.Policy{AllowUnverified: true, TrustDevices: true} // customers
		}
		return auth.Policy{} // staff, or the store can't say: two proofs, every device
	}),
	auth.WithReject(fail), // answer Load's and Require's refusals as the app's errors
	auth.WithRecorder(audit), // else events go to log/slog
	auth.WithClaims(claimer), // optional: claims in access tokens
)
```

**Under a lock of the app's** (A54, since v0.14.0): `h, err :=
a.HashPassword(ctx, pw, name, email, phone)` judges and hashes a new password
before the lock is taken or the user is there, and `SetHashedPassword(ctx, id,
h)` stores it. Give it the name and every address as the `Directory` will, a
phone number in the same groups: one that is missing or written another way is an
error of the app's, and nothing is set. So is a password judged before its
settings asked for more. Hash one for each user. It finds the user
with the `Directory`, so for a user that a transaction makes, call it once that
has committed. auth's store is no part of the app's transaction: a password set
in one that then fails stays.

- `secret` is at least 32 bytes; rotate with `secret_previous`, then
  `Rekey`. `cookie.insecure` is for development only.
- Without `WithPolicy` every user gets `Policy{TrustDevices: true}`: no
  unverified sessions. Give staff `Policy{}`.
- Run `a.Sweep(ctx)` at start and hourly; wait for it, and for the HTTP
  server's `Shutdown`, before closing the bbolt file.
- Behind a proxy, `WithClientAddr` says where the client's address is:
  the throttle counts failures per address.
- Modules (`WithMethods`): passkeys (v0.2.0) and providers (v0.3.0), below.

## Routes

```go
web := a.Load(auth.Cookie())
mux.Handle("POST /sign-in", web(signIn)) // flows go through Load: it is the CSRF check
mux.Handle("GET /orders", web(a.Require(auth.Unverified)(orders)))
mux.Handle("GET /reports", web(a.Require(ac.Can(ReportView))(reports)))
mux.Handle("POST /payouts/{id}/approve",
	web(a.Require(ac.Can(PayoutApprove), auth.Within(5*time.Minute))(approve)))
api := a.Load(auth.Bearer())
mux.Handle("POST /api/sign-in", api(apiSignIn)) // through Load too: it reads the client
mux.Handle("/api/", api(a.Require()(apiRoutes)))
```

- **Every route goes through `Load`, sign-in included.** It attaches the
  session and the client, and refuses a cross-origin cookie request. A
  route outside it gets no client address, and the throttle then counts
  all its callers as one.
- `Require()` with no level needs a verified session. `auth.Unverified`
  allows unverified ones. A permission declared `auth.Unverified` carries
  its level; one that names none needs Verified.
- `auth.Within(d)` needs a proof made in the last `d`; a device doesn't
  count. Refused with `ErrStale`; a step-up fixes it.
- `auth.From(ctx)` is the session; `a.Check(ctx, reqs...)` is `Require`
  for code that isn't a route.

## Signing in

```go
flow, err := a.SignIn(ctx, login, auth.Cookie())
if err == nil {
	flow, err = a.Prove(ctx, flow.Token, auth.Password(pw))
}
if err != nil { fail(w, r, err); return } // a wrong password and an unknown login answer alike
if !flow.Ready {
	if slices.Contains(flow.Offers, auth.MethodEmailCode) {
		if _, err := a.Challenge(ctx, flow.Token, auth.MethodEmailCode); err != nil {
			fail(w, r, err); return
		}
	}
	flow.Write(w) // the next request reads auth.FlowToken(ctx)
	reply(w, flow.Offers)
	return
}
res, err := a.Finish(ctx, flow.Token)
if errors.Is(err, auth.ErrSessionLimit) {
	flow.Write(w) // the flow stays: the next request lists FlowSessions and finishes with Replace
}
if err != nil { fail(w, r, err); return }
res.Write(w) // session and device cookies; clears the flow cookie
```

- **Remembering a device** is the user's choice ("trust this browser"):
  pass `auth.RememberDevice(label)` to `Finish` only when they ticked it,
  and only after a second proof (on a password-only finish it does
  nothing). Never remember a device by default.
- **Check every error before reading `flow` or `res`.** `Prove` returns the flow as
  it was when a proof fails.
- `flow.Offers` lists what the user can prove next. Once a user has an
  authenticator app, a code to an address is no second factor: offer what
  `Offers` says, not a fixed method.
- `ErrCannotVerify`: the policy needs a second proof the user can't give.
- An API sign-in is the same with `auth.Bearer()`: return the flow token
  in the body instead of a cookie, then `res.Access` and `res.Refresh`.
  `a.Refresh(ctx, refresh)` rotates; using a refresh token again ends the
  session, except during `refresh.grace` while its successor is still
  unused (a client that never got the answer gets the same successor).

## Stepping up, recovering, enrolling

- **Step-up** before a dangerous action: `a.StepUp(ctx, sess)`, then prove
  the **second factor** (an emailed code, the app), then `Finish` in a
  request that carries the same session. Proving only the password lets a
  stolen session plus a known password through. After `Finish` use
  `res.Session`: the session copy read before the step-up is superseded
  (its token was replaced) and `StepUp`, `Enroll`, `RemoveFactor` and
  `Reissue` refuse it with `ErrNoSession`.
- **Recovery:** `Recover(ctx, login)`, `Challenge(..., MethodEmailLink)`;
  the app puts `Message.Token` in a URL. The link's GET renders a POST form
  holding the link (`no-store`, `no-referrer`) and writes nothing; only the
  POST calls `Follow` (A29, neozp D10: mail scanners fetch GETs). `Accept`
  the same. Each call starts a flow of its own (A59, since v0.14.0): call it
  once and keep the flow in its cookie. A user with an enrolled factor must prove it after
  the link (`flow.Offers`). `Finish(..., auth.NewPassword(pw))` sets the
  password and makes no session.
- **Invitation:** `Invite(ctx, id)` returns the token and sends
  `MsgInvitation`; `Accept` then `Finish` with `NewPassword`.
- **Enroll** (needs a verified session, except as `Policy.ChangeUnverified` says, and a proof within `fresh.window` (of a second method once the user has an enrolled second factor)):
  `Enroll(ctx, sess, auth.MethodTOTP)`; `Challenge` returns
  `TOTP.Secret` and `TOTP.URI` (the app draws the QR code); one code
  proves it. The first factor's `Finish` returns `res.RecoveryCodes`:
  show them once. A `StepUp` or `Enroll` flow is bound to the session that
  started it (A30, v0.4.1): `Challenge`, `Prove` and `Finish` from another
  session are `ErrFlowExpired`, and `Finish` with no session is
  `ErrNoSession`. A flow's cookie is a secret, not a session: keep the
  request's session in the context (`a.Load`) when a callback proves.

## Passkeys (`auth/passkey`)

```go
// schema
var Auth = authschema.Group(authschema.Passkey()) // auth.passkey.domain (required), .origins

// main: the generated settings satisfy passkey.Config too
pk, err := passkey.New(cfg) // refuses a bad domain or origin
a, err := auth.New(db, cfg, dir, mailer,
	auth.WithMethods(pk),
	auth.WithFirst(auth.MethodPassword, auth.MethodPasskey),
)
```

- **Sign in by passkey alone** as the page loads (autofill):
  `a.SignInWithout(ctx, auth.Cookie())`, `Challenge(..., auth.MethodPasskey)`;
  `ch.Options` is a `json.RawMessage` for
  `PublicKeyCredential.parseRequestOptionsFromJSON`; the page posts back
  `credential.toJSON()`, which `Prove(ctx, token, passkey.Response(body))`
  takes. A passkey proof is verified on its own (two factors).
- **As the second proof**, after the password: `flow.Offers` holds
  `auth.MethodPasskey` once the user has one; a code to an address then no
  longer counts. Same `Challenge` and `Prove`; step-ups too.
- **Adding one**: `Enroll(ctx, sess, auth.MethodPasskey)` from a verified
  session with a recent proof, as for any `Enroll`; `ch.Options` goes to
  `parseCreationOptionsFromJSON`; `Finish(..., auth.FactorLabel("Sara's
  phone"))`. The first factor returns `res.RecoveryCodes`. At most 20 a user.
- Check a flow's `Purpose` (`a.Flow(ctx, token)`) before proving on a route
  meant for one kind, so an enrollment isn't finished on the sign-in route;
  refuse a body past 64 KiB with 413 before `Prove`.
- Development: `domain: localhost`, `origins: [http://localhost:8080]`.
- **The page's script** (passkey v0.4.0, A32): serve `passkey.Script` (an
  `fs.FS` of one file, `passkey.js`, `http.FileServerFS`) and load it; do
  not write the WebAuthn calls. A button `data-passkey-signin="<options
  url>|<prove url>"` (first factor) or `data-passkey-prove="…"` (a second
  proof); a form `data-passkey-add data-finish="<url>"` whose action starts an
  add; an element `[data-passkey-status]` under a `[data-passkey]` ancestor
  shows errors. Your routes answer JSON to a POST: options `{"options": …}`,
  prove `{"next": url}` or `{"error": text}` with a non-2xx, start `{"options": …}`
  or `{"stale": true, "next": url}`, finish `{"recovery_codes": […]}` or
  `{"next": url}`. The file's opening comment is the contract. The QR code
  of an authenticator app's otpauth URI is ui's `components.QR`.
- Tests: `pk := passkeytest.New(t, "https://shop.example")`, then
  `pk.Create(options)` in an Enroll and `pk.Get(options)` to sign in.
  `examples/shop` has the routes and an end-to-end test.
- A module's `Verify` refuses with `auth.Refuse(reason)`; the engine answers
  `ErrBadCredentials` and records the reason.

## Signing in with a provider (`auth/oidc`)

```go
// schema: one provider's keys (provider, issuer, client_id, client_secret,
// redirect_url, scopes, two_factors)
var Auth = authschema.Group(authschema.Passkey(), authschema.OIDC())

// main: the generated settings satisfy oidc.Config
google, err := oidc.New(cfg) // the method is "oidc_" + provider
a, err := auth.New(db, cfg, dir, mailer,
	auth.WithMethods(google),
	auth.WithFirst(auth.MethodPassword, "oidc_google"),
)
```

- **The button is a POST** (`POST /sign-in/google`), so `Load`'s
  cross-origin check covers it: `SignInWithout`, `Challenge(...,
  "oidc_google")`, `flow.Write(w)`, `Cache-Control: no-store`, redirect to
  `ch.Options.(string)`.
- **The callback** (`GET`, through `Load`): set `Cache-Control: no-store`
  and `Referrer-Policy: no-referrer` first, then
  `Prove(ctx, token, oidc.Callback("google", r.URL.Query()))`, each
  provider on its own route. `state` binds it to the flow cookie. It is
  D9's one exception (neozp D10): it may finish the sign-in on the GET.
- **Sign-up:** an identity no user holds comes back as `flow.Unlinked`.
  Create a *new* user for it (use `Unlinked.Email` only if
  `EmailVerified`, and only as the new user's own), then
  `a.Link(ctx, token, id)`; remove the user if `Link` fails. `Link`
  refuses a user auth already holds anything for. Never look a user up by
  the provider's email.
- Then continue as after a password: a second proof when the policy needs
  one. A provider's sign-in is one factor unless `two_factors` is set
  (then it must be a sign-in at the provider within five minutes). An
  identity's proof of one factor meets no `Within` and changes no factor,
  and a code to the same mailbox doesn't make it two.
- **Linking an existing user:** `Enroll(ctx, sess, "oidc_google")` from a
  fresh verified session. `Identities(ctx, id)` lists them, `Unlink(ctx,
  sess, id)` removes one (not the last way in). Identities are no
  factors: `Factors` and `ResetFactors` leave them.
- Provider outages are errors of their own (500), not bad credentials.
  `examples/shop` has the routes and an end-to-end test with a provider of
  its own.

## Confirming one action, PINs, session caps, addresses (v0.6.0)

- **Confirm one operation** (a transfer of a sum to someone). Since
  v0.10.0 the act is declared once, like a permission:
  `var Transfer = auth.DeclareAct("transfer")` at package level, then
  `f, _ := a.ConfirmAct(ctx, sess, Transfer, id+":"+amount)` and later
  `a.SpendAct(ctx, res.Session, Transfer, id+":"+amount)`. The detail names
  the one instance; never write the act's name as a string. (`Confirm` and
  `Spend` with a purpose string are deprecated.) `ConfirmAct` is a `StepUp`
  whose `Finish` leaves the session holding that one confirmation
  (`f.Confirms` names it; show it to the user). Then, in the handler that
  acts, `a.SpendAct(ctx, res.Session, act, detail)` uses it up: once, for exactly
  that purpose, within `confirm.lifetime` (2m), by the same session. Call
  `SpendAct` before your own transaction, and build the detail from the
  request's own values, never from the client's echo of it. A later
  `ConfirmAct` replaces the earlier one; a plain `StepUp` leaves it. Use the
  session from `res.Session` or the next request: the copy from before the
  step-up is superseded (`ErrNoSession`). `ErrNotConfirmed` (403) otherwise.
- **A PIN** for confirming on a phone: `Enroll(ctx, sess, auth.MethodPIN)` is
  ready at once; `Finish(..., auth.NewPIN(pin))` (`ErrPINRequired`,
  `ErrPINWeak`: `pin.length` digits, not all one digit, not a run;
  Arabic-Indic digits count). It needs §5.1.9's fresh proof (of a second
  method once the user has one), as any factor change. In a `StepUp` (and so `Confirm`) `Offers` holds
  `auth.MethodPIN`; `Prove(ctx, token, auth.PIN(pin))`. It never signs in
  and is no factor (`Factors` doesn't list it, `ResetFactors` keeps it,
  `DeleteUser` removes it). `pin.tries` (5) wrong in a row lock it:
  `ErrPINLocked`; a new PIN unlocks it. `PINState(ctx, id)` says `Set`,
  `Locked`, `Changed`; `MsgPINChanged` goes out on each change.
  Biometrics are passkeys (native apps too: Android origins
  `android:apk-key-hash:…`).
- **A cap on devices signed in**: `session.max` (0 = none). A sign-in's
  `Finish` past it is `ErrSessionLimit` (409) and the flow stays: list
  `a.FlowSessions(ctx, flow.Token)`, let the user pick one, and finish with
  `auth.Replace(id)`. `flow.NewDevice` (after the first proof) says no
  registered device of this user came with the sign-in: warn, or ask more.
- **Signing a bearer client out** with only its refresh token (the access
  token expired): `a.SignOutRefresh(ctx, refresh)`, in a POST. An unknown or
  already ended token changes nothing and returns nil; a store error is
  still returned.
- **Proving an address no user holds yet** (the phone of someone signing
  up, a new address before it replaces the old): `f, err := a.ProveAddress(ctx,
  auth.ChannelSMS, phone)` (`ErrBadAddress`), `Challenge(..., MethodSMSCode)`,
  `Prove(..., auth.SMSCode(c))`, `res, _ := a.Finish(ctx, f.Token)`:
  `res.Address`, `res.Channel`, no session. Keep the proof yourself. The
  Sender gets `MsgAddressCode` with an empty `User`. Sends are capped per
  address and per client address, so set `WithClientAddr` behind a proxy:
  without it every client shares one counter.

## A second person's approval (`auth/approval`, v0.1.0)

A nested module, in the app's **PostgreSQL** transaction (not auth's bbolt
file): one person proposes an action, someone else approves or rejects it.

```go
approvals := approval.New(approval.WithRecorder(audit)) // audit: Record(ctx, tx, e) error
// migration: copy approval.Schema into one of the app's migrations
id, err := approvals.Propose(ctx, tx, approval.Proposal{
	Action: "pricing.publish", Subject: approval.Subject{Type: "price_list", ID: "42"},
	Data: payload, By: approval.Actor{Kind: "staff", ID: "7"},
})
// another request, another tx: check the approver may (permission, a step-up) first
p, err := approvals.Approve(ctx, tx, id, approval.Actor{Kind: "staff", ID: "9"})
if err != nil { tx.Rollback(ctx); return err } // ErrSamePerson, ErrNotWaiting, the store's
// p.Action is the proposal's, not the route's: check it before acting
if p.Action != "pricing.publish" { tx.Rollback(ctx); return errWrongAction }
// carry p out in the same tx; an error rolls the approval back too
```

- `Approve` by the proposer is `ErrSamePerson`; the table's check refuses
  it too. A decided proposal is `ErrNotWaiting`, and a trigger keeps it
  final. `Approve` and `Reject` lock the row.
- `Reject(ctx, tx, id, by, reason)`: by the proposer it is a withdrawal.
  The reason is up to 1000 characters; line breaks and tabs are fine, other
  control characters are `ErrReason`.
- An `Actor` needs both a kind and an id. Never build one from a missing
  session: pass the signed-in user's.
- `Waiting(ctx, q, subject)` lets you refuse a second proposal for the same
  thing, but it is only a read. Lock the subject's own row if two
  proposals at once matter. `Open(ctx, q, except, limit)` is a work list
  without the reader's own proposals.
- `Approve` and `Reject` take only an id, so a route for one action can be handed
  the id of another's proposal. Check the returned `p.Action` (and that
  this person may decide it) and roll the transaction back if not.
- Which actions need a second person and who may approve them are the
  app's. Check them, and `auth.Within` for a recent proof, before
  `Approve`, in the same transaction. Keep secrets out of `Data`: whoever
  decides sees it.
- Tests need PostgreSQL (`AUTH_TEST_DATABASE_URL`).

## Managing

- `Sessions`, `Revoke(ctx, user, id)`, `RevokeUser`; `Devices`,
  `ForgetDevice(ctx, user, id)`. Each takes the user too, so an ID from a
  request can't reach someone else's.
- `Factors`, `RemoveFactor(ctx, sess, id)`, `ResetFactors(ctx, id)` (an
  admin's answer to a lost phone).
- `SetPassword` (seeding, admin tools), `CheckPassword` (strength, with
  hints such as the login).
- **A user's email or phone changes** (A55, since v0.14.0): commit the new
  address, then `a.AddressChanged(ctx, userID, keep)`. It ends the user's other
  sessions, forgets the devices and cancels every code, link and invitation under
  way. `keep` is the ID of the session that made the change; pass `""` when
  staff made it. It sends nothing: tell the old address yourself. Don't build it
  from `RevokeUser` and `ForgetDevice`: they leave codes, links and invitations
  (`RevokeUser` ends sign-ins under way, since A59). A code sent
  to the old address is refused anyway, as an expired one is, as soon as the
  `Directory` gives the new one. In a test, `authtest`'s `AddUser` with the same
  ID and another address is the change.
- **Deleting a user:** remove or disable them in the `Directory` first,
  then `ac.RemoveUser`, then `a.DeleteUser`. The other order lets a
  recovery started in between set a password again.

## Permissions (`auth/access`)

```go
var (
	StaffSignIn   = access.Permission("staff.sign_in", "Sign in as staff") // every staff group
	PayoutApprove = access.Permission("payout.approve", "Approve payouts")
	ReportView    = access.Permission("report.view", "View reports", auth.Unverified)
)
g, _ := ac.CreateGroup(ctx, "Support")
ac.Grant(ctx, g.ID, StaffSignIn)
ac.Grant(ctx, g.ID, ReportView)
ac.Join(ctx, userID, g.ID)
ac.Join(ctx, adminID, access.Root) // root holds every declared permission
```

- Declare at package level; each is the i18n key `permission.<key>`. Keys
  are permanent: `ac.Stale` lists granted keys no longer declared.
- Routes use `ac.Can(p)` inside `Require`; code uses `ac.Check(ctx, id, p)`.
- `root` can't be deleted or renamed and keeps its last member (in
  `accesspg`, unless the app passes `WithLastMember`, below).
- **A permission about one thing** (v0.5.0, A31): `TalkEdit =
  access.ScopedPermission("talk.edit", "Edit one's own talks", "talk")`, and
  `access.New(db, access.WithOwner(func(ctx context.Context, kind, id string)
  (auth.UserID, error) {...}))`. A handler asks `a.Check(ctx, ac.CanOn(TalkEdit,
  auth.Resource{Kind: "talk", ID: id}))` (or `ac.CheckOn(ctx, user, p, res)`
  in code): the user holds the permission **and** `Owner` names them. auth
  keeps no ownership data; `Can`/`Check` still ask only for the grant (use
  them for "may open the talks page"); an `Owner` that returns `""` or
  another user is `ErrForbidden`, and one that errors has its error returned
  as it is (an outage is a 500, not a refusal). `root` owns nothing, so a
  scoped route is for the owners; an organiser uses the unscoped admin
  route. `CanOn` panics for another kind than the permission's, or with no
  `WithOwner`: it shows when the route is first run. `Require(ac.CanOn(...))`
  can't know the id from the request: ask in the handler.
  `Owner` answers `("", nil)` for an id it can't read or doesn't know, and
  an error only for an outage. The check is not a lock: read the id once,
  in the same canonical form `Owner` used, and name the owner in the
  write's own `WHERE`, so a thing handed to someone else in between isn't
  overwritten.
- **Searching permissions** (v0.10.0, A47): `hits, err := access.Search(ctx,
  tr, access.Query{Text: q, Limit: 20})` finds declared permissions by key or
  by text in the request's locale or the source locale; each `Hit` carries
  the `*Perm` and its text. It is how an admin page picks a permission to
  grant without knowing its key: grant the `Hit.Perm`, never a key typed in.
- **Groups in PostgreSQL** (`auth/accesspg`): `ac.Pooled()` (A48,
  `accesspg/v0.2.0`) is the `Access` as
  `handlers/authguard` asks for it: `Can(p)` and `Check(ctx, id, p)` through
  the pool. Pass it to `authguard.New`; a zero `Pooled` panics.
- **The app's own rule for root's last member** (`accesspg/v0.3.0`, A49):
  when the app keeps somebody in charge by a rule of its own, pass `accesspg.WithLastMember(func(ctx,
  q accesspg.Querier, u auth.UserID, leaving []access.GroupID) error { ... })`
  to `New`. `Leave` from root and `RemoveUser` call it only for root's last
  member, on their `q` and transaction, before anything changes; `leaving`
  is root alone for `Leave` and all of u's groups for `RemoveUser`, so judge
  your rule as it will be once u is out of them. `nil` lets them go (root
  may be left empty), an error refuses and comes back unchanged. Return
  `auth.ErrForbidden` wrapping a reason to refuse. It is asked about root's
  last member only: check your rule yourself on every other path (leaving
  another group, a withdrawn grant, disabling a user), and keep it under
  concurrency with `SERIALIZABLE` or your own lock taken before the
  `accesspg` call on your `pgx.Tx`, never inside the check. Don't delete
  `auth_access_members` rows yourself to get around root's rule.

## Errors

Every error people see is an `errors.Key` under `errors.auth.`, with a kind
and so a status. Answer them as the errors skill shows: `errors.Public`,
`errors.KindOf(err).Status()`. A wait sets `auth.RetryAfter(err)`: send it as
a `Retry-After` header, whole seconds, rounded up.

| Error | When |
|---|---|
| `ErrBadCredentials` (401) | wrong password or unknown login |
| `ErrBadCode` (401) | wrong, used or expired code or link |
| `ErrTooManyAttempts` (429) | a wait is in force |
| `ErrFlowExpired`, `ErrNotReady`, `ErrMethodUnavailable` (400) | the flow |
| `ErrNoSession` (401) | `Require` without a live session |
| `ErrNotVerified`, `ErrStale`, `ErrForbidden` (403) | `Require` refused |
| `ErrCannotVerify`, `ErrUserDisabled` (403) | the user can't go on |
| `ErrPassword…` (400) | `CheckPassword` |
| `ErrNotConfirmed`, `ErrPINLocked` (403); `ErrPINRequired`, `ErrPINWeak`, `ErrBadAddress` (400); `ErrSessionLimit` (409) | v0.6.0 |

## Rules an app must keep

- Never log, store or show a password, a code, a token or a key. Events
  hold none; a dev mailer writes messages to files, never to the log.
- Randomness from `crypto/rand`; secrets compared in constant time.
- Every route through `Load`. Dangerous actions: a permission, `Within`,
  and a step-up that proves the second factor.
- Staff get `Policy{}`.

## Tests

```go
k := authtest.New(t, auth.WithPolicy(staffPolicy))
k.AddUser("sara@toyshop.example", auth.User{ID: "u1", Name: "Sara"}, "sara@toyshop.example")
k.Auth.SetPassword(ctx, "u1", "orange tiger juggles 47 lamps")
// sign in, then the code:
m, _ := k.LastMessage("sara@toyshop.example") // m.Code, m.Token
k.Clock.Advance(6 * time.Minute)               // past Within, code.resend, waits
k.Events()
```

- `authtest.Config(edits...)` is the defaults with cheap hashing; it panics
  outside `go test`. In the app's own tests use `settings.Test(...)` with
  `v.Auth.Password.Memory, v.Auth.Password.Time = 19, 1` and a 32-byte
  secret.
- For an end-to-end test, run the handler on `httptest.NewTLSServer` with
  a cookie jar, as `examples/shop/internal/shop/shop_test.go` does.

## API keys (`auth/apikey`, v0.2.0)

`keys, err := apikey.New(db, apikey.WithPrefix("cfk"))`. `k, token, err :=
keys.CreateFor(ctx, owner, "Acme's feed", []*access.Perm{TalksRead})`
(v0.2.0; `Create` with key strings is deprecated, and a nil or undeclared
permission is `ErrScope`). `k.Grants(p)` says whether the key's scopes name a
declared permission and `k.Perms()` lists them (`Allows` with a key string is
deprecated); like `Allows`, these read the scopes only. Show
`token` once; the store can't give it back (only a SHA-256 is kept).
On each API request: `k, err := keys.Verify(ctx, header)`; `ErrInvalid` is
a 401, any other error is an outage, a 503 (not 401); then `k.Can(ctx, ac,
p)` (the key's scopes name `p` **and** the owner holds it now; `ErrForbidden`
is 403; for a `ScopedPermission` `Can` always refuses: use `k.CanOn(ctx, ac,
p, res)`), then `keys.Used(ctx, k)` (a write at most once a minute; log its
error, never refuse the request for it). A user ending their own key calls
`keys.RevokeOwned(ctx, owner, id)`, so one user's request can't reach
another's key; `keys.Revoke(ctx, id)` takes no owner and is for an admin
route that has already decided. Either, once (`ErrNotFound` after); `RevokeOwner` when a user is deleted or disabled,
`List(ctx, owner)` shows revoked keys with their time. A key never reaches a
route that takes a session: the guard (handlers' `authguard`, a coming
option) admits it on the API's routes only; until then write that guard
yourself and rate-limit wrong keys there. Tests: `apikeytest.New(t)`.

## Added in v0.8.0

- **`KeepTokens()`** on the `Finish` of a `StepUp` or `Confirm`: a bearer
  session whose level stays as it was keeps its tokens, and `Result.Access`/`Refresh`
  stay empty (other sessions still get new ones). Don't use it on a
  password or PIN change meant to lock a thief out (interface rule 23).
- **`SignUp(id, c)`** with `NewPassword` on the `Finish` of a ready
  `ProveAddress` flow: a `Directory` user new to auth, whose own address was
  proved, gets a first password and a verified session (`NewPIN`,
  `RememberDevice` optional). Errors: `ErrNotNew`, `ErrBadAddress`. Pass
  only an id the app made for that address (rule 30).
- **`CheckPIN(pin)`** judges a new PIN as `NewPIN`'s `Finish` does, so an
  app can refuse it before committing anything.

## Added in v0.9.0

- **`Forget(deviceID)`** on a `SignIn`'s `Finish` forgets that registered
  device in the same transaction, unless the new session uses it. When
  making room with `Replace(sid)`, pass the replaced session's `Device`
  (from `FlowSessions`) instead of calling `ForgetDevice` afterwards.

## Added in v0.10.0

- **Declared acts** (A45): `DeclareAct`, `Act.Name`, `Acts()`, `ConfirmAct`,
  `SpendAct`; see "Confirming one action" above.
- **Typed key scopes** (A46): `(*apikey.Store).CreateFor`, `Key.Grants`, `Key.Perms`.
- **Permission search** (A47): `access.Search`.

## Added in v0.11.0

- **`ReplaceFactors()`** (A50) on the `Finish` of an `Enroll`: the new factor
  takes the place of the user's others of its method in one transaction. Use
  it for "replace my authenticator"; never `Finish` and then `RemoveFactor`,
  whose refusal would leave the old one signing in.

## Added in v0.12.0

- **`Policy.ChangeUnverified`** (A51), read with `AllowUnverified`: a session
  that isn't verified may change the password or the PIN on a fresh proof. Set
  it where customers sign in with a password alone, or they can never set a
  PIN or change the password (`ErrNotVerified`). Never for staff. Factors and
  identities still need a verified session, and a user with an enrolled second
  factor still has to prove it.
- **`KeepTokens()`** (A51) also keeps the tokens of an unverified bearer session
  that the step-up leaves unverified. A step-up that verifies the session still
  returns new tokens: always send on what `Finish` returned. The kept tokens
  carry the fresh proof, so a thief who copied them can change the password or
  PIN too within `fresh.window`, and a refresh token they copied goes on working
  after the change. Use it only to keep a working client signed in, never on a
  change meant to lock someone out (interface rule 23).

## Added in v0.13.0

- **`throttle.first`** (A52): the first wait of a user after `throttle.free`
  failures, 1s by default, doubling up to `throttle.ceiling`. Set both the same for
  one wait. An address's waits always start at a second. A config without
  `AuthThrottleFirst` gets the default.

## Changed in v0.14.0

- **Tries at a code** (A56) are bounded by the code (`code.tries`), its sends
  (`code.hourly`), the client address and the pair, and no longer by a counter of
  the user's. A proof that had no code to compare isn't counted. Nothing changes in
  an app's code.
- **`Session.Factors`** (A57) holds one proof a method, the newest; one that says
  `Verified` is kept apart. A device's label is cleaned as a factor's is (64
  characters), and `Client.UserAgent` is cut at 256 bytes.
- **A refresh token** (A58) is 110 characters long, where it was 43. Keep it as
  opaque text of any length. `Sweep` may stop half way when `ctx` ends; the next one
  does the rest.
- **A password's strength**: a few that hold a hint, or are made of three pieces or
  more, are refused now that passed before, by `CheckPassword` too.

## Out of v0.6

A breach-corpus lookup, drawing QR codes (ui's `components.QR`), an API key's
expiry, handlers and pages, signing in by link alone. For passkeys:
attestation trust, AAGUID names, related origins, conditional creation,
PRF. For providers: logout, the provider's APIs, `amr`, dynamic client
registration, SAML, linking by email.

## Working with Gemini (agy)

agy reads workspace skills from `.agents/skills/`, so this file has an
identical copy at `.agents/skills/auth/SKILL.md`, and the repository's
`GEMINI.md` tells Gemini to read it. When you brief Gemini on auth code, name
that path and ask it to read the file first; don't paste the file into the
brief.

## Keeping this skill current

This file lives in auth's repository at `.claude/skills/auth/SKILL.md`
(https://github.com/epistemer/auth), with an identical copy for agy at
`.agents/skills/auth/SKILL.md`. When the exported API changes, update this file
in the same pull request and copy it over the `.agents` copy. When you
prepare a release, bump the "Written for" line and add the new tag to the
line "Release tags this skill is written for:". CI (neozp's
`tools/agents/check`) fails when the copies differ, when the API changed but
this file didn't, and when a release or a pushed tag isn't on that line. Apps vendor
it with neozp's `tools/skills/sync`.
