# auth

neozp's authentication package: sign-in flows, sessions, devices and
permissions.

The app owns its users. This package owns how they prove who they are:

- **One flow for every way in.** Signing in, stepping up, recovering an
  account, accepting an invitation and adding a factor all collect proofs in
  one engine, so throttling, audit events and protection against account
  enumeration exist once.
- **Proofs:** passwords (argon2id, with a strength estimate), emailed or
  texted codes and links, authenticator apps (TOTP), recovery codes,
  passkeys (`auth/passkey`) and OpenID Connect providers (`auth/oidc`),
  each a module of its own.
- **Sessions that record what was proven.** A session is verified or
  unverified, and remembers when each proof was made. Routes need a verified
  one unless they say otherwise, and a dangerous action can ask for a recent
  proof.
- **Two carriers.** An opaque cookie for browsers, with the cross-origin
  check built in; for apps, a short-lived JWT access token that carries the
  app's claims and is refused the moment its session ends, with a rotating
  refresh token that ends the session when it is used twice.
- **Devices.** A device the user chose to remember can stand for the second
  proof, if the user's policy allows it.
- **Permissions** declared in code, with groups and memberships
  (`auth/access`), kept in bbolt or, with `auth/accesspg`, in the app's
  PostgreSQL inside the app's own transaction.

It stores its data in the app's bbolt file, takes its configuration through a
getter interface ([cfgx](https://github.com/epistemer/cfgx)), and returns
errors people can read in their language
([errors](https://github.com/epistemer/errors),
[i18n](https://github.com/epistemer/i18n)). It sends no mail and renders no
page: the app's `Sender` delivers messages, and its handlers call the flows.

```sh
go get github.com/epistemer/auth
go get github.com/epistemer/auth/authschema # the cfgx schema fragment, for the app's settings
go get github.com/epistemer/auth/passkey    # passkeys, if the app offers them
go get github.com/epistemer/auth/oidc       # sign-in with an OpenID Connect provider
go get github.com/epistemer/auth/accesspg   # groups in the app's PostgreSQL (after accesspg/v0.1.0)
go get github.com/epistemer/auth/apikey     # API keys for partners
go get github.com/epistemer/auth/approval   # an action that waits for a second person
```

Before `v1.0.0` the API may still change; [CHANGELOG.md](CHANGELOG.md) says
how.

## Quickstart

The app gives auth its store, its config, a `Directory` that finds users by
login, and a `Sender`:

```go
a, err := auth.New(db, settings, directory, mailer,
	auth.WithPolicy(func(ctx context.Context, u auth.User) auth.Policy {
		if isStaff(ctx, u) {
			return auth.Policy{} // two proofs, every time, on every device
		}
		return auth.Policy{AllowUnverified: true, TrustDevices: true}
	}),
)
```

Every route goes through `Load`, which reads the session and refuses forged
cross-origin requests; `Require` says what a route needs:

```go
web := a.Load(auth.Cookie())
mux.Handle("POST /sign-in", web(signIn))
mux.Handle("GET /orders", web(a.Require(auth.Unverified)(orders)))
mux.Handle("POST /payouts/{id}/approve",
	web(a.Require(ac.Can(PayoutApprove), auth.Within(5*time.Minute))(approve)))
mux.Handle("/api/", a.Load(auth.Bearer())(a.Require()(api)))
```

A sign-in collects proofs until the policy is met. Every error is one people
can read (`errors.T(ctx, err)`), with the status its kind gives:

```go
flow, err := a.SignIn(ctx, login, auth.Cookie())
if err == nil {
	flow, err = a.Prove(ctx, flow.Token, auth.Password(pw))
}
if err != nil {
	fail(w, r, err) // a wrong password and an unknown login answer alike
	return
}
if !flow.Ready {
	// flow.Offers lists the second proofs this user can give.
	if slices.Contains(flow.Offers, auth.MethodEmailCode) {
		if _, err := a.Challenge(ctx, flow.Token, auth.MethodEmailCode); err != nil {
			fail(w, r, err)
			return
		}
	}
	flow.Write(w) // the next request reads auth.FlowToken(ctx) and proves one
	return
}
res, err := a.Finish(ctx, flow.Token)
if err != nil {
	fail(w, r, err)
	return
}
res.Write(w) // the session cookie
```

### Passkeys

`auth/passkey` is a method the engine drives. A passkey signs in alone and
makes a verified session; it is also an enrolled second factor:

```go
var Auth = authschema.Group(authschema.Passkey()) // the schema: domain, origins

pk, err := passkey.New(settings)
a, err := auth.New(db, settings, directory, mailer,
	auth.WithMethods(pk),
	auth.WithFirst(auth.MethodPassword, auth.MethodPasskey),
)

flow, err := a.SignInWithout(ctx, auth.Cookie()) // as the sign-in page loads
ch, err := a.Challenge(ctx, flow.Token, auth.MethodPasskey)
// ch.Options goes to navigator.credentials.get; the answer comes back:
flow, err = a.Prove(ctx, flow.Token, passkey.Response(body))
res, err := a.Finish(ctx, flow.Token)
```

`passkey/passkeytest` is a software authenticator for an app's tests.
`passkey.Script` is the page's half, an embedded script an app serves instead
of writing the WebAuthn calls; its opening comment is the contract (data
attributes, and the JSON the app's routes answer).

### Permissions on one thing, and API keys

A permission declared with `access.ScopedPermission("talk.edit", "Edit one's
own talks", "talk")` is checked with `ac.CanOn(p, auth.Resource{Kind: "talk",
ID: id})` or `ac.CheckOn`: the user must hold it **and** the app's `Owner`
func (given to `access.New` by `WithOwner`) must name them as the owner.
auth keeps no ownership data.

`auth/apikey` keeps partners' keys: `Create` shows the key once,
`Verify` checks one without writing, and `key.Can(ctx, ac, p)` admits it
only for what its scopes name and its owner still holds.

`auth/approval` keeps actions that wait for a second person, in the app's
own PostgreSQL transaction: `Propose`, then `Approve` by anyone but the
proposer (or `Reject`), and the app carries the action out in the same
transaction.

### Confirming one action, PINs and other phone needs

`Confirm(ctx, sess, purpose)` is a step-up whose `Finish` leaves the
session one confirmation of that purpose (say, a transfer of a sum to
someone), which `Spend` uses up once, within two minutes. A PIN
(`MethodPIN`) can prove such a step-up and nothing else: it never signs
in, counts as no factor and locks after five wrong tries. `session.max`
caps the sessions a user holds, `Flow.NewDevice` says a sign-in comes from
a device the user hasn't registered, `SignOutRefresh` ends a bearer
session with its refresh token alone, and `ProveAddress` proves a phone or
email that no user holds yet.

### An email or phone that changes

A code, a link or an invitation is refused once the address it was sent to is
no longer the user's. After the app saves a new address, `AddressChanged(ctx,
userID, sess.ID)` ends the user's other sessions, forgets their devices and
cancels what is still on its way, in one write.

### OpenID Connect

`auth/oidc` signs in with a provider by the authorization code flow, with
PKCE. An identity is linked to one user, never found by email; one no
user holds comes back as `flow.Unlinked`, and the app signs up a new user
with `Link`:

```go
google, err := oidc.New(settings) // authschema.Group(authschema.OIDC())
a, err := auth.New(db, settings, directory, mailer,
	auth.WithMethods(google),
	auth.WithFirst(auth.MethodPassword, "oidc_google"),
)

flow, err := a.SignInWithout(ctx, auth.Cookie())
ch, err := a.Challenge(ctx, flow.Token, "oidc_google")
flow.Write(w)
http.Redirect(w, r, ch.Options.(string), http.StatusFound)

// on the callback route
flow, err = a.Prove(ctx, token, oidc.Callback("google", r.URL.Query()))
if flow.Unlinked != nil {
	flow, err = a.Link(ctx, token, users.Create(flow.Unlinked)) // a new user
}
res, err := a.Finish(ctx, flow.Token)
```

The runnable examples on [pkg.go.dev](https://pkg.go.dev/github.com/epistemer/auth)
cover signing in, stepping up, recovery and permissions, and
[examples/shop](examples/shop) is a whole app: web and API sign-in,
passkeys, a provider with sign-up, a step-up before payouts, and an
end-to-end test.

## What's not in v0.6

A breach-corpus lookup, drawing QR codes (ui's `components.QR`), an API key's
expiry, handlers and pages, and signing in by emailed
link alone. For passkeys: attestation trust, AAGUID names, related
origins, conditional creation, extensions such as PRF. For providers:
logout, calling the provider's APIs, the `amr` claim, dynamic client
registration, SAML, and linking by email.

## Where to read

| | |
|---|---|
| [docs/interface.md](docs/interface.md) | The contract: what an app writes and gets back, and every rule |
| [docs/adr/0001-one-flow.md](docs/adr/0001-one-flow.md) | The design and the options it rejected |
| [docs/api-review.md](docs/api-review.md) | Every exported identifier against the contract, and the test that pins it |
| [docs/roadmap.md](docs/roadmap.md) | The order of work and what counts as done |
| [docs/status.md](docs/status.md) | What happened in each working session |
| [docs/reviews](docs/reviews) | Every cross-model review and what was done with each finding |

## License

MIT
