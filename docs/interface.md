# auth — Interface (v1, locked)

> Status: **locked on 2026-11-14** by epistemer, as revised after
> [review 0001](reviews/0001-design.md), with every decision of §3 as it
> stands. Written that day from [brief.md](brief.md) and spikes S1–S3. Any
> change to what an app writes or gets back, or any looser rule of §5, needs
> an explicit amendment, recorded in §10.
>
> The design and the options it rejected are in
> [ADR 0001](adr/0001-one-flow.md). This file is the contract.
>
> **OpenID Connect** (§4.12, §5.14, §6.7, and the changes to §4.3, §4.5,
> §4.9, §5.5.8, §5.5.9, §5.7.2, §7 and §9) was locked by epistemer on
> 2026-11-17 as amendment A25, with decisions D37–D45 as recommended. The
> reasons are in [ADR 0009](adr/0009-oidc.md).
>
> **Passkeys** (§4.11, §5.13, §6.6, and the changes to §4.2, §4.3, §4.9,
> §5.1.3, §5.5, §7 and §9) were locked by epistemer on 2026-11-17 as
> amendment A21, with decisions D27–D36 as recommended. The reasons are in
> [ADR 0008](adr/0008-passkeys.md).

## 1. Scope

`github.com/epistemer/auth` is neozp's authentication package. It covers:

- proving who a user is: passwords, emailed or texted codes and links,
  authenticator apps, recovery codes, and, in later modules, passkeys and
  OpenID Connect;
- sessions for browsers (a cookie) and for apps (a bearer token pair);
- registered devices, and the difference between a verified and an
  unverified session;
- permissions, in `auth/access`.
- a second person's approval of an action, in `auth/approval` (A39);
- `auth/access`'s groups in the app's PostgreSQL, in `auth/accesspg` (A40).

It doesn't cover the user table, sending messages, pages or handlers. The app
writes those over the API of §4. What `v0.1.0` leaves out is in §9.

## 2. Principles

1. **The app owns users; auth owns proofs.** Auth has no user table. It asks
   the app's `Directory` who a login belongs to and where a code goes.
2. **Every way in is one flow.** A flow is a short-lived record that collects
   proofs. Only `Finish` makes or upgrades a session, and only when the
   user's policy is met.
3. **A session records what was proven.** It is verified or unverified, and
   it lists its factors with their times.
4. **Routes fail closed.** `Require` needs a verified session unless a
   requirement says `auth.Unverified`.
5. **Nothing secret is stored as it travels.** Tokens and codes are stored as
   hashes, passwords as argon2id, authenticator secrets encrypted.
6. **One answer for unknown accounts.** A flow behaves the same whether or
   not the login exists, until a correct first proof.
7. **Auth sends nothing and builds no URL.** The app's `Sender` does.
8. **The core depends on** bbolt, protobuf, `golang.org/x/crypto`,
   `golang.org/x/text`, cfgx (for `cfgx.Secret`), i18n and errors. Passkeys,
   OIDC and the cfgx schema fragment are modules of their own.

## 3. Decisions

| # | Topic | Decision | Who |
|---|---|---|---|
| D1 | Scope | Authentication, sessions, devices and authorization. No SAML | epistemer |
| D2 | Users | The app owns the user table. Auth sees users through `Directory` | Claude |
| D3 | Store | bbolt, passed in as a `*bbolt.DB`. Records are protobuf. No storage interface | epistemer |
| D4 | Flows | One engine: five starters, then `Challenge`, `Prove`, `Finish`. Only `SignIn` makes a session | Claude |
| D5 | Sessions | One model, two carriers: an opaque cookie, and a bearer pair | epistemer |
| D6 | Bearer | The access token is a JWT with the app's claims. The refresh token is opaque and rotates | epistemer |
| D7 | Liveness | The access token names its session, and every request checks it | epistemer |
| D8 | Claims | The app implements `Claimer`; auth calls it at `Finish`, `Refresh` and `Reissue` | Claude |
| D9 | Assurance | Sessions are verified or unverified. `Require` needs a verified one by default | epistemer |
| D10 | Devices | A registered device is a server-issued token. Whether it stands for the second proof is the policy's `TrustDevices` | Claude |
| D11 | Authorization | `auth/access`: permissions declared in code; groups and memberships in bbolt. No casbin | epistemer |
| D12 | Scoping | Resource-scoped permissions are out of `v0.1` | epistemer |
| D13 | CSRF | `http.CrossOriginProtection` and `SameSite` cookies. No per-form token | epistemer |
| D14 | Modules | `auth/passkey`, `auth/oidc` and `auth/authschema` are nested modules ([ADR 0004](adr/0004-methods-as-modules.md)) | epistemer |
| D15 | Passwords | argon2id at 64 MiB and two passes, bounded ([ADR 0003](adr/0003-argon2-cost.md)). No composition rules, no trimming | Claude |
| D16 | Authenticator apps | TOTP written in the core, with recovery codes | Claude |
| D17 | Messages | The app's `Sender` renders, delivers and builds URLs | Claude |
| D18 | Throttling | Growing waits by account, client address and the pair; no permanent lockout. Counters are written with `Batch` ([ADR 0002](adr/0002-throttle-writes.md)) | Claude |
| D19 | Audit | Every decision is an `Event` given to the app's `Recorder` | Claude |
| D20 | Secrets | One master secret; HKDF derives a key per use | Claude |
| D21 | HTTP | `net/http` middleware only | sibling convention |
| D22 | `UserID` | A string: opaque, at most 64 bytes, never a login or an address | Claude |
| D23 | Token signing | HS256 under a derived key, by an encoder written in the core for that one fixed format | Claude |
| D24 | Names | Constants carry their kind as a prefix (`MethodTOTP`, `MsgNewDevice`, `PurposeSignIn`); proofs are bare (`auth.TOTP(code)`) | Claude |
| D25 | Recovery | `Recover` and `Accept` set a password and make no session; the user then signs in | Claude, after review 0001 |
| D26 | Address codes | A code sent to an address is a second proof only for a user with no enrolled second factor | Claude, after review 0001 |
| D27 | The method's name | `auth.MethodPasskey = "passkey"` in the core, beside `MethodTOTP`: an app compares `Offers` and calls `Enroll` and `WithFirst` with `auth.Method…` constants only (D24), and §5.7.2 already names passkeys among the core's second methods | epistemer (A21) |
| D28 | The constructor | `passkey.New(cfg passkey.Config) (auth.Method, error)`: nothing else of the module is a value an app holds | epistemer (A21) |
| D29 | Config | A fragment an app opts into: `authschema.Group(authschema.Passkey())`, which needs `Group(members ...dsl.Member)` (variadic, so every existing call compiles). Its `domain` is required, so an app has passkeys configured or none at all | epistemer (A21) |
| D30 | `Challenge.Options` | A `json.RawMessage`: WebAuthn Level 3's options object, unwrapped (no `publicKey` member around it), which `parseCreationOptionsFromJSON` and `parseRequestOptionsFromJSON` take as it is | epistemer (A21) |
| D31 | The proof | `passkey.Response(credential []byte) auth.Proof`: the JSON of the browser's `PublicKeyCredential.toJSON()` | epistemer (A21) |
| D32 | Signing in without a login | A starter of its own, `SignInWithout(ctx, c Carrier) (Flow, error)`. `SignIn(ctx, "", c)` keeps answering as for an unknown login (§5.1.3), so a blank form field changes nothing | epistemer (A21) |
| D33 | A factor's label | `auth.FactorLabel(label string) FinishOption`, for any `Enroll` ("Sara's phone"); without it, or empty, a passkey is "Passkey" | epistemer (A21) |
| D34 | Why a proof was refused | `auth.Refuse(reason string) error`, which a module's `Verify` returns; the engine records the reason and answers plain `ErrBadCredentials` | epistemer (A21) |
| D35 | A test authenticator for apps | `passkey/passkeytest`: `New(tb, origin string) *Authenticator`, `Create(options json.RawMessage) []byte` and `Get(options json.RawMessage) []byte`. One authenticator holds one passkey; a test with two makes two | epistemer (A21) |
| D36 | The clock a module reads | `MethodInput.Now time.Time`, the engine's clock (`WithClock`), so `authtest`'s clock moves passkeys too | epistemer (A21) |
| D37 | A provider's method | One method a provider, named `oidc_<provider>` (`oidc_google`): `Offers` lists each, so the app draws a button per provider, and `Challenge` needs no new argument. Each method's identities are its own, also for two methods on one issuer | epistemer (A25) |
| D38 | The constructor | `oidc.New(cfg oidc.Config) (auth.Method, error)`, as `passkey.New`; it reads the config once and makes no network call | epistemer (A25) |
| D39 | Settings | `oidc.Config`, getters for one provider: `AuthOIDCProvider()`, `AuthOIDCIssuer()`, `AuthOIDCClientID()`, `AuthOIDCClientSecret() cfgx.Secret`, `AuthOIDCRedirectURL()`, `AuthOIDCScopes() []string`, `AuthOIDCTwoFactors() bool`. `authschema.OIDC()` declares them for the first provider; a second is a small adapter of the app's over its own keys | epistemer (A25) |
| D40 | `Challenge.Options` | The authorization URL, a `string`: the app redirects to it, or hands it to a native client | epistemer (A25) |
| D41 | The proof | `oidc.Callback(provider string, query url.Values) auth.Proof`: the provider names the method (`oidc_<provider>`), and the whole query lets the module read `code`, `state`, `iss` and `error` and refuse duplicates. Each provider has its own callback route | epistemer (A25) |
| D42 | An identity linked to no one (sign-up) | `Prove` returns the flow with `Flow.Unlinked *Identity` set and no error; the app shows its sign-up step, creates the user, then calls `a.Link(ctx, token string, id UserID) (Flow, error)`, which links the identity the flow holds (never one the caller passes) and records the proof. Without a `Link`, nothing is stored. Only in a flow started by `SignInWithout` | epistemer (A25) |
| D43 | Throttling by address | An optional interface in the core, `auth.AddressOnly` (`AddressOnly() bool`): a method whose proofs have nothing to guess implements it, and its attempts count toward the address alone (§5.13.11, A22). `auth/passkey` implements it too | epistemer (A25) |
| D44 | Listing and unlinking identities | `a.Identities(ctx, id UserID) ([]IdentityInfo, error)` and `a.Unlink(ctx, s *Session, identityID string) error`, beside `Factors`: an identity is no factor, `ResetFactors` leaves identities, and `Unlink` refuses to remove a user's last way in | epistemer (A25) |
| D45 | One mailbox, one factor | `MethodResult.Address string`: the address a proof shows control of (an identity's verified email). The engine treats the proof as one that came through that address, so with a code to the same mailbox it makes one factor, not two (§5.7.2) | epistemer (A25) |

Claude's calls, D4, D10 and D22–D26, were accepted with the lock. For D23,
the alternative is Ed25519 with a key file, which an amendment can add if
another service must verify tokens.

D27–D36 were locked with A21, each as recommended. Claude's calls for
passkeys are in ADR 0008: the library (go-webauthn), conveyance `none`,
UV required, every proof `Verified`, counters as WebAuthn §7.2 says, the
handle is the `UserID`, three algorithms, at most 20 passkeys a user, and
throttling by address (or a registered device's pair).

D37–D45 were locked with A25, each as recommended. Claude's calls for OIDC
are in ADR 0009: go-oidc and x/oauth2, PKCE S256 with `state` and
`nonce`, discovery on first use in `Start` or `Verify`, ten-minute
options, no `amr`, provider tokens discarded, an identity is issuer and
subject, `Link` only for a user new to auth.

## 4. API

Every declaration below compiles: the spike of ADR 0004 holds them as stubs.

### 4.1 What the app provides

```go
// UserID is the app's identifier for a user. It is opaque, at most 64 bytes,
// and never a login or an address: it is stored in every record and becomes
// a passkey's user handle.
type UserID string

type User struct {
	ID       UserID
	Name     string // shown by authenticator apps and passkey managers; usually the login
	Disabled bool   // may not sign in
}

type Channel int

const (
	ChannelEmail Channel = iota + 1
	ChannelSMS
)

type Directory interface {
	// Find returns the user a login belongs to, or ErrNoUser.
	Find(ctx context.Context, login string) (User, error)
	Get(ctx context.Context, id UserID) (User, error)
	// Address returns where a message on ch reaches the user, or "" when
	// the user has none.
	Address(ctx context.Context, id UserID, ch Channel) (string, error)
}

type MessageKind int

const (
	MsgSignInCode MessageKind = iota + 1
	MsgRecoveryCode
	MsgRecoveryLink
	MsgInvitation
	MsgPasswordChanged
	MsgNewDevice
	MsgFactorAdded
	MsgFactorRemoved
)

type Message struct {
	Kind    MessageKind
	Channel Channel
	To      string
	User    UserID
	Code    string    // for a code
	Token   string    // for a link or an invitation; the app builds the URL
	Expires time.Time
	Label   string    // the device or factor a notice is about (A29)
	Client  Client    // the request that caused a notice, when known (A29)
}

type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Optional.

type Claimer interface {
	Claims(ctx context.Context, u User) (map[string]any, error)
}

type Recorder interface {
	Record(ctx context.Context, e Event)
}

type Event struct {
	At      time.Time
	Kind    string // "signin.succeeded", "code.sent", … (§5.11)
	User    UserID
	Session SessionID
	Client  Client
	Method  string
	Reason  string
}

type Client struct {
	Addr      netip.Addr
	UserAgent string
}

type Policy struct {
	AllowUnverified  bool // Finish may issue an unverified session
	ChangeUnverified bool // *(A51)* and it may change the password or the PIN on a fresh proof
	TrustDevices     bool // a registered device stands for the second proof
}
```

### 4.2 New

```go
func New(db *bbolt.DB, cfg Config, dir Directory, sender Sender, opts ...Option) (*Auth, error)

func WithClaims(c Claimer) Option
func WithRecorder(r Recorder) Option
func WithPolicy(f func(ctx context.Context, u User) Policy) Option
func WithFirst(methods ...string) Option // the methods accepted as a first proof; the password without it
func WithMethods(ms ...Method) Option
func WithClientAddr(f func(r *http.Request) netip.Addr) Option
func WithReject(f func(w http.ResponseWriter, r *http.Request, err error)) Option
func WithClock(now func() time.Time) Option

// WithClient sets the client for code that isn't serving a request.
func WithClient(ctx context.Context, c Client) context.Context
```

`New` refuses a master secret shorter than 32 bytes and a config whose values
fall outside §4.8's ranges. Without `WithPolicy`, every user gets
`Policy{TrustDevices: true}`: no unverified sessions. The first methods are
the same for every login, known or not, so they can't be part of a user's
policy.

**A21:** `New` accepts `WithMethods` (A19 is withdrawn). It refuses a nil
method, two methods of one name, a module method named like a built-in
one, and a name outside `[a-z0-9_]{1,32}`. `WithFirst` may name a module's
method, and still refuses a name that is neither built in nor given to
`WithMethods`.

### 4.3 Flows

```go
type Purpose int

const (
	PurposeSignIn Purpose = iota + 1
	PurposeStepUp
	PurposeRecover
	PurposeAccept
	PurposeEnroll
)

const (
	MethodPassword     = "password"
	MethodEmailCode    = "email_code"
	MethodSMSCode      = "sms_code"
	MethodEmailLink    = "email_link"
	MethodTOTP         = "totp"
	MethodRecoveryCode = "recovery_code"
)

type Flow struct {
	Token    string
	Purpose  Purpose
	Ready    bool     // Finish will succeed
	Verified bool     // a SignIn or StepUp would end in a verified session
	Offers   []string // the methods the UI may show next
	Expires  time.Time
}

// Write keeps the flow's token in the cookie carrier's flow cookie, and
// FlowToken reads it back from a request that went through Load. An app
// may carry the token another way; it is a secret either way (§5.1).
func (f Flow) Write(w http.ResponseWriter)
func FlowToken(ctx context.Context) (string, bool)

// Starters. Only SignIn makes a session, so only it takes the carrier.
func (a *Auth) SignIn(ctx context.Context, login string, c Carrier, opts ...StartOption) (Flow, error)
func (a *Auth) StepUp(ctx context.Context, s *Session) (Flow, error)
func (a *Auth) Recover(ctx context.Context, login string) (Flow, error)
func (a *Auth) Accept(ctx context.Context, invitation string) (Flow, error)
func (a *Auth) Enroll(ctx context.Context, s *Session, method string) (Flow, error)

// Device passes the device token an app stored. The cookie carrier reads
// its own.
func Device(token string) StartOption

// Follow starts the flow of an emailed link. Holding the link is the proof,
// and each call starts a flow of its own (A59). It writes the store, so it runs only in the POST of the form
// the link's GET renders, never on the GET a mail scanner fetches (A29).
func (a *Auth) Follow(ctx context.Context, link string) (Flow, error)

// Flow returns a flow's current state.
func (a *Auth) Flow(ctx context.Context, token string) (Flow, error)

// Challenge prepares a proof: it sends a code or a link, or returns what
// the client needs.
func (a *Auth) Challenge(ctx context.Context, token, method string) (Challenge, error)

type Challenge struct {
	Method  string
	SentTo  string     // a masked address; empty before the first proof
	Resend  time.Time  // when another may be asked for
	TOTP    *TOTPSetup // when enrolling an authenticator app
	Options any        // a module's own answer: passkey options, a redirect URL
}

type TOTPSetup struct {
	Secret string // base32
	URI    string // otpauth://
}

func (a *Auth) Prove(ctx context.Context, token string, p Proof) (Flow, error)

type Proof interface{ Method() string }

func Password(pw string) Proof
func EmailCode(code string) Proof
func SMSCode(code string) Proof
func TOTP(code string) Proof
func RecoveryCode(code string) Proof

// Finish ends the flow. For a SignIn it makes the session; for a StepUp it
// upgrades the flow's session; for an Enroll it stores the factor; for a
// Recover or an Accept it sets the password and makes no session.
func (a *Auth) Finish(ctx context.Context, token string, opts ...FinishOption) (Result, error)

func Cookie() Carrier
func Bearer() Carrier

func NewPassword(pw string) FinishOption       // Recover, Accept, and Enroll of the password
func Remember() FinishOption                   // SignIn: the longer idle lifetime
func RememberDevice(label string) FinishOption // SignIn, StepUp: register this device

type Result struct {
	Session       *Session // SignIn and StepUp
	Access        string   // bearer
	Refresh       string   // bearer
	Device        string   // bearer: the device's token, new or replaced
	RecoveryCodes []string // shown once, when the first second factor was enrolled
}

// Write sets the cookie carrier's cookies (session, device) and clears the
// flow cookie.
func (r Result) Write(w http.ResponseWriter)
```

Added by A21:

```go
const MethodPasskey = "passkey" // D27

// SignInWithout starts a sign-in that names no login, for a method that
// finds the user from its proof, such as a passkey in autofill (D32).
func (a *Auth) SignInWithout(ctx context.Context, c Carrier) (Flow, error)

// FactorLabel names the factor an Enroll adds, as Factors shows it (D33).
// It is cut at 64 characters, control characters are dropped, and an
// empty label gives the method's own. The password and recovery codes
// ignore it.
func FactorLabel(label string) FinishOption

// A50. ReplaceFactors makes the factor an Enroll adds the only one of its
// method: the user's others are removed in the same transaction (§5.1.9).
func ReplaceFactors() FinishOption

// Refuse is what a module's Verify returns for a proof it refuses (D34).
// It wraps ErrBadCredentials and its Error() is fixed: the reason is in
// no message. reason is the event's Reason and matches [a-z][a-z0-9_]{0,31};
// any other is recorded as "refused".
func Refuse(reason string) error
```

Adds `SignInWithout` (D32): a flow that knows no user, whose
`Offers` are `WithFirst`'s module methods; with none it is
`ErrMethodUnavailable`. The `Directory` isn't asked. A device token the
request presents is read at the start: it serves throttling (§5.13.11),
and stands for nothing if the proof names another user. `SignIn` with an empty login is
unchanged. `Enroll` takes a module's method. Adds `FactorLabel` (D33) and
`MethodPasskey` (D27).

What `Challenge` returns for a passkey: `Method` is `"passkey"`, `SentTo`
and `Resend` are empty, and `Options` is the `json.RawMessage` of D30.

Added by A25:

```go
// Flow gains (D42):
//	Unlinked *Identity // a proved identity no user holds; Link it, or start again

// Link links the identity the flow proved, and holds, to id, a user the
// app has just created for it, and records the proof (D42, §5.14.7).
func (a *Auth) Link(ctx context.Context, token string, id UserID) (Flow, error)
```

`Prove` sets `Unlinked` for a flow started by `SignInWithout` whose proof names an identity no user holds (§5.14.7); `Link` then links it.

### 4.4 Sessions and requests

```go
type SessionID string
type DeviceID string

type Session struct {
	ID       SessionID
	User     UserID
	Verified bool
	Factors  []Factor
	Device   DeviceID
	Created  time.Time
	Seen     time.Time
	Expires  time.Time
	Client   Client // as seen when it was made
	Claims   map[string]any
}

type Factor struct {
	Method string
	At     time.Time
}

// Load attaches the request's session, when it has a live one, and its
// client. It rejects nothing.
func (a *Auth) Load(carriers ...Carrier) func(http.Handler) http.Handler

// Require rejects a request whose session doesn't meet every requirement.
// With no requirement that names a level, it needs a verified session.
func (a *Auth) Require(reqs ...Requirement) func(http.Handler) http.Handler

// Check is Require for code that isn't a route.
func (a *Auth) Check(ctx context.Context, reqs ...Requirement) error

func From(ctx context.Context) (*Session, bool)

type Requirement interface {
	Check(ctx context.Context, s *Session) error
}

type Level int

const (
	Verified Level = iota
	Unverified
)

func Within(d time.Duration) Requirement // a proof made no longer ago than d

// Resource names one thing a permission is about (A31): Kind is the app's
// name for the sort of thing ("talk"), ID which one. auth keeps no data
// about resources.
type Resource struct {
	Kind string
	ID   string
}

func (a *Auth) Refresh(ctx context.Context, refresh string) (Result, error)
func (a *Auth) Reissue(ctx context.Context, s *Session) (access string, err error)
func (a *Auth) SignOut(ctx context.Context, w http.ResponseWriter) error
func (a *Auth) Revoke(ctx context.Context, user UserID, id SessionID) error
func (a *Auth) RevokeUser(ctx context.Context, id UserID) error
func (a *Auth) Sessions(ctx context.Context, id UserID) ([]Session, error)
func (a *Auth) Devices(ctx context.Context, id UserID) ([]DeviceInfo, error)
func (a *Auth) ForgetDevice(ctx context.Context, user UserID, id DeviceID) error
```

`Revoke` and `ForgetDevice` take the user as well as the ID and do nothing
for an ID that isn't that user's, so an ID from a request can't reach
someone else's session.

`Level` is a `Requirement`. `DeviceInfo` has an ID, a label and three times
(created, used, expires).

### 4.5 Management

```go
func (a *Auth) CheckPassword(ctx context.Context, pw string, hints ...string) error
func (a *Auth) SetPassword(ctx context.Context, id UserID, pw string) error // seeding and admin tools
func (a *Auth) HashPassword(ctx context.Context, pw string, hints ...string) (HashedPassword, error) // A54
func (a *Auth) SetHashedPassword(ctx context.Context, id UserID, h HashedPassword) error             // A54
func (a *Auth) Invite(ctx context.Context, id UserID) (token string, err error)
func (a *Auth) Factors(ctx context.Context, id UserID) ([]FactorInfo, error)
func (a *Auth) RemoveFactor(ctx context.Context, s *Session, factorID string) error
func (a *Auth) ResetFactors(ctx context.Context, id UserID) error // an admin's answer to a lost phone
func (a *Auth) DeleteUser(ctx context.Context, id UserID) error   // everything auth holds for the user
// A55. The user's email or phone changed: ends every session but keep, forgets
// the devices and cancels every flow, link and invitation under way (§5.3.9).
func (a *Auth) AddressChanged(ctx context.Context, id UserID, keep SessionID) error
func (a *Auth) Sweep(ctx context.Context) error                   // removes what has expired
func (a *Auth) Rekey(ctx context.Context) error                   // re-encrypts under the current secret (§5.12)
```

`FactorInfo` has an ID, the method, a label and two times (added, used).

`HashedPassword` (A54) is a judged password and its hash, in memory alone, for
the `Auth` that judged it and one user. It prints and logs as its name only.

Added by A25:

```go
// Identities lists a user's linked identities (D44).
func (a *Auth) Identities(ctx context.Context, id UserID) ([]IdentityInfo, error)

// IdentityInfo is a linked identity as a user's list shows it.
type IdentityInfo struct {
	ID       string // to pass to Unlink
	Method   string // oidc_google
	Label    string // the provider's email when it gave one, else the provider
	Added    time.Time
	Used     time.Time
}

// Unlink removes one of the session's user's identities, under §5.1.9; it
// refuses the user's last way in (§5.14.11).
func (a *Auth) Unlink(ctx context.Context, s *Session, identityID string) error
```

`DeleteUser` removes a user's identities; `ResetFactors` leaves them: an identity is no factor.

### 4.6 Errors

Each is an `errors.Key` under `errors.auth.<name>`. `ErrNoUser` is private:
it is what a `Directory` returns.

| Error | Kind | When |
|---|---|---|
| `ErrBadCredentials` | Unauthenticated | A wrong first proof, or an unknown login |
| `ErrBadCode` | Unauthenticated | A wrong, used or expired code or link |
| `ErrTooManyAttempts` | RateLimited | A wait is in force; `RetryAfter(err)` says how long |
| `ErrFlowExpired` | Invalid | The flow token is unknown or too old |
| `ErrNotReady` | Invalid | `Finish` before the policy is met |
| `ErrPasswordRequired` | Invalid | `Finish` of a flow that sets a password, without `NewPassword` |
| `ErrMethodUnavailable` | Invalid | The method isn't on offer in this flow |
| `ErrCannotVerify` | Forbidden | The policy needs a second proof and the user has no way to give one |
| `ErrUserDisabled` | Forbidden | After a correct first proof only |
| `ErrNoSession` | Unauthenticated | `Require` without a live session |
| `ErrNotVerified` | Forbidden | A verified session is needed; a step-up will fix it |
| `ErrStale` | Forbidden | `Within` wasn't met; a step-up will fix it |
| `ErrForbidden` | Forbidden | The user lacks the permission |
| `ErrPasswordTooShort` | Invalid | Takes the minimum as its argument |
| `ErrPasswordTooLong` | Invalid | Over 1024 bytes |
| `ErrPasswordCommon` | Invalid | Made mostly of common passwords, words or names (A3) |
| `ErrPasswordPersonal` | Invalid | Contains the login, a name or a hint, or is made mostly of them (A3) |
| `ErrPasswordSimple` | Invalid | Repeats, sequences, keyboard walks, dates and years, whole or mostly (A3) |

```go
func RetryAfter(err error) (time.Duration, bool)
```

### 4.7 `auth/access`

```go
// Permission declares a permission. Its key is permanent. It needs a
// verified session unless level says otherwise.
func Permission(key, text string, level ...auth.Level) *Perm

// ScopedPermission declares a permission about one kind of resource (A31).
// A group grants it as any other; CanOn and CheckOn also ask that the user
// owns the resource, as the app's Owner func says.
func ScopedPermission(key, text, kind string, level ...auth.Level) *Perm

func (p *Perm) Key() string
func (p *Perm) Kind() string // the kind of a ScopedPermission, else ""
func (p *Perm) T(ctx context.Context, args ...any) string // an i18n.Ter: key "permission.<key>"
func Permissions() []*Perm                                // every one declared
// A47. Search: declared permissions whose key or text (ctx's locale, or
// tr's default, and the source locale) holds q.Text, in key order.
type Query struct{ Text string; Limit int }
type Hit struct{ Perm *Perm; Text string }
func Search(ctx context.Context, tr *i18n.Translator, q Query) ([]Hit, error)

type GroupID string

const Root GroupID = "root"

type Group struct {
	ID   GroupID
	Name string
}

// Owner says who owns a resource: the user, or "" when it has no owner or
// doesn't exist. An error means the app couldn't tell (A31).
type Owner func(ctx context.Context, kind, id string) (auth.UserID, error)

type Option func(*Access)

// WithOwner gives CanOn and CheckOn the app's answer to "who owns this".
func WithOwner(o Owner) Option

func New(db *bbolt.DB, opts ...Option) (*Access, error)

func (ac *Access) Can(p *Perm) auth.Requirement
func (ac *Access) Check(ctx context.Context, id auth.UserID, p *Perm) error

// CanOn is Can for a thing, and CheckOn is Check for one (A31). Resource IDs
// usually come from the request, so a handler asks with
// a.Check(ctx, ac.CanOn(p, res)).
func (ac *Access) CanOn(p *Perm, res auth.Resource) auth.Requirement
func (ac *Access) CheckOn(ctx context.Context, id auth.UserID, p *Perm, res auth.Resource) error

func (ac *Access) CreateGroup(ctx context.Context, name string) (Group, error)
func (ac *Access) RenameGroup(ctx context.Context, id GroupID, name string) error
func (ac *Access) DeleteGroup(ctx context.Context, id GroupID) error
func (ac *Access) Grant(ctx context.Context, id GroupID, p *Perm) error
func (ac *Access) Withdraw(ctx context.Context, id GroupID, p *Perm) error
func (ac *Access) Join(ctx context.Context, u auth.UserID, id GroupID) error
func (ac *Access) Leave(ctx context.Context, u auth.UserID, id GroupID) error
func (ac *Access) RemoveUser(ctx context.Context, u auth.UserID) error // every membership; call it before auth's DeleteUser
func (ac *Access) Groups(ctx context.Context) ([]Group, error)
func (ac *Access) GroupsOf(ctx context.Context, u auth.UserID) ([]Group, error)
func (ac *Access) Members(ctx context.Context, id GroupID) ([]auth.UserID, error)
func (ac *Access) Granted(ctx context.Context, id GroupID) ([]*Perm, error)
func (ac *Access) Stale(ctx context.Context) ([]string, error) // granted keys no longer declared
```

### 4.8 Config

`auth.Config` is an interface with one getter per key. `authschema.Group()`
returns the cfgx group `auth`, pinned with `GoName("Auth")`. No key name holds
an initialism, so the getter names don't depend on the app's list.

| Key | Getter | Default | Range |
|---|---|---|---|
| `issuer` | `AuthIssuer() string` | required | – |
| `secret` | `AuthSecret() cfgx.Secret` | required | at least 32 bytes |
| `secret_previous` | `AuthSecretPrevious() cfgx.Secret` | unset | at least 32 bytes |
| `session.idle` | `AuthSessionIdle() time.Duration` | 24h | 5m and up |
| `session.remembered_idle` | `AuthSessionRememberedIdle()` | 720h | at least `session.idle` |
| `session.lifetime` | `AuthSessionLifetime()` | 2160h | at least `session.remembered_idle` |
| `access.lifetime` | `AuthAccessLifetime()` | 10m | 1m to 1h |
| `refresh.grace` | `AuthRefreshGrace()` | 10s | up to 1m |
| `flow.lifetime` | `AuthFlowLifetime()` | 15m | 1m to 1h |
| `fresh.window` | `AuthFreshWindow()` | 10m | 1m to 1h |
| `code.length` | `AuthCodeLength() int` | 6 | 6 to 10 |
| `code.lifetime` | `AuthCodeLifetime()` | 5m | 1m to 15m |
| `code.tries` | `AuthCodeTries() int` | 5 | 1 to 10 |
| `code.resend` | `AuthCodeResend()` | 60s | 10s and up |
| `code.hourly` | `AuthCodeHourly() int` | 5 | 1 to 20 |
| `link.lifetime` | `AuthLinkLifetime()` | 30m | 5m to 24h |
| `invitation.lifetime` | `AuthInvitationLifetime()` | 72h | 1h to 720h |
| `device.lifetime` | `AuthDeviceLifetime()` | 2160h | 24h and up |
| `password.min_length` | `AuthPasswordMinLength() int` | 12 | 8 and up |
| `password.min_score` | `AuthPasswordMinScore() int` | 4 | 3 to 4 (A3) |
| `password.memory` | `AuthPasswordMemory() int` (MiB) | 64 | 19 to 4096 (A4) |
| `password.time` | `AuthPasswordTime() int` | 2 | 1 to 64 (A4) |
| `password.concurrency` | `AuthPasswordConcurrency() int` | the number of CPUs | 1 and up |
| `throttle.free` | `AuthThrottleFree() int` | 5 | 1 to 20 |
| `throttle.ceiling` | `AuthThrottleCeiling()` | 15m | 1m to 24h |
| `throttle.window` | `AuthThrottleWindow()` | 1h | 1m to 24h |
| `cookie.insecure` | `AuthCookieInsecure() bool` | false | development only |
| `trusted_origins` | `AuthTrustedOrigins() []string` | none | – |

The ranges are checked by the schema and again by `New` (A9), so a hand-written
config can't set five hours where five minutes was meant. Every lifetime is a
duration with its unit written out. Lifetimes, lengths and thresholds may be
`Mutable`; auth reads the getter each time. The secrets and
`cookie.insecure` aren't.

### 4.9 For modules

```go
type Method interface {
	Name() string
	// Start makes what the client needs to produce a proof, and state the
	// flow keeps until Verify.
	Start(ctx context.Context, in MethodInput) (out any, state []byte, err error)
	Verify(ctx context.Context, in MethodInput, state []byte, proof Proof) (MethodResult, error)
}

type MethodInput struct {
	Purpose     Purpose
	User        *User        // nil when the flow doesn't know the user yet
	Credentials []Credential // the user's credentials for this method
	Find        func(key []byte) (UserID, *Credential, error)
	Lookup      func(id UserID) (User, []Credential, error)
	Now         time.Time // the engine's clock (A21)
}

type Credential struct {
	Key   []byte // unique within the method
	Data  []byte // the method's own record
	Label string
}

type MethodResult struct {
	User       UserID      // who the proof belongs to, when the flow didn't know
	Credential *Credential // to store, or to update
	Verified   bool        // the proof counts as two factors
	Unlinked   *Identity   // a valid identity that belongs to no user
	Address    string      // an address the proof shows control of (A25)
}

type Identity struct {
	Issuer, Subject, Email string
	EmailVerified          bool
}
```

The engine, not the method, applies throttling, events, the policy and the
rules of §5.1 around these calls.

Added by A21 (`Refuse` is declared in §4.3):

- `Find` returns `""` and nil when no user holds the key. `Lookup` returns
  a zero `User` and no credentials, with a nil error, for a user who is
  gone. Each reads the store when called. The engine remembers every
  credential they and `Credentials` handed to `Verify`, with its data,
  for rule 8 of §5.5.
- `MethodResult.Credential` is, outside an `Enroll`, the stored credential
  the proof used, updated or not; it is set on every accepted proof that
  used one. In an `Enroll` it is the new credential.
- In a flow started without a session (`SignIn`, `SignInWithout`,
  `Recover`, `Accept`), until its first proof, `Start` and `Verify` get a
  nil `User` and no `Credentials`, whatever the login: a method can't
  answer differently for a known login. A flow bound to a session
  (`StepUp`, `Enroll`) gives them from the start.
- `Verify` returns `Refuse(reason)` (D34) for a proof it refuses. Any other
  error is the method's own failure, which `Prove` returns as is; a
  module's own failures carry its own fixed text, never a library's.
- The state `Start` returns is kept in the flow until a `Prove` passes it
  to `Verify`, once, whatever the outcome (the method's own failure
  included), or a new `Challenge` replaces it. It is at
  most 4 KiB.
- `MethodInput.Now` is the engine's clock (D36).

```go
// AddressOnly is an optional interface of a Method whose proofs have
// nothing to guess (D43).
type AddressOnly interface{ AddressOnly() bool }
```

Added by A25: `AddressOnly` (D43) and `MethodResult.Address` (D45).
`MethodResult.Unlinked` is set by a method whose proof is valid but whose
identity `Find` didn't find; then `User` is empty and `Credential` is the
credential to store if the identity is linked. **§5.5.8** is amended to
match: outside an `Enroll`, an `Unlinked` result's `Credential` is a new
one, kept in the flow (sealed, as an enrollment's) until `Link` stores it,
checking rule 10 there. In an `Enroll` the method leaves `User` empty, so
an identity someone holds is rule 10's `duplicate` for everyone.

### 4.10 `auth/authtest`

```go
func New(tb testing.TB, opts ...auth.Option) *Kit

type Kit struct {
	Auth  *auth.Auth
	Clock *Clock // Advance(d)
}

func (k *Kit) AddUser(login string, u auth.User, addresses ...string)
func (k *Kit) LastMessage(to string) (auth.Message, bool)
func (k *Kit) Events() []auth.Event
func Config(edit ...func(*Values)) auth.Config // the defaults, with cheap password hashing
```

### 4.11 `auth/passkey` (A21)

A nested module, `github.com/epistemer/auth/passkey`.

```go
// Config is what the module reads. An app's generated settings implement
// it when its schema holds authschema.Group(authschema.Passkey()).
type Config interface {
	AuthIssuer() string           // the relying party's name, shown by passkey managers
	AuthPasskeyDomain() string    // the relying party ID: the site's domain
	AuthPasskeyOrigins() []string // the origins a client may report; https://<domain> when empty
}

// New returns the passkey method, to pass to auth.WithMethods. It refuses
// a nil config, an empty issuer, and a domain that isn't a lowercase DNS
// name of at least two labels (or localhost), with no trailing dot and no
// IP address. Each origin must be exactly https://<host>[:<port>], where
// host is the domain or a name under it, with nothing after: no path, no
// slash, no query, no user. Two exceptions: http://localhost[:<port>] when
// the domain is localhost; and android:apk-key-hash:<43 base64url
// characters>.
func New(cfg Config) (auth.Method, error)

// Response is a passkey proof: the JSON of the PublicKeyCredential the
// client returned, as its toJSON() gives it. It is the answer to the
// Challenge of the flow it is proved on, a registration in an Enroll and
// an assertion otherwise.
func Response(credential []byte) auth.Proof

// Script holds one file, ScriptName: the browser script that makes the
// WebAuthn calls a page needs (A32). An app serves it and loads it with a
// <script src>; a button or form opts in with data attributes that name the
// app's own routes (§5.13.14).
var Script fs.FS

const ScriptName = "passkey.js"
```

The core's additions are in §4.3 and §4.9.

In `auth/authschema` (D29):

```go
// Group returns the cfgx group auth. members are nested in it, such as
// Passkey().
func Group(members ...dsl.Member) *dsl.GroupDef

// Passkey returns the group passkey: domain (required) and origins.
func Passkey() *dsl.GroupDef
```

In `auth/passkey/passkeytest` (D35):

```go
// Authenticator is a software authenticator for tests, answering as
// origin. It holds at most one ES256 passkey and keeps its counter; a
// second Create fails the test.
func New(tb testing.TB, origin string) *Authenticator

// Create answers a registration's options with a new passkey; Get answers
// an assertion's options with it. Each returns what passkey.Response takes.
func (a *Authenticator) Create(options json.RawMessage) []byte
func (a *Authenticator) Get(options json.RawMessage) []byte
```

### 4.12 `auth/oidc` (A25)

A nested module, `github.com/epistemer/auth/oidc`.

```go
// Config is one provider's settings (D39), read once by New. An app's
// generated settings implement it when its schema holds
// authschema.Group(authschema.OIDC()).
type Config interface {
	AuthOIDCProvider() string          // [a-z0-9_]{1,27}; the method is oidc_<provider>
	AuthOIDCIssuer() string            // https://accounts.google.com
	AuthOIDCClientID() string
	AuthOIDCClientSecret() cfgx.Secret // empty for a public client, which PKCE alone protects
	AuthOIDCRedirectURL() string       // this provider's callback route
	AuthOIDCScopes() []string          // beyond openid; email and profile when empty
	AuthOIDCTwoFactors() bool          // the provider's sign-in counts as two factors (§5.14.9)
}

// New returns the provider's method, to pass to auth.WithMethods (D38). It
// refuses a nil config; a provider name outside [a-z0-9_]{1,27}; an issuer
// that isn't an absolute https URL of at most 767 bytes, with no user, query
// or fragment (http://localhost for development); a redirect URL that isn't
// https (or http://localhost), with no user or fragment; an empty client ID;
// and a scope that holds a space or a control character.
func New(cfg Config) (auth.Method, error)

// Callback is the proof a provider's redirect carries: the provider's name
// and the callback request's query, whole (D41). It prints as its method.
func Callback(provider string, query url.Values) auth.Proof
```

The core's additions are in §4.3, §4.5 and §4.9.

In `auth/authschema` (D39):

```go
// OIDC returns the group oidc: provider, issuer, client_id, client_secret,
// redirect_url, scopes, two_factors.
func OIDC() *dsl.GroupDef
```

What `Challenge` returns for a provider: `Method` is `oidc_<provider>`,
`SentTo` and `Resend` are empty, and `Options` is the authorization URL,
a `string` (D40).

### 4.13 `auth/apikey` (A33)

A nested module, `github.com/epistemer/auth/apikey`: API keys for partners, in
the file auth uses.

```go
// Key is what the store knows of a key: never its secret.
type Key struct {
	ID       string // the public part; names the key to Revoke
	Owner    auth.UserID
	Name     string
	Scopes   []string // permission keys
	Created  time.Time
	LastUsed time.Time // zero when never; a hint
	Revoked  time.Time // zero while live
}

func (k Key) Allows(permission string) bool // Deprecated (A46): Grants
func (k Key) Grants(p *access.Perm) bool    // A46: the scopes name p, a declared permission
func (k Key) Perms() []*access.Perm         // A46: the scopes code still declares, by key
// Can admits the key for p: its scopes name p and its owner holds p now.
// It refuses (ErrForbidden) a permission scoped to a resource, which it can't
// judge: CanOn is for that, and asks that the owner also owns the resource.
func (k Key) Can(ctx context.Context, ac *access.Access, p *access.Perm) error
func (k Key) CanOn(ctx context.Context, ac *access.Access, p *access.Perm, res auth.Resource) error

func New(db *bbolt.DB, opts ...Option) (*Store, error)
func WithPrefix(prefix string) Option // 2 to 8 lower-case letters; default "key"
func WithClock(now func() time.Time) Option

// Create returns the key and the string a program sends, shown once.
func (s *Store) Create(ctx context.Context, owner auth.UserID, name string, scopes []string) (Key, string, error) // Deprecated (A46): CreateFor
// A46. CreateFor: scopes are declared permissions; nil or undeclared is ErrScope.
func (s *Store) CreateFor(ctx context.Context, owner auth.UserID, name string, perms []*access.Perm) (Key, string, error)
func (s *Store) Verify(ctx context.Context, presented string) (Key, error)
func (s *Store) Used(ctx context.Context, k Key) error
func (s *Store) Revoke(ctx context.Context, id string) error // any key: for an administrator
func (s *Store) RevokeOwned(ctx context.Context, owner auth.UserID, id string) error // owner's key only
func (s *Store) RevokeOwner(ctx context.Context, owner auth.UserID) (int, error)
func (s *Store) List(ctx context.Context, owner auth.UserID) ([]Key, error) // an owner is required
func (s *Store) ListAll(ctx context.Context) ([]Key, error)

var ErrInvalid, ErrScope, ErrName, ErrNotFound // the errors people see
```

`auth/apikey/apikeytest` has `New(tb, opts...) (*Store, *Clock)`: a store
over a temporary file and a clock a test moves.

### 4.14 Confirmations, PINs, session caps, sign-out and addresses (A34–A38)

neozp D18 (epistemer, 2026-12-11), for apps with a mobile client.
Everything here is additive ([ADR 0012](adr/0012-a34-a38.md)).

```go
// A34. A confirmation is a StepUp bound to a purpose, spent once.
// Confirm starts it; its Finish upgrades the session as a StepUp's does and
// leaves the session holding a confirmation of purpose. Spend uses it up.
func (a *Auth) Confirm(ctx context.Context, s *Session, purpose string) (Flow, error) // Deprecated (A45): ConfirmAct
func (a *Auth) Spend(ctx context.Context, s *Session, purpose string) error            // Deprecated (A45): SpendAct
// A45. An act is a kind of action a confirmation is for, declared once in
// code. Its name: 1 to 128 bytes of UTF-8, no space or control character;
// declaring one twice, or an invalid one, panics. The purpose is the name,
// then a space and detail when detail isn't "". An act DeclareAct didn't
// return is refused.
type Act struct{ /* unexported */ }
func DeclareAct(name string) *Act
func (act *Act) Name() string
func Acts() []*Act // every one declared, by name
func (a *Auth) ConfirmAct(ctx context.Context, s *Session, act *Act, detail string) (Flow, error)
func (a *Auth) SpendAct(ctx context.Context, s *Session, act *Act, detail string) error
// Flow gains:
//	Confirms string // the purpose a Confirm flow is for; "" in other flows
var ErrNotConfirmed // Forbidden: no live confirmation of this purpose

// A35. A PIN: digits that confirm a step-up on a signed-in session.
const MethodPIN = "pin"
func PIN(pin string) Proof
func NewPIN(pin string) FinishOption // Enroll of MethodPIN
func (a *Auth) PINState(ctx context.Context, id UserID) (PINInfo, error)
func (a *Auth) CheckPIN(pin string) error // A43: ErrPINWeak, as NewPIN's Finish judges it
type PINInfo struct {
	Set     bool      // the user has a PIN auth can check
	Locked  bool      // pin.tries wrong PINs in a row; a new PIN unlocks it
	Changed time.Time // when it was set; zero when none is
}
const MsgPINChanged MessageKind // a notice, as MsgPasswordChanged
var ErrPINRequired // Invalid: Finish of an Enroll of the PIN without NewPIN
var ErrPINWeak     // Invalid: not pin.length digits, or one digit or a run
var ErrPINLocked   // Forbidden: the PIN is locked; enroll a new one

// A36. A cap on a user's live sessions, and whether a sign-in's device is new.
// Flow gains:
//	NewDevice bool // a SignIn holding a first proof, from no device auth registered for the user
func (a *Auth) FlowSessions(ctx context.Context, token string) ([]Session, error)
func Replace(id SessionID) FinishOption // SignIn: end this session of the user's to make room
func Forget(id DeviceID) FinishOption   // A44: SignIn: forget this registered device of the user's, unless the new session uses it
var ErrSessionLimit // Conflict: the user holds session.max live sessions

// A41, A51. A step-up or confirmation of a bearer session that keeps its tokens.
func KeepTokens() FinishOption // StepUp, Confirm: Result.Access and Result.Refresh stay empty on a bearer session that was verified, or that this leaves unverified (A51); one that this verifies, and a cookie session, get new ones

// A37. Ends the bearer session a refresh token belongs to.
func (a *Auth) SignOutRefresh(ctx context.Context, refresh string) error

// A38. Proves control of an address that no user need hold.
const PurposeAddress Purpose
func (a *Auth) ProveAddress(ctx context.Context, ch Channel, address string) (Flow, error)
const MsgAddressCode MessageKind // its code; Message.User is ""
// Result gains, from the Finish of a ProveAddress flow:
//	Address string  // the address as ProveAddress was given it
//	Channel Channel
var ErrBadAddress // Invalid: empty, too long, or not of the channel's kind

// A42. Signs up a user new to auth from a ProveAddress flow that proved
// the user's own address: the first password and a verified session in one
// Finish. It needs NewPassword; NewPIN, RememberDevice and Remember apply.
func SignUp(id UserID, c Carrier) FinishOption // ProveAddress; any other flow ignores it
var ErrNotNew // Conflict: auth already holds something for the user (§5.16.26)
// ErrBadAddress also refuses a SignUp whose user's address on the channel isn't the proved one.
```

**Settings.** Four keys join §4.8, and a fifth with A52. `auth.Config` doesn't change: each is
an optional getter, which `New` uses when the config has it and checks
against its range. A config without it gets the default. `authschema`
declares them all, so a generated config has them.

| Key | Getter | Default | Range |
|---|---|---|---|
| `confirm.lifetime` | `AuthConfirmLifetime() time.Duration` | 2m | 30s to 15m |
| `pin.length` | `AuthPINLength() int` | 6 | 4 to 12 |
| `pin.tries` | `AuthPINTries() int` | 5 | 3 to 10 |
| `session.max` | `AuthSessionMax() int` | 0, no cap | 0 to 100 |
| `throttle.first` | `AuthThrottleFirst() time.Duration` | 1s | 1s to 24h |

### 4.15 `auth/approval` (A39)

A nested module, `github.com/epistemer/auth/approval`: an action that waits
for a second person. One person proposes, a different person approves or
rejects, and only an approval lets the app carry the action out. It runs in
the app's PostgreSQL transaction, not in auth's file, so an approval, the
change it lets through and the app's audit line commit or roll back
together. It imports no other part of auth.

```go
// Writes take the app's pgx.Tx; reads take a Querier (the tx, a pool, sqlc's DBTX).
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Recorder hears each proposal and decision in the same transaction, for the
// app's audit trail (neozp ADR 0003); its error fails the call.
type Recorder interface {
	Record(ctx context.Context, tx pgx.Tx, e Event) error
}

type EventKind string // its text is the audit trail's action
const (
	Proposed  EventKind = "approval.propose"
	Approved  EventKind = "approval.approve"
	Rejected  EventKind = "approval.reject"
	Withdrawn EventKind = "approval.withdraw" // rejected by whoever proposed
)

type Event struct {
	Kind     EventKind
	Proposal Proposal // as proposed, with its id
	By       Actor    // who proposed or decided
	Reason   string
	At       time.Time
}

type Actor struct{ Kind, ID string }   // who proposes or decides
type Subject struct{ Type, ID string } // what a proposal is about

type Proposal struct {
	ID      int64 // set by Propose
	Action  string
	Subject Subject
	Data    []byte // what the action needs when it is carried out
	By      Actor
	At      time.Time // set by Propose
}

var Schema string // the table, for one of the app's migrations

func New(opts ...Option) *Proposals
func WithClock(now func() time.Time) Option
func WithRecorder(r Recorder) Option

func (s *Proposals) Propose(ctx context.Context, tx pgx.Tx, p Proposal) (int64, error)
func (s *Proposals) Approve(ctx context.Context, tx pgx.Tx, id int64, by Actor) (Proposal, error)
func (s *Proposals) Reject(ctx context.Context, tx pgx.Tx, id int64, by Actor, reason string) (Proposal, error)
func (s *Proposals) Waiting(ctx context.Context, q Querier, subject Subject) ([]Proposal, error)
func (s *Proposals) Open(ctx context.Context, q Querier, except Actor, limit int) ([]Proposal, error)

var ErrSamePerson, ErrNotWaiting, ErrReason // the errors people see
```

Which actions need a second person, who may approve each, and whether an
approver must have proved who they are recently (a step-up, `auth.Within`)
are the app's, checked in the same transaction before `Approve`.


### 4.16 `auth/accesspg` (A40)

`auth/access` over the app's PostgreSQL, so that a change of power commits
with the app's own data ([ADR 0014](adr/0014-access-in-postgresql.md)).
Permissions are declared with `auth/access`; `Root`, `Group` and `GroupID`
are its.

```go
// In auth/access, for a second store (A40):
func (p *Perm) Level() auth.Level   // the level it asks of a session
func Lookup(key string) *Perm       // the handle declared with key, or nil

package accesspg // import "github.com/epistemer/auth/accesspg"

var Schema string   // the tables and root; the app applies it as a migration
var ErrSchema error // New's answer when the tables are missing or older

// Querier is a pgx.Tx, *pgxpool.Pool or *pgx.Conn.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type Option func(*Access)
func WithOwner(o access.Owner) Option

// A49: the app's own rule for root's last member, asked in place of the
// refusal, on the method's Querier, with root's row locked; leaving is root
// for Leave, every group of u's for RemoveUser.
type LastMember func(ctx context.Context, q Querier, u auth.UserID, leaving []access.GroupID) error
func WithLastMember(check LastMember) Option

func New(ctx context.Context, pool *pgxpool.Pool, opts ...Option) (*Access, error)

func (ac *Access) Can(p *access.Perm) auth.Requirement // reads through the pool
func (ac *Access) CanOn(p *access.Perm, res auth.Resource) auth.Requirement
func (ac *Access) Check(ctx context.Context, q Querier, id auth.UserID, p *access.Perm) error
func (ac *Access) CheckOn(ctx context.Context, q Querier, id auth.UserID, p *access.Perm, res auth.Resource) error

func (ac *Access) CreateGroup(ctx context.Context, q Querier, name string) (access.Group, error)
func (ac *Access) RenameGroup(ctx context.Context, q Querier, id access.GroupID, name string) error
func (ac *Access) DeleteGroup(ctx context.Context, q Querier, id access.GroupID) error
func (ac *Access) Grant(ctx context.Context, q Querier, id access.GroupID, p *access.Perm) error
func (ac *Access) Withdraw(ctx context.Context, q Querier, id access.GroupID, p *access.Perm) error
func (ac *Access) Join(ctx context.Context, q Querier, u auth.UserID, id access.GroupID) error
func (ac *Access) Leave(ctx context.Context, q Querier, u auth.UserID, id access.GroupID) error
func (ac *Access) RemoveUser(ctx context.Context, q Querier, u auth.UserID) error
func (ac *Access) Groups(ctx context.Context, q Querier) ([]access.Group, error)
func (ac *Access) GroupsOf(ctx context.Context, q Querier, u auth.UserID) ([]access.Group, error)
func (ac *Access) Members(ctx context.Context, q Querier, id access.GroupID) ([]auth.UserID, error)
func (ac *Access) Granted(ctx context.Context, q Querier, id access.GroupID) ([]*access.Perm, error)
func (ac *Access) Stale(ctx context.Context, q Querier) ([]string, error)

// A48: the Access as a guard asks it, outside the app's transactions.
type Pooled struct{ /* unexported */ }
func (ac *Access) Pooled() Pooled
func (p Pooled) Can(perm *access.Perm) auth.Requirement           // Access.Can
func (p Pooled) Check(ctx context.Context, id auth.UserID, perm *access.Perm) error // Access.Check on the pool
```

## 5. Rules

### 5.1 Flows

1. A flow is a record found by the SHA-256 of a 256-bit random token. It
   lives for `flow.lifetime`. A successful `Finish` deletes it; a `Finish`
   that fails, on a weak new password for example, leaves it.
2. Only `Finish` makes or upgrades a session. It succeeds when `Ready` is
   true, and `Ready` follows from the user's policy and §5.7.
3. `SignIn` and `Recover` return a flow for an unknown login exactly as for a
   known one. Before the first proof, `Offers` is the set `WithFirst` names,
   never the user's own. A `SignInWithout` flow answers alike whether or
   not the proof will name a user; before the first proof nothing in it
   depends on any account (A21).
4. A wrong password, an unknown login and a known user with no password do
   the same hashing work and return `ErrBadCredentials`.
5. `Challenge` reports success whether or not a message was sent: for an
   unknown login, a user with no address, a failed send, and a user past
   `code.hourly`. Before the first proof its `SentTo` is empty. What happened
   is an event, not something the client sees.
6. A disabled user is refused, with `ErrUserDisabled`, only after a correct
   first proof.
7. **`Recover`.** The first proof is the emailed or texted link or code. A
   user with an enrolled second factor must then prove it, or a recovery
   code; a second message to an address never counts (§5.7.2). `Finish` sets
   the new password and makes no session: the user signs in with it.
8. **`Accept`.** Holding the invitation is the first proof, and the only one
   unless the user has an enrolled second factor (rule 7). `Finish` sets the
   password and makes no session.
9. **Changing factors.** `Enroll` and `RemoveFactor` need a verified session
   and a proof made within `fresh.window`. For a user with an enrolled second
   factor, that proof must be of a second method: a device and a password
   alone don't count. For a user with none, a proof of the first method is
   enough to enroll the first. `Enroll` then needs proof of the new factor
   before it is stored. With `ReplaceFactors()` its `Finish` also removes the
   user's other factors of the same method, in the transaction that stores
   the new one: a refused or failed `Finish` removes none, and an old one
   never outlives the new (A50). Each removal is a `factor.removed` event
   with reason `replaced`; the recovery codes stay. A method at its limit
   refuses the `Enroll` as before. Where the policy has `AllowUnverified`
   and `ChangeUnverified`, an unverified session may change the password or
   the PIN, with the same fresh proof as a verified one (A51); a factor or an
   identity never.
10. Finishing `Recover`, or changing a password, ends all the user's sessions
    but the one that made the change, forgets their devices, and sends
    `MsgPasswordChanged`. Adding and removing a factor send `MsgFactorAdded`
    and `MsgFactorRemoved`.
11. A flow token is a secret for its lifetime: whoever holds a ready flow can
    finish it. `Flow.Write` keeps it in the cookie `__Host-flow` (`Secure`,
    `HttpOnly`, `SameSite=Lax`); an app keeps it in memory.
12. A flow started from a session (`StepUp`, `Enroll`) is bound to that
    session and can only be finished for it. `Challenge` and `Prove` refuse
    a request made by another session with `ErrFlowExpired`, as `Finish`
    does, so another session can't add a proof (a code, a provider's
    identity) to a flow it can't finish *(A30)*. An `Enroll` flow's proofs
    bring in a new credential, so `Challenge` and `Prove` of one need the
    session too (`ErrNoSession`); a `StepUp` flow's proofs are the user's own
    factors, and a request with no session may still `Prove` one, as before.
    `Finish` needs the session, and the flow dies with it. A session remembers its carrier, and `Finish` answers
    through the same one.

### 5.2 Passwords

1. argon2id, stored as a PHC string with its parameters. A hash made with
   other parameters is replaced at the next successful sign-in.
2. Concurrent hashes are bounded by `password.concurrency`. Requests beyond
   it wait; a request whose context ends while waiting is refused.
3. The password is normalized to NFKC and never trimmed. Input over 1024
   bytes is `ErrPasswordTooLong`. Nothing is truncated.
4. `CheckPassword` is the one judge of a new password, and every path that
   sets one calls it. It checks, in order: the length; the login, the
   user's name, the parts of their addresses, the issuer and the caller's
   hints; a password that is one trivial pattern as a whole; and zxcvbn's
   estimate of its guesses, over the embedded lists and the hints, whose
   score must reach `password.min_score` (A3, ADR 0006).
   *(A54)* `HashPassword` calls it with the hints that the app gives, and
   `SetHashedPassword` refuses a password that wasn't judged against the name
   and every address that the Directory gives for the user, compared as
   judging reads them, without case, width, the space around them or what is
   past 1024 bytes: a phone number in groups is judged by its groups, so the
   app gives it as the Directory does. It refuses one that was judged before
   the length, the score or the issuer changed to ask for more, one of another
   `Auth`, and one that another user has already, whose salt they would share.
   A second call for the same user is a retry, and is let through.
5. There are no rules about character classes, and no expiry by age.

### 5.3 Codes and links

1. A code is `code.length` decimal digits drawn uniformly from `crypto/rand`.
2. It is stored as HMAC-SHA256, under a derived key, over the flow, the
   purpose, the method and the code.
3. It is valid for one flow, for `code.lifetime`. A flow has one live code
   per method; a new one cancels the old.
4. A try is counted before the code is compared: one write transaction adds
   one to the code's tries and refuses when that passes `code.tries`. Any
   number of concurrent guesses get `code.tries` between them, and then the
   code is burnt.
5. Another code can be asked for after `code.resend`, and at most
   `code.hourly` are sent per user and per address in an hour. Past either
   limit nothing is sent, and `Challenge` answers as it always does (§5.1.5).
6. A link or an invitation carries a 256-bit token, stored as SHA-256. It is
   spent by the `Finish` of its flow, not by `Follow` or `Accept`, which may
   run more than once. Each use of a recovery link or an invitation has a flow
   of its own, so a second factor is proved by whoever finishes *(A59)*; the
   first use ends the flow that asked for the link, and the `Finish` of one
   refuses the others (`ErrNotReady`). They return the same `ErrBadCode` for a
   wrong, spent and expired one. *(A29, neozp D10)* They write the store, so an app calls
   them only in a POST: the link's GET renders a page with a POST form
   holding the link in a hidden field, sent with `Cache-Control: no-store`
   and `Referrer-Policy: no-referrer`, and writes nothing and sets no
   cookie. A wrong, spent or expired link is found in a read transaction,
   without taking the store's write lock.
7. Codes and tokens are compared in constant time.
8. *(A55)* **A code, a link or an invitation counts only while the address it
   was sent to is the user's.** What the `Directory` gives is asked again when
   the code matched, when a link or an invitation is used, at every later step
   of the flow, and once more after a new password was hashed. The address is
   compared folded, so the same one written another way is no change, and by
   channel, so a changed phone leaves a code sent to the email good. An
   invitation counts while its address is either of the user's two; one made
   for a user with no address was sent nowhere, and stands.
   - The refusal says nothing: `ErrBadCode`, as for an expired one, and for a
     flow already past its code `ErrFlowExpired`, as for a flow that expired. It
     sets no password and makes no session. The event is `proof.refused`, reason
     `address_changed`. A wrong code asks the `Directory` nothing, so §5.1.3
     holds.
   - A code or a link whose record names no address is refused. No release has
     written one: this is for a store that something else changed.
   - A session is not a code: one that a code to the old address signed in lives
     on, until `AddressChanged` or `RevokeUser`.
   - A `ProveAddress` flow has no user, and a module's proof names an address of
     its provider's: this rule reads neither.
9. *(A55)* **`AddressChanged(ctx, id, keep)`**, in one transaction, ends the
   user's sessions but `keep`, forgets their devices, and cancels every flow,
   link and invitation that names them, on both channels, whichever changed, and
   `keep`'s own flows too. `keep` stays as it is: its tokens, its level, and what
   it proved with its time, so a change of PIN right after needs no second proof.
   An empty `keep`, or one that isn't the user's, keeps none. The password,
   factors, PIN and identities stay. It sends nothing: auth knows the new address
   alone. It records `session.ended` for each session and `device.removed` for
   each device, with reason `address_changed`, and one `address.changed`.
   - The app commits the new address first, then calls it, since auth's store
     never joins the app's transaction. Called before the commit, it leaves the
     old address's holder able to prove a code and finish before the commit, and
     to keep that session. A second call does no harm, so an app that can't risk
     stopping between the two calls it last in its transaction and again after
     the commit.
   - A `Finish` beside it either comes first, as if a moment before the change,
     and its session ends with the others, or finds its flow gone. A password
     that came first stays.

### 5.4 Authenticator apps and recovery codes

1. TOTP per RFC 6238 as authenticator apps implement it: HMAC-SHA1, six
   digits, thirty-second steps.
2. A code from the step before or after the current one is accepted. The
   last accepted step is stored, and a code for that step or an earlier one
   is refused. The comparison and the update are one write transaction, so
   one code can't be accepted twice by concurrent requests.
3. The secret is 160 random bits, encrypted at rest with AES-256-GCM under a
   derived key, with the user's ID as additional data.
4. The factor is stored only after `Prove` accepts one code for it.
5. Wrong codes count toward throttling like wrong passwords.
6. Ten recovery codes are made when a user's first second factor is
   enrolled. Each is sixteen base32 characters (80 bits), stored as SHA-256,
   used once. They don't depend on the master secret, so rotating it never
   loses them. A new set cancels the old. A recovery code counts as a second
   proof.

### 5.5 Methods from modules

1. A method's proof counts as two factors only when its `MethodResult` says
   `Verified`.
2. An identity is found by its key alone. Nothing is ever linked by matching
   an email address.
3. A proof that names a user other than the flow's is refused.
4. A credential whose key already belongs to another user is not stored.
5. Each module has a section of its own: passkeys §5.13 (A21), OpenID
   Connect §5.14 (A25). An app learns of an `Unlinked` identity through
   `Flow.Unlinked` and links it with `Link` (§5.14.7).

Rules 6–11 were added by A21. They hold for every module method; §5.13 and
the OIDC section add their own.

6. **Order.** `Prove` with a module's proof:
   (a) without counting anything: a flow that is gone is
   `ErrFlowExpired`; a method past rule 9's caps is
   `ErrMethodUnavailable`; a flow with no state for the method is
   `ErrBadCredentials` (reason `no_challenge`);
   (b) the attempt is counted (rule 9), or refused with
   `ErrTooManyAttempts`, leaving the state;
   (c) `Verify` runs on the state;
   (d) one write transaction takes the state from the flow; if it was
   replaced or used meanwhile, or the flow went, the proof is refused
   (`no_challenge`, or `ErrFlowExpired` with the count taken back, A20);
   on `Verify`'s own failure the count is taken back and that error
   returned;
   (e) in the same transaction, a refusal by `Verify`, or by rules 3, 7,
   8 and, in an `Enroll`, 10, is `ErrBadCredentials`, records
   `proof.refused` with its reason, and counts toward rule 9's cap;
   (f) then the flow's own checks answer as for any proof:
   `ErrUserDisabled` (§5.1.6; nothing about the credential is updated),
   `ErrFlowExpired` (A20), `ErrCannotVerify` (§5.7.4);
   (g) otherwise the proof is recorded. Outside an `Enroll` the
   credential's update is written with it. In an `Enroll` the new
   credential is kept in the flow until `Finish` stores it (§5.1.9),
   under the label `Finish` is given (`FactorLabel`).
7. A proof that names a user when the flow knew none sets the flow's
   user. One that names a user when the login didn't resolve is refused
   (rule 3).
8. **The credential used is checked.** Outside an `Enroll`, the
   `MethodResult.Credential` of an accepted proof must be one that
   `Find`, `Lookup` or `Credentials` handed to `Verify`, by its key, and
   the store must still hold it, with the data handed out, in the
   transaction of rule 6; else the proof is refused (reason `changed`).
   Other credentials the user holds aren't checked: removing one in
   another tab doesn't refuse a proof by another.
   (A25) outside an `Enroll`, an `Unlinked` result's `Credential` is a
   new one, kept in the flow (sealed, as an enrollment's) until `Link`
   stores it, checking rule 10 there. In an `Enroll` the method leaves
   `User` empty, so an identity someone holds is rule 10's `duplicate`
   for everyone.
9. **Throttling.** A method that implements `AddressOnly` and answers true
   counts its attempts toward the address's counter alone, or a trusted
   device's pair counter (§5.8.6) (A25); others count toward the address's
   counter and the pair's and user's counters of a kind of the method's own
   (A20). §5.8.6 holds
   as for any proof. A flow takes at most ten `Challenge`s and five
   refused proofs per module method; past either, the method is
   `ErrMethodUnavailable` in that flow.
10. **Enrolling.** `Prove` in an `Enroll` refuses a credential whose key
    anyone holds already, the same user included (reason `duplicate`),
    and `Finish` checks it again in its transaction, with any limit the
    method's section sets on how many a user holds. A `Finish` refused
    for either is `ErrBadCredentials`, records `factor.refused` with the
    reason, drops the pending credential and its proof, and leaves the
    flow, which isn't `Ready` and offers the method again.
11. Whether a module's credential is an enrolled factor (§5.7.2) is its
    section's to say. A passkey is one (§5.13.12).

### 5.6 Sessions and tokens

1. Session, refresh, device, flow and link tokens are 256 random bits. Only
   their SHA-256 is stored. A refresh token names its session as well *(A58)*.
2. A session ends at its idle lifetime (`session.idle`, or
   `session.remembered_idle` with `Remember`) or at `session.lifetime`,
   whichever comes first. `Seen` is written at most once a minute.
3. A session's token is replaced when its privilege changes: at `Finish` of
   a `StepUp`, and at every `Refresh`. `SignIn` never continues a session the
   request already carries. A session also has a generation number, which a
   `StepUp` raises.
4. **Cookie carrier.** The cookie is `__Host-session`: `Secure`, `HttpOnly`,
   `SameSite=Lax`, path `/`. With `cookie.insecure` it loses the prefix and
   `Secure`, and `New` logs a warning.
5. **Access token.** A JWT whose header is exactly
   `{"alg":"HS256","typ":"at+jwt"}`. Its claims are `iss`, `aud` (both the
   issuer), `sub`, `sid`, `gen` (the session's generation), `iat`, `exp` and
   `app` (the app's claims).
6. Verifying an access token compares the header's bytes, checks the
   signature in constant time, checks `exp`, `iss` and `aud`, then reads the
   session `sid` names. The token is refused unless that session is live,
   belongs to `sub` and has the generation `gen`. Whether the request is
   verified comes from the session, never from the token. So an access token
   issued before a step-up stops working at the step-up.
7. An access token issued before a `Refresh` or a `Reissue` keeps working
   until its `exp`, with the claims it was issued with. Claims are a display
   cache (rule 9), and requests already in flight shouldn't fail.
8. **Refresh token.** Opaque. `Refresh` replaces it and recomputes the
   claims. Presenting a replaced one ends the session and records
   `refresh.reused`. The exception is a client that never got the answer:
   for `refresh.grace` after a replacement, the replaced token returns the
   same successor. The successor is kept that long encrypted under a key
   derived from the replaced token, so the store alone can't produce it.
   *(A58)* Refresh keeps two records a session, whatever its age, and knows a
   replaced token however old it is
   ([ADR 0015](adr/0015-refresh-tokens-name-their-session.md)).
9. Claims are JSON values. Auth doesn't interpret them. They are a display
   cache: a decision about money reads the ledger.
10. `Finish`, `Refresh` and `Reissue` refuse a disabled user. The app ends a
    user's live sessions with `RevokeUser`, which also ends sign-ins that are
    under way *(A59)*.
11. With the cookie carrier, `Session.Claims` is what `Claimer` returned at
    `Finish` or at the last `Reissue`.

### 5.7 Verified sessions and devices

1. A session is **verified** when its flow proved a first method and one of:
   a second method; a method whose result is `Verified`; or, when the policy
   has `TrustDevices`, a registered device of that user.
2. The second methods are the user's enrolled factors (TOTP, and later a
   passkey) and a recovery code. A user with no enrolled factor has the code
   sent to an address instead, when the `Directory` returns one. Once a factor
   is enrolled, a code sent to an address is no longer a second proof for that
   user: a mailbox must not be a way around an authenticator. Two proofs that
   reach the user through one address count as one, and so do two of one
   method, such as a code to an address before it changed and one after
   *(A55)*; a proof with an `Address` (an identity's verified email) counts as
   one that came through that address (A25).
3. `Ready` is true when the session would be verified, or when the policy
   has `AllowUnverified` and the first method is proven.
4. When the policy needs verification and the user has no second method,
   `Prove` returns `ErrCannotVerify`.
5. `RememberDevice` registers a device only in a flow that proved a second
   method. The token lives for `device.lifetime`. It is replaced by the
   `Finish` of a sign-in that used it, and by nothing earlier, so an
   abandoned flow costs the user nothing. `Result` carries the new one.
6. A device token verifies only for the user it was issued to. An unknown or
   expired one changes nothing and reveals nothing.
7. `Finish` of a `StepUp` turns the session verified in place and replaces
   its token. *(A57)* A session keeps one proof a method, the newest; a proof
   that says `Verified` is kept apart from one of that method that doesn't.
8. A device seen for the first time sends `MsgNewDevice`. A device's label is
   cleaned as a factor's is, and a client's name is cut at 256 bytes, without
   control characters *(A57)*.
9. `Within(d)` is met by a proof of any method no older than `d`. A device
   never meets it.

### 5.8 Throttling

1. Three counters: per user, per client address, per pair. For a login that
   resolves, the key is the user's ID; otherwise it is the login normalized
   (NFKC, lower case, no surrounding space), so spelling a login differently
   buys no extra tries, and an unknown login is counted like a known one.
   *(A56)* A try at a code sent to an address is bounded by the code
   (`code.tries`), its sends (`code.hourly`), the client address and the pair,
   and no longer by a counter of the user's. A proof that had no code to
   compare isn't counted.
2. After `throttle.free` failures, each further failure doubles a wait that
   starts at `throttle.first`, one second by default, and stops at
   `throttle.ceiling`, also when `throttle.first` is longer. Where the two are
   equal there is one wait. An
   address's wait always starts at one second: many people can share an
   address, behind a carrier's NAT, and one who fails would keep the rest
   out (A52).
3. **An attempt is counted before it is checked.** One write transaction
   refuses the attempt if any counter is in a wait, and otherwise adds one
   to each. Only then is the proof verified. Concurrent attempts therefore
   can't all read "no failures yet": the transaction orders them. A
   refused attempt changes no counter: it costs no hash and is no guess,
   and counting it would let an address already in a wait push other
   users' counters (A7).
4. A refused attempt returns `ErrTooManyAttempts` and does no hashing.
5. A success clears the pair's counter and the user's. A counter with no
   attempt for `throttle.window` starts again from zero; the address's
   counter only ever clears that way.
6. A request that presents a registered device of that user is held to the
   pair's counter only. So a stranger failing against an account can't keep
   its owner out of a device they have used before.
7. There is no permanent lockout. What remains: a user with no registered
   device can be slowed, up to the ceiling, by someone who keeps failing
   against their login from many addresses. That is the price of bounding
   distributed guessing of a password or a second factor, and the README says
   so.
8. Counters are written with `Batch` ([ADR 0002](adr/0002-throttle-writes.md)).
9. The client address is `WithClientAddr`'s answer, or the connection's peer
   address without it. A request with no address is throttled per user
   only, and a code sent to an address by its own tries and sends (A56).

### 5.9 CSRF

1. `Load` with the cookie carrier checks every request with
   `http.CrossOriginProtection`, with `trusted_origins` added, unless the
   request carries an `Authorization: Bearer` header. A request without a
   session is checked too: that is what stops a forged sign-in.
2. A request with a bearer token isn't checked: a browser doesn't attach one
   by itself.
3. So every route that starts or continues a flow in a browser goes through
   `Load(auth.Cookie())`, the sign-in page included.
4. The app must not change state on `GET`, `HEAD` or `OPTIONS` (neozp D9).
   `Follow` and `Accept` belong in a POST (§5.3.6, A29). The one exception
   is an OIDC callback, which finishes on its GET what the protocol
   finishes there (§5.14, neozp D10).

### 5.10 Permissions

1. A permission's key is permanent. Declaring one registers the i18n key
   `permission.<key>` with its text. Two declarations of one key panic.
2. A user holds a permission when a group they belong to was granted it.
3. `Can(p)` needs a session, the level `p` declares, and the permission. It
   returns `ErrNoSession`, `ErrNotVerified` or `ErrForbidden`.
4. `root` holds every declared permission. It can't be deleted or renamed,
   and its last member can't leave or be removed by `RemoveUser`, unless an
   `accesspg` app passed `WithLastMember` (rule 15, A49).
5. A grant whose key is no longer declared is ignored by checks, listed by
   `Stale` and never deleted by the package.
6. `Require` answers `ErrNoSession` with 401 and the others with 403, through
   `WithReject` when the app set one.
7. *(A31)* A `ScopedPermission` is about one kind of resource. `Can(p)` and
   `Check` ask only that the user holds it. `CanOn(p, res)` and `CheckOn` ask
   that, and that the app's `Owner` names the user as `res`'s owner. For a
   permission that isn't scoped they are `Can` and `Check`: `res` isn't
   asked about.
8. *(A31)* A scoped check is exact. `ErrForbidden` when `Owner` names no one
   or another user, when `res.ID` is empty or holds a zero byte, and for
   `root`, which holds the permission and owns nothing; an `Owner` that
   returns an error has that error returned as it is, so an outage is not a
   refusal. auth stores no ownership: the app's `Owner` is the one source.
9. *(A31)* `CanOn` and `CheckOn` panic when `p` is scoped to another kind than
   `res.Kind` or when `New` was given no `WithOwner`, before anything else is
   asked, so a mistake shows the first time a route runs, for any user. A
   resource id is refused (`ErrForbidden`) when it is empty, longer than 256
   bytes, not UTF-8 or holds a control character.
10. *(A31)* The check is not a lock. `Owner` is asked once and the handler
   then acts: it reads the id the way `Owner` did, and a write names the owner
   in its own condition, so a talk handed to someone else in between isn't
   overwritten. `Owner` answers `("", nil)` for an id it can't read or doesn't
   know and returns an error only for an outage.
11. *(A40)* `auth/accesspg` keeps rules 1–10 over the app's PostgreSQL. Each
   method runs on the `Querier` it is given, so a write in the app's
   transaction commits or rolls back with it, and a `Check` in it sees its
   own uncommitted changes. A write of several statements given the pool or
   a connection runs them in a transaction of its own, so its locks hold to
   its end.
12. *(A40)* A refusal of `accesspg` runs no statement that fails: a missing
   group, root's last member, an undeclared permission, a group name or id
   with a zero byte or not UTF-8, and a user id that is empty, has a zero
   byte or isn't UTF-8, are answered before any such statement, so the
   caller's transaction stays usable.
13. *(A40)* Root keeps a member under concurrency. A removal from root writes
   root's row before it counts, so of two transactions racing to take root's
   last two members, the second waits and is refused under read committed,
   or fails with a serialization error under repeatable read.
14. *(A40)* A write that needs a group (`Grant`, `Withdraw`, `Join`, `Leave`)
   holds a key share of its row, so a concurrent `DeleteGroup` waits for it,
   or the write finds no group; it never fails on the foreign key. Reads take
   no lock and run in a read-only transaction.
15. *(A49)* An `accesspg` app that keeps somebody in charge by a rule of its
   own passes `WithLastMember(check)`. When the user `Leave` takes out of
   root, or `RemoveUser` takes out of every group, is root's last member,
   and only then, the method calls `check(ctx, q, u, leaving)` on its own
   `Querier` and transaction, with root's row written as rule 13 says,
   before anything changes, in place of the refusal. `leaving` is root
   alone for `Leave` and every group the user is in for `RemoveUser`, so the
   check judges the rule as it will be. `nil` lets the user go and root may
   be left empty; an error refuses, is returned unchanged, and nothing
   changes. A `Join` to root writes root's row too, so a removal racing it
   counts the new member. Any other change that could break the app's rule
   (another group, a grant, a disabled user still in root) is the app's to
   check on its own path; to keep such a rule under concurrency it uses
   `SERIALIZABLE` transactions, or its own lock taken in one order before
   every `accesspg` write on its `pgx.Tx`, never inside the check. Root still
   can't be deleted or renamed. A nil check is no option. `auth/access` in
   bbolt is unchanged.

### 5.11 Events

1. Every decision records one event: a flow started, a proof accepted or
   refused, a message sent or not, a session made, upgraded, refreshed or
   ended, a factor or device added or removed, a permission or membership
   changed.
2. Kinds are dotted lowercase strings and are permanent.
3. An event never holds a password, a code, a token or a key. `Reason` is a
   fixed word, never a value from the request.
4. Without `WithRecorder`, events go to `log/slog`.

### 5.12 Keys

1. HKDF-SHA256 derives, from the master secret, one key each for code HMACs,
   token signing and encryption at rest (A1).
2. With `secret_previous` set, its keys are also tried for verifying and
   decrypting. New material uses `secret` only.
3. Only authenticator secrets outlive a rotation under the old key. `Rekey`
   re-encrypts every one under `secret`, and one is re-encrypted whenever it
   is used. `secret_previous` can be dropped once `Rekey` has run; `New`
   logs how many records still need it.
4. Codes, links and access tokens are short-lived, and recovery codes and
   stored tokens don't use the secret, so nothing else is lost.
5. `New` refuses a secret under 32 bytes.

### 5.13 Passkeys (A21)

1. WebAuthn Level 3 through go-webauthn (ADR 0008). The relying party ID is
   `auth.passkey.domain`, its name `auth.issuer`. An origin must equal one
   of `auth.passkey.origins`, or `https://<domain>` when it is empty;
   with the domain `localhost` the origins are required, since its port
   is the app's. A
   response with `crossOrigin: true` is refused (reason `cross_origin`),
   whatever the library allows.
2. Registration asks for a discoverable credential, user verification,
   attestation `none`, and the algorithms ES256, EdDSA and RS256. The user
   handle is the `UserID`'s bytes; the user's name and display name are
   `User.Name`, and an empty `Name` is the method's own failure. The
   user's passkeys are listed as `excludeCredentials`; a user with 20 is
   refused another: `ErrMethodUnavailable` at `Enroll`, and at `Finish`
   by rule 10 of §5.5, so concurrent enrollments can't pass it. The response's
   algorithm must be one of the three (reason `algorithm`). An
   attestation statement the library can't verify is refused (reason
   `attestation`); one it verifies decides nothing.
3. An assertion asks for user verification. Before a flow's first proof
   (§4.9) it names no credential; after it, it lists the user's passkeys
   with their transports.
4. The credential is found by its ID through `Find`, never by its user
   handle. When the options named no credential the response must carry
   a user handle, and whenever it carries one it must equal the
   credential's owner (reason `user_handle`). The ceremony type, the
   challenge, the origin, the relying party ID hash and the signature are
   checked as WebAuthn §7 says.
5. Every ceremony needs the user-present and user-verified flags (reason
   `flags`). Every accepted proof is `Verified` (§5.5.1).
6. **Counter.** When the stored counter or the presented one is above
   zero, the presented one must be greater than the stored one, or the
   proof is refused (reason `counter`) and the stored one kept. Two zeros
   pass. The presented one is stored.
7. **Backup flags.** Backup-eligible is fixed at registration; an
   assertion that differs is refused (reason `backup_flags`). Backup
   state without backup eligibility is refused in either ceremony
   (reason `backup_flags`). Backup state is stored as last seen.
8. **Limits.** Options expire five minutes after `Start`, by
   `MethodInput.Now` (reason `expired`). A response over 64 KiB is
   refused before it is parsed, and one that doesn't parse, a credential
   ID that is empty or over 1023 bytes, or a ceremony of the wrong kind
   is `malformed`. Only the transports WebAuthn names are kept, at most
   eight.
9. **State.** The flow keeps the challenge, the ceremony, the expiry and
   the user's ID; never the credential list, which rule 8 of §5.5 checks
   against the store instead.
10. **Record.** `Credential.Data` is the module's own protobuf record,
    with a version: the public key, the algorithm, the counter, both
    backup flags, the transports, the AAGUID and the attestation format.
    Nothing in it is a secret. Its `Key` is the credential ID.
11. **Throttling.** A passkey proves a signature over a challenge the
    server made, so there is nothing to guess: its attempts count toward
    the address's counter only, never the user's, which would let a
    stranger lock a user's passkeys from many addresses. A request that
    presents a registered device is held to that device's pair counter
    of kind `passkey` instead (§5.8.6), so a user's own device signs in
    behind an address in a wait, with `SignInWithout` too. The per-flow
    caps of §5.5.9 hold.
12. A passkey the user holds is an enrolled second factor (§5.7.2): it is
    offered as a second method, it stops a code to an address counting as
    one (A20), the first one brings recovery codes (A17), and `Factors`,
    `RemoveFactor`, `ResetFactors` and `DeleteUser` treat it as any
    factor. A passkey proof is a second method for §5.1.9 and §5.7.5, and
    meets `Within`. A passkey's label is `FactorLabel`'s, cut at 64
    characters (runes), or "Passkey".
13. **Refusals** give `Refuse` one of: `origin`, `cross_origin`, `rp`,
    `challenge`, `expired`, `signature`, `flags`, `counter`,
    `backup_flags`, `algorithm`, `attestation`, `unknown_credential`,
    `user_handle`, `malformed`. The engine adds `changed`, `duplicate`,
    `user_mismatch` (rule 3 of §5.5) and `no_challenge`. No library error
    text reaches an error the module returns, a log line or an event, in a
    refusal or a failure of its own. No event holds the
    response, the challenge, a credential ID or a key.

14. *(A32)* `Script` is the page's half of §5.13: it makes the
    three WebAuthn calls, with `fetch` and `navigator.credentials`, and writes
    server text only with `textContent`. A button with `data-passkey-signin`
    or `data-passkey-prove` holds `"<options url>|<prove url>"`, the app's
    routes, which answer JSON to a POST with the session's cookies: the
    options route `{"options": …}` (what `Challenge` returned), the prove
    route `{"next": url}` or `{"error": text}` with a non-2xx status. A form
    with `data-passkey-add` and `data-finish="<url>"` POSTs to its action,
    which answers `{"options": …}` or `{"stale": true, "next": url}` when a
    step-up is needed first, then to `data-finish` with the form's `label` as
    `?label=`, which answers `{"recovery_codes": […]}` or `{"next": url}`.
    A `[data-passkey-status]` inside the nearest `[data-passkey]` shows an
    error. Every request carries `X-Passkey: 1`, which a cross-origin page can't
    send without a CORS preflight, so a route may require it as its CSRF
    check; every address, in a data attribute or an answer, must be an http(s)
    address of the page's own origin, or the call stops with an error and
    nothing is sent or followed; a second click or submit while a call is
    under way does nothing. The file's opening comment holds this contract.

### 5.14 OpenID Connect (A25)

*(A29, neozp D10)* The callback is D9's one exception: it may finish on
its GET what the protocol finishes there (the proof, `Link` for a new
identity, a second factor, the session). The handler sets
`Cache-Control: no-store` and `Referrer-Policy: no-referrer` before it
proves anything.

1. **Flow.** The authorization code flow with PKCE. `Challenge` makes
   `state`, `nonce` and the code verifier, 32 random bytes each, base64url
   without padding (43 characters), keeps them with an expiry of ten
   minutes (by `MethodInput.Now`) in the method's state, and returns the
   authorization URL with `response_type=code`, the client ID, the
   redirect URL, the scopes (`openid` always), `state`, `nonce`, the code
   challenge and `code_challenge_method=S256`; with `two_factors`, also
   `max_age=300` (§5.14.9).
2. **Discovery** runs when `Start` or `Verify` first needs it, once at a
   time (concurrent callers wait for one fetch), and only a success is
   cached. The document's `issuer` must equal the configured one, and its
   authorization, token and key-set endpoints must be absolute https URLs
   with no user (http on localhost when the issuer is). Discovery, key-set
   fetches and the exchange share one HTTP client: a 10-second timeout, no
   redirects, responses cut at 1 MiB. A failure to reach the provider, an
   HTTP 5xx or 429, and a refused client (`invalid_client`) are the
   method's own failures, which take back the attempt's count (§5.5.6).
3. **The callback**, checked in this order: over 8 KiB of query (keys and
   values counted) is `malformed`; so is a parameter given twice, and
   both or neither of `code` and `error`; options past ten minutes are
   `expired`; `state` must equal the flow's, compared in constant time
   (`state`); an `iss` parameter must equal the issuer, and is required
   when discovery says the provider sends one (RFC 9207) (`issuer`); then
   an `error` parameter is refused (`provider_error`), its text in no
   error, event or log.
4. **The exchange.** The code is exchanged with the verifier, and the
   client secret when set (in the request body for a public client). A
   refusal of the grant (HTTP 400) is reason `exchange`.
5. **The ID token** is checked by go-oidc against the clock of
   `MethodInput.Now`: signature by the provider's keys (RS256 with keys of
   2048 to 4096 bits, or ES256), `iss`, `aud` containing the client ID,
   `exp`. Then: `nonce` equals the flow's (`nonce`); `azp`, whenever
   present, equals the client ID, and is required when `aud` has several
   values (`audience`); `iat` is present and not more than a minute ahead;
   with `two_factors`, `auth_time` is present and within the last five
   minutes (`token`); `sub` is 1 to 255 bytes with no control character
   (`malformed`). Any other failure is reason `token`.
6. **The identity** is the issuer and the subject; the credential's key is
   `issuer \0 subject` (at most 1023 bytes, as §4.11's 767-byte issuer
   ensures). It is found through `Find`, never by email or any other claim
   (§5.5.2). Found, it names its user (rules 3 and 7 of §5.5).
7. **Unlinked.** Not found, in a flow started by `SignInWithout`, the
   method returns `Unlinked`; `Prove` keeps the identity and its
   credential in the flow and returns the flow with `Unlinked` set,
   `Ready` false and no offers. In any other flow it is refused
   (`unlinked`). `Link` stores the identity for the user named, and
   records the proof, in one transaction, if the user is one the
   `Directory` knows who is new to auth: no password, no credential, no
   recovery codes, no device, no session it hasn't ended (an expired one
   included), no invitation or recovery under way; else `ErrBadCredentials` (reason
   `not_new`) and nothing is stored. A recovery counts as under way only once its
   first proof is made *(A59)*. An identity linked meanwhile is
   `duplicate`. The rule stops an app's sign-up from linking an identity
   to an account it found by email; it can't stop one that names an
   account it pre-provisioned, so `Link` must name a user created for
   this identity, in this request.
8. **Data.** `Credential.Data` is the module's protobuf record, with a
   version: the issuer, the subject, the email and whether it was
   verified, as last seen; rewritten only when they change. The label is
   the email when given, else the provider, cleaned as any label (A22),
   and kept once set. Nothing in it is a secret. Provider tokens are
   discarded. The proof prints as its method.
9. **Factors.** A provider's proof is `Verified` when `two_factors` is
   set, else one factor; `amr` is not read. With `two_factors` the
   request asks for a sign-in no older than five minutes and the token
   must show one (rule 5), so a stale session at the provider can't meet
   `Within`. An identity is no second factor (§5.7.2): it is offered only
   as a first proof, never in a step-up, a recovery or an invitation.
   Its `Address` is its email when `email_verified` is true (D45).
10. **Throttling.** The method implements `AddressOnly` (§5.5.9). The
    address counter is the one passwords share: callers behind one
    address share its waits, as for passwords (A20).
11. **Unlink** refuses a user's last way in: no password, no passkey and
    no other identity left (`ErrMethodUnavailable`).
12. **Refusals** give `Refuse` one of: `provider_error`, `state`,
    `issuer`, `expired`, `exchange`, `nonce`, `audience`, `token`,
    `unlinked`, `malformed`. The engine adds `not_new` and §5.5's. No
    provider or library text, code, token or claim reaches an error, an
    event or a log.

### 5.15 API keys (A33)

1. A key is `<prefix>_<id>_<secret>`: `id` is 8 characters of lower-case
   base32, public, and names the record; `secret` is 43 characters of
   base64url, 256 random bits. The prefix is the app's (`WithPrefix`), so a
   leaked key says whose it is.
2. Only the SHA-256 of the secret is stored, in a protobuf record in the
   top-level bucket `auth_apikey`. The key is returned by `Create`, once; no
   method gives it back.
3. `Verify` returns `ErrInvalid` for another prefix, a malformed key, an
   unknown id, a wrong secret and a revoked key, alike. The hashes are
   compared in constant time, and an unknown id costs the same comparison as
   a wrong secret. A store that cannot answer returns its own error, which
   is not `ErrInvalid`, so the app answers 503 and not 401.
4. `Verify` writes nothing. `Used` records a use at most once a minute per
   key; a failed write refuses nothing.
5. A key is never stronger than its owner: `Key.Can(ctx, ac, p)` needs the
   key's scopes to name `p` and the owner to hold `p` at that moment, so a
   permission withdrawn from the owner leaves the key without it, and a
   revoked key holds nothing.
6. `Revoke` ends a key once (`ErrNotFound` for one gone, already ended or
   with a malformed id); it takes no owner, so it is for code that has decided
   the caller may end any key. `RevokeOwned` ends a key only if it is the
   owner's, and answers `ErrNotFound` for another's. A revoked key stays in
   `List` with its time. `RevokeOwner` ends every live key of a user, for when
   the user is deleted or disabled. `List` and `RevokeOwner` refuse an empty
   owner, so a request with no user can't list everyone's keys or end none by
   mistake; `ListAll` is the administrator's.
6a. A name or a scope is UTF-8 without a control character; a name is 1 to
   100 bytes, a scope 1 to 200, and there are at most 64 scopes.
7. A key is a bearer secret and reaches no route that takes a session. That
   is the app's guard's rule (handlers' `authguard` admits a key on the
   routes that name an API and on no other): the module knows no HTTP.

### 5.16 Confirmations, PINs, session caps, sign-out and addresses (A34–A38)

**Confirmations (A34).**

1. `Confirm` is `StepUp` with a purpose: the flow is a `PurposeStepUp`
   flow, bound to its session (§5.1.12), with every rule of a step-up.
   `Flow.Confirms` says its purpose. A purpose is 1 to 256 bytes of UTF-8
   without a control character; any other is an error before anything is
   stored.
2. Its `Finish` does what a step-up's does: proofs added, a new token, a
   higher generation and, for the bearer carrier, new tokens in `Result`.
   In the same transaction it gives the session one confirmation:
   the SHA-256 of the purpose and the time. A later one replaces it. A
   plain `StepUp` leaves it as it is.
3. A confirmation is made only by proofs of its own flow. `Ready` needs
   one, as in any step-up, and what the session proved before doesn't
   count.
4. `Spend(ctx, s, purpose)` uses it up in one write transaction, once. It
   succeeds only when the session is live and `s` is not a copy from
   before a later step-up (`ErrNoSession`), and the confirmation's purpose
   is `purpose`, at most `confirm.lifetime` old, and not spent
   (`ErrNotConfirmed`). Of two concurrent `Spend`s one succeeds. A wrong
   purpose leaves the confirmation as it is.
5. The app spends before it acts, in a transaction of its own. When the
   action then fails, the user confirms again: auth's store never joins the
   app's.

**PINs (A35).**

6. A PIN is `pin.length` decimal digits: ASCII digits after NFKC, and the
   Arabic-Indic and Extended Arabic-Indic digits, each as its value. It may not be one digit repeated or a run up or down
   by one (`123456`, `987654`): `ErrPINWeak`.
7. It is set by `Enroll(ctx, s, MethodPIN)`, which is ready at once and
   takes the PIN at `Finish` (`NewPIN`), under §5.1.9 as a password is. A
   new PIN replaces the old, clears its count of wrong tries and sends
   `MsgPINChanged`. It ends no session.
8. It is stored as HMAC-SHA256, under a key derived for PINs (§5.12), over
   the user's ID and the PIN, with the key's fingerprint. A PIN made under
   a secret that is no longer configured is no PIN: `PINState` says it
   isn't set and nothing offers it. One made under `secret_previous` is
   rewritten under `secret` when it is proved.
9. It is offered only in a step-up (and so in a `Confirm`) of a user who
   has one that isn't locked. It is never a first method, never a second
   method (§5.7.2), never an enrolled factor (§5.5.11), never verifies a
   session, and never meets §5.1.9. It does meet `Within`.
10. A wrong PIN is counted before it is compared, in one write transaction,
    as a code's try is (§5.3.4). After `pin.tries` wrong PINs in a row the
    PIN is locked until a new one is set: a proof is then `ErrPINLocked`
    and the method isn't offered. A right PIN clears the count. The PIN's
    own count is the bound on guessing, so a PIN's attempts don't touch
    §5.8's counters: only a signed-in session can make one.
11. `DeleteUser` removes the PIN. `ResetFactors` and a recovery leave it.

**Session caps and new devices (A36).**

12. With `session.max` above 0, the `Finish` of a `SignIn` refuses, with
    `ErrSessionLimit`, to make a session for a user who would then hold
    more than `session.max` live ones. The session the request carried
    ends in that `Finish` and doesn't count. The flow stays, with its
    proofs.
13. `FlowSessions(ctx, token)` lists the live sessions of a ready `SignIn`
    flow's user, so the app can ask which to end. Any other flow is
    `ErrNotReady`.
14. `Replace(id)` ends that session in the `Finish`'s transaction, before
    the cap is judged, when it is a live session of the flow's user, and
    does nothing otherwise. The event's reason is `replaced`.
14a. *(A44)* `Forget(id)`, in a `SignIn`'s `Finish`, forgets the user's
    registered device `id` in the same transaction, unless it is the
    device the new session uses, and records `device.removed` with
    reason `forgotten`. It does not depend on `Replace` or on any
    session being live; an app making room passes the `Device` of the
    session it replaces, so a session ended or expired before `Finish`
    still forgets its device. An empty, unknown or another user's `id`
    does nothing, other flows ignore it, and a refused or failed `Finish`
    writes nothing.
15. `Flow.NewDevice` is true for a `SignIn` that holds a first proof and
    whose request presented no device auth registered for that user and
    still holds. Before the first proof it is false for every login,
    known or not (§5.1.3).

**Signing out with a refresh token (A37).**

16. `SignOutRefresh` ends the live bearer session a refresh token belongs
    to, whether the token is current or replaced. An unknown token, or one
    whose session has ended, changes nothing and returns nil: signing out
    twice is no error. It belongs in a POST.

**Proving an address (A38).**

17. `ProveAddress` starts a flow that names an address and no user. It
    offers `email_code` for `ChannelEmail` and `sms_code` for
    `ChannelSMS`, and nothing else, ever. `ErrBadAddress` refuses an
    address that folds to nothing (an SMS address to no digit), one over
    320 bytes or holding a control character, an email without `@`, and an
    SMS address with one.
18. `Challenge` sends `MsgAddressCode` to the address, with `User` empty,
    under §5.3: one live code, `code.resend`, `code.hourly` for the
    address, and `code.hourly` too for the client's address across every
    `ProveAddress` flow, so one client can't send codes to many numbers.
    The address's `code.hourly` is the one sign-in codes to it count
    against too. Sweep keeps each of these counters its hour. It answers as
    §5.1.5 says whatever happened.
19. A code proof counts toward §5.8's counters, with the folded address as
    the login. A user's own sign-in is counted by the user, not the login,
    so failures here never run up a user's counters.
20. `Finish` spends the flow and returns the address and its channel in
    `Result`. It makes no session and changes nothing for any user. The
    proof is the app's to keep, for someone signing up or for a user's
    new address. It says only that whoever holds the flow read a code sent
    to that address, at that moment.

**Keeping a client's tokens (A41).**

21. `Finish` of a `StepUp` or `Confirm` flow with `KeepTokens()` leaves the
    session's token, generation and token records as they are, when the
    session is a bearer session that is verified when `Finish` runs, or
    that this step-up leaves unverified *(A51)*, even
    if another step-up verified it after this flow started (that step-up
    gave it new tokens already). The proofs are added, the confirmation
    is made (rule 2) and `Result.Access` and `Result.Refresh` are empty:
    the client goes on with the tokens it holds, and a `Spend` with them
    succeeds once. The session itself changes as in any `Finish`: new
    claims and a device trusted by this step-up apply to the kept tokens
    too. Since the generation doesn't move, two confirmations of one
    session can both finish, and the later one replaces the earlier, as
    rule 2 says: only the later action can be spent.
22. On a cookie session, or a bearer session the step-up itself verifies,
    `KeepTokens()` changes nothing: the generation goes up and the tokens
    are new, as §5.1.12 says. A session is never verified by a step-up
    without new tokens.
23. The tokens a client keeps carry the freshness of the step-up's proofs
    (§5.1.9). A thief who holds them gains it too, which a new token would
    have denied them. An app asks for `KeepTokens()` only where its client
    can't take new tokens mid-call, and keeps §5.1.9's actions behind a
    proof of their own. A change of password or PIN meant to lock out
    someone who may hold this session's tokens must not use `KeepTokens()`:
    with it, a copied refresh token goes on working after the change. The
    first copy refreshed succeeds and rotates, so whoever refreshes first
    holds a live pair; only the other copy's next use is reuse and ends
    the session (§5.6.8). A copied access token works until its `exp`. A password or PIN change
    that only keeps a working client signed in may use it.

**Signing up from a proved address (A42).**

24. `Finish` of a ready `ProveAddress` flow with `SignUp(id, c)` and
    `NewPassword(pw)` sets `id`'s first password and makes a session for
    `id` on carrier `c`, in one transaction that also spends the flow.
    `Result` carries the session, its tokens or cookie, the device token
    when `RememberDevice` was given, and the address and channel as rule
    20 says. Without `NewPassword` it is `ErrPasswordRequired`; the
    password is checked as `SetPassword` checks it. With `NewPIN(pin)` the
    same transaction also sets the user's PIN, checked as §5.16.6 says
    (`ErrPINWeak`), and records `pin.set`; it sends no `MsgPINChanged`. `c`
    must be `Cookie()` or `Bearer()`: any other carrier is an error for the
    code, returned before anything is read or written.
25. The `Directory` must know `id` (`ErrNoUser`), and its `Address` for
    `id` on the flow's channel, read at `Finish`, must fold (§5.3) to the
    address the flow proved. Otherwise it is `ErrBadAddress`, recorded as
    `session.refused` with reason `address`. Only then is a disabled user
    `ErrUserDisabled`, so a proof of one address learns nothing of the
    users at another.
26. The user must be new to auth: no credential of any method (a
    password, a PIN, a factor, recovery codes, a module's), no registered
    device, no session it hasn't ended (an expired one too), no invitation
    that is unspent and unexpired, no `Accept` flow under way, and no `Recover`
    whose first proof is made *(A59)*: the test `Link` uses for a user new to
    auth. It is read
    before the password is hashed, so a user who isn't new costs no hash,
    and judged again under the write lock, so of two sign-ups of one user,
    or a sign-up and a `SetPassword`, only the first succeeds. Otherwise
    it is `ErrNotNew`, recorded with reason `not_new`.
27. The session is verified. The address is the only proof a new user has,
    and the same `Finish` sets the only other method it will have; §5.7.1
    can't apply to a user with nothing. `RememberDevice` registers the
    device, the account's first, and sends no `MsgNewDevice`: it would
    reach the address that just proved itself on that device. The first
    password sends no `MsgPasswordChanged`, as with `SetPassword`. The
    session's proofs keep the time they were proved, not the time of
    `Finish`, so §5.1.9's freshness counts from the code: an app that sets
    the PIN with the sign-up passes `NewPIN` to this `Finish`, since an
    `Enroll` of the PIN later may need a step-up.
28. A refused `Finish` writes nothing: the flow keeps its proof and can
    still end without `SignUp`, as rule 20 says. Any flow but
    `ProveAddress` ignores `SignUp`.
29. Events: `address.proved` and `password.set` with the user,
    `session.created` with reason `signed_up`, and `device.added` when a
    device was registered. A session the request carried ends, as a
    sign-in ends it (§5.6.3).
30. The trade-off: whoever reads a code sent to a new user's address
    becomes that user. An app passes `SignUp` only for a user it made for
    that very address in the same request, or one it registered on
    someone's word and that waits for its first sign-in at that address.
    For anyone else it signs in with `SignIn`.

### 5.17 Second approval (A39)

1. `Propose` stores the action, its subject, its data, who proposed and
   when, in `approval_proposals`, and returns its id. It refuses (with an
   error for the code, not for people) an empty action or subject type, no
   proposer, a name or id over 200 bytes, or one with a control character
   (Unicode's Cc: C0, DEL and C1). An actor, proposing or deciding, needs
   both a kind and an id: one with an empty id is no one.
2. Whoever approves is never whoever proposed: `Approve` by the same actor
   (the same kind and the same id) is `ErrSamePerson`, and the proposal
   still waits. The table refuses it too, by a check, whatever code writes
   the row.
3. A proposal is decided once. `Approve` and `Reject` close only a waiting
   proposal, and answer `ErrNotWaiting` for one that is closed or doesn't
   exist. The table's trigger refuses any update of a closed proposal, and
   any change to what an open one proposes, so a decision is final.
4. `Approve` and `Reject` lock the proposal (`select ... for update`) in
   the app's transaction: of two decisions at once, the second waits for
   the first and then finds it closed. The decision belongs to that
   transaction: if the app can't carry the action out, or finds it isn't
   one this call may approve, it rolls back, and the proposal is still
   waiting. `Approve` returns the proposal as proposed, for the app to
   carry out.
5. Anyone may reject, and the proposer rejecting their own is withdrawing
   it. A reason is optional, up to 1000 characters of UTF-8 text with no
   control character but a line break or a tab (`ErrReason`).
6. `Waiting` lists a subject's open proposals, oldest first, so an app can
   refuse a second one for the same thing. `Open` lists up to 1000 open
   proposals, oldest first, leaving out those its `except` actor proposed.
7. The package stores no secret. `Data` is shown to whoever may decide, so
   a secret the action needs is kept elsewhere by the app until the
   decision.
8. With `WithRecorder`, each proposal and decision is handed to the
   recorder in the same transaction, after it is written: `Proposed`,
   `Approved`, `Rejected`, or `Withdrawn` when whoever proposed rejects
   their own. An error from the recorder fails the call, so the app's
   transaction rolls back with nothing kept. The package doesn't import an
   audit package: the app's recorder writes the event to its trail (neozp
   ADR 0003's seam).

## 6. Examples

### 6.1 Wiring

```go
a, err := auth.New(db, cfg, dir, sender,
	auth.WithPolicy(func(ctx context.Context, u auth.User) auth.Policy {
		if isStaff(u) {
			return auth.Policy{} // verified sessions only, and no device shortcut
		}
		return auth.Policy{AllowUnverified: true, TrustDevices: true}
	}),
)
ac, err := access.New(db)

var (
	PayoutApprove = access.Permission("payout.approve", "Approve payouts")
	ReportView    = access.Permission("report.view", "View reports", auth.Unverified)
)

web := a.Load(auth.Cookie())
mux.Handle("/sign-in", web(signIn)) // flows go through Load too: it is the CSRF check
mux.Handle("/reports/", web(a.Require(ac.Can(ReportView))(reports)))
mux.Handle("POST /payouts/{id}/approve",
	web(a.Require(ac.Can(PayoutApprove), auth.Within(5*time.Minute))(approve)))
mux.Handle("/api/", a.Load(auth.Bearer())(a.Require()(api)))
```

### 6.2 Signing in

```go
flow, err := a.SignIn(ctx, login, auth.Cookie())
flow, err = a.Prove(ctx, flow.Token, auth.Password(pw))
if !flow.Verified && len(flow.Offers) > 0 {
	// Ask for a second proof even when flow.Ready: a policy that allows
	// unverified sessions would otherwise never offer one.
	flow.Write(w) // keep the token across requests, then show flow.Offers
	// … the next request reads auth.FlowToken(ctx) and the user's code …
	flow, err = a.Prove(ctx, flow.Token, auth.TOTP(code))
}
res, err := a.Finish(ctx, flow.Token, auth.RememberDevice("Sara's laptop"))
res.Write(w)
```

### 6.3 Stepping up before a dangerous action

```go
sess, _ := auth.From(ctx)
flow, err := a.StepUp(ctx, sess)
flow, err = a.Prove(ctx, flow.Token, auth.TOTP(code))
res, err := a.Finish(ctx, flow.Token) // new tokens; the session is now verified
```

### 6.4 Recovering an account

```go
flow, err := a.Recover(ctx, login)
_, err = a.Challenge(ctx, flow.Token, auth.MethodEmailLink) // the Sender builds the URL from Message.Token

// Later, from the link. Its GET renders a POST form holding the link and
// writes nothing; the form's POST calls Follow (§5.3.6, A29).
flow, err = a.Follow(ctx, r.PostFormValue("link"))
// flow.Offers lists the user's second factor when they have one.

// The POST sets the password. No session is made: the user signs in next.
_, err = a.Finish(ctx, flow.Token, auth.NewPassword(pw))
```

When the user's email or phone changes, commit it, then (A55):

```go
// sess made the change; "" when staff did, which signs the user out everywhere
err := a.AddressChanged(ctx, sess.User, sess.ID)
```

### 6.5 Adding an authenticator app

```go
flow, err := a.Enroll(ctx, sess, auth.MethodTOTP) // refused with ErrStale without a recent proof
ch, err := a.Challenge(ctx, flow.Token, auth.MethodTOTP)
// show ch.TOTP.URI as a QR code
flow, err = a.Prove(ctx, flow.Token, auth.TOTP(code))
res, err := a.Finish(ctx, flow.Token)
// res.RecoveryCodes is set the first time
```

### 6.6 Passkeys (A21)

```go
// schema
var Auth = authschema.Group(authschema.Passkey())

// main
pk, err := passkey.New(cfg)
a, err := auth.New(db, cfg, dir, mailer,
	auth.WithMethods(pk),
	auth.WithFirst(auth.MethodPassword, auth.MethodPasskey),
)

// The sign-in page, as it loads: a flow with no login, for autofill.
flow, err := a.SignInWithout(ctx, auth.Cookie())
ch, err := a.Challenge(ctx, flow.Token, auth.MethodPasskey)
flow.Write(w)
reply(w, ch.Options) // the page calls navigator.credentials.get

// The page posts what the browser returned.
flow, err = a.Prove(ctx, token, passkey.Response(body))
res, err := a.Finish(ctx, flow.Token) // verified: a passkey is two factors

// Adding one, from a verified session with a fresh second proof.
flow, err = a.Enroll(ctx, sess, auth.MethodPasskey)
ch, err = a.Challenge(ctx, flow.Token, auth.MethodPasskey) // navigator.credentials.create
flow, err = a.Prove(ctx, flow.Token, passkey.Response(body))
res, err = a.Finish(ctx, flow.Token, auth.FactorLabel("Sara's phone"))
```

### 6.7 OpenID Connect (A25)

```go
// schema
var Auth = authschema.Group(authschema.OIDC())

// main
google, err := oidc.New(cfg)
a, err := auth.New(db, cfg, dir, mailer,
	auth.WithMethods(google),
	auth.WithFirst(auth.MethodPassword, "oidc_google"),
)

// GET /sign-in/google
flow, err := a.SignInWithout(ctx, auth.Cookie())
if err != nil { fail(w, r, err); return }
ch, err := a.Challenge(ctx, flow.Token, "oidc_google")
if err != nil { fail(w, r, err); return }
flow.Write(w)
http.Redirect(w, r, ch.Options.(string), http.StatusFound)

// GET /sign-in/google/callback
token, _ := auth.FlowToken(ctx)
flow, err = a.Prove(ctx, token, oidc.Callback("google", r.URL.Query()))
if err != nil { fail(w, r, err); return }
if flow.Unlinked != nil {
	// The app's sign-up step: terms, a name. Use the email only if
	// flow.Unlinked.EmailVerified, and only as the new user's address.
	id, err := users.Create(ctx, flow.Unlinked)
	if err == nil {
		flow, err = a.Link(ctx, token, id)
	}
	if err != nil { fail(w, r, err); return }
}
res, err := a.Finish(ctx, flow.Token) // unverified unless two_factors
```

## 7. Acceptance tests

Each line is a test in `acceptance_test.go`, written with `authtest` in the
milestone that makes it possible.

**Enumeration**
- `SignIn` then a wrong password returns the same error, the same `Offers`
  and one password hash, for a known and an unknown login.
- `Recover` and `Challenge` answer alike for a known and an unknown login,
  and only the known one is sent a message.
- A disabled user with a wrong password gets `ErrBadCredentials`; with the
  right one, `ErrUserDisabled`.
- A known user with no password costs one hash and returns
  `ErrBadCredentials`.
- `Challenge` before the first proof has an empty `SentTo`, and past
  `code.hourly` it answers the same and sends nothing.

**Flows**
- A flow is refused after `flow.lifetime` and after a successful `Finish`. A
  `Finish` refused for a weak new password leaves it usable.
- A `StepUp` flow can't be finished for another session.

**An address that changes (A55)**
- A code, a link and an invitation sent to an address the user has left are
  refused as an expired one is, in every flow, and the other channel's still
  count; a flow past its code sets no password and makes no session, also when
  the address changes while the password is hashed.
- `AddressChanged` ends every session but the one it keeps, which stays fresh,
  forgets the devices, and cancels what is under way, for that user alone; so it
  does beside a code being entered, a sign-in and a recovery finishing, and a
  second call.
- Records that name no address sign nobody out.

**Passwords**
- A 1024-byte password in Arabic, and one of 200 spaces and letters, sign in
  after being set. One of 1025 bytes is `ErrPasswordTooLong`.
- A password with leading and trailing spaces needs them at sign-in.
- A password from the common list, one containing the login, and `aaaaaaaaaaaa`
  are each refused with their own error. So are `P@ssw0rd2024`,
  `Summer2024!!` and `14/02/1990!!!!`, which only the estimate catches (A3).
- A hash made with cheaper parameters is replaced at the next sign-in.
- A password typed in a composed and a decomposed Unicode form is the same
  password.

**Codes**
- A code is refused after `code.tries` wrong tries, in another flow, after
  its lifetime, and the second time.
- A second `Challenge` inside `code.resend` sends nothing; a later one
  cancels the first code.
- A hundred concurrent guesses at one code get `code.tries` between them.
- `Follow` twice gives two flows, each with its own proofs; after `Finish` the link is
  `ErrBadCode`, as is a wrong and an expired one.
- The store holds no code and no token as it was sent.

**Throttling**
- The sixth wrong password returns `ErrTooManyAttempts` without hashing, and
  `RetryAfter` doubles with each further failure let through, up to the
  ceiling; refused attempts don't lengthen it (A7).
- A wait on one login from one address doesn't block that login from
  another address until the login's own counter is reached.
- Of a thousand concurrent failures, no more than `throttle.free` reach the
  hash, each of them is counted, and the refused ones change nothing (race
  detector on, A7).
- `Alice`, `alice` and ` alice ` share one counter.
- A counter with no attempt for `throttle.window` starts again.
- During a wait on a user, a request with that user's registered device
  still gets its tries.

**Sessions**
- A request with a session cookie that signs in again gets a new session
  token, and the old one is refused.
- `Require()` refuses an unverified session; `Require(auth.Unverified)`
  admits it.
- A cross-origin `POST` with the cookie is refused; a same-origin one isn't.
- `RevokeUser` refuses that user's next request on both carriers, and the
  `Finish` of a sign-in begun before it.
- A session ends at its idle lifetime, at the remembered one with
  `Remember`, and at `session.lifetime` whatever its use.
- A disabled user is refused at `Finish`, `Refresh` and `Reissue`.
- `Revoke` with another user's session ID does nothing.
- A cross-origin `POST` to the sign-in route is refused though it carries no
  session; one with a bearer token isn't checked.

**Devices**
- A device token of one user doesn't verify a session for another. A made-up
  token verifies nothing.
- With `Policy{TrustDevices: false}` a registered device doesn't verify.
- `Within` isn't met by a device.
- `RememberDevice` in a flow with one proof registers nothing.
- A device token is replaced by `Finish` and not by an abandoned flow.
- A device seen for the first time sends `MsgNewDevice`.

**Bearer**
- An access token is refused as soon as its session is revoked.
- A token with the header `{"alg":"none"}`, with reordered header fields, or
  signed with another key is refused.
- An access token issued before a step-up is refused after it.
- A token whose `sub` isn't its session's user, or whose `iss` or `aud`
  isn't the issuer, is refused.
- A replayed refresh token ends the session. Within the grace period it
  returns the same successor, and the store holds no token in the clear.
- `Refresh` and `Reissue` carry the claims `Claimer` returns at that moment.

**Recovery and factors**
- `Recover` for a user with TOTP isn't `Ready` after the link alone, and an
  emailed code doesn't make it so.
- Finishing `Recover` or `Accept` makes no session. `Recover` ends the
  user's sessions, forgets their devices and sends `MsgPasswordChanged`.
- `Enroll` without a proof inside `fresh.window` is `ErrStale`.
- For a user with TOTP, `RemoveFactor` and `Enroll` after a fresh password
  alone, from a session a device verified, are `ErrStale`.
- A user with TOTP is never offered a code sent to an address as the second
  proof.
- A TOTP code is refused the second time, also when both tries arrive at
  once; one from the next step is accepted and then the current one isn't.
- A recovery code works once, and a new set cancels the old.
- The RFC 6238 SHA-1 vectors pass.
- After the secret is rotated twice with `Rekey` in between, TOTP and
  recovery codes still work.

**Permissions**
- A user in a group granted `p` passes `Can(p)`; after `Withdraw` or `Leave`
  the next request is refused.
- A permission declared without a level refuses an unverified session with
  `ErrNotVerified`.
- `root` holds a permission declared after it was made, and its last member
  can't leave or be removed.
- A credential whose key belongs to another user isn't stored.

**Secrets**
- No event, log line or error from the whole suite contains a password, a
  code, a token or a key that the suite used.

**Passkeys: Enumeration** (A21)
- `Challenge` for a passkey before the first proof returns options that
  differ only in their challenge for a known login with passkeys, one
  without, an unknown login and `SignInWithout`.
- A passkey proved on a flow for another login, or for an unknown one, is
  `ErrBadCredentials`, as a wrong password is, and leaves its owner's
  counter and flags as they were.
- `SignIn` with an empty login answers as for an unknown login, with and
  without a module in `WithFirst`.

**Passkeys: Flows** (A21)
- `SignInWithout`, then a passkey, finishes a verified session for its
  owner, under a policy that trusts nothing. With no module in
  `WithFirst` it is `ErrMethodUnavailable`; a password on it is too.
- A password then a passkey makes a verified session; the passkey's
  options list the user's credentials only after the password.
- A disabled user's right passkey is `ErrUserDisabled`, and the counter
  isn't updated.
- A response is accepted once: proved again, or by two requests at once,
  one is accepted. After a refused proof, after a second `Challenge`, and
  with no `Challenge` at all, the old response is refused.
- Options past five minutes are refused (`authtest`'s clock).
- A flow refuses the method after ten `Challenge`s or five refused
  proofs.
- A credential removed between `Challenge` and `Prove`, or changed between
  `Verify` and its transaction, is refused; also when the proof had no
  login and the credential came from `Find`.
- After `DeleteUser`, the user's passkey is refused, also once another
  user has the same ID.
- `StepUp` with a passkey upgrades the session and replaces its token;
  `Recover` accepts a passkey as the second proof, and the passkey
  survives the new password.
- A `Verify` that fails on its own returns that error and takes back the
  attempt's count.

**Passkeys: Credentials** (A21)
- A counter not above the stored one is refused and the stored one kept,
  a presented zero against a stored ten included; two zeros are accepted
  every time; two flows racing with distinct assertions against one
  counter accept one.
- Each refusal of §5.13 is met with its reason: a changed backup-eligible
  flag, backup state without eligibility, a missing UV or UP flag,
  another origin, another relying party, a cross-origin response, a
  registration sent to an assertion and back, an algorithm outside the
  three, a missing or wrong user handle, a response over 64 KiB, an
  empty credential ID and one of 1024 bytes.
- ES256, EdDSA and RS256 each register and sign in.
- Enrolling a credential ID another user holds, or the same user, stores
  nothing and keeps the existing record; two users enrolling one ID at
  once store it once, and the loser's flow offers the method again. Two
  enrollments at once by a user with 19 passkeys store one.
- Removing one passkey in another tab doesn't refuse a step-up proved by
  another.
- `Enroll` options list the user's passkeys as `excludeCredentials`; a
  user with 20 can't start another.
- The first passkey enrolled returns recovery codes, and then a code to an
  address is no second method; `ResetFactors` makes it one again.
  `Factors` shows `FactorLabel`'s label, cut at 64 characters, and
  "Passkey" without one.
- A fake module whose `Verify` returns a new credential outside an
  `Enroll` is refused, and stores nothing.

**Passkeys: Throttling, startup and events** (A21)
- `throttle.free` failed passkey proofs from one address make that address
  wait; the user signs in by password from another at once, and a user's
  passkey is never held up by failures from addresses that aren't theirs.
  Behind an address in a wait, a request with the user's registered device
  signs in by passkey, through `SignInWithout` too.
- A `Prove` on a gone flow, past the caps or with no `Challenge` counts
  nothing; a proof that loses a race for the state is refused once.
- `passkey.New` refuses each bad config of §4.11, and `auth.New` each bad
  `WithMethods` and `WithFirst` of §4.2.
- No event, log line or error holds the response, the challenge, a
  credential ID, a public key or the library's error text.

**OpenID Connect (A25)**
Against a provider of the tests' own (an `httptest` server with discovery,
keys and a token endpoint), in `oidc`'s tests:

- A sign-in by a linked identity finishes for its user; another issuer's
  identity with the same subject doesn't; a callback for one provider
  proved as another's is refused.
- An identity is never found by email.
- Each refusal of §5.14 is met with its reason, in §5.14.3's order: a
  query over 8 KiB, a parameter twice, `code` and `error` together,
  expired options, another `state`, another or a missing required `iss`,
  a provider error, a refused exchange, another `nonce`, another `azp`, a
  future `iat`, a stale `auth_time` with `two_factors`, a bad signature,
  an RSA key of 1024 bits, a subject of 256 bytes or with a control
  character.
- Discovery that names another issuer, or an endpoint over http or with a
  user, is refused; a provider down, a 503 and `invalid_client` are the
  method's own failures and take back the count; a failed discovery isn't
  cached; a redirect isn't followed.
- A callback is accepted once; after a second `Challenge` the first's is
  refused.
- An unlinked identity: `Prove` sets `Unlinked`; `Link` to a new user
  signs in and links; to a user with a password, a passkey, recovery
  codes, a device, an ended session or an invitation under way it is
  `not_new` and stores nothing; an identity linked meanwhile is
  `duplicate`; in a step-up or a sign-in with a login it is refused.
- Enrolling an identity someone holds is `duplicate`, the same user too.
- `two_factors` makes the proof verified; without it a staff policy needs
  a second proof, and an identity is no second factor; with a verified
  email equal to the user's, a code sent there doesn't make it two.
- `Identities` lists an identity, `Unlink` removes it, and refuses the last
  way in; `ResetFactors` leaves identities; `DeleteUser` removes them.
- Failed callbacks count toward the address alone; the caps of §5.5.9
  hold.
- No event, error or log holds a code, a token, `state`, `nonce` or the
  provider's error text.

## 8. Storage

- One top-level bucket, `auth`, in the bbolt file the app passes, and
  `auth_access` for `auth/access`. The buckets under them are listed in
  [ADR 0005](adr/0005-store-layout.md) (A2).
- Records are protobuf. The layout is private: an app reads through the API.
  It carries a version, and a store written by a newer version is refused.
- Reads use their own read transaction, and nothing is cached.
- `Sweep` removes expired flows, codes, links, sessions, devices and
  counters. The app schedules it; an hourly run is enough.
- An app runs as one process, as it already does with cfgx's store.
- *(A40)* `auth/accesspg` keeps groups, grants and memberships in three
  tables of the app's PostgreSQL, `auth_access_groups`, `auth_access_grants`
  and `auth_access_members`, which `Schema` creates. An app uses it or the
  bbolt bucket, not both.
- The file holds credentials, so it is backed up like the database.
- Creating a user in the app's database and setting a credential here are
  not one transaction. The order is: create the user, commit, then `Invite`
  or `SetPassword`. A user left without a credential signs in through an
  invitation or recovery.

## 9. Out of v0.1

- SAML (not planned).
- For OpenID Connect (A25): front-channel and back-channel logout, refresh
  tokens and calling the provider's APIs, the `amr` claim, dynamic client
  registration, and linking by email in any form.
- For passkeys (A21): attestation trust and metadata, AAGUID names, the
  signal API, related origins, conditional creation, extensions such as
  PRF, passkey-only accounts and security keys without UV.
- A breach-corpus lookup; delivering messages. (Drawing QR codes is ui's:
  `components.QR`.)
- Resource-scoped permissions and API keys came in A31 and A33; auth still
  keeps no ownership data, and an API key has no expiry or rate limit of
  its own.
- Handlers, pages and a router integration.
- Signing in by emailed link alone.
- Moving another system's users over.

## 10. Amendments

Changes Claude made under the ownership terms, or on epistemer's choice where the row says so. Each can be overturned.

| # | Date | Section | Change |
|---|---|---|---|
| A1 | 2026-11-14 | §5.12.1 | No key is derived for recovery codes. Review 0001 moved them to plain SHA-256 (§5.4.6), and the rule still named their HMAC key |
| A2 | 2026-11-14 | §8 | The bucket list moved to ADR 0005, which M1.1 wrote with the code. It adds token indexes the draft didn't name, and gives `auth/access` a top-level bucket of its own. The layout was already private |
| A3 | 2026-11-14 | §4.6, §4.8, §5.2.4, §7 | Password strength is zxcvbn's estimate of guesses, ported with its lists ([ADR 0006](adr/0006-password-strength.md)), on epistemer's choice. It replaces the embedded list of common passwords as the third check and becomes the last; the hint check and the whole-password patterns stay. New key `password.min_score`, default 4. The three errors' descriptions widen to what the estimate finds |
| A4 | 2026-11-14 | §4.8 | `password.memory` and `password.time` get upper bounds, 4096 MiB and 64 passes: the bounds a stored hash is read with, so a damaged record can't ask for more. Without them a config past the bound made hashes nothing could verify (review 0003) |
| A5 | 2026-11-15 | §5.7.3, §5.1.12 | For a `StepUp`, `Ready` is true once the flow holds a proof and the session would be verified, or the policy has `AllowUnverified` (the step-up then only refreshes the proof `Within` reads). Its `Offers` are the user's own methods, the password included, less those it proved. `Finish` from another session is `ErrFlowExpired`, from none `ErrNoSession` |
| A6 | 2026-11-15 | §5.8 | How the counters count ([ADR 0007](adr/0007-throttle-counters.md)). The address's counter counts failures: a success takes back its own attempt's count and never clears the counter. An IPv6 address is counted by its /64, and an IPv4 address mapped into IPv6 as itself. A counter in a wait doesn't decay before the wait ends |
| A7 | 2026-11-15 | §5.8.3, §7 | On epistemer's choice: a refused attempt changes no counter. Counting it let an address already in a wait push any user's counter to the ceiling without hashing, and lengthened everyone's wait on a shared address; it bought nothing against a guesser, whose every guess is still counted before it is checked (review 0005, finding 2). The wait now doubles with each failure let through |
| A8 | 2026-11-15 | §4.4, §5.6, §5.9 | How `Load` and `Require` behave where the contract was silent. `Load` refuses a forged request through `WithReject`'s handler with `ErrForbidden`, and records `request.refused`. A request with a bearer header is never signed in through its cookies, but signing in or out still ends the cookie session it carried. A `Load` replaces what an outer one attached. A session whose `Seen` can't be written, or that the write finds ended, is no session. A `Level` other than the two is never met; `Require` panics on a nil requirement. `SignOut` keeps the cookie when ending the session fails. Without `WithReject`, a refusal answers with the error's status and its message in the request's locale |
| A9 | 2026-11-15 | §4.8, §4.10 | `authschema` checks each key's own range when cfgx loads. The secret's length and the ranges between keys (`session.remembered_idle` at least `session.idle`, and so on) are checked by `New` alone: cfgx can't express them without a validator exported for the generated code to call, which would be new API. An explicit `refresh.grace` of 0 can't override its default, since cfgx treats zero as unset. `password.concurrency` defaults to the number of CPUs. `authtest.New` and `authtest.Config` panic outside `go test`, since the config's secret is public |
| A10 | 2026-11-15 | §5.3, §5.7.2, §5.8 | How codes behave where the contract was silent. A wrong code counts toward throttling like a wrong password. Every `Challenge` past `code.resend` replaces the code, sent or not; a code that wasn't sent (no user, no address, a directory error, past `code.hourly`) is stored with a random MAC, so the flow behaves alike and nothing can match it. `code.hourly` is a sliding hour, and a send that fails doesn't count. An unknown login's code never verifies. `SentTo` is empty until the flow holds a proof, whatever its purpose. An address is folded (case, width, a phone's punctuation) before its hash, and one that folds to nothing has none. With no factor enrolled, the second methods are a code to each address the directory has, less those the flow proved |
| A11 | 2026-11-15 | §5.1.7–8, §5.1.10, §5.3.6 | How recovery and invitations behave where the contract was silent. A `Recover` offers the same first proofs to every login: `email_link`, `email_code`, `sms_code`; links are sent only in a `Recover`. The first `Follow` moves the flow to a new token that only the link's holder learns, so whoever started the recovery can't finish it (review 0009). `Follow` and `Accept` return that token again, refresh the flow's lifetime and never let it outlive the link; a link whose flow ended unspent starts a new one. A link, an invitation or a recovery flow older than the user's password is stale, so one finished recovery or invitation ends the others. An invitation needs a user's enrolled factor as a recovery does. A recovery ends every session, also where there was no password to replace. `Invite` sends `MsgInvitation` to the email, else the phone, and returns the token too |
| A12 | 2026-11-15 | §5.7, §5.8.6, §4.4 | How devices behave where the contract was silent. The cookie carrier keeps a device token in `__Host-device` (`Secure`, `HttpOnly`, `SameSite=Lax`, until the device expires); the bearer carrier gets it in `Result.Device`. A flow keeps the hash of the token it presented, and the device is checked with it when the flow starts, when it is proved against and at `Finish`: a token forgotten or replaced meanwhile verifies nothing. Its token is replaced, and its lifetime starts again, at the `Finish` of a sign-in that used it: one the policy trusts, that proved no second method. `RememberDevice` again, after two factors, replaces the token and label of the device presented. A step-up registers a device only if it proved a second method itself. The throttle's exemption (§5.8.6) needs a device the policy trusts. A device is never a factor of the session, so `Within` never counts it. Any new password forgets the user's devices, the first one too, as a recovery does. `MsgNewDevice` goes out when a device is registered; where a device gone since the view leaves a sign-in unverified, the policy decides whether it may finish |
| A13 | 2026-11-16 | §5.6.5–6, §4.4 | How the bearer carrier behaves where the contract was silent. An access token's claims must be one JSON object and nothing after it, with no field but those of §5.6.5, an `iat` no later than now and before `exp`, and an `app` claim that is an object; during a rotation both keys are tried, whichever matches. A request with more than one `Authorization` header is signed in by none. A bearer session's `Seen` is written at most once a minute, checking its generation. `Finish` of a bearer `SignIn` or `StepUp` issues an access token and a refresh token; a step-up and the end of a session end the session's refresh tokens. A bearer session is never found by a cookie, nor a cookie session by an access token |
| A14 | 2026-11-16 | §5.6.8, §5.6.10–11, §4.4 | How refresh tokens and `Reissue` behave where the contract was silent. Reuse is judged before the directory or the `Claimer` is asked, so neither failing spares a session. The grace returns the successor only while it is unused, also to a refresh racing another with the same token; rotating a successor wipes its predecessor's sealed copy, and `Sweep` wipes any past the grace. A step-up marks the session's refresh tokens used, so one of them used again is reuse and ends the session. A refresh writes the session's `Seen`, at most once a minute. An unknown refresh token, or one whose session isn't live, is `ErrNoSession`. `Reissue` reads the session from the store first: it must be live and the caller's user's; it sets the new claims on the `Session` it was given |
| A15 | 2026-11-16 | §5.1.9–10, §4.5 | How changing factors behaves where the contract was silent. §5.1.9 is checked at `Enroll`, at `Finish` and again inside the transaction that makes the change, and the same for `RemoveFactor`. A password set through `Enroll` is a change even if it is the first: it ends the user's other sessions, forgets their devices and sends `MsgPasswordChanged`. Recovery codes alone are no factor: `Factors` doesn't list them, `RemoveFactor` can't remove them, and removing a user's last factor removes them. A fresh recovery code proof counts as a second method. `Enroll` takes only the methods this release can finish: the password now, TOTP with M4.2. A factor's ID is its method and its key's hash; `Used` is the zero time for a factor never used |
| A16 | 2026-11-16 | §5.4, §5.12.3 | How authenticator apps behave where the contract was silent. Enrolling takes one code, ever, and the step it proved is the credential's last, so the enrolling code can't sign in. One flow takes one TOTP code; the code's step, its move and the flow's proof are one transaction, and a disabled user's code isn't spent. A credential is keyed by a random ID. The `otpauth` label escapes the issuer and the name. An enrollment in progress is sealed again with the rest: on use, at `Finish`, and by `Rekey`. `Rekey` returns an error counting secrets no configured key opens, and `New` logs both those and the ones still needing `secret_previous`. Wrong codes count toward throttling (§5.4.5) |
| A17 | 2026-11-16 | §5.4.6, §4.3 | How recovery codes behave where the contract was silent. The first factor's `Finish` returns the set in `Result.RecoveryCodes`; a later factor brings none. `Enroll(..., MethodRecoveryCode)`, for a user with a factor, makes a new set, which cancels the old. A code is typed in any case, with spaces or dashes. It is offered beside the user's factors while one is left, in a sign-in, a step-up and a recovery. It is spent only on a flow with no second proof yet, never burnt by a racing one; a second on one flow is `ErrMethodUnavailable` and isn't held against the user |
| A18 | 2026-11-16 | §4.7, §5.10 | How `auth/access` behaves where the contract was silent. A requirement may name its own level by a method `RequiredLevel() auth.Level`, as `Can` does, and `Require` enforces that level itself. A `Level` given outright decides the route's level; otherwise `Verified` holds unless every requirement names its own, so `Require(ac.Can(p))` for a permission declared `Unverified` admits an unverified session, and adding a requirement that names none brings `Verified` back. Only the handle `Permission` returned grants, withdraws or passes anything; any other is held to `Verified`. A refused change to `root` (deleting, renaming, its last member leaving) is `ErrForbidden`; `RemoveUser` is one change, so one that would empty `root` changes nothing. `Check` holds only a permission it knows: a handle for an undeclared key passes nothing. The package keeps its records in the top-level bucket `auth_access` (ADR 0005) and records no events, since `New(db)` takes no `Recorder` |
| A19 | 2026-11-16 | §4.5, §4.2, §4.9 | How `DeleteUser` behaves, and modules before v0.2.0, where the contract was silent. `DeleteUser` removes, in one transaction, every session of the user (ended ones too) with its refresh tokens, every credential and its index, every device, and the flows, links and invitations naming the user; it sends nothing, and records `session.ended` (reason `user_deleted`) for each live session and one `user.deleted`. Throttle counters hold only a digest and are left to `Sweep`. The app removes or disables the user in its `Directory` first: a flow under way then fails at its next lookup, and one already followed can't finish, since its record is gone. `New` refuses `WithMethods` until the engine drives modules (v0.2.0, §9), so no flow offers a method it can't prove; a module's proof was already refused with `ErrMethodUnavailable` |
| A20 | 2026-11-16 | §5.7.2, §5.8, §5.1.10, §5.1.7, §5.3.6, §5.6.3, A10, A11, A13 | From the security review of the whole package (review 0019). Once a user has enrolled a factor, a code to an address is no second method in any count of two factors, also one proved before the enrolment, and a step-up's `Finish` judges its factors again under the write lock. Each kind of secret (passwords; codes sent to an address; authenticator apps and recovery codes) has a user's and a pair's counter of its own, which only its own success clears, so a right password can't reset the guesses at a second factor, nor a code from a mailbox the guesses at a password; the address's counter counts every failure; an attempt that tried nothing, or found its flow gone, takes back its own count and clears nothing. A password proof is recorded only if the password is still the one it was checked against, and is dated when that was read. A recovery or invitation sets no password past a factor enrolled while it hashed, and a recovery or invitation that holds a proof and is older than the password takes no more (`ErrFlowExpired`); one with no proof yet looks the same as an unknown login's. A recovery proved by a code deletes the link still on its way. A `Session` read before a step-up, from the token it replaced, can't step up, enroll, remove a factor or be reissued (`ErrNoSession`). An address that folds to nothing is none. An access token's `app` claim may not be `null`. `RevokeUser` refuses an invalid ID; `Finish` clears the flow cookie under its insecure name too |
| A21 | 2026-11-17 | §3, §4.2, §4.3, §4.9, §4.11, §5.1.3, §5.5, §5.13, §6.6, §7, §9, A19 | On epistemer's lock: passkeys, as drafted in M7.0 ([ADR 0008](adr/0008-passkeys.md), [review 0020](reviews/0020-passkey-draft.md)), with D27–D36 as recommended. The nested module `auth/passkey` (§4.11, §5.13) and its test authenticator; in the core `MethodPasskey`, `SignInWithout`, `FactorLabel`, `Refuse` and `MethodInput.Now`; in `authschema` `Passkey()` and a variadic `Group`. The engine drives modules under §5.5's new rules 6–11, and A19's refusal of `WithMethods` is withdrawn with v0.2.0. Implemented by M7.1–M7.3 |
| A22 | 2026-11-17 | §5.5.6, §5.5.9, §5.7.2, §4.3, §4.9 | How the engine drives modules where A21 was silent (M7.1, [review 0021](reviews/0021-m7.1-engine.md)). A proof that loses the race for its method's state has its count taken back: its `Verify`'s answer is thrown away, so nothing was judged, and each state is still judged once. A `SignInWithout` has no user's counter until a proof names the user: a module's attempt on it counts toward the address's counter, or, with a registered device its owner's policy trusts, that owner's pair counter of the method's kind; a success clears counters only of the user the proof named. So a method served through `SignInWithout` must have nothing to guess: a signature over the server's challenge, or an external assertion, as passkeys and OIDC. A factor whose module isn't given to `WithMethods` is offered nowhere, and still keeps a code to an address from counting as a second method. A proof that names a user the `Directory` doesn't know, or names no one when the method was told no user, is refused (`user_mismatch`). A method stays offered past its ten `Challenge`s while its last state is unused. In an `Enroll`, a `MethodResult` with no credential, or a key over 1023 bytes, is the method's own failure. `Finish` refuses a credential past the method's limit with the reason `limit`. A label, `FactorLabel`'s or the method's own, is cleaned and cut at 64 runes; one empty once cleaned gives the method's own. Two proofs of one module method in a flow are one factor, verified if either was |
| A23 | 2026-11-17 | §5.13.2–4, §5.13.8 | How the passkey module behaves where §5.13 was silent (M7.2, [review 0022](reviews/0022-m7.2-passkey.md)). A registration's public key must parse and be usable: of the kind its algorithm names, on its curve, and for RS256 at least 2048 bits with an odd exponent from 3 to 2³¹−1; one that isn't, or names no algorithm, is `malformed`. The credential ID the client reports must equal the one the attestation holds (`malformed`). Options for a known user name that user, also when they hold no passkey, so another user's passkey is refused (`unknown_credential`). A user handle is 1 to 64 bytes. An origin matches one configured exactly, with no folding of case or default ports. A domain whose last label reads as a number, in any base, is refused. A state or a credential record of another version is the module's own failure |
| A24 | 2026-11-17 | §5.5.9, §5.13.2, A23 | From the security review of v0.2.0 ([review 0023](reviews/0023-m7.4-security.md)). A `Challenge` past its method's caps is refused before the method is asked. One whose flow gained a proof or a user while the method's `Start` ran is `ErrMethodUnavailable` and stores nothing, since the method was told less than it should have been. An RS256 key is at most 4096 bits |
| A25 | 2026-11-17 | §3, §4.3, §4.5, §4.9, §4.12, §5.5.5, §5.5.8, §5.5.9, §5.7.2, §5.14, §6.7, §7, §9 | On epistemer's lock: OpenID Connect, as drafted in M8.0 ([ADR 0009](adr/0009-oidc.md), [review 0024](reviews/0024-oidc-draft.md)), with D37–D45 as recommended. The nested module `auth/oidc` (§4.12, §5.14); in the core `Flow.Unlinked` and `Link`, `Identities`, `IdentityInfo` and `Unlink`, `AddressOnly` and `MethodResult.Address`; in `authschema` `OIDC()`. An unlinked identity's credential is kept in the flow until `Link` (§5.5.8); a method that implements `AddressOnly` counts by address alone, and the core's list naming passkeys goes (§5.5.9); a proof with an `Address` counts as one through that address (§5.7.2). Implemented by M8.1–M8.3 |
| A26 | 2026-11-17 | §5.14.7, §5.5.6, §4.9 | How the core keeps identities where A25 was silent (M8.1, [review 0025](reviews/0025-m8.1-core.md)). A flow holding an unlinked identity takes no other proof or `Challenge`, and an identity is kept only in a flow that still knows no one, checked again in the proof's transaction; a proof that finds either changed meanwhile is `ErrMethodUnavailable` and takes back its count. An unlinked proof takes back its count too: it names no one yet. `Link` takes only a `SignInWithout` flow that knows no one; an identity linked to someone meanwhile is `duplicate` and the flow starts again; a user the `Directory` doesn't know is `not_new`, a disabled one `ErrUserDisabled`. A result that names a user and an unlinked identity is the method's own failure. `Unlink` sends `MsgFactorRemoved` and records `identity.unlinked`; `Link` records `identity.linked` |
| A27 | 2026-11-17 | §5.14.2, §5.14.5, §5.14.8 | How the OIDC module behaves where §5.14 was silent (M8.2, [review 0026](reviews/0026-m8.2-oidc.md)). A key-set fetch that fails is the method's own failure, also inside the ID token's verification. The key set is fetched when no held key verifies a token, at most once a minute whatever the outcome, and only a success replaces the keys; discovery and key fetches are shared by concurrent callers, and no caller's cancellation stops one. Tokens are compact JWS only; keys must be valid, `use` empty or `sig`. NumericDates may be fractional; an explicit `"azp": null` is refused; `auth_time` may not be in the future. An email over 254 bytes or with a control character is dropped, and an identity with no email has no verified address. Configured URLs need a host name with no space, and no fragment |
| A28 | 2026-11-17 | §5.5.8, §5.5.9, §5.7.2, §5.1.9, §5.14.7, §5.14.12, A26 | From the security review of v0.3.0 ([review 0027](reviews/0027-m8.4-security.md)). A module's proof records the credential it used, and `Finish` refuses (`ErrNotReady`) a flow whose credential is no longer the user's; an authenticator app's proof needs the user still to have one. A proof on a flow that named no user when it was counted clears no counter. An identity's proof of one factor meets no `Within` and is no fresh proof for §5.1.9, as a device isn't; `Link` keeps the proof's own time. A code to a mailbox a proof already showed isn't offered as a second proof; `Link` refuses with `ErrCannotVerify`, storing nothing, a user the policy needs verified who would then have no second proof. §5.14.7's new-to-auth check sees live sessions, not ended ones, whose index by user goes when they end. A key set's unreadable keys are skipped; a failed fetch stays the answer until the next is due; a code past 4 KiB is `malformed`; http endpoints only beside an http issuer on localhost |
| A29 | 2026-11-30 | §4.1, §5.3.6, §5.9.4, §5.14, §6.4 | neozp D10 and D12, decided by epistemer. `Follow` and `Accept` run only in a POST: a link's GET renders a POST form and writes nothing (D9 A1); a wrong, spent or expired link is found in a read transaction, without the write lock. An OIDC callback is D9's one exception and finishes on its GET, with `Cache-Control: no-store` and `Referrer-Policy: no-referrer` set first (D9 A2). `Message` gains `Label`, the device or factor a notice is about, and `Client`, the request that caused it (messages ADR 0004 F3); both are additive |
| A30 | 2026-12-01 | §5.1.12 | Confab's F68, a clarification: the binding of a `StepUp` or `Enroll` flow to its session, which `Finish` already enforced, now holds for `Challenge` and `Prove` too: a request made by a session other than the flow's is `ErrFlowExpired`, and no proof is recorded. `Enroll`'s proofs bring in a new credential, so `Challenge` and `Prove` of an `Enroll` flow need the session as `Finish` does (`ErrNoSession`); a `StepUp` flow, whose proofs are the user's own factors, still takes one with no session, as the tests of §7 do. No exported name or signature changes |
| A31 | 2026-12-02 | §4.4, §4.7, §5.10 | neozp D13, decided by epistemer (F47): permissions scoped to a resource. `auth.Resource{Kind, ID}`; `access.ScopedPermission` and `Perm.Kind`; `access.WithOwner` with an app-supplied `Owner` func, an option on `New`; `CanOn` and `CheckOn`, which ask that the user holds the permission and owns the resource. A permission declared without a scope is as before, and so are `Can` and `Check`. auth keeps no ownership data. Additive |
| A32 | 2026-12-02 | §4.11, §5.13.14 | neozp D13 (F54): `auth/passkey` embeds the browser script, `passkey.Script` (an `fs.FS`) and `ScriptName`, with a documented data-attribute and JSON contract. Drawing a QR code for an authenticator app stays out of auth: it is ui's `components.QR`. Additive |
| A33 | 2026-12-02 | §4.13, §5.15 | neozp D13 (F56): a nested module `auth/apikey`, API keys for partners in bbolt as protobuf records, with `Create`, `Verify`, `Used`, `Revoke`, `RevokeOwner`, `List`, `Key.Can` and `apikeytest`. A key is never stronger than its owner. The guard that admits a key on an API's routes is handlers' (`authguard`). Additive |
| A34 | 2026-12-11 | §4.14, §5.16.1–5 | neozp D18, epistemer's choice: a confirmation bound to a purpose. `Confirm` is a `StepUp` that names a purpose, and its `Finish` leaves the session holding one confirmation. `Spend` uses it up once, within `confirm.lifetime`. Adds `Flow.Confirms` and `ErrNotConfirmed` ([ADR 0012](adr/0012-a34-a38.md)) |
| A35 | 2026-12-11 | §4.14, §5.16.6–11, §5.12 | neozp D18: a PIN, a method built into the core rather than a module (ADR 0012). It is offered only in a step-up, counts as no factor, locks after `pin.tries` wrong PINs, and is stored as an HMAC under a key derived for PINs. Adds `MethodPIN`, `PIN`, `NewPIN`, `PINState`, `PINInfo`, `MsgPINChanged`, `ErrPINRequired`, `ErrPINWeak` and `ErrPINLocked`. Biometrics are passkeys, which the core already has (§5.13) |
| A36 | 2026-12-11 | §4.14, §5.16.12–15 | neozp D18: `session.max`, a cap on a user's live sessions that a sign-in's `Finish` enforces. Adds `FlowSessions`, `Replace` and `ErrSessionLimit`, and `Flow.NewDevice` |
| A37 | 2026-12-11 | §4.14, §5.16.16 | neozp D18: `SignOutRefresh` ends a bearer session from its refresh token, for a client whose access token has expired |
| A38 | 2026-12-11 | §4.14, §5.16.17–20 | neozp D18: `ProveAddress` proves control of an address that no user need hold: `PurposeAddress`, `MsgAddressCode`, `Result.Address`, `Result.Channel` and `ErrBadAddress`. Its sends are also capped per client address. The four new settings are optional getters, so `auth.Config` is unchanged |
| A39 | 2026-12-11 | §4.15, §5.17 | neozp#24: a nested module `auth/approval`, a second person's approval of an action, in the app's PostgreSQL transaction: `Propose`, `Approve` (never by the proposer), `Reject` (the proposer's own is a withdrawal), `Waiting`, `Open`, a `Recorder` for the app's audit trail, and `Schema` for the app's migration ([ADR 0013](adr/0013-second-approval.md)). Additive, so this package's call under neozp D19 |
| A40 | 2026-12-11 | §4.7, §4.16, §5.10.11–14, §8 | A nested module `auth/accesspg`: `auth/access` with its groups, grants and memberships in the app's PostgreSQL, every method on the `Querier` it is given, so a change of power commits with the app's data ([ADR 0014](adr/0014-access-in-postgresql.md), neozp#30). The core gains `(*Perm).Level()` and `access.Lookup(key)`, which a second store needs. Additive, under neozp D19 |
| A42 | 2026-12-14 | §4.14, §5.16.24–30 | `SignUp(id, c)`, a `FinishOption` for a `ProveAddress` flow: a user the app's `Directory` knows, new to auth, whose own address the flow proved, gets a first password and a verified session in one `Finish`. Adds `ErrNotNew`. For an app that signs a new user in on the code that proved their address. Rule 30 is the trade-off. After the PR's review: rule 25 checks the address before the disabled flag; rule 26 uses `Link`'s test of a user new to auth (expired sessions, invitations and `Recover` or `Accept` flows count) and reads it before hashing; rule 24 refuses a carrier other than a cookie or a bearer and takes `NewPIN`, which sets the PIN in the same write (rule 27 says why). Additive, under neozp D19 |
| A43 | 2026-12-14 | §4.14 | `CheckPIN(pin)` judges a new PIN as `NewPIN`'s `Finish` does, so an app can refuse a weak PIN before it commits what the PIN goes with. It reads no user and changes nothing. Additive, under neozp D19 |
| A41 | 2026-12-14 | §4.14, §5.16.21–23 | `KeepTokens()`, a `FinishOption`: a step-up or confirmation of a bearer session verified before it keeps its tokens, so a client that can't take new tokens mid-call isn't signed out by confirming an action. Its tokens gain the step-up's freshness (rule 23, the trade-off). Additive, under neozp D19 |
| A44 | 2026-12-14 | §4.14, §5.16.14a | `Forget(id)`, a `FinishOption` for `SignIn`: forgets the user's registered device `id` in the same `Finish` transaction, unless the new session uses it, and records `device.removed` with reason `forgotten`. Does not depend on `Replace` or on any session being live, so an app making room passes the `Device` of the session it replaces and still forgets it if that session was revoked or expired before `Finish`, and avoids leaving the device trusted if a `ForgetDevice` after `Finish` fails. Additive, under neozp D19 |
| A45 | 2026-12-16 | §4.14 | `DeclareAct(name)`, `Act`, `Acts`, `ConfirmAct` and `SpendAct`: a confirmation's act is a value declared once in code, with the instance in `detail`, so its name is never retyped where it is confirmed or spent. `Confirm` and `Spend` with a purpose string are deprecated, not removed: the stored purpose is the same string, so pending confirmations carry over. Decided by epistemer on 2026-12-16 (no strings where a declaration can stand) |
| A46 | 2026-12-16 | §4.13 | `apikey`: `CreateFor` takes declared permissions; `Key.Grants(p)` and `Key.Perms()` read scopes back as the declared handles. `Create` and `Allows` with keys are deprecated. A stored key's scopes stay keys, since a key can outlive the code that declared a scope; `Perms` leaves out a scope no longer declared. Decided by epistemer on 2026-12-16 |
| A47 | 2026-12-16 | §4.7 | `access.Search(ctx, tr, q)`: find declared permissions by key or text in the request's locale, as handlers' `Table.Search` finds routes, for an admin picking what to grant. Decided by epistemer on 2026-12-16 |
| A48 | 2026-12-19 | §4.16 | `accesspg`: `(*Access).Pooled()` returns a `Pooled` with `Can` and `Check(ctx, id, p)` reading through the pool, the two methods `handlers/authguard` asks of a permission store, so an app that keeps its groups in PostgreSQL can guard routes and API keys with authguard. Additive, under neozp D19 |
| A49 | 2026-12-22 | §4.16, §5.10.4, §5.10.15 | `accesspg`: `WithLastMember(check)`, an `Option` of `New`, and its type `LastMember`. An app that keeps somebody in charge by its own rule (at least one active person who can manage the staff, in any group) checks it in the same transaction; with the option, that check, told which groups the member leaves, decides whether root's last member may leave root or be removed, in place of the built-in refusal, so an app can move everybody out of root once its own rule holds. Without it nothing changes. Changes invariant 4 for apps that pass the option, so decided by epistemer (2026-12-22, option 1 of auth#58). Additive |
| A50 | 2026-12-23 | §4.3, §5.1.9 | `ReplaceFactors()`, a `FinishOption` for an `Enroll` of a second factor: the user's other factors of the method are removed in the transaction that stores the new one. An app with one authenticator a person had to call `RemoveFactor` after `Finish`; when that was refused (the proof aged past `fresh.window` between the two, or the session ended) or the program stopped, the old authenticator went on signing in. Additive, under neozp D19 |
| A51 | 2026-12-23 | §4.1, §4.14, §5.1.9, §5.16.21–22 | `Policy.ChangeUnverified`, read with `AllowUnverified`: where an app takes a password alone, a session that isn't verified may change the password or the PIN under §5.1.9's other rules; factors and identities still need a verified one. `KeepTokens()` holds also for a bearer session that the step-up leaves unverified, since its level doesn't rise. Without both, such an app's user can sign in and then neither set a PIN, change the password nor confirm anything |
| A52 | 2026-12-25 | §4.14, §5.8.2 | `throttle.first`, an optional key: the first wait after `throttle.free` failures of a user or a pair, where it was fixed at a second. An app whose rule is one wait after five failures (`throttle.first` equal to `throttle.ceiling`) could only have it doubling from a second. The address's counter keeps the second: it counts whoever shares the address. Default unchanged. Additive, under neozp D19 |
| A54 | 2026-12-25 | §4.5, §5.2.4 | `HashPassword` and `SetHashedPassword`: the slow half of `SetPassword` before the app takes a lock or makes the user. An app that sets the first password in the transaction that makes the member held its lock on the staff for as long as a hash takes, and for its turn among `password.concurrency`. A password judged without the user's name or an address is refused as the app's mistake. The Directory has to find the user, so a member that a transaction makes gets the password once it commits. Additive; locked by epistemer on 2026-12-26. A53 (`With`, #69) was dropped the same day, and its number stays unused |
| A55 | 2026-12-26 | §4.5, §5.3.8–9, §5.7.2, §6.4, §7 | What happens to an address that is no longer the user's. A code, a link or an invitation sent to it is refused, and a flow it proved goes no further, with the answers an expired one gets; no new API. `AddressChanged(ctx, id, keep)` ends the other sessions, forgets the devices and cancels what is under way, in one write. Two proofs of one method are one factor, so a code to the old address and one to the new don't verify a session. Decided by epistemer on 2026-12-26 ("Add both to auth"). A53 and A54 are taken by open pull requests |
| A56 | 2026-12-26 | §5.8.1, §5.8.7, §5.8.9 | Tries at a code are bounded by the code, its sends, the address and the pair, and no longer by a counter of the user's. A proof that had no code to compare isn't counted. No signature changes ([ADR 0007](adr/0007-throttle-counters.md)) |
| A57 | 2026-12-26 | §5.7.7, §5.7.8, §4.3 | A session keeps one proof a method, the newest, where a step-up only added its own: `Session.Factors` holds no two proofs of a method, unless one of them says `Verified`. A device's label is cleaned as a factor's is, and a client's name is cut. No signature changes |
| A58 | 2026-12-26 | §5.6.1, §5.6.8, §8 | Refresh keeps two records a session, whatever its age. A refresh token names its session, so a replaced one is known without a record. It stays opaque and is 110 characters long, where it was 43. `Sweep` reads first and removes a few hundred records at a time; stopped half way, it leaves the rest to the next. No signature changes ([ADR 0015](adr/0015-refresh-tokens-name-their-session.md)) |
| A59 | 2026-12-26 | §5.1.7–9, §5.3.6, §5.5.8, §5.6.10, §5.14.7, §5.16.26 | Each use of a recovery link or an invitation has a flow of its own, so a second factor is proved by whoever finishes; `Follow` and `Accept` returned the same flow when called again. A recovery counts as under way for a new user only once its first proof is made. `Finish` refuses a proof by a recovery code or a PIN that was replaced since (`ErrNotReady`), as it does a module's; an authenticator app's proof names its own app. `RevokeUser` also ends sign-ins that are under way. No signature changes |
