package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/text/unicode/norm"

	"github.com/epistemer/auth/internal/password"
	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// Purpose is what a flow is for.
type Purpose int

const (
	PurposeSignIn Purpose = iota + 1
	PurposeStepUp
	PurposeRecover
	PurposeAccept
	PurposeEnroll
	// PurposeAddress proves control of an address that no user need hold
	// (A38).
	PurposeAddress
)

// The built-in methods' names.
const (
	MethodPassword     = "password"
	MethodEmailCode    = "email_code"
	MethodSMSCode      = "sms_code"
	MethodEmailLink    = "email_link"
	MethodTOTP         = "totp"
	MethodRecoveryCode = "recovery_code"
	// MethodPasskey is auth/passkey's method. Its credentials are enrolled
	// second factors (§5.13.12).
	MethodPasskey = "passkey"
)

// secondMethods are the methods that count as a second proof (§5.7.2).
var secondMethods = map[string]bool{
	MethodTOTP: true, MethodRecoveryCode: true, MethodEmailCode: true, MethodSMSCode: true,
	MethodPasskey: true,
}

// Flow is a flow's state as the client may see it.
type Flow struct {
	Token    string
	Purpose  Purpose
	Ready    bool     // Finish will succeed
	Verified bool     // a SignIn or StepUp would end in a verified session
	Offers   []string // the methods the UI may show next
	Expires  time.Time
	// Unlinked is a proved identity no user holds, in a flow started by
	// SignInWithout: the app links it to a user it creates (Link), or
	// starts again.
	Unlinked *Identity
	// Confirms is the purpose of a flow Confirm started; "" in any other
	// (A34).
	Confirms string
	// NewDevice is true for a SignIn that holds a first proof and whose
	// request presented no device auth registered for that user and still
	// holds. Before the first proof it is false for every login (A36).
	NewDevice bool

	insecure bool
}

// Write keeps the flow's token in the cookie carrier's flow cookie, and
// FlowToken reads it back from a request that went through Load. An app
// may carry the token another way; it is a secret either way (§5.1).
func (f Flow) Write(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName("flow", f.insecure), Value: f.Token, Path: "/", Expires: f.Expires,
		Secure: !f.insecure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

type flowTokenKey struct{}

// FlowToken returns the flow token a request carried in the flow cookie.
func FlowToken(ctx context.Context) (string, bool) {
	t, _ := ctx.Value(flowTokenKey{}).(string)
	return t, t != ""
}

// cookieName gives a cookie its __Host- prefix, which cookie.insecure drops
// for development over plain HTTP.
func cookieName(base string, insecure bool) string {
	if insecure {
		return base
	}
	return "__Host-" + base
}

// Carrier is how a session travels: a cookie, or a bearer token pair.
type Carrier struct{ c storepb.Carrier }

// Cookie is the browser's carrier.
func Cookie() Carrier { return Carrier{storepb.Carrier_CARRIER_COOKIE} }

// Bearer is an app's carrier: an access token and a refresh token.
func Bearer() Carrier { return Carrier{storepb.Carrier_CARRIER_BEARER} }

// StartOption changes how SignIn starts a flow.
type StartOption func(*startOptions)

type startOptions struct{ device string }

// Device passes the device token an app stored. The cookie carrier reads
// its own.
func Device(token string) StartOption { return func(o *startOptions) { o.device = token } }

// Proof is one proof of who the user is.
type Proof interface{ Method() string }

// secret is a proof whose value is a secret. It prints as its method only.
type secret struct{ method, value string }

func (p secret) Method() string   { return p.method }
func (p secret) String() string   { return p.method + " proof" }
func (p secret) GoString() string { return p.String() }

func Password(pw string) Proof       { return secret{MethodPassword, pw} }
func EmailCode(code string) Proof    { return secret{MethodEmailCode, code} }
func SMSCode(code string) Proof      { return secret{MethodSMSCode, code} }
func TOTP(code string) Proof         { return secret{MethodTOTP, code} }
func RecoveryCode(code string) Proof { return secret{MethodRecoveryCode, code} }

// FinishOption changes what Finish does.
type FinishOption func(*finishOptions)

type finishOptions struct {
	newPassword *string
	newPIN      *string
	remember    bool
	device      *string
	label       *string
	replace     *SessionID
	forget      DeviceID
	keepTokens  bool
	signUp      *signUp
	only        bool
}

// KeepTokens finishes a StepUp, or a Confirm, of a bearer session without
// new tokens, unless it verifies the session: the session keeps its generation,
// so the access and refresh tokens it holds stay valid, and Result.Access
// and Result.Refresh are empty. It suits a client that sends requests side
// by side and confirms an action mid-way, where new tokens would turn away
// the requests in flight. The kept tokens gain what the step-up proved, as
// the new ones would have (interface §5.1.12, A41). So somebody who copied
// them gains it too, and a refresh token they copied goes on working after a
// change of the password or PIN: don't use it where the change is to lock
// such a person out (rule 23 of §5.16). A cookie session, or a bearer session
// the step-up verifies, ignores it and gets new tokens.
func KeepTokens() FinishOption { return func(o *finishOptions) { o.keepTokens = true } }

// NewPassword sets the password a Recover, an Accept or an Enroll of the
// password stores.
func NewPassword(pw string) FinishOption { return func(o *finishOptions) { o.newPassword = &pw } }

// FactorLabel names the factor an Enroll adds, as Factors shows it. It is
// cut at 64 characters, control characters are dropped, and an empty label
// gives the method's own. The password and recovery codes ignore it.
func FactorLabel(label string) FinishOption { return func(o *finishOptions) { o.label = &label } }

// ReplaceFactors makes the factor an Enroll adds the only one of its method:
// Finish removes the user's others in the transaction that stores the new
// one, so one is never left behind, and sends MsgFactorRemoved for each. The
// recovery codes stay. Any other flow, the password, a PIN and recovery codes
// ignore it (interface A50).
func ReplaceFactors() FinishOption { return func(o *finishOptions) { o.only = true } }

// Replace ends one of the user's sessions in a SignIn's Finish, to make
// room under session.max: one of those FlowSessions listed. An ID that
// isn't a live session of the flow's user does nothing (§5.16.14).
func Replace(id SessionID) FinishOption { return func(o *finishOptions) { o.replace = &id } }

// Forget removes one of the user's registered devices in a SignIn's
// Finish, in the same transaction, unless it is the device the new
// session uses. It does not depend on Replace or on any session being
// live; an empty, unknown or another user's ID does nothing (§5.16.14a).
func Forget(id DeviceID) FinishOption { return func(o *finishOptions) { o.forget = id } }

// Remember gives a SignIn's session the longer idle lifetime.
func Remember() FinishOption { return func(o *finishOptions) { o.remember = true } }

// RememberDevice registers the device in a SignIn or StepUp that proved a
// second method (§5.7.5); in any other flow it does nothing. Result carries
// its token, which the cookie carrier keeps in a cookie of its own. The label
// is cleaned as FactorLabel's is (A57).
func RememberDevice(label string) FinishOption {
	label = cleanLabel(label)
	return func(o *finishOptions) { o.device = &label }
}

// loginKey is the throttle key of a login that didn't resolve: the SHA-256
// of its NFKC, lower-case, trimmed form, so spelling it differently buys
// nothing and the store holds no login (§5.8.1).
func loginKey(login string) []byte {
	k := sha256.Sum256([]byte(strings.TrimSpace(strings.ToLower(norm.NFKC.String(login)))))
	return k[:]
}

// SignIn starts a sign-in. It returns a flow for an unknown login exactly
// as for a known one (§5.1.3).
func (a *Auth) SignIn(ctx context.Context, login string, c Carrier, opts ...StartOption) (Flow, error) {
	switch c.c {
	case storepb.Carrier_CARRIER_COOKIE, storepb.Carrier_CARRIER_BEARER:
	default:
		return Flow{}, errors.New("auth: SignIn needs auth.Cookie() or auth.Bearer()")
	}
	var o startOptions
	for _, f := range opts {
		f(&o)
	}
	rec, err := a.resolve(ctx, login, PurposeSignIn)
	if err != nil {
		return Flow{}, err
	}
	rec.Carrier = c.c
	// A registered device of this user may stand for the second proof
	// (§5.7.1). A token that isn't one changes nothing and says nothing.
	token := o.device
	if token == "" && c.c == storepb.Carrier_CARRIER_COOKIE {
		token = deviceFromCookie(ctx)
	}
	if token != "" {
		if err := a.db.View(func(tx *bolt.Tx) error {
			d, err := a.findDevice(tx, token, UserID(rec.UserId))
			if d != nil {
				rec.DeviceId, rec.DeviceToken = d.Id, d.TokenHash
			}
			return err
		}); err != nil {
			return Flow{}, err
		}
	}
	return a.start(ctx, rec)
}

func validID(id UserID) error {
	if id == "" || len(id) > 64 || strings.IndexByte(string(id), 0) >= 0 {
		return fmt.Errorf("auth: the directory returned a user ID that is empty, over 64 bytes or holds a zero byte")
	}
	return nil
}

// StepUp starts a flow that upgrades s: to verified, or with a fresh proof.
// It is bound to s and can only be finished for it (§5.1.12).
func (a *Auth) StepUp(ctx context.Context, s *Session) (Flow, error) {
	return a.stepUp(ctx, s, "")
}

// stepUp starts a StepUp, which a Confirm is with a purpose (§5.16.1).
func (a *Auth) stepUp(ctx context.Context, s *Session, confirm string) (Flow, error) {
	if s == nil {
		return Flow{}, ErrNoSession
	}
	var sess storepb.Session
	err := a.db.View(func(tx *bolt.Tx) error {
		return store.Get(tx, store.Sessions, []byte(s.ID), &sess)
	})
	if errors.Is(err, store.ErrNotFound) || err == nil && (!a.live(&sess) || s.superseded(&sess)) {
		return Flow{}, ErrNoSession
	}
	if err != nil {
		return Flow{}, err
	}
	return a.start(ctx, &storepb.Flow{
		Purpose: int32(PurposeStepUp), UserId: sess.UserId, SessionId: sess.Id, Carrier: sess.Carrier,
		Confirm: confirm,
	})
}

func (a *Auth) start(ctx context.Context, rec *storepb.Flow) (Flow, error) {
	now := a.now()
	rec.Created = now.UnixNano()
	rec.Expires = now.Add(a.cfg.AuthFlowLifetime()).UnixNano()
	token, hash := secrets.NewToken()
	if err := a.db.Update(func(tx *bolt.Tx) error {
		return store.Put(tx, store.Flows, hash, rec)
	}); err != nil {
		return Flow{}, err
	}
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Flow{}, err
	}
	a.record(ctx, Event{Kind: "flow.started", User: UserID(rec.UserId), Session: SessionID(rec.SessionId), Reason: purposeWord(Purpose(rec.Purpose))})
	return a.flowOut(token, rec, v), nil
}

func purposeWord(p Purpose) string {
	return map[Purpose]string{
		PurposeSignIn: "signin", PurposeStepUp: "stepup", PurposeRecover: "recover",
		PurposeAccept: "accept", PurposeEnroll: "enroll", PurposeAddress: "address",
	}[p]
}

// view is what a flow's proofs add up to.
type view struct {
	ready, verified bool
	offers          []string
	cannot          bool // the policy needs verification and nothing left can give it
	newDevice       bool // a SignIn past its first proof from no registered device (A36)
}

// view works out a flow's state. Before a SignIn's first proof it doesn't
// look at the user at all, so a known and an unknown login answer alike
// (§5.1.3). sess is the bound session of a StepUp; nil loads it.
func (a *Auth) view(ctx context.Context, rec *storepb.Flow, sess *storepb.Session) (view, error) {
	// An identity waiting for Link takes no other proof (§5.14.7).
	if rec.UnlinkedMethod != "" {
		return view{}, nil
	}
	if err := a.stillReached(ctx, rec); err != nil {
		return view{}, err
	}
	v, err := a.viewOf(ctx, rec, sess)
	// A module method past its caps is no longer offered in this flow
	// (§5.5.9).
	v.offers = slices.DeleteFunc(v.offers, func(m string) bool { return a.methods[m] != nil && spent(rec, m) })
	return v, err
}

func (a *Auth) viewOf(ctx context.Context, rec *storepb.Flow, sess *storepb.Session) (view, error) {
	proofs := rec.Proofs
	if rec.UserId != "" && len(proofs) > 0 {
		var added int64
		if err := a.db.View(func(tx *bolt.Tx) (err error) {
			added, err = passwordAdded(tx, UserID(rec.UserId))
			return err
		}); err != nil {
			return view{}, err
		}
		proofs = current(proofs, added)
	}
	proven := func(f func(string) bool) bool {
		return slices.ContainsFunc(proofs, func(p *storepb.Factor) bool { return f(p.Method) })
	}
	isFirst := func(m string) bool { return slices.Contains(a.first, m) }
	switch Purpose(rec.Purpose) {
	case PurposeSignIn:
		if !proven(isFirst) {
			if rec.Without {
				return view{offers: a.moduleFirst()}, nil
			}
			return view{offers: slices.Clone(a.first)}, nil
		}
		u, err := a.user(ctx, UserID(rec.UserId))
		if err != nil {
			return view{}, err
		}
		pol := a.policy(ctx, u)
		seconds, err := a.seconds(ctx, u)
		if err != nil {
			return view{}, err
		}
		enrolled, err := a.enrolled(u.ID)
		if err != nil {
			return view{}, err
		}
		known, err := a.deviceOK(rec)
		if err != nil {
			return view{}, err
		}
		verified := a.twoFactors(proofs, enrolled) || known && pol.TrustDevices
		v := view{verified: verified, ready: verified || pol.AllowUnverified, newDevice: !known}
		if !verified {
			if seconds, err = a.notSameMailbox(ctx, u, proofs, seconds); err != nil {
				return view{}, err
			}
			seconds = slices.DeleteFunc(seconds, func(m string) bool { return proven(func(p string) bool { return p == m }) })
			v.offers = seconds
			v.cannot = !pol.AllowUnverified && len(seconds) == 0
		}
		return v, nil
	case PurposeStepUp:
		if sess == nil {
			sess = new(storepb.Session)
			err := a.db.View(func(tx *bolt.Tx) error {
				return store.Get(tx, store.Sessions, []byte(rec.SessionId), sess)
			})
			if errors.Is(err, store.ErrNotFound) {
				return view{}, ErrNoSession
			}
			if err != nil {
				return view{}, err
			}
		}
		// A step-up outlives nothing: once its session ends, so does it.
		if !a.live(sess) {
			return view{}, ErrNoSession
		}
		u, err := a.user(ctx, UserID(rec.UserId))
		if err != nil {
			return view{}, err
		}
		pol := a.policy(ctx, u)
		seconds, err := a.seconds(ctx, u)
		if err != nil {
			return view{}, err
		}
		enrolled, err := a.enrolled(u.ID)
		if err != nil {
			return view{}, err
		}
		verified := sess.Verified || a.twoFactors(append(slices.Clone(sess.Factors), proofs...), enrolled)
		v := view{verified: verified, ready: len(proofs) > 0 && (verified || pol.AllowUnverified)}
		has, err := a.hasPassword(UserID(rec.UserId))
		if err != nil {
			return view{}, err
		}
		if has {
			v.offers = append(v.offers, MethodPassword)
		}
		// A PIN is offered only here, in a step-up, and only while it can
		// be proved (§5.16.9).
		pin, _, err := a.pinUsable(UserID(rec.UserId))
		if err != nil {
			return view{}, err
		}
		if pin {
			v.offers = append(v.offers, MethodPIN)
		}
		v.offers = append(v.offers, seconds...)
		v.offers = slices.DeleteFunc(v.offers, func(m string) bool { return proven(func(p string) bool { return p == m }) })
		v.cannot = !verified && !pol.AllowUnverified && len(seconds) == 0
		return v, nil
	case PurposeRecover:
		// A recovery older than the password is stale (A11): it takes no
		// more proofs, so it can't spend a recovery code or a TOTP step.
		// Judged once it holds a proof: before, a known and an unknown
		// login's flows must look alike (§5.1.3).
		if err := a.notStale(rec); err != nil {
			return view{}, err
		}
		// The first proof is a link or a code to an address; then, for a
		// user with an enrolled factor, that factor: a second message to an
		// address never counts (§5.1.7).
		if !proven(func(m string) bool { return slices.Contains(recoverFirst, m) }) {
			return view{offers: slices.Clone(recoverFirst)}, nil
		}
		enrolled, err := a.factorMethods(UserID(rec.UserId))
		if err != nil {
			return view{}, err
		}
		if len(enrolled) == 0 || proven(func(m string) bool { return slices.Contains(enrolled, m) || m == MethodRecoveryCode }) {
			return view{ready: true}, nil
		}
		return view{offers: enrolled}, nil
	case PurposeEnroll:
		// Bound to its session, which must still be live, of a user not
		// disabled (§5.1.12). A new password needs nothing more proved; it
		// comes at Finish, which checks §5.1.9 again.
		sess, _, err := a.liveSession(ctx, &Session{ID: SessionID(rec.SessionId)})
		if err != nil {
			return view{}, err
		}
		if rec.EnrollMethod == MethodPassword || rec.EnrollMethod == MethodRecoveryCode || rec.EnrollMethod == MethodPIN {
			return view{ready: true, verified: sess.Verified}, nil
		}
		if proven(func(m string) bool { return m == rec.EnrollMethod }) {
			return view{ready: true, verified: sess.Verified}, nil
		}
		return view{offers: []string{rec.EnrollMethod}, verified: sess.Verified}, nil
	case PurposeAddress:
		// One code method, the address's own, and nothing else (§5.16.17).
		m := addressMethod(Channel(rec.AddressChannel))
		if proven(func(p string) bool { return p == m }) {
			return view{ready: true}, nil
		}
		return view{offers: []string{m}}, nil
	case PurposeAccept:
		if err := a.notStale(rec); err != nil {
			return view{}, err
		}
		// An invitation sets a password, so it is held to the same rule as
		// a recovery: a user with an enrolled factor must prove it too.
		if !proven(func(m string) bool { return m == methodInvitation }) {
			return view{}, nil
		}
		enrolled, err := a.factorMethods(UserID(rec.UserId))
		if err != nil {
			return view{}, err
		}
		if len(enrolled) == 0 || proven(func(m string) bool { return slices.Contains(enrolled, m) || m == MethodRecoveryCode }) {
			return view{ready: true}, nil
		}
		return view{offers: enrolled}, nil
	}
	return view{}, fmt.Errorf("auth: a flow with purpose %d", rec.Purpose)
}

// notStale refuses a flow that sets a password, once it holds a proof,
// if the password has changed since it began.
func (a *Auth) notStale(rec *storepb.Flow) error {
	var stale bool
	err := a.db.View(func(tx *bolt.Tx) (err error) {
		stale, err = staleTx(tx, rec)
		return err
	})
	if err != nil {
		return err
	}
	if stale {
		return ErrFlowExpired
	}
	return nil
}

// staleTx reports, in tx, whether rec is a recovery or an invitation that
// holds a proof and is older than the user's password.
func staleTx(tx *bolt.Tx, rec *storepb.Flow) (bool, error) {
	p := Purpose(rec.Purpose)
	if p != PurposeRecover && p != PurposeAccept || rec.UserId == "" || len(rec.Proofs) == 0 {
		return false, nil
	}
	added, err := passwordAdded(tx, UserID(rec.UserId))
	return added > rec.Created, err
}

func isSecond(m string) bool { return secondMethods[m] }

// countsAsSecond reports whether a proof of m is a second method for a
// user with the enrolled factors: with none, any second method; with
// some, only one of them or a recovery code (§5.7.2).
func countsAsSecond(m string, enrolled []string) bool {
	if !isSecond(m) {
		return false
	}
	return len(enrolled) == 0 || slices.Contains(enrolled, m) || m == MethodRecoveryCode
}

// newestProofs are the proofs a session keeps when it has had and a step-up
// made some more: one a method, the newest, in the order they came. A proof
// that says Verified is kept apart from one that doesn't, so an old one
// neither lends its mark to a new one nor goes for it (A57). A proof later
// than now, from before the clock was set back, gives way to a new one.
func newestProofs(had, made []*storepb.Factor, now time.Time) []*storepb.Factor {
	var out []*storepb.Factor
	for _, f := range slices.Concat(had, made) {
		i := slices.IndexFunc(out, func(p *storepb.Factor) bool { return p.Method == f.Method && p.Verified == f.Verified })
		if i >= 0 {
			if out[i].At > f.At && out[i].At <= now.UnixNano() {
				continue
			}
			out = slices.Delete(out, i, i+1)
		}
		out = append(out, f)
	}
	return out
}

// twoFactors reports whether proofs hold a first method and a second
// method in two distinct proofs: a method that may be either, proved once,
// is one factor, not two (§5.7.1), and two proofs that reached the user
// through one address are one (§5.7.2). One method proved twice is one factor
// too: a session signed in by a code to an old address and stepped up by one to
// the new has still proved a code alone (A55). Once the user has enrolled a
// factor, only it or a recovery code is a second method: a code sent to an
// address no longer is, also when it was proved before the enrolment
// (§5.7.2).
func (a *Auth) twoFactors(proofs []*storepb.Factor, enrolled []string) bool {
	// A module's proof that says Verified is two factors on its own
	// (§5.5.1).
	if slices.ContainsFunc(proofs, func(p *storepb.Factor) bool { return p.Verified }) {
		return true
	}
	second := func(m string) bool { return countsAsSecond(m, enrolled) }
	for i, p := range proofs {
		if !slices.Contains(a.first, p.Method) {
			continue
		}
		for j, q := range proofs {
			if i == j || p.Method == q.Method || !second(q.Method) {
				continue
			}
			if len(p.Channel) > 0 && bytes.Equal(p.Channel, q.Channel) {
				continue
			}
			return true
		}
	}
	return false
}

// current drops the password proofs made before the password last
// changed: a flow proved with the old password can't finish after it
// (§5.1.10).
func current(proofs []*storepb.Factor, added int64) []*storepb.Factor {
	return slices.DeleteFunc(slices.Clone(proofs), func(p *storepb.Factor) bool {
		return p.Method == MethodPassword && p.At < added
	})
}

// seconds are the second methods the user can prove now (§5.7.2): their
// enrolled factors, or, with none enrolled, a code to each address the
// directory has. Factors arrive with M4; until then every user is the
// second case.
func (a *Auth) seconds(ctx context.Context, u User) ([]string, error) {
	enrolled, err := a.enrolled(u.ID)
	if err != nil || len(enrolled) == 0 {
		if err != nil {
			return nil, err
		}
		return a.addresses(ctx, u)
	}
	// With a factor enrolled a code to an address is no second method
	// (§5.7.2), also when the factor's module isn't given.
	return a.factorMethods(u.ID)
}

// factorMethods are a user's enrolled factors and, with them, a recovery
// code while one is left (§5.4.6).
func (a *Auth) factorMethods(id UserID) ([]string, error) {
	var out []string
	err := a.db.View(func(tx *bolt.Tx) error {
		var err error
		if out, err = enrolledTx(tx, id); err != nil || len(out) == 0 {
			return err
		}
		// A module's factor is offered only while its module is given.
		out = slices.DeleteFunc(out, func(m string) bool { return !a.available(m) })
		left, err := a.hasRecovery(tx, id)
		if left {
			out = append(out, MethodRecoveryCode)
		}
		return err
	})
	return out, err
}

// enrolled returns the second methods the user has a credential for:
// their factors. Recovery codes alone are none; they come with a factor.
func (a *Auth) enrolled(id UserID) ([]string, error) {
	var out []string
	err := a.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = enrolledTx(tx, id)
		return err
	})
	return out, err
}

func enrolledTx(tx *bolt.Tx, id UserID) ([]string, error) {
	var out []string
	err := store.Scan(tx, store.Credentials, store.Prefix([]byte(id)), func(k, _ []byte) error {
		method, _, _ := strings.Cut(string(k[len(id)+1:]), "\x00")
		if isSecond(method) && method != MethodRecoveryCode && !slices.Contains(out, method) {
			out = append(out, method)
		}
		return nil
	})
	return out, err
}

// user gets a user the flow already resolved.
func (a *Auth) user(ctx context.Context, id UserID) (User, error) {
	u, err := a.dir.Get(ctx, id)
	if err != nil {
		return User{}, fmt.Errorf("auth: getting user: %w", err)
	}
	if u.ID != id {
		return User{}, fmt.Errorf("auth: the directory returned another user for an ID")
	}
	return u, nil
}

func (a *Auth) flowOut(token string, rec *storepb.Flow, v view) Flow {
	f := Flow{
		Token: token, Purpose: Purpose(rec.Purpose), Ready: v.ready, Verified: v.verified,
		Offers: v.offers, Expires: time.Unix(0, rec.Expires), insecure: a.cfg.AuthCookieInsecure(),
		Confirms: rec.Confirm, NewDevice: v.newDevice,
	}
	if rec.UnlinkedMethod != "" && rec.Unlinked != nil {
		u := rec.Unlinked
		f.Unlinked = &Identity{Issuer: u.Issuer, Subject: u.Subject, Email: u.Email, EmailVerified: u.EmailVerified}
	}
	return f
}

// loadFlow reads a live flow by its token's hash.
func (a *Auth) loadFlow(hash []byte) (*storepb.Flow, error) {
	rec := new(storepb.Flow)
	err := a.db.View(func(tx *bolt.Tx) error { return store.Get(tx, store.Flows, hash, rec) })
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrFlowExpired
	}
	if err != nil {
		return nil, err
	}
	if a.now().UnixNano() >= rec.Expires {
		return nil, ErrFlowExpired
	}
	return rec, nil
}

// Flow returns a flow's current state.
func (a *Auth) Flow(ctx context.Context, token string) (Flow, error) {
	rec, err := a.loadFlow(secrets.Hash(token))
	if err != nil {
		return Flow{}, err
	}
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Flow{}, err
	}
	return a.flowOut(token, rec, v), nil
}

// bound refuses a request that isn't the session a StepUp or Enroll flow was
// started from (§5.1.12): the flow's cookie is a secret, but it isn't a
// session. Finish checks the same, and so do Challenge and Prove, so that
// nobody else can add a proof to a flow only its own session can finish.
//
// An Enroll flow's proofs bring in a new credential (a code to a new
// address, a provider's identity, a passkey), so whoever adds one must be the
// session: no session is ErrNoSession, another is ErrFlowExpired. A StepUp
// flow's proofs are the user's own factors, so another session is refused
// and no session is left as it was (the contract tests of §7 prove a step-up
// before the session is loaded). The other purposes start without a session
// and are not bound.
func (a *Auth) bound(ctx context.Context, rec *storepb.Flow) error {
	p := Purpose(rec.Purpose)
	if p != PurposeEnroll && p != PurposeStepUp {
		return nil
	}
	cur, ok := From(ctx)
	if !ok {
		if p == PurposeEnroll {
			return ErrNoSession
		}
		return nil
	}
	if string(cur.ID) != rec.SessionId {
		a.record(ctx, Event{Kind: "session.refused", User: cur.User, Session: cur.ID, Reason: "other_session"})
		return ErrFlowExpired
	}
	return nil
}

// Prove adds a proof to a flow. A wrong proof returns the flow as it was,
// with the error.
func (a *Auth) Prove(ctx context.Context, token string, p Proof) (Flow, error) {
	hash := secrets.Hash(token)
	rec, err := a.loadFlow(hash)
	if err != nil {
		return Flow{}, err
	}
	if err := a.bound(ctx, rec); err != nil {
		return Flow{}, err
	}
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Flow{}, err
	}
	if p == nil || !slices.Contains(v.offers, p.Method()) {
		// A locked PIN isn't offered, and says why (§5.16.10).
		if p != nil && p.Method() == MethodPIN && Purpose(rec.Purpose) == PurposeStepUp {
			if _, locked, err := a.pinUsable(UserID(rec.UserId)); err != nil || locked {
				if err != nil {
					return a.flowOut(token, rec, v), err
				}
				return a.flowOut(token, rec, v), ErrPINLocked
			}
		}
		return a.flowOut(token, rec, v), ErrMethodUnavailable
	}
	if m := a.methods[p.Method()]; m != nil {
		return a.proveModule(ctx, token, hash, rec, v, m, p)
	}
	s, ok := p.(secret)
	if !ok {
		return a.flowOut(token, rec, v), ErrMethodUnavailable
	}
	switch p.Method() {
	case MethodPassword:
		return a.provePassword(ctx, token, hash, rec, v, s.value)
	case MethodEmailCode, MethodSMSCode:
		return a.proveCode(ctx, token, hash, rec, v, s.method, s.value)
	case MethodTOTP:
		return a.proveTOTP(ctx, token, hash, rec, v, s.value)
	case MethodRecoveryCode:
		return a.proveRecovery(ctx, token, hash, rec, v, s.value)
	case MethodPIN:
		return a.provePIN(ctx, token, hash, rec, v, s.value)
	}
	return a.flowOut(token, rec, v), ErrMethodUnavailable
}

// whileVerifying lets a test act while provePassword hashes.
var whileVerifying func()

// provePassword does one password hash whatever the login: against the
// user's hash, or the dummy for an unknown login or a user with no
// password (§5.1.4).
func (a *Auth) provePassword(ctx context.Context, token string, hash []byte, rec *storepb.Flow, v view, pw string) (Flow, error) {
	before := a.flowOut(token, rec, v)
	// Counted before it is checked; a refused attempt does no hashing
	// (§5.8.3, §5.8.4).
	sub, err := a.subjectFor(ctx, rec)
	if err != nil {
		return before, err
	}
	at, err := a.count(sub)
	if err != nil {
		if errors.Is(err, ErrTooManyAttempts) {
			a.record(ctx, Event{Kind: "proof.refused", User: UserID(rec.UserId), Session: SessionID(rec.SessionId), Method: MethodPassword, Reason: "throttled"})
		}
		return before, err
	}
	// The proof is dated when the hash it is checked against was read: a
	// password changed while it was hashing is newer, and current() then
	// drops the proof (§5.1.10).
	read := a.now().UnixNano()
	var stored string
	var storedAdded int64
	if !rec.NoUser {
		var err error
		if stored, storedAdded, err = a.passwordRecord(UserID(rec.UserId)); err != nil {
			return before, err
		}
	}
	ok, rehash := false, false
	reason := "bad_credentials"
	if stored == "" {
		if err := a.hasher.Dummy(ctx, pw); err != nil {
			return before, err
		}
	} else {
		var err error
		ok, rehash, err = a.hasher.Verify(ctx, pw, stored)
		if whileVerifying != nil {
			whileVerifying()
		}
		switch {
		case errors.Is(err, password.ErrMalformed):
			reason = "malformed_hash"
		case err != nil:
			return before, err
		}
	}
	if !ok {
		a.record(ctx, Event{Kind: "proof.refused", User: UserID(rec.UserId), Session: SessionID(rec.SessionId), Method: MethodPassword, Reason: reason})
		return before, ErrBadCredentials
	}
	u, err := a.user(ctx, UserID(rec.UserId))
	if err != nil {
		return before, err
	}
	if u.Disabled {
		a.record(ctx, Event{Kind: "proof.refused", User: u.ID, Session: SessionID(rec.SessionId), Method: MethodPassword, Reason: "disabled"})
		return before, ErrUserDisabled
	}
	if rehash {
		// A failure here costs only the upgrade; the next sign-in retries.
		if phc, err := a.hasher.Hash(ctx, pw); err == nil {
			_, _, _ = a.storePassword(u.ID, phc, stored)
		}
	}
	// Recorded only if the password is still the one checked: a change
	// while it hashed sets a new time (a rehash keeps it), and the old
	// password is then refused (§5.1.10).
	got, err := a.addProofIf(hash, &storepb.Factor{Method: MethodPassword, At: read}, func(tx *bolt.Tx) error {
		added, err := passwordAdded(tx, u.ID)
		if err == nil && added != storedAdded {
			return errChanged
		}
		return err
	})
	if errors.Is(err, errChanged) {
		a.record(ctx, Event{Kind: "proof.refused", User: u.ID, Session: SessionID(rec.SessionId), Method: MethodPassword, Reason: "changed"})
		return before, ErrBadCredentials
	}
	if err != nil {
		return before, err
	}
	rec = got
	// Only a proof that is accepted clears counters; a disabled user's
	// right password stays counted, the strict side.
	if err := a.succeed(at); err != nil {
		return before, err
	}
	a.record(ctx, Event{Kind: "proof.accepted", User: u.ID, Session: SessionID(rec.SessionId), Method: MethodPassword})
	v, err = a.view(ctx, rec, nil)
	if err != nil {
		return before, err
	}
	out := a.flowOut(token, rec, v)
	if v.cannot {
		return out, ErrCannotVerify
	}
	return out, nil
}

// addProof records a proof in the flow, which must still be live.
func (a *Auth) addProof(hash []byte, f *storepb.Factor) (*storepb.Flow, error) {
	return a.addProofIf(hash, f, nil)
}

// addProofIf is addProof, if check, run in the same transaction, passes.
func (a *Auth) addProofIf(hash []byte, f *storepb.Factor, check func(tx *bolt.Tx) error) (*storepb.Flow, error) {
	rec := new(storepb.Flow)
	err := a.db.Update(func(tx *bolt.Tx) error {
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		if err := store.Get(tx, store.Flows, hash, rec); err != nil {
			return err
		}
		if a.now().UnixNano() >= rec.Expires {
			return store.ErrNotFound
		}
		// One proof per method: concurrent proofs of one method make one
		// factor, with the later time.
		if i := slices.IndexFunc(rec.Proofs, func(p *storepb.Factor) bool { return p.Method == f.Method }); i >= 0 {
			rec.Proofs[i].At = max(rec.Proofs[i].At, f.At)
			rec.Proofs[i].Verified = rec.Proofs[i].Verified || f.Verified
		} else {
			rec.Proofs = append(rec.Proofs, f)
		}
		return store.Put(tx, store.Flows, hash, rec)
	})
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrFlowExpired
	}
	return rec, err
}

// Finish ends the flow. For a SignIn it makes the session; for a StepUp it
// upgrades the flow's session.
func (a *Auth) Finish(ctx context.Context, token string, opts ...FinishOption) (Result, error) {
	hash := secrets.Hash(token)
	rec, err := a.loadFlow(hash)
	if err != nil {
		return Result{}, err
	}
	var o finishOptions
	for _, f := range opts {
		f(&o)
	}
	var res Result
	switch Purpose(rec.Purpose) {
	case PurposeSignIn:
		res, err = a.finishSignIn(ctx, hash, rec, o)
	case PurposeStepUp:
		res, err = a.finishStepUp(ctx, hash, rec, o)
	case PurposeRecover, PurposeAccept:
		res, err = a.finishPassword(ctx, hash, rec, o)
	case PurposeEnroll:
		res, err = a.finishEnroll(ctx, hash, rec, o)
	case PurposeAddress:
		if o.signUp != nil {
			res, err = a.finishSignUp(ctx, hash, rec, o)
			break
		}
		res, err = a.finishAddress(ctx, hash, rec)
	default:
		return Result{}, fmt.Errorf("auth: a flow with purpose %d", rec.Purpose)
	}
	if err != nil {
		return Result{}, err
	}
	// Result.Write clears the flow cookie under the name it was set with,
	// whatever the purpose.
	res.insecure = a.cfg.AuthCookieInsecure()
	return res, nil
}

func (a *Auth) finishSignIn(ctx context.Context, hash []byte, rec *storepb.Flow, o finishOptions) (Result, error) {
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Result{}, err
	}
	if !v.ready {
		return Result{}, ErrNotReady
	}
	u, err := a.user(ctx, UserID(rec.UserId))
	if err != nil {
		return Result{}, err
	}
	if u.Disabled {
		a.record(ctx, Event{Kind: "session.refused", User: u.ID, Reason: "disabled"})
		return Result{}, ErrUserDisabled
	}
	claims, err := a.claims(ctx, u)
	if err != nil {
		return Result{}, err
	}
	pol := a.policy(ctx, u)
	now := a.now()
	token, tokenHash := secrets.NewToken()
	sess := &storepb.Session{
		Id: secrets.NewID(), UserId: string(u.ID), TokenHash: tokenHash, Carrier: rec.Carrier,
		Verified: v.verified, Generation: 1, Factors: rec.Proofs, Remembered: o.remember,
		Created: now.UnixNano(), Seen: now.UnixNano(), Expires: now.Add(a.cfg.AuthSessionLifetime()).UnixNano(),
		Client: clientRecord(clientFrom(ctx)), Claims: claims,
	}
	var ended *Session
	var replaced SessionID
	var forgotDevice bool
	var device, refresh, access string
	var deviceExpires int64
	var added bool
	var deviceLabel string
	err = a.db.Update(func(tx *bolt.Tx) error {
		ended, replaced, forgotDevice = nil, "", false
		device, refresh, access, deviceExpires, added, deviceLabel = "", "", "", 0, false, ""
		sess.DeviceId, sess.Verified = "", v.verified
		// The flow is spent here, in the transaction that makes the
		// session: of two concurrent Finishes only one finds it.
		proofs, err := a.spend(tx, hash)
		if err != nil {
			return err
		}
		sess.Factors = proofs
		// The device the flow used, if it still is one: its token is
		// replaced now, and only now (§5.7.5). A session verified by it
		// needs it still registered.
		d, err := a.flowDevice(tx, rec)
		if err != nil {
			return err
		}
		enrolled, err := enrolledTx(tx, u.ID)
		if err != nil {
			return err
		}
		two := a.twoFactors(proofs, enrolled)
		used := d != nil && !two && pol.TrustDevices
		if sess.Verified && !two && !used {
			// The device went since the view: verified no more.
			if !pol.AllowUnverified {
				return errChanged
			}
			sess.Verified = false
		}
		switch {
		case used:
			// A sign-in that used the device replaces its token.
			if device, err = a.rotateDevice(tx, d); err != nil {
				return err
			}
			sess.DeviceId, deviceExpires = d.Id, d.Expires
		case o.device != nil && two && d != nil:
			// Remembered again: the same device, a new token and label.
			d.Label = *o.device
			if device, err = a.rotateDevice(tx, d); err != nil {
				return err
			}
			sess.DeviceId, deviceExpires = d.Id, d.Expires
		case o.device != nil && two:
			// Registered only by a flow that proved a second method.
			t, nd, err := a.registerDevice(tx, u.ID, *o.device)
			if err != nil {
				return err
			}
			device, added, sess.DeviceId, deviceExpires, deviceLabel = t, true, nd.Id, nd.Expires, nd.Label
		}
		if sess.Carrier == storepb.Carrier_CARRIER_BEARER {
			if refresh, err = a.issueRefresh(tx, sess); err != nil {
				return err
			}
			// Issued here, so a failure leaves nothing done.
			if access, err = a.issueAccess(sess); err != nil {
				return err
			}
		}
		// A sign-in never continues the session the request carries: that
		// one ends, whoever it belonged to (§5.6.3).
		ended = nil
		if cur, ok := carried(ctx); ok {
			ok, err := a.endSession(tx, string(cur.ID))
			if err != nil {
				return err
			}
			if ok {
				ended = cur
			}
		}
		// The cap on live sessions, judged here so two sign-ins can't both
		// take the last place; Replace makes room first (§5.16.12,
		// §5.16.14).
		if o.replace != nil {
			var r storepb.Session
			err := store.Get(tx, store.Sessions, []byte(*o.replace), &r)
			switch {
			case err == nil && r.UserId == string(u.ID) && a.live(&r):
				if _, err := a.endSession(tx, r.Id); err != nil {
					return err
				}
				replaced = SessionID(r.Id)
			case err != nil && !errors.Is(err, store.ErrNotFound):
				return err
			}
		}
		// Forget removes a registered device of the flow's user in the same
		// transaction, unless the new session uses it (§5.16.14a).
		if o.forget != "" && string(o.forget) != sess.DeviceId {
			var rd storepb.Device
			err := store.Get(tx, store.Devices, []byte(o.forget), &rd)
			switch {
			case err == nil && rd.UserId == string(u.ID):
				if err := deleteDevice(tx, &rd); err != nil {
					return err
				}
				forgotDevice = true
			case err != nil && !errors.Is(err, store.ErrNotFound):
				return err
			}
		}
		if max := a.sessionMax(); max > 0 {
			n, err := a.liveCountTx(tx, u.ID)
			if err != nil {
				return err
			}
			if n >= max {
				return errSessionLimit
			}
		}
		return putSession(tx, sess)
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return Result{}, ErrFlowExpired
	case errors.Is(err, errChanged):
		return Result{}, ErrNotReady
	case errors.Is(err, errSessionLimit):
		// Nothing was written: the flow keeps its proofs (§5.16.12).
		a.record(ctx, Event{Kind: "session.refused", User: u.ID, Reason: "limit"})
		return Result{}, ErrSessionLimit
	case err != nil:
		return Result{}, err
	}
	if ended != nil {
		a.record(ctx, Event{Kind: "session.ended", User: ended.User, Session: ended.ID, Reason: "signed_in_again"})
	}
	if replaced != "" {
		a.record(ctx, Event{Kind: "session.ended", User: u.ID, Session: replaced, Reason: "replaced"})
	}
	if forgotDevice {
		a.record(ctx, Event{Kind: "device.removed", User: u.ID, Reason: "forgotten"})
	}
	a.record(ctx, Event{Kind: "session.created", User: u.ID, Session: SessionID(sess.Id), Reason: verifiedWord(sess.Verified)})
	if added {
		a.record(ctx, Event{Kind: "device.added", User: u.ID, Session: SessionID(sess.Id)})
		a.notify(ctx, u, MsgNewDevice, deviceLabel)
	}
	r := a.result(sess, token)
	r.withDevice(device, deviceExpires)
	r.withBearer(access, refresh)
	return r, nil
}

func verifiedWord(v bool) string {
	if v {
		return "verified"
	}
	return "unverified"
}

// finishStepUp upgrades the bound session in place: its new proofs, its
// status, a new token and a higher generation (§5.6.3, §5.7.7).
func (a *Auth) finishStepUp(ctx context.Context, hash []byte, rec *storepb.Flow, o finishOptions) (Result, error) {
	cur, ok := From(ctx)
	if !ok {
		return Result{}, ErrNoSession
	}
	if string(cur.ID) != rec.SessionId {
		a.record(ctx, Event{Kind: "session.refused", User: cur.User, Session: cur.ID, Reason: "other_session"})
		return Result{}, ErrFlowExpired
	}
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Result{}, err
	}
	if !v.ready {
		return Result{}, ErrNotReady
	}
	u, err := a.user(ctx, UserID(rec.UserId))
	if err != nil {
		return Result{}, err
	}
	if u.Disabled {
		a.record(ctx, Event{Kind: "session.refused", User: u.ID, Session: cur.ID, Reason: "disabled"})
		return Result{}, ErrUserDisabled
	}
	claims, err := a.claims(ctx, u)
	if err != nil {
		return Result{}, err
	}
	token, tokenHash := secrets.NewToken()
	sess := new(storepb.Session)
	var device, refresh, access string
	var deviceExpires int64
	var added, keep bool
	var deviceLabel string
	err = a.db.Update(func(tx *bolt.Tx) error {
		proofs, err := a.spend(tx, hash)
		if err != nil {
			return err
		}
		if err := store.Get(tx, store.Sessions, []byte(rec.SessionId), sess); err != nil {
			return err
		}
		if !a.live(sess) || cur.superseded(sess) {
			return errNoSession
		}
		// Judged again under the write lock: a factor enrolled since the
		// view takes away what an address code proved (§5.7.2).
		enrolled, err := enrolledTx(tx, u.ID)
		if err != nil {
			return err
		}
		two := a.twoFactors(append(slices.Clone(sess.Factors), proofs...), enrolled)
		if v.verified && !sess.Verified && !two && !a.policy(ctx, u).AllowUnverified {
			return errChanged
		}
		// KeepTokens holds for a bearer session whose level stays as it is: a
		// step-up that verifies a session always rotates (A41).
		keep = o.keepTokens && sess.Carrier == storepb.Carrier_CARRIER_BEARER && (sess.Verified || !two)
		if !keep {
			if err := store.Delete(tx, store.SessionTokens, sess.TokenHash); err != nil {
				return err
			}
			sess.TokenHash = tokenHash
			sess.Generation++
		}
		sess.Verified = sess.Verified || two
		sess.Factors = newestProofs(sess.Factors, proofs, a.now())
		sess.Claims = claims
		// A Confirm leaves its one confirmation, replacing an earlier one
		// (§5.16.2).
		if rec.Confirm != "" {
			h := sha256.Sum256([]byte(rec.Confirm))
			sess.ConfirmPurpose, sess.ConfirmAt = h[:], a.now().UnixNano()
		}
		device, deviceExpires, added, deviceLabel = "", 0, false, ""
		// Registered only when this step-up itself proved a second
		// method, and the session has no live device already.
		cur, err := a.liveDevice(tx, sess.DeviceId, u.ID)
		if err != nil {
			return err
		}
		if o.device != nil && cur == nil && slices.ContainsFunc(proofs, func(p *storepb.Factor) bool { return countsAsSecond(p.Method, enrolled) }) && two {
			t, nd, err := a.registerDevice(tx, u.ID, *o.device)
			if err != nil {
				return err
			}
			device, added, sess.DeviceId, deviceExpires, deviceLabel = t, true, nd.Id, nd.Expires, nd.Label
		}
		// New tokens for the new privilege; the old refresh tokens end.
		if sess.Carrier == storepb.Carrier_CARRIER_BEARER && !keep {
			if err := a.retireRefresh(tx, sess.Id); err != nil {
				return err
			}
			if refresh, err = a.issueRefresh(tx, sess); err != nil {
				return err
			}
			if access, err = a.issueAccess(sess); err != nil {
				return err
			}
		}
		return putSession(tx, sess)
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return Result{}, ErrFlowExpired
	case errors.Is(err, errChanged):
		return Result{}, ErrNotReady
	case errors.Is(err, errNoSession):
		return Result{}, ErrNoSession
	case err != nil:
		return Result{}, err
	}
	a.record(ctx, Event{Kind: "session.upgraded", User: u.ID, Session: SessionID(sess.Id), Reason: verifiedWord(sess.Verified)})
	if rec.Confirm != "" {
		a.record(ctx, Event{Kind: "confirmation.made", User: u.ID, Session: SessionID(sess.Id)})
	}
	if added {
		a.record(ctx, Event{Kind: "device.added", User: u.ID, Session: SessionID(sess.Id)})
		a.notify(ctx, u, MsgNewDevice, deviceLabel)
	}
	r := a.result(sess, token)
	r.withDevice(device, deviceExpires)
	r.withBearer(access, refresh)
	return r, nil
}

var (
	errSessionLimit = errors.New("auth: the user holds session.max sessions")
	errNoSession    = errors.New("auth: the session ended")
	errChanged      = errors.New("auth: the password changed since the flow's proof")
)

// spend deletes a flow in tx and returns its proofs. It reads the flow
// again, under the write lock: a flow that expired, or whose password proof
// a password change has made stale since the caller looked, isn't spent.
func (a *Auth) spend(tx *bolt.Tx, hash []byte) ([]*storepb.Factor, error) {
	var rec storepb.Flow
	if err := store.Get(tx, store.Flows, hash, &rec); err != nil {
		return nil, err
	}
	if a.now().UnixNano() >= rec.Expires {
		return nil, store.ErrNotFound
	}
	added, err := passwordAdded(tx, UserID(rec.UserId))
	if err != nil {
		return nil, err
	}
	proofs := current(rec.Proofs, added)
	if len(proofs) != len(rec.Proofs) {
		return nil, errChanged
	}
	// A proof stands only while the credential it used does: one removed,
	// unlinked or reset since can't finish the flow (review 0027).
	if Purpose(rec.Purpose) != PurposeEnroll {
		for _, p := range proofs {
			ok, err := proofStandsTx(tx, UserID(rec.UserId), p)
			if err != nil || !ok {
				if err == nil {
					err = errChanged
				}
				return nil, err
			}
		}
	}
	return proofs, store.Delete(tx, store.Flows, hash)
}

// proofStandsTx reports whether the credential a proof used is still the
// user's: a module's and an authenticator app's by its key, a PIN and a set
// of recovery codes by its edition, since a new one takes the old one's key
// (A59). A password's proof is judged by its time (current), and one that came
// through an address by the address (stillReached).
func proofStandsTx(tx *bolt.Tx, user UserID, p *storepb.Factor) (bool, error) {
	switch p.Method {
	case MethodPassword, MethodEmailCode, MethodSMSCode, MethodEmailLink, methodInvitation:
		return true, nil
	case MethodPIN, MethodRecoveryCode:
		key := pinKey(user)
		if p.Method == MethodRecoveryCode {
			key = recoveryKey(user)
		}
		c := new(storepb.Credential)
		err := store.Get(tx, store.Credentials, key, c)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return err == nil && bytes.Equal(c.Edition, p.Credential), err
	}
	prefix := store.Prefix([]byte(user), []byte(p.Method))
	if len(p.Credential) > 0 {
		return store.B(tx, store.Credentials).Get(append(prefix, p.Credential...)) != nil, nil
	}
	// An authenticator app's proof from before A59 names none: any will do.
	found := false
	err := store.Scan(tx, store.Credentials, prefix, func(_, _ []byte) error {
		found = true
		return nil
	})
	return found, err
}

// notSameMailbox drops from seconds the codes that would go to a mailbox a
// proof already showed control of: with it they make one factor (§5.7.2),
// so they mustn't be offered as a second (review 0027).
func (a *Auth) notSameMailbox(ctx context.Context, u User, proofs []*storepb.Factor, seconds []string) ([]string, error) {
	out := seconds[:0:0]
	for _, m := range seconds {
		ch, ok := codeChannel(m)
		if !ok {
			out = append(out, m)
			continue
		}
		addr, err := a.address(ctx, u.ID, ch)
		if err != nil {
			return nil, err
		}
		key := channelKey(addr)
		if key != nil && slices.ContainsFunc(proofs, func(p *storepb.Factor) bool { return bytes.Equal(p.Channel, key) && p.Method != m }) {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}
