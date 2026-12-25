package auth

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/epistemer/cfgx"
	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/password"
	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/testtext"
)

// Tests of A34–A38 (interface §5.16).

// extConfig is the test config with the optional keys of §4.14.
type extConfig struct {
	*config
	confirm          time.Duration
	pinLen, pinTries int
	max              int
	first            time.Duration
}

func (c *extConfig) AuthConfirmLifetime() time.Duration { return c.confirm }
func (c *extConfig) AuthPINLength() int                 { return c.pinLen }
func (c *extConfig) AuthPINTries() int                  { return c.pinTries }
func (c *extConfig) AuthSessionMax() int                { return c.max }
func (c *extConfig) AuthThrottleFirst() time.Duration   { return c.first }

func extDefaults() *extConfig {
	return &extConfig{config: defaults(), confirm: 2 * time.Minute, pinLen: 6, pinTries: 5, first: time.Second}
}

// newExtKit is newKit on an extConfig, with sara (email) and omar.
func newExtKit(t *testing.T, edit func(*extConfig), opts ...Option) *kit {
	t.Helper()
	cfg := extDefaults()
	if edit != nil {
		edit(cfg)
	}
	db, err := bolt.Open(filepath.Join(t.TempDir(), "auth.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	k := &kit{
		dir:    &directory{users: map[string]User{}, addrs: map[UserID]map[Channel]string{}},
		out:    &outbox{},
		events: &events{},
		clock:  &clock{t: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)},
		ctx:    context.Background(),
	}
	opts = append([]Option{WithRecorder(k.events), WithClock(k.clock.now)}, opts...)
	if k.Auth, err = New(db, cfg, k.dir, k.out, opts...); err != nil {
		t.Fatal(err)
	}
	if k.hasher, err = password.New(cheap, 4); err != nil {
		t.Fatal(err)
	}
	k.addUser(t, "sara", User{ID: "u1", Name: "sara"}, goodPassword, saraMail)
	k.addUser(t, "omar", User{ID: "u2", Name: "omar"}, goodPassword, "omar@toyshop.example")
	return k
}

// confirmed runs a Confirm of purpose on s with the password and returns
// the session after its Finish.
func (k *kit) confirmed(t *testing.T, s *Session, purpose string) *Session {
	t.Helper()
	f, err := k.Confirm(k.ctx, s, purpose)
	if err != nil {
		t.Fatal(err)
	}
	if f.Purpose != PurposeStepUp || f.Confirms != purpose {
		t.Fatalf("Confirm's flow %+v", f)
	}
	if f, err = k.Prove(k.ctx, f.Token, Password(goodPassword)); err != nil || !f.Ready {
		t.Fatalf("Prove: %+v %v", f, err)
	}
	res, err := k.Finish(withSession(k.ctx, s), f.Token)
	if err != nil {
		t.Fatal(err)
	}
	return res.Session
}

func (k *kit) kinds(kind string) int {
	n := 0
	for _, e := range k.events.all {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// §5.16.1–4: a confirmation is spent once, for its purpose only, within
// confirm.lifetime; a wrong purpose leaves it.
func TestConfirmSpendOnce(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	const p = "transfer:42:100.00"
	if err := k.Spend(k.ctx, s, p); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("before Confirm: %v", err)
	}
	s = k.confirmed(t, s, p)
	if err := k.Spend(k.ctx, s, "transfer:42:999.00"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("another purpose: %v", err)
	}
	if err := k.Spend(k.ctx, s, p); err != nil {
		t.Fatalf("Spend: %v", err)
	}
	if err := k.Spend(k.ctx, s, p); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("spent twice: %v", err)
	}
	if k.kinds("confirmation.made") != 1 || k.kinds("confirmation.spent") != 1 || k.kinds("confirmation.refused") != 3 {
		t.Errorf("events %+v", k.events.all)
	}
	for _, bad := range []string{"", "a\nb", string(make([]byte, 257)), "\xff"} {
		if _, err := k.Confirm(k.ctx, s, bad); err == nil {
			t.Errorf("Confirm took %q", bad)
		}
	}
}

func TestConfirmExpires(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.confirm = 5 * time.Minute })
	s := twoFactorSignIn(t, k, nil).Session
	s = k.confirmed(t, s, "pay")
	k.clock.advance(4 * time.Minute)
	if err := k.Spend(k.ctx, s, "pay"); err != nil {
		t.Fatalf("within confirm.lifetime: %v", err)
	}
	s = k.confirmed(t, s, "pay")
	k.clock.advance(5 * time.Minute)
	if err := k.Spend(k.ctx, s, "pay"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("at confirm.lifetime: %v", err)
	}
	// The expired one was dropped, not left to a clock stepped back.
	k.clock.advance(-5 * time.Minute)
	if err := k.Spend(k.ctx, s, "pay"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("after the clock stepped back: %v", err)
	}
}

// §5.16.3: what the session proved before doesn't make a Confirm ready.
func TestConfirmNeedsItsOwnProof(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	f, err := k.Confirm(k.ctx, s, "pay")
	if err != nil || f.Ready {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := k.Finish(withSession(k.ctx, s), f.Token); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Finish with no proof: %v", err)
	}
	if err := k.Spend(k.ctx, s, "pay"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("Spend: %v", err)
	}
}

// §5.16.4: Spend refuses a copy from before a later step-up, an ended
// session, and someone else's.
func TestSpendSession(t *testing.T) {
	k := newExtKit(t, nil)
	before := twoFactorSignIn(t, k, nil).Session
	s := k.confirmed(t, before, "pay")
	if err := k.Spend(k.ctx, before, "pay"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("a copy from before the step-up: %v", err)
	}
	other := *s
	other.User = "u2"
	if err := k.Spend(k.ctx, &other, "pay"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("another user's: %v", err)
	}
	if err := k.Revoke(k.ctx, "u1", s.ID); err != nil {
		t.Fatal(err)
	}
	if err := k.Spend(k.ctx, s, "pay"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("an ended session: %v", err)
	}
	if err := k.Spend(k.ctx, nil, "pay"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("nil: %v", err)
	}
}

// §5.16.4: of concurrent Spends one succeeds.
func TestSpendConcurrent(t *testing.T) {
	k := newExtKit(t, nil)
	s := k.confirmed(t, twoFactorSignIn(t, k, nil).Session, "pay")
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 16 {
		wg.Go(func() {
			if k.Spend(k.ctx, s, "pay") == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d Spends succeeded", ok)
	}
}

// §5.16.2: a later Confirm replaces the earlier one; a plain StepUp
// leaves it.
func TestConfirmReplaced(t *testing.T) {
	k := newExtKit(t, nil)
	s := k.confirmed(t, twoFactorSignIn(t, k, nil).Session, "first")
	s = k.confirmed(t, s, "second")
	if err := k.Spend(k.ctx, s, "first"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("the replaced one: %v", err)
	}
	f, _ := k.StepUp(k.ctx, s)
	f, _ = k.Prove(k.ctx, f.Token, Password(goodPassword))
	res, err := k.Finish(withSession(k.ctx, s), f.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Spend(k.ctx, res.Session, "second"); err != nil {
		t.Fatalf("after a plain step-up: %v", err)
	}
}

const testPIN = "258036"

// setPIN sets a PIN for s's user through Enroll.
func (k *kit) setPIN(t *testing.T, s *Session, pin string) (Result, error) {
	t.Helper()
	ctx := withSession(k.ctx, s)
	f, err := k.Enroll(ctx, s, MethodPIN)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Ready {
		t.Fatalf("Enroll of the PIN isn't ready: %+v", f)
	}
	return k.Finish(ctx, f.Token, NewPIN(pin))
}

// pinStepUp starts a step-up of s and proves pin.
func (k *kit) pinStepUp(t *testing.T, s *Session, pin string) (Flow, error) {
	t.Helper()
	f, err := k.StepUp(k.ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	return k.Prove(k.ctx, f.Token, PIN(pin))
}

// §5.16.6–7: setting a PIN.
func TestPINSet(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	if st, _ := k.PINState(k.ctx, "u1"); st.Set {
		t.Fatal("a PIN before any was set")
	}
	ctx := withSession(k.ctx, s)
	f, _ := k.Enroll(ctx, s, MethodPIN)
	if _, err := k.Finish(ctx, f.Token); !errors.Is(err, ErrPINRequired) {
		t.Fatalf("no PIN: %v", err)
	}
	for _, weak := range []string{"111111", "123456", "987654", "12345", "1234567", "12a456", "", testtext.Digits("012345")} {
		if _, err := k.setPIN(t, s, weak); !errors.Is(err, ErrPINWeak) {
			t.Errorf("%q: %v", weak, err)
		}
	}
	if _, err := k.setPIN(t, s, testtext.Digits(testPIN)); err != nil {
		t.Fatal(err)
	}
	st, _ := k.PINState(k.ctx, "u1")
	if !st.Set || st.Locked || !st.Changed.Equal(k.clock.now()) {
		t.Fatalf("PINState %+v", st)
	}
	if m := k.lastMessage(t, saraMail); m.Kind != MsgPINChanged {
		t.Errorf("last message %v", m.Kind)
	}
	// The ASCII digits prove the PIN set in Arabic-Indic ones.
	if f, err := k.pinStepUp(t, s, testPIN); err != nil || !f.Ready {
		t.Fatalf("prove: %+v %v", f, err)
	}
	// It ends no session.
	if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 1 {
		t.Errorf("%d sessions", len(ss))
	}
}

// §5.16.9: a PIN is offered only in a step-up, and is no factor.
func TestPINOnlyInAStepUp(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	f, _ := k.StepUp(k.ctx, s)
	if !slices.Contains(f.Offers, MethodPIN) {
		t.Fatalf("step-up offers %v", f.Offers)
	}
	f, _ = k.SignIn(k.ctx, "sara", Cookie())
	if _, err := k.Prove(k.ctx, f.Token, PIN(testPIN)); !errors.Is(err, ErrMethodUnavailable) {
		t.Fatalf("a PIN as a first proof: %v", err)
	}
	f, _ = k.Prove(k.ctx, f.Token, Password(goodPassword))
	if slices.Contains(f.Offers, MethodPIN) || !slices.Contains(f.Offers, MethodEmailCode) {
		t.Fatalf("sign-in's second methods %v", f.Offers)
	}
	if _, err := k.Prove(k.ctx, f.Token, PIN(testPIN)); !errors.Is(err, ErrMethodUnavailable) {
		t.Fatalf("a PIN as a second proof: %v", err)
	}
	if fs, _ := k.Factors(k.ctx, "u1"); len(fs) != 0 {
		t.Errorf("Factors %+v", fs)
	}
	r, _ := k.Recover(k.ctx, "sara")
	if slices.Contains(r.Offers, MethodPIN) {
		t.Errorf("recovery offers %v", r.Offers)
	}
	// ResetFactors leaves it; DeleteUser removes it (§5.16.11).
	if err := k.ResetFactors(k.ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := k.PINState(k.ctx, "u1"); !st.Set {
		t.Error("ResetFactors removed the PIN")
	}
	if err := k.DeleteUser(k.ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := k.PINState(k.ctx, "u1"); st.Set {
		t.Error("DeleteUser left the PIN")
	}
}

// §5.16.9: a PIN meets Within, never §5.1.9, and doesn't verify.
func TestPINMeetsWithinOnly(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	k.clock.advance(time.Hour) // past fresh.window and any Within
	f, err := k.pinStepUp(t, s, testPIN)
	if err != nil {
		t.Fatal(err)
	}
	res, err := k.Finish(withSession(k.ctx, s), f.Token)
	if err != nil {
		t.Fatal(err)
	}
	s = res.Session
	if err := k.Check(withSession(k.ctx, s), Within(time.Minute)); err != nil {
		t.Errorf("Within after a PIN: %v", err)
	}
	if _, err := k.Enroll(withSession(k.ctx, s), s, MethodPassword); !errors.Is(err, ErrStale) {
		t.Errorf("Enroll on a PIN alone: %v", err)
	}
	if _, err := k.Enroll(withSession(k.ctx, s), s, MethodPIN); !errors.Is(err, ErrStale) {
		t.Errorf("a new PIN on a PIN alone: %v", err)
	}
}

// §5.16.10: pin.tries wrong PINs in a row lock it, across flows; a right
// one clears the count; a new PIN unlocks it; the throttle is untouched.
func TestPINLock(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.pinTries = 3 })
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	counters := k.counters(t)
	for i := range 2 {
		if _, err := k.pinStepUp(t, s, "000001"); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("wrong %d: %v", i, err)
		}
	}
	if _, err := k.pinStepUp(t, s, testPIN); err != nil {
		t.Fatalf("right: %v", err)
	}
	// Cleared: two more wrong ones don't lock it.
	for range 2 {
		k.pinStepUp(t, s, "000001")
	}
	if st, _ := k.PINState(k.ctx, "u1"); st.Locked {
		t.Fatal("locked after two")
	}
	if _, err := k.pinStepUp(t, s, "000001"); !errors.Is(err, ErrPINLocked) {
		t.Fatalf("the third wrong: %v", err)
	}
	if st, _ := k.PINState(k.ctx, "u1"); !st.Set || !st.Locked {
		t.Fatalf("PINState %+v", st)
	}
	f, _ := k.StepUp(k.ctx, s)
	if slices.Contains(f.Offers, MethodPIN) {
		t.Errorf("a locked PIN offered: %v", f.Offers)
	}
	if _, err := k.Prove(k.ctx, f.Token, PIN(testPIN)); !errors.Is(err, ErrPINLocked) {
		t.Fatalf("the right PIN, locked: %v", err)
	}
	if k.counters(t) != counters {
		t.Errorf("throttle counters %d, were %d", k.counters(t), counters)
	}
	if k.kinds("pin.locked") != 1 {
		t.Errorf("pin.locked events: %d", k.kinds("pin.locked"))
	}
	// A flow that offered the PIN before it locked can't prove it after.
	if _, err := k.setPIN(t, s, "731942"); err != nil {
		t.Fatal(err)
	}
	early, _ := k.StepUp(k.ctx, s)
	for range 3 {
		k.pinStepUp(t, s, "000001")
	}
	if _, err := k.Prove(k.ctx, early.Token, PIN("731942")); !errors.Is(err, ErrPINLocked) {
		t.Fatalf("the right PIN, in a flow from before the lock: %v", err)
	}
	// A new PIN, under §5.1.9, unlocks it.
	if _, err := k.setPIN(t, s, "731942"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.pinStepUp(t, s, "731942"); err != nil {
		t.Fatalf("the new PIN: %v", err)
	}
}

// §5.16.10: concurrent wrong PINs get pin.tries between them.
func TestPINConcurrent(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	f, _ := k.StepUp(k.ctx, s)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wrong := 0
	for range 20 {
		wg.Go(func() {
			if _, err := k.Prove(k.ctx, f.Token, PIN("000001")); errors.Is(err, ErrBadCredentials) {
				mu.Lock()
				wrong++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	// The fifth wrong one locks it and says so.
	if wrong != 4 {
		t.Fatalf("%d compared as wrong", wrong)
	}
}

// §5.16.8: a PIN made under secret_previous is rewritten when proved; one
// made under a secret no longer configured is no PIN.
func TestPINRotation(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	rotated := func(secret, previous string) *Auth {
		cfg := extDefaults()
		cfg.secret = cfgx.NewSecret(secret)
		if previous != "" {
			cfg.previous = cfgx.NewSecret(previous)
		}
		a, err := New(k.db, cfg, k.dir, k.out, WithClock(k.clock.now))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	old := defaults().secret.Reveal()
	next := "another secret of thirty-two bytes!!"
	b := rotated(next, old)
	if st, _ := b.PINState(k.ctx, "u1"); !st.Set {
		t.Fatal("not set under the previous secret")
	}
	f, _ := b.StepUp(k.ctx, s)
	if _, err := b.Prove(k.ctx, f.Token, PIN(testPIN)); err != nil {
		t.Fatalf("under the previous secret: %v", err)
	}
	c := rotated(next, "")
	if st, _ := c.PINState(k.ctx, "u1"); !st.Set {
		t.Fatal("not rewritten under the current secret")
	}
	d := rotated("a third secret, thirty-two bytes!!!", "")
	if st, _ := d.PINState(k.ctx, "u1"); st.Set {
		t.Fatal("set under a secret no longer configured")
	}
	f, _ = d.StepUp(k.ctx, s)
	if slices.Contains(f.Offers, MethodPIN) {
		t.Errorf("offered: %v", f.Offers)
	}
}

// §5.16.12–14: session.max, FlowSessions and Replace.
func TestSessionMax(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.max = 2 }, WithPolicy(allowUnverified))
	signIn := func() Flow {
		k.clock.advance(time.Minute) // oldest first is then one order
		f, err := k.signIn(t, "sara", goodPassword)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	first, err := k.Finish(k.ctx, signIn().Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Finish(k.ctx, signIn().Token); err != nil {
		t.Fatal(err)
	}
	omar, _ := k.signIn(t, "omar", goodPassword)
	omarRes, _ := k.Finish(k.ctx, omar.Token)
	third := signIn()
	if _, err := k.Finish(k.ctx, third.Token); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("the third: %v", err)
	}
	// The flow stays; FlowSessions lists the two.
	ss, err := k.FlowSessions(k.ctx, third.Token)
	if err != nil || len(ss) != 2 || ss[0].ID != first.Session.ID {
		t.Fatalf("FlowSessions %+v %v", ss, err)
	}
	// Another user's session makes no room, and is left.
	if _, err := k.Finish(k.ctx, third.Token, Replace(omarRes.Session.ID)); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("replacing omar's: %v", err)
	}
	if os, _ := k.Sessions(k.ctx, "u2"); len(os) != 1 {
		t.Fatal("omar's session ended")
	}
	if _, err := k.Finish(k.ctx, third.Token, Replace(first.Session.ID)); err != nil {
		t.Fatalf("Replace: %v", err)
	}
	ss, _ = k.Sessions(k.ctx, "u1")
	if len(ss) != 2 || slices.ContainsFunc(ss, func(s Session) bool { return s.ID == first.Session.ID }) {
		t.Fatalf("sessions %+v", ss)
	}
	// Under the cap, another user's session named by Replace is left too.
	if err := k.Revoke(k.ctx, "u1", ss[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Finish(k.ctx, signIn().Token, Replace(omarRes.Session.ID)); err != nil {
		t.Fatal(err)
	}
	if os, _ := k.Sessions(k.ctx, "u2"); len(os) != 1 {
		t.Fatal("Replace ended another user's session")
	}
	ss, _ = k.Sessions(k.ctx, "u1")
	// The session a sign-in carries ends in it, and doesn't count.
	if _, err := k.Finish(withSession(k.ctx, &ss[0]), signIn().Token); err != nil {
		t.Fatalf("carrying one: %v", err)
	}
	// FlowSessions needs a ready SignIn.
	f, _ := k.SignIn(k.ctx, "sara", Cookie())
	if _, err := k.FlowSessions(k.ctx, f.Token); !errors.Is(err, ErrNotReady) {
		t.Errorf("not ready: %v", err)
	}
	up, _ := k.StepUp(k.ctx, &ss[1])
	if _, err := k.FlowSessions(k.ctx, up.Token); !errors.Is(err, ErrNotReady) {
		t.Errorf("a step-up: %v", err)
	}
}

// §5.16.12: two sign-ins can't both take the last place.
func TestSessionMaxConcurrent(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.max = 1 }, WithPolicy(allowUnverified))
	var flows []Flow
	for range 8 {
		f, err := k.signIn(t, "sara", goodPassword)
		if err != nil {
			t.Fatal(err)
		}
		flows = append(flows, f)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, f := range flows {
		wg.Go(func() {
			if _, err := k.Finish(k.ctx, f.Token); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ss, _ := k.Sessions(k.ctx, "u1"); ok != 1 || len(ss) != 1 {
		t.Fatalf("%d finished, %d sessions", ok, len(ss))
	}
}

// Without session.max there is no cap.
func TestNoSessionMax(t *testing.T) {
	k := newExtKit(t, nil, WithPolicy(allowUnverified))
	for range 5 {
		f, _ := k.signIn(t, "sara", goodPassword)
		if _, err := k.Finish(k.ctx, f.Token); err != nil {
			t.Fatal(err)
		}
	}
}

// §5.16.14a (A44): Forget removes a registered device of the flow's user in
// the same SignIn Finish transaction, unless the new session uses it.
func TestForget(t *testing.T) {
	twoFactorReady := func(t *testing.T, k *kit, login, addr string, start ...StartOption) Flow {
		t.Helper()
		k.clock.advance(time.Hour)
		f, err := k.SignIn(k.ctx, login, Cookie(), start...)
		if err != nil {
			t.Fatal(err)
		}
		if f, err = k.Prove(k.ctx, f.Token, Password(goodPassword)); err != nil && !errors.Is(err, ErrCannotVerify) {
			t.Fatal(err)
		}
		if !f.Verified {
			k.clock.advance(time.Minute)
			if _, err := k.Challenge(k.ctx, f.Token, MethodEmailCode); err != nil {
				t.Fatal(err)
			}
			if f, err = k.Prove(k.ctx, f.Token, EmailCode(k.lastCode(t, addr))); err != nil {
				t.Fatal(err)
			}
		}
		return f
	}
	hasRemoved := func(k *kit) bool {
		return slices.ContainsFunc(k.events.all, func(e Event) bool {
			return e.Kind == "device.removed" && e.User == "u1" && e.Reason == "forgotten"
		})
	}

	t.Run("forgets device with Replace and rejects its token", func(t *testing.T) {
		k := newExtKit(t, func(c *extConfig) { c.max = 1 })
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("old phone"))
		oldDev := s1.device

		f := twoFactorReady(t, k, "sara", saraMail)
		res, err := k.Finish(k.ctx, f.Token, Replace(s1.Session.ID), RememberDevice("new phone"), Forget(s1.Session.Device))
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		ss, err := k.Sessions(k.ctx, "u1")
		if err != nil || len(ss) != 1 || ss[0].ID != res.Session.ID {
			t.Fatalf("sessions %+v %v", ss, err)
		}
		ds, err := k.Devices(k.ctx, "u1")
		if err != nil || len(ds) != 1 || ds[0].ID != res.Session.Device || ds[0].ID == s1.Session.Device {
			t.Fatalf("devices %+v %v", ds, err)
		}
		if !hasRemoved(k) {
			t.Errorf("missing device.removed(forgotten) in %+v", k.events.all)
		}
		// The forgotten device's token no longer counts on a new sign-in.
		next := passwordOnly(t, k, "sara", Device(oldDev))
		if next.Verified || next.Ready || !next.NewDevice {
			t.Errorf("forgotten device still trusted: %+v", next)
		}
	})

	t.Run("forgets device without Replace and when replaced session was revoked", func(t *testing.T) {
		k := newExtKit(t, func(c *extConfig) { c.max = 2 })
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("revoked phone"))
		s2 := twoFactorSignIn(t, k, nil, RememberDevice("standalone phone"))
		// Revoke s1 before Finish (as if ended between FlowSessions and Finish).
		if err := k.Revoke(k.ctx, "u1", s1.Session.ID); err != nil {
			t.Fatal(err)
		}

		f := twoFactorReady(t, k, "sara", saraMail)
		if _, err := k.Finish(k.ctx, f.Token, Replace(s1.Session.ID), Forget(s1.Session.Device)); err != nil {
			t.Fatalf("Finish after revoke: %v", err)
		}
		if !hasRemoved(k) {
			t.Errorf("missing device.removed(forgotten) after revoke: %+v", k.events.all)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s2.Session.Device {
			t.Fatalf("devices after revoke+Forget: %+v", ds)
		}
		if next := passwordOnly(t, k, "sara", Device(s1.device)); next.Verified || next.Ready {
			t.Errorf("revoked session's device still trusted: %+v", next)
		}

		// Forget works without Replace too (e.g. an already-ended session's device).
		if err := k.Revoke(k.ctx, "u1", s2.Session.ID); err != nil {
			t.Fatal(err)
		}
		f2 := twoFactorReady(t, k, "sara", saraMail)
		if _, err := k.Finish(k.ctx, f2.Token, Forget(s2.Session.Device)); err != nil {
			t.Fatalf("Finish without Replace: %v", err)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 0 {
			t.Fatalf("devices after Forget without Replace: %+v", ds)
		}
		if next := passwordOnly(t, k, "sara", Device(s2.device)); next.Verified || next.Ready {
			t.Errorf("standalone forgotten device still trusted: %+v", next)
		}
	})

	t.Run("without Forget keeps device", func(t *testing.T) {
		k := newExtKit(t, func(c *extConfig) { c.max = 1 })
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("phone"))
		f := twoFactorReady(t, k, "sara", saraMail)
		if _, err := k.Finish(k.ctx, f.Token, Replace(s1.Session.ID)); err != nil {
			t.Fatalf("Finish: %v", err)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("devices %+v", ds)
		}
		if k.kinds("device.removed") != 0 {
			t.Errorf("unexpected device.removed: %+v", k.events.all)
		}
		next := passwordOnly(t, k, "sara", Device(s1.device))
		if !next.Verified || !next.Ready {
			t.Errorf("kept device stopped counting: %+v", next)
		}
	})

	t.Run("refused ErrSessionLimit keeps device", func(t *testing.T) {
		k := newExtKit(t, func(c *extConfig) { c.max = 2 })
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("phone"))
		_ = twoFactorSignIn(t, k, nil)

		// Unknown Replace id at the cap: ErrSessionLimit keeps the device.
		f := twoFactorReady(t, k, "sara", saraMail)
		if _, err := k.Finish(k.ctx, f.Token, Replace("no-such-session"), Forget(s1.Session.Device)); !errors.Is(err, ErrSessionLimit) {
			t.Fatalf("unknown replace: %v", err)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("devices after unknown replace: %+v", ds)
		}
		if k.kinds("device.removed") != 0 {
			t.Errorf("unexpected device.removed: %+v", k.events.all)
		}

		// Even when Replace ends s1 inside Update, a lower cap rolling back
		// the transaction keeps both s1 and its device.
		cfg := extDefaults()
		cfg.max = 1
		tight, err := New(k.db, cfg, k.dir, k.out, WithRecorder(k.events), WithClock(k.clock.now))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tight.Finish(k.ctx, f.Token, Replace(s1.Session.ID), Forget(s1.Session.Device)); !errors.Is(err, ErrSessionLimit) {
			t.Fatalf("tight cap: %v", err)
		}
		if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 2 {
			t.Fatalf("rolled-back sessions %+v", ss)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("rolled-back devices %+v", ds)
		}
		if k.kinds("device.removed") != 0 {
			t.Errorf("unexpected device.removed after rollback: %+v", k.events.all)
		}
		next := passwordOnly(t, k, "sara", Device(s1.device))
		if !next.Verified || !next.Ready {
			t.Errorf("device stopped counting after rollback: %+v", next)
		}
	})

	t.Run("failed Finish writes nothing", func(t *testing.T) {
		k := newExtKit(t, func(c *extConfig) { c.max = 2 })
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("phone1"))
		s2 := twoFactorSignIn(t, k, nil, RememberDevice("phone2"))

		// Start a flow using phone2, then forget phone2 so Finish hits errChanged.
		f := passwordOnly(t, k, "sara", Device(s2.device))
		if err := k.ForgetDevice(k.ctx, "u1", s2.Session.Device); err != nil {
			t.Fatal(err)
		}
		before := k.kinds("device.removed")
		if _, err := k.Finish(k.ctx, f.Token, Replace(s1.Session.ID), Forget(s1.Session.Device)); !errors.Is(err, ErrNotReady) {
			t.Fatalf("errChanged: %v", err)
		}
		if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 2 {
			t.Fatalf("sessions changed: %+v", ss)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("phone1 lost on failed Finish: %+v", ds)
		}
		if k.kinds("device.removed") != before {
			t.Errorf("unexpected device.removed on errChanged: %+v", k.events.all)
		}

		// A spent flow writes nothing.
		spent := twoFactorReady(t, k, "sara", saraMail)
		if _, err := k.Finish(k.ctx, spent.Token, Replace(s2.Session.ID)); err != nil {
			t.Fatal(err)
		}
		if _, err := k.Finish(k.ctx, spent.Token, Replace(s1.Session.ID), Forget(s1.Session.Device)); !errors.Is(err, ErrFlowExpired) {
			t.Fatalf("spent flow: %v", err)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("phone1 lost on spent flow: %+v", ds)
		}
		if k.kinds("device.removed") != before {
			t.Errorf("unexpected device.removed on spent flow: %+v", k.events.all)
		}
	})

	t.Run("keeps device when it is the new session's device", func(t *testing.T) {
		k := newExtKit(t, func(c *extConfig) { c.max = 1 })
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("laptop"))

		// Flow used the same device.
		f := passwordOnly(t, k, "sara", Device(s1.device))
		res, err := k.Finish(k.ctx, f.Token, Replace(s1.Session.ID), Forget(s1.Session.Device))
		if err != nil {
			t.Fatalf("Finish used device: %v", err)
		}
		if res.Session.Device != s1.Session.Device {
			t.Fatalf("device %q, want %q", res.Session.Device, s1.Session.Device)
		}
		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("devices after used: %+v", ds)
		}
		if k.kinds("device.removed") != 0 {
			t.Errorf("unexpected device.removed when flow used device: %+v", k.events.all)
		}

		// Flow presented the device with TrustDevices false and remembered it again.
		k2 := newExtKit(t, func(c *extConfig) { c.max = 1 }, WithPolicy(func(context.Context, User) Policy { return Policy{} }))
		s2 := twoFactorSignIn(t, k2, nil, RememberDevice("laptop"))
		f2 := twoFactorReady(t, k2, "sara", saraMail, Device(s2.device))
		res2, err := k2.Finish(k2.ctx, f2.Token, Replace(s2.Session.ID), RememberDevice("laptop renamed"), Forget(s2.Session.Device))
		if err != nil {
			t.Fatalf("Finish remembered again: %v", err)
		}
		if res2.Session.Device != s2.Session.Device {
			t.Fatalf("device %q, want %q", res2.Session.Device, s2.Session.Device)
		}
		ds, _ := k2.Devices(k2.ctx, "u1")
		if len(ds) != 1 || ds[0].ID != s2.Session.Device || ds[0].Label != "laptop renamed" {
			t.Fatalf("devices after remember again: %+v", ds)
		}
		if k2.kinds("device.removed") != 0 {
			t.Errorf("unexpected device.removed when remembered again: %+v", k2.events.all)
		}
		// Rotated token still identifies the kept device when trusted.
		trustCfg := extDefaults()
		trustCfg.max = 1
		trusted, err := New(k2.db, trustCfg, k2.dir, k2.out, WithClock(k2.clock.now))
		if err != nil {
			t.Fatal(err)
		}
		f3, err := trusted.SignIn(k2.ctx, "sara", Cookie(), Device(res2.device))
		if err != nil {
			t.Fatal(err)
		}
		if f3, err = trusted.Prove(k2.ctx, f3.Token, Password(goodPassword)); err != nil || !f3.Verified {
			t.Errorf("rotated device token failed: %+v %v", f3, err)
		}
	})

	t.Run("empty, unknown, another user's device, or non-SignIn flow forgets nothing", func(t *testing.T) {
		k := newExtKit(t, nil)
		s1 := twoFactorSignIn(t, k, nil, RememberDevice("sara phone"))

		omarFlow, _ := k.SignIn(k.ctx, "omar", Cookie())
		omarFlow, _ = k.Prove(k.ctx, omarFlow.Token, Password(goodPassword))
		k.clock.advance(time.Minute)
		k.Challenge(k.ctx, omarFlow.Token, MethodEmailCode)
		omarFlow, _ = k.Prove(k.ctx, omarFlow.Token, EmailCode(k.lastCode(t, "omar@toyshop.example")))
		omarRes, err := k.Finish(k.ctx, omarFlow.Token, RememberDevice("omar phone"))
		if err != nil {
			t.Fatal(err)
		}

		// Empty device ID.
		if _, err := k.Finish(k.ctx, twoFactorReady(t, k, "sara", saraMail).Token, Forget("")); err != nil {
			t.Fatal(err)
		}
		// Unknown device ID.
		if _, err := k.Finish(k.ctx, twoFactorReady(t, k, "sara", saraMail).Token, Forget("unknown-device")); err != nil {
			t.Fatal(err)
		}
		// Another user's device ID.
		if _, err := k.Finish(k.ctx, twoFactorReady(t, k, "sara", saraMail).Token, Forget(omarRes.Session.Device)); err != nil {
			t.Fatal(err)
		}
		// Another flow's Finish (StepUp) ignores Forget.
		ctx := withSession(k.ctx, s1.Session)
		up, err := k.StepUp(ctx, s1.Session)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Prove(ctx, up.Token, Password(goodPassword)); err != nil {
			t.Fatal(err)
		}
		if _, err := k.Finish(ctx, up.Token, Forget(s1.Session.Device)); err != nil {
			t.Fatal(err)
		}

		if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 1 || ds[0].ID != s1.Session.Device {
			t.Fatalf("sara devices changed: %+v", ds)
		}
		if ods, _ := k.Devices(k.ctx, "u2"); len(ods) != 1 || ods[0].ID != omarRes.Session.Device {
			t.Fatalf("omar devices changed: %+v", ods)
		}
		if k.kinds("device.removed") != 0 {
			t.Errorf("unexpected device.removed: %+v", k.events.all)
		}
	})
}

// §5.16.15: Flow.NewDevice.
func TestFlowNewDevice(t *testing.T) {
	k := newExtKit(t, nil)
	for _, login := range []string{"sara", "nobody"} {
		f, _ := k.SignIn(k.ctx, login, Cookie())
		if f.NewDevice {
			t.Errorf("%s before a proof", login)
		}
	}
	f, _ := k.SignIn(k.ctx, "sara", Cookie())
	f, _ = k.Prove(k.ctx, f.Token, Password(goodPassword))
	if !f.NewDevice {
		t.Error("no device, not new")
	}
	res := twoFactorSignIn(t, k, nil, RememberDevice("phone"))
	f, _ = k.SignIn(k.ctx, "sara", Cookie(), Device(res.device))
	f, _ = k.Prove(k.ctx, f.Token, Password(goodPassword))
	if f.NewDevice {
		t.Error("a registered device is new")
	}
	// Someone else's device is new for this user.
	f, _ = k.SignIn(k.ctx, "omar", Cookie(), Device(res.device))
	f, _ = k.Prove(k.ctx, f.Token, Password(goodPassword))
	if !f.NewDevice {
		t.Error("sara's device isn't new for omar")
	}
}

// §5.16.16: SignOutRefresh.
func TestSignOutRefresh(t *testing.T) {
	k := newExtKit(t, nil, WithPolicy(allowUnverified))
	bearer := func() Result {
		f, _ := k.SignIn(k.ctx, "sara", Bearer())
		f, _ = k.Prove(k.ctx, f.Token, Password(goodPassword))
		res, err := k.Finish(k.ctx, f.Token)
		if err != nil || res.Refresh == "" {
			t.Fatalf("%+v %v", res, err)
		}
		return res
	}
	res := bearer()
	k.clock.advance(time.Hour) // the access token has expired
	if err := k.SignOutRefresh(k.ctx, res.Refresh); err != nil {
		t.Fatal(err)
	}
	if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 0 {
		t.Fatalf("%d sessions", len(ss))
	}
	if _, err := k.Refresh(k.ctx, res.Refresh); !errors.Is(err, ErrNoSession) {
		t.Errorf("Refresh after: %v", err)
	}
	for _, again := range []string{res.Refresh, "nonsense", ""} {
		if err := k.SignOutRefresh(k.ctx, again); err != nil {
			t.Errorf("%q: %v", again, err)
		}
	}
	// A replaced token ends its session too.
	res = bearer()
	if _, err := k.Refresh(k.ctx, res.Refresh); err != nil {
		t.Fatal(err)
	}
	k.clock.advance(time.Minute) // past refresh.grace
	if err := k.SignOutRefresh(k.ctx, res.Refresh); err != nil {
		t.Fatal(err)
	}
	if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 0 {
		t.Fatalf("%d sessions after a replaced token", len(ss))
	}
}

const applicantPhone = "+20 100 123 4567"

// §5.16.17–20: proving an address.
func TestProveAddress(t *testing.T) {
	k := newExtKit(t, nil)
	f, err := k.ProveAddress(k.ctx, ChannelSMS, applicantPhone)
	if err != nil || f.Purpose != PurposeAddress || !slices.Equal(f.Offers, []string{MethodSMSCode}) {
		t.Fatalf("%+v %v", f, err)
	}
	for _, m := range []string{MethodEmailCode, MethodEmailLink, MethodPassword} {
		if _, err := k.Challenge(k.ctx, f.Token, m); !errors.Is(err, ErrMethodUnavailable) {
			t.Errorf("Challenge %s: %v", m, err)
		}
	}
	if _, err := k.Challenge(k.ctx, f.Token, MethodSMSCode); err != nil {
		t.Fatal(err)
	}
	m := k.lastMessage(t, applicantPhone)
	if m.Kind != MsgAddressCode || m.User != "" || m.Channel != ChannelSMS || m.Code == "" {
		t.Fatalf("message %+v", m)
	}
	if _, err := k.Finish(k.ctx, f.Token); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Finish before: %v", err)
	}
	if _, err := k.Prove(k.ctx, f.Token, SMSCode("000000")); !errors.Is(err, ErrBadCode) {
		t.Fatalf("a wrong code: %v", err)
	}
	if f, err = k.Prove(k.ctx, f.Token, SMSCode(m.Code)); err != nil || !f.Ready {
		t.Fatalf("Prove: %+v %v", f, err)
	}
	res, err := k.Finish(k.ctx, f.Token)
	if err != nil || res.Address != applicantPhone || res.Channel != ChannelSMS || res.Session != nil {
		t.Fatalf("Finish: %+v %v", res, err)
	}
	if _, err := k.Finish(k.ctx, f.Token); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish twice: %v", err)
	}
	if k.kinds("address.proved") != 1 || k.kinds("session.created") != 0 {
		t.Errorf("events %+v", k.events.all)
	}
}

func TestProveAddressRefuses(t *testing.T) {
	k := newExtKit(t, nil)
	for _, c := range []struct {
		ch   Channel
		addr string
	}{
		{ChannelSMS, ""}, {ChannelSMS, "call me"}, {ChannelSMS, "+"}, {ChannelSMS, "sara@toyshop.example"},
		{ChannelEmail, "sara"}, {ChannelEmail, "sara@toy\nshop"}, {0, applicantPhone}, {3, applicantPhone},
		{ChannelEmail, string(make([]byte, 321))},
	} {
		if _, err := k.ProveAddress(k.ctx, c.ch, c.addr); !errors.Is(err, ErrBadAddress) {
			t.Errorf("%d %q: %v", c.ch, c.addr, err)
		}
	}
	if _, err := k.ProveAddress(k.ctx, ChannelEmail, "Sara@ToyShop.example"); err != nil {
		t.Error(err)
	}
}

// §5.16.18: one client can send codes to at most code.hourly addresses in
// an hour; another client is counted apart.
func TestProveAddressClientCap(t *testing.T) {
	k := newExtKit(t, nil)
	from := func(addr string) context.Context {
		return WithClient(k.ctx, Client{Addr: netip.MustParseAddr(addr)})
	}
	sent := func(ctx context.Context, to string) bool {
		f, err := k.ProveAddress(ctx, ChannelSMS, to)
		if err != nil {
			t.Fatal(err)
		}
		n := k.sentCount()
		if _, err := k.Challenge(ctx, f.Token, MethodSMSCode); err != nil {
			t.Fatal(err)
		}
		return k.sentCount() > n
	}
	a := from("198.51.100.7")
	for i := range 5 {
		if !sent(a, "+2010000000"+string(rune('0'+i))) {
			t.Fatalf("send %d refused", i)
		}
	}
	if sent(a, "+201000000099") {
		t.Fatal("a sixth number from one client")
	}
	if !sent(from("203.0.113.9"), "+201000000099") {
		t.Fatal("another client was refused")
	}
	k.clock.advance(time.Hour)
	if !sent(a, "+201000000098") {
		t.Fatal("refused an hour later")
	}
}

// §4.14: New checks the optional keys a config has.
func TestNewChecksOptionalKeys(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "auth.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for name, edit := range map[string]func(*extConfig){
		"confirm short": func(c *extConfig) { c.confirm = 10 * time.Second },
		"confirm long":  func(c *extConfig) { c.confirm = time.Hour },
		"pin short":     func(c *extConfig) { c.pinLen = 3 },
		"pin long":      func(c *extConfig) { c.pinLen = 13 },
		"tries":         func(c *extConfig) { c.pinTries = 2 },
		"max":           func(c *extConfig) { c.max = 101 },
		"negative max":  func(c *extConfig) { c.max = -1 },
		"first short":   func(c *extConfig) { c.first = 999 * time.Millisecond },
		"first long":    func(c *extConfig) { c.first = 25 * time.Hour },
	} {
		c := extDefaults()
		edit(c)
		if _, err := New(db, c, &directory{}, &outbox{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(db, extDefaults(), &directory{}, &outbox{}); err != nil {
		t.Errorf("defaults: %v", err)
	}
}

// §5.16.10: the lock is judged again in the PIN's own transaction, so a
// Prove whose view was read before the lock can't prove it after.
func TestPINLockedInTheTransaction(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.pinTries = 3 })
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	f, _ := k.StepUp(k.ctx, s)
	hash := secrets.Hash(f.Token)
	rec, err := k.loadFlow(hash)
	if err != nil {
		t.Fatal(err)
	}
	v, err := k.view(k.ctx, rec, nil)
	if err != nil || !slices.Contains(v.offers, MethodPIN) {
		t.Fatalf("view %+v %v", v, err)
	}
	for range 3 {
		k.pinStepUp(t, s, "000001")
	}
	if _, err := k.provePIN(k.ctx, f.Token, hash, rec, v, testPIN); !errors.Is(err, ErrPINLocked) {
		t.Fatalf("the right PIN after the lock: %v", err)
	}
	if st, _ := k.PINState(k.ctx, "u1"); !st.Locked {
		t.Fatal("the right PIN unlocked it")
	}
}

// §5.16.9, §5.7: a PIN is no second factor. On an unverified session it
// leaves the session unverified, and a bare Require still refuses it.
func TestPINIsNoSecondFactor(t *testing.T) {
	k := newExtKit(t, nil, WithPolicy(allowUnverified))
	full := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, full, testPIN); err != nil {
		t.Fatal(err)
	}
	f, err := k.signIn(t, "sara", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	res, err := k.Finish(k.ctx, f.Token)
	if err != nil || res.Session.Verified {
		t.Fatalf("password only: %+v %v", res.Session, err)
	}
	up, err := k.pinStepUp(t, res.Session, testPIN)
	if err != nil {
		t.Fatal(err)
	}
	if up.Verified {
		t.Fatal("the step-up's flow says verified")
	}
	res, err = k.Finish(withSession(k.ctx, res.Session), up.Token)
	if err != nil {
		t.Fatal(err)
	}
	if res.Session.Verified {
		t.Fatal("a password and a PIN made a verified session")
	}
	if err := k.Check(withSession(k.ctx, res.Session)); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("Require(): %v", err)
	}
}

// §5.16.18: Sweep keeps a client's send counter its hour, however short
// throttle.window is.
func TestSweepKeepsClientSends(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.window = time.Minute })
	ctx := WithClient(k.ctx, Client{Addr: netip.MustParseAddr("198.51.100.7")})
	send := func(to string) bool {
		f, err := k.ProveAddress(ctx, ChannelSMS, to)
		if err != nil {
			t.Fatal(err)
		}
		n := k.sentCount()
		k.Challenge(ctx, f.Token, MethodSMSCode)
		return k.sentCount() > n
	}
	for i := range 5 {
		if !send("+2010000000" + string(rune('0'+i))) {
			t.Fatalf("send %d", i)
		}
	}
	k.clock.advance(10 * time.Minute)
	if err := k.Sweep(k.ctx); err != nil {
		t.Fatal(err)
	}
	if send("+201000000099") {
		t.Fatal("a sixth number after a sweep")
	}
}

// Never log, record or return a secret: no event or error of a PIN or an
// address proof holds the PIN or the code.
func TestA34EventsHoldNoSecret(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.pinTries = 3 })
	s := twoFactorSignIn(t, k, nil).Session
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Fatal(err)
	}
	var errs []error
	_, err := k.pinStepUp(t, s, testPIN)
	errs = append(errs, err)
	for range 3 {
		_, err := k.pinStepUp(t, s, "731942")
		errs = append(errs, err)
	}
	_, err = k.setPIN(t, s, "111111")
	errs = append(errs, err)
	f, _ := k.ProveAddress(k.ctx, ChannelSMS, applicantPhone)
	k.Challenge(k.ctx, f.Token, MethodSMSCode)
	code := k.lastCode(t, applicantPhone)
	_, err = k.Prove(k.ctx, f.Token, SMSCode("000000"))
	errs = append(errs, err)
	k.Prove(k.ctx, f.Token, SMSCode(code))
	k.Finish(k.ctx, f.Token)
	secrets := []string{testPIN, "731942", "111111", code, f.Token}
	for _, e := range k.events.all {
		text := fmt.Sprintf("%+v", e)
		for _, sec := range secrets {
			if strings.Contains(text, sec) {
				t.Errorf("event %s holds a secret: %s", e.Kind, text)
			}
		}
	}
	for _, e := range errs {
		for _, sec := range secrets {
			if e != nil && strings.Contains(e.Error(), sec) {
				t.Errorf("error holds a secret: %v", e)
			}
		}
	}
}

// §5.16.19: wrong codes in an address flow count toward §5.8, with the
// folded address as the login, so a new flow doesn't start them again; a
// user's sign-in keeps its own counters, which a stranger can't run up.
func TestProveAddressThrottled(t *testing.T) {
	k := newExtKit(t, func(c *extConfig) { c.free = 2 })
	stranger := WithClient(k.ctx, Client{Addr: netip.MustParseAddr("198.51.100.7")})
	wrong := func() error {
		f, err := k.ProveAddress(stranger, ChannelSMS, applicantPhone)
		if err != nil {
			t.Fatal(err)
		}
		k.Challenge(stranger, f.Token, MethodSMSCode)
		_, err = k.Prove(stranger, f.Token, SMSCode("000000"))
		return err
	}
	for i := range 2 {
		if err := wrong(); !errors.Is(err, ErrBadCode) {
			t.Fatalf("wrong %d: %v", i, err)
		}
	}
	if err := wrong(); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("a third wrong code, in a new flow: %v", err)
	}
	// Another address, from another client, is counted apart.
	other := WithClient(k.ctx, Client{Addr: netip.MustParseAddr("192.0.2.44")})
	f2, _ := k.ProveAddress(other, ChannelSMS, "+201009999999")
	k.Challenge(other, f2.Token, MethodSMSCode)
	if _, err := k.Prove(other, f2.Token, SMSCode("000000")); !errors.Is(err, ErrBadCode) {
		t.Fatalf("another address: %v", err)
	}
	k.addUser(t, "+201001234567", User{ID: "u3", Name: "applicant"}, goodPassword)
	owner := WithClient(k.ctx, Client{Addr: netip.MustParseAddr("203.0.113.9")})
	f, _ := k.SignIn(owner, "+201001234567", Cookie())
	if _, err := k.Prove(owner, f.Token, Password(goodPassword)); errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("the user's own sign-in was throttled: %v", err)
	}
}

// §5.16.6: the digits of both Arabic runs count as their values, and no other
// script's do.
func TestPINDigits(t *testing.T) {
	if len(arabicDigits) != 2 {
		t.Fatalf("%d runs of digits in the Arabic block, want 2", len(arabicDigits))
	}
	if first := testtext.Digits("0123456789"); !strings.HasPrefix(first, string(rune(arabicDigits[0].Lo))) {
		t.Errorf("the first run begins with %q, not with the zero of %q", rune(arabicDigits[0].Lo), first)
	}
	if extended := rune(arabicDigits[1].Lo); extended <= rune(arabicDigits[0].Hi) || !unicode.Is(unicode.Arabic, extended) || !unicode.IsDigit(extended) || unicode.IsDigit(extended-1) {
		t.Errorf("the second run begins with %q, not with the zero of the Extended digits", extended)
	}
	for _, run := range arabicDigits {
		if run.Stride != 1 || run.Hi-run.Lo != 9 {
			t.Errorf("%+v isn't ten digits in a row", run)
		}
		var typed strings.Builder
		for r := rune(run.Lo); r <= rune(run.Hi); r++ {
			typed.WriteRune(r)
		}
		if got, ok := normalizePIN(typed.String()); !ok || got != "0123456789" {
			t.Errorf("%q = %q, %v", typed.String(), got, ok)
		}
	}
	for _, r := range []rune{'a', rune(unicode.Nko.R16[0].Lo), rune(unicode.Arabic.R16[0].Lo)} {
		if got, ok := normalizePIN("1" + string(r)); ok {
			t.Errorf("%q counts as %q", r, got)
		}
	}
}
