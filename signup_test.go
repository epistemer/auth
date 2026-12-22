package auth

import (
	"sync"
	"testing"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/storepb"
	"github.com/epistemer/auth/internal/testtext"
)

// A42: SignUp finishes a ProveAddress flow by signing in a user who is new
// to auth and whose own address the flow proved (§5.16.24–30).

const applicantID UserID = "a7"

// newcomer adds a user with an SMS address and no password: what an app's
// Directory holds for an applicant it just made.
func (k *kit) newcomer(t *testing.T, id UserID, phone string) {
	t.Helper()
	k.addUser(t, string(id), User{ID: id, Name: string(id)}, "", "", phone)
}

// provedPhone runs a ProveAddress flow for phone up to Ready.
func (k *kit) provedPhone(t *testing.T, phone string) Flow {
	t.Helper()
	f, err := k.ProveAddress(k.ctx, ChannelSMS, phone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Challenge(k.ctx, f.Token, MethodSMSCode); err != nil {
		t.Fatal(err)
	}
	if f, err = k.Prove(k.ctx, f.Token, SMSCode(k.lastMessage(t, phone).Code)); err != nil || !f.Ready {
		t.Fatalf("Prove: %+v %v", f, err)
	}
	return f
}

func TestSignUp(t *testing.T) {
	k := newExtKit(t, nil)
	k.newcomer(t, applicantID, "+201001234567")
	f := k.provedPhone(t, applicantPhone) // the same number, written another way
	sent := len(k.out.sent)
	res, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword), RememberDevice("Pixel"))
	if err != nil {
		t.Fatal(err)
	}
	s := res.Session
	if s == nil || s.User != applicantID || !s.Verified || s.Device == "" || len(s.Factors) != 1 || s.Factors[0].Method != MethodSMSCode {
		t.Fatalf("session %+v", s)
	}
	if res.Access == "" || res.Refresh == "" || res.Device == "" || res.Address != applicantPhone || res.Channel != ChannelSMS {
		t.Fatalf("result %+v", res)
	}
	if len(k.out.sent) != sent {
		t.Errorf("sent %+v: the first device and the first password are no news", k.out.sent[sent:])
	}
	if _, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword)); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish twice: %v", err)
	}
	if _, err := k.Refresh(k.ctx, res.Refresh); err != nil {
		t.Errorf("Refresh: %v", err)
	}
	// The password it set signs the user in, and the device it registered
	// stands for the second proof where the policy trusts devices.
	in, err := k.SignIn(k.ctx, string(applicantID), Bearer(), Device(res.Device))
	if err != nil {
		t.Fatal(err)
	}
	if in, err = k.Prove(k.ctx, in.Token, Password(goodPassword)); err != nil || !in.Ready || in.NewDevice {
		t.Fatalf("sign in: %+v %v", in, err)
	}
	if k.kinds("session.created") != 1 || k.kinds("password.set") != 3 || k.kinds("address.proved") != 1 || k.kinds("device.added") != 1 {
		t.Errorf("events %+v", k.events.all)
	}
	for _, ev := range k.events.all {
		if ev.Kind == "session.created" && (ev.User != applicantID || ev.Reason != "signed_up") {
			t.Errorf("event %+v", ev)
		}
	}
}

func TestSignUpCookie(t *testing.T) {
	k := newExtKit(t, nil)
	k.newcomer(t, applicantID, applicantPhone)
	f := k.provedPhone(t, applicantPhone)
	res, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Cookie()), NewPassword(goodPassword))
	if err != nil || res.Session == nil || !res.Session.Verified || res.Access != "" || res.cookie == "" || res.Device != "" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestSignUpRefuses(t *testing.T) {
	k := newExtKit(t, nil)
	k.newcomer(t, applicantID, applicantPhone)
	k.newcomer(t, "a8", "+20 100 999 9999")
	k.addUser(t, "a9", User{ID: "a9", Name: "a9"}, goodPassword, "", applicantPhone)
	k.addUser(t, "a10", User{ID: "a10", Name: "a10", Disabled: true}, "", "", applicantPhone)
	k.addUser(t, "a11", User{ID: "a11", Name: "a11", Disabled: true}, "", "", "+20 100 888 8888")
	f := k.provedPhone(t, applicantPhone)
	for _, c := range []struct {
		name string
		opts []FinishOption
		want error
	}{
		{"no password", []FinishOption{SignUp(applicantID, Bearer())}, ErrPasswordRequired},
		{"a weak password", []FinishOption{SignUp(applicantID, Bearer()), NewPassword("short")}, ErrPasswordTooShort},
		{"another address", []FinishOption{SignUp("a8", Bearer()), NewPassword(goodPassword)}, ErrBadAddress},
		{"no such user", []FinishOption{SignUp("a99", Bearer()), NewPassword(goodPassword)}, ErrNoUser},
		{"not new", []FinishOption{SignUp("a9", Bearer()), NewPassword(goodPassword)}, ErrNotNew},
		{"disabled", []FinishOption{SignUp("a10", Bearer()), NewPassword(goodPassword)}, ErrUserDisabled},
		// A disabled user at another address: the proof says nothing of
		// them, so the answer doesn't either (§5.16.25).
		{"disabled elsewhere", []FinishOption{SignUp("a11", Bearer()), NewPassword(goodPassword)}, ErrBadAddress},
		{"a weak PIN", []FinishOption{SignUp(applicantID, Bearer()), NewPassword(goodPassword), NewPIN("123456")}, ErrPINWeak},
	} {
		if _, err := k.Finish(k.ctx, f.Token, c.opts...); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// None of those spent the flow or changed a user.
	if p, _ := k.passwordHash(applicantID); p != "" {
		t.Error("a refused sign-up set a password")
	}
	if n := k.kinds("session.created"); n != 0 {
		t.Errorf("%d sessions", n)
	}
	if st, _ := k.PINState(k.ctx, applicantID); st.Set {
		t.Error("a refused sign-up set a PIN")
	}
	// A carrier that is neither a cookie nor a bearer is the code's mistake,
	// refused before anything is written.
	if _, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Carrier{}), NewPassword(goodPassword)); err == nil {
		t.Error("an empty carrier")
	}
	if p, _ := k.passwordHash(applicantID); p != "" {
		t.Error("a sign-up with an empty carrier set a password")
	}
	if res, err := k.Finish(k.ctx, f.Token); err != nil || res.Session != nil || res.Address != applicantPhone {
		t.Errorf("plain Finish after: %+v %v", res, err)
	}
	// A flow that isn't ready signs no one up.
	g, err := k.ProveAddress(k.ctx, ChannelSMS, applicantPhone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Finish(k.ctx, g.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword)); !errors.Is(err, ErrNotReady) {
		t.Errorf("not ready: %v", err)
	}
	// Any other flow ignores SignUp: a sign-in still signs in its own user.
	in, _ := k.signIn(t, "sara", goodPassword)
	if res, err := k.Finish(k.ctx, in.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword)); err == nil && res.Session.User != "u1" {
		t.Errorf("sign-in became %s", res.Session.User)
	}
}

// A user that has a live session, or a device, is not new either, though
// it holds no password: a second sign-up of one applicant is refused.
func TestSignUpOnlyOnce(t *testing.T) {
	k := newExtKit(t, nil)
	k.newcomer(t, applicantID, applicantPhone)
	f := k.provedPhone(t, applicantPhone)
	if _, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword)); err != nil {
		t.Fatal(err)
	}
	k.clock.advance(2 * 60e9)
	g := k.provedPhone(t, applicantPhone)
	if _, err := k.Finish(k.ctx, g.Token, SignUp(applicantID, Bearer()), NewPassword("another fine password 81")); !errors.Is(err, ErrNotNew) {
		t.Fatalf("again: %v", err)
	}
	if k.kinds("session.created") != 1 {
		t.Errorf("events %+v", k.events.all)
	}
}

// §5.16.26: anything auth holds for a user makes them not new, an expired
// session, an invitation they haven't used or a Recover flow under way
// among them; and a user who isn't new costs no password hash.
func TestSignUpNotNewAnyTrace(t *testing.T) {
	k := newExtKit(t, nil)
	trySignUp := func(name string, id UserID, phone string) {
		t.Helper()
		f := k.provedPhone(t, phone)
		n := k.hasher.Count()
		if _, err := k.Finish(k.ctx, f.Token, SignUp(id, Bearer()), NewPassword(goodPassword)); !errors.Is(err, ErrNotNew) {
			t.Errorf("%s: %v", name, err)
		}
		if d := k.hasher.Count() - n; d != 0 {
			t.Errorf("%s: %d hashes for a user who isn't new", name, d)
		}
		if p, _ := k.passwordHash(id); p != "" {
			t.Errorf("%s: a password was set", name)
		}
	}

	// An invitation sent and not used: Accept would set a password over the
	// one a sign-up set.
	k.newcomer(t, applicantID, applicantPhone)
	if _, err := k.Invite(k.ctx, applicantID); err != nil {
		t.Fatal(err)
	}
	trySignUp("an invitation", applicantID, applicantPhone)

	// A session that expired but wasn't ended.
	const other = "+20 100 777 7777"
	k.newcomer(t, "a12", other)
	now := k.clock.now()
	err := k.db.Update(func(tx *bolt.Tx) error {
		_, hash := secrets.NewToken()
		return putSession(tx, &storepb.Session{
			Id: secrets.NewID(), UserId: "a12", TokenHash: hash,
			Carrier: storepb.Carrier_CARRIER_BEARER, Generation: 1,
			Created: now.Add(-48 * time.Hour).UnixNano(), Seen: now.Add(-48 * time.Hour).UnixNano(),
			Expires: now.Add(-time.Hour).UnixNano(),
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	trySignUp("an expired session", "a12", other)
}

// A43: SignUp with NewPIN sets the PIN in the same write, however long the
// code was proved before Finish; no MsgPINChanged goes out.
func TestSignUpWithPIN(t *testing.T) {
	k := newExtKit(t, nil)
	k.newcomer(t, applicantID, applicantPhone)
	f := k.provedPhone(t, applicantPhone)
	// The applicant fills in the rest of a long form after the code.
	k.clock.advance(14 * time.Minute)
	sent := len(k.out.sent)
	res, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword), NewPIN(testPIN))
	if err != nil {
		t.Fatal(err)
	}
	if len(k.out.sent) != sent {
		t.Errorf("sent %+v", k.out.sent[sent:])
	}
	st, _ := k.PINState(k.ctx, applicantID)
	if !st.Set || st.Locked || !st.Changed.Equal(k.clock.now()) {
		t.Fatalf("PINState %+v", st)
	}
	if k.kinds("pin.set") != 1 {
		t.Errorf("events %+v", k.events.all)
	}
	if p, err := k.pinStepUp(t, res.Session, testPIN); err != nil || !p.Ready {
		t.Fatalf("a step-up with the PIN: %+v %v", p, err)
	}
	// Enroll of a PIN on that session now asks for a fresh proof: the
	// session's proofs keep the time of Prove (§5.16.27).
	ctx := withSession(k.ctx, res.Session)
	if e, err := k.Enroll(ctx, res.Session, MethodPIN); err == nil && e.Ready {
		t.Errorf("Enroll of a PIN 14 minutes after the code needed no step-up: %+v", e)
	}
}

// Of two sign-ups of one user finishing together, one succeeds.
func TestSignUpConcurrent(t *testing.T) {
	k := newExtKit(t, nil)
	k.newcomer(t, applicantID, applicantPhone)
	f := k.provedPhone(t, applicantPhone)
	k.clock.advance(2 * 60e9)
	g := k.provedPhone(t, applicantPhone)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, tok := range []string{f.Token, g.Token} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = k.Finish(k.ctx, tok, SignUp(applicantID, Bearer()), NewPassword(goodPassword))
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrNotNew):
			t.Errorf("unexpected %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d sign-ups succeeded: %v", ok, errs)
	}
}

// A43: CheckPIN judges a PIN as NewPIN's Finish does.
func TestCheckPIN(t *testing.T) {
	k := newExtKit(t, nil)
	for _, weak := range []string{"111111", "123456", "987654", "12345", "1234567", "12a456", ""} {
		if err := k.CheckPIN(weak); !errors.Is(err, ErrPINWeak) {
			t.Errorf("%q: %v", weak, err)
		}
	}
	for _, ok := range []string{"258036", testtext.Digits("258036")} {
		if err := k.CheckPIN(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}
