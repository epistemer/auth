package auth

import (
	"sync"
	"testing"

	"github.com/epistemer/errors"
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
	for _, ok := range []string{"258036", "٢٥٨٠٣٦"} {
		if err := k.CheckPIN(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}
