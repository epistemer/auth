package auth

import (
	"errors"
	"testing"
	"time"
)

// Confab's F68: the flow cookie of an Enroll started by one session is not
// something another session, or nobody, can use. Finish is bound by §5.1.12;
// these pin Prove too, and the sign-out case.
func TestEnrollFlowIsBoundToItsSession(t *testing.T) {
	k := newDeviceKit(t)
	a := twoFactorSignIn(t, k, nil)
	k.clock.advance(time.Minute)
	b := twoFactorSignIn(t, k, nil)
	ctxA := withSession(k.ctx, a.Session)
	f, err := k.Enroll(ctxA, a.Session, MethodTOTP)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := k.Challenge(ctxA, f.Token, MethodTOTP)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := b32.DecodeString(ch.TOTP.Secret)
	code := k.code(secret, 0)

	// The right code, offered by another session or by nobody: an Enroll
	// flow takes a proof from its own session only.
	if _, err := k.Challenge(k.ctx, f.Token, MethodTOTP); !errors.Is(err, ErrNoSession) {
		t.Errorf("Challenge from no session: %v", err)
	}
	if _, err := k.Prove(k.ctx, f.Token, TOTP(code)); !errors.Is(err, ErrNoSession) {
		t.Errorf("Prove from no session: %v", err)
	}
	if _, err := k.Challenge(withSession(k.ctx, b.Session), f.Token, MethodTOTP); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Challenge from another session: %v", err)
	}
	if _, err := k.Prove(withSession(k.ctx, b.Session), f.Token, TOTP(code)); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Prove from another session: %v", err)
	}
	// Its own session proves it, and only it finishes it.
	if f, err = k.Prove(ctxA, f.Token, TOTP(code)); err != nil || !f.Ready {
		t.Fatalf("Prove from its own session: %+v %v", f, err)
	}
	if _, err := k.Finish(k.ctx, f.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("Finish from no session: %v", err)
	}
	if _, err := k.Finish(withSession(k.ctx, b.Session), f.Token); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish from another session: %v", err)
	}

	// The enroller signs out between the redirect and the callback: the flow
	// is dead for everyone, whoever holds the cookie.
	if err := k.Revoke(k.ctx, a.Session.User, a.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Prove(k.ctx, f.Token, TOTP(code)); !errors.Is(err, ErrNoSession) {
		t.Errorf("Prove after sign-out: %v", err)
	}
	if _, err := k.Finish(ctxA, f.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("Finish after sign-out: %v", err)
	}
	if _, err := k.Finish(withSession(k.ctx, b.Session), f.Token); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish by another session after sign-out: %v", err)
	}
	if fs, err := k.Factors(k.ctx, "u1"); err != nil || len(fs) != 0 {
		t.Errorf("a factor was stored: %+v %v", fs, err)
	}
}

// A StepUp flow is bound too: another session's proof is refused; with no
// session a proof is still taken (§7), and Finish needs the session.
func TestStepUpFlowIsBoundToItsSession(t *testing.T) {
	k := newDeviceKit(t)
	a := twoFactorSignIn(t, k, nil)
	k.clock.advance(time.Minute)
	b := twoFactorSignIn(t, k, nil)
	f, err := k.StepUp(withSession(k.ctx, a.Session), a.Session)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Prove(withSession(k.ctx, b.Session), f.Token, Password(goodPassword)); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Prove from another session: %v", err)
	}
	if _, err := k.Challenge(withSession(k.ctx, b.Session), f.Token, MethodEmailCode); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Challenge from another session: %v", err)
	}
}
