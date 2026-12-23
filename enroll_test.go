package auth

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// addTOTP stores a TOTP credential for a user, as M4.2's Enroll will.
func (k *kit) addTOTP(t *testing.T, id UserID, label string) string {
	t.Helper()
	key := credentialKey(id, MethodTOTP, []byte(label))
	err := k.db.Update(func(tx *bolt.Tx) error {
		return store.Put(tx, store.Credentials, key, &storepb.Credential{Method: MethodTOTP, Key: []byte(label), Label: label, Added: k.clock.now().UnixNano()})
	})
	if err != nil {
		t.Fatal(err)
	}
	return factorID(MethodTOTP, key)
}

// withFactor adds a proof to a session's record, as a step-up would.
func (k *kit) withFactor(t *testing.T, s *Session, method string) *Session {
	t.Helper()
	var out *Session
	err := k.db.Update(func(tx *bolt.Tx) error {
		var rec storepb.Session
		if err := store.Get(tx, store.Sessions, []byte(s.ID), &rec); err != nil {
			return err
		}
		rec.Factors = append(rec.Factors, &storepb.Factor{Method: method, At: k.clock.now().UnixNano()})
		rec.Verified = true
		out = toSession(&rec)
		return store.Put(tx, store.Sessions, []byte(s.ID), &rec)
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// §5.1.9, §5.1.10: changing the password through Enroll keeps the session
// that made the change, ends the others, forgets the devices and sends
// MsgPasswordChanged.
func TestEnrollPassword(t *testing.T) {
	k := newDeviceKit(t)
	other := twoFactorSignIn(t, k, nil, RememberDevice("laptop"))
	k.clock.advance(time.Minute)
	me := twoFactorSignIn(t, k, nil)
	ctx := withSession(k.ctx, me.Session)
	f, err := k.Enroll(ctx, me.Session, MethodPassword)
	if err != nil || !f.Ready || f.Purpose != PurposeEnroll {
		t.Fatalf("Enroll: %+v %v", f, err)
	}
	if _, err := k.Finish(ctx, f.Token); !errors.Is(err, ErrPasswordRequired) {
		t.Errorf("without a password: %v", err)
	}
	if _, err := k.Finish(ctx, f.Token, NewPassword("password1234")); !errors.Is(err, ErrPasswordCommon) {
		t.Errorf("a weak password: %v", err)
	}
	n := k.sentCount()
	res, err := k.Finish(ctx, f.Token, NewPassword(newPassword))
	if err != nil || res.Session == nil || res.Session.ID != me.Session.ID {
		t.Fatalf("Finish: %+v %v", res, err)
	}
	if k.sentCount() != n+1 || k.lastMessage(t, saraMail).Kind != MsgPasswordChanged {
		t.Error("no MsgPasswordChanged")
	}
	if _, err := k.StepUp(k.ctx, me.Session); err != nil {
		t.Errorf("the session that made the change ended: %v", err)
	}
	if _, err := k.StepUp(k.ctx, other.Session); !errors.Is(err, ErrNoSession) {
		t.Errorf("another session survived: %v", err)
	}
	if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 0 {
		t.Errorf("devices kept: %+v", ds)
	}
	if _, err := k.signIn(t, "sara", newPassword); err != nil {
		t.Errorf("the new password: %v", err)
	}
	if _, err := k.signIn(t, "sara", goodPassword); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("the old password: %v", err)
	}
}

// M4.1's done-when and §7: a factor change without a proof inside
// fresh.window is ErrStale, at Enroll and again at Finish; an unverified
// session is ErrNotVerified.
func TestEnrollFresh(t *testing.T) {
	k := newDeviceKit(t)
	res := twoFactorSignIn(t, k, nil)
	ctx := withSession(k.ctx, res.Session)
	k.clock.advance(11 * time.Minute)
	if _, err := k.Enroll(ctx, res.Session, MethodPassword); !errors.Is(err, ErrStale) {
		t.Errorf("Enroll with an old proof: %v", err)
	}
	k.clock.advance(-9 * time.Minute)
	f, err := k.Enroll(ctx, res.Session, MethodPassword)
	if err != nil {
		t.Fatal(err)
	}
	k.clock.advance(9 * time.Minute)
	if _, err := k.Finish(ctx, f.Token, NewPassword(newPassword)); !errors.Is(err, ErrStale) {
		t.Errorf("Finish once the proof is old: %v", err)
	}

	loose := newDeviceKit(t, WithPolicy(allowUnverified))
	f2 := passwordOnly(t, loose, "sara")
	unv, _ := loose.Finish(loose.ctx, f2.Token)
	if _, err := loose.Enroll(withSession(loose.ctx, unv.Session), unv.Session, MethodPassword); !errors.Is(err, ErrNotVerified) {
		t.Errorf("Enroll from an unverified session: %v", err)
	}
}

// §7: for a user with TOTP, RemoveFactor and Enroll after a fresh password
// alone, from a session a device verified, are ErrStale; so after a fresh
// emailed code, which no longer counts. A fresh TOTP proof is enough.
func TestEnrollWithTOTP(t *testing.T) {
	k := newDeviceKit(t)
	dev := twoFactorSignIn(t, k, nil, RememberDevice("laptop"))
	byCode := twoFactorSignIn(t, k, nil)
	id := k.addTOTP(t, "u1", "phone")
	k.clock.advance(time.Minute)
	f := passwordOnly(t, k, "sara", Device(dev.device))
	byDevice, err := k.Finish(k.ctx, f.Token)
	if err != nil || !byDevice.Session.Verified {
		t.Fatalf("a device sign-in: %+v %v", byDevice, err)
	}
	for name, s := range map[string]*Session{"device": byDevice.Session, "emailed code": byCode.Session} {
		ctx := withSession(k.ctx, s)
		if _, err := k.Enroll(ctx, s, MethodPassword); !errors.Is(err, ErrStale) {
			t.Errorf("Enroll after a fresh password and a %s: %v", name, err)
		}
		if err := k.RemoveFactor(ctx, s, id); !errors.Is(err, ErrStale) {
			t.Errorf("RemoveFactor after a fresh password and a %s: %v", name, err)
		}
	}
	fresh := k.withFactor(t, byDevice.Session, MethodTOTP)
	if _, err := k.Enroll(withSession(k.ctx, fresh), fresh, MethodPassword); err != nil {
		t.Errorf("Enroll after a fresh TOTP proof: %v", err)
	}
}

// Factors lists a user's second factors; RemoveFactor removes one of the
// session's user's, and sends MsgFactorRemoved; ResetFactors removes all.
func TestFactors(t *testing.T) {
	k := newDeviceKit(t)
	res := twoFactorSignIn(t, k, nil)
	phone := k.addTOTP(t, "u1", "phone")
	k.addTOTP(t, "u1", "tablet")
	omars := k.addTOTP(t, "u2", "omar's")
	omarsPhone := k.addTOTP(t, "u2", "phone") // the same key as sara's
	fs, err := k.Factors(k.ctx, "u1")
	if err != nil || len(fs) != 2 || fs[0].Method != MethodTOTP {
		t.Fatalf("Factors: %+v %v", fs, err)
	}
	s := k.withFactor(t, res.Session, MethodTOTP)
	ctx := withSession(k.ctx, s)
	if err := k.RemoveFactor(ctx, s, omars); !errors.Is(err, ErrMethodUnavailable) {
		t.Errorf("another user's factor: %v", err)
	}
	if err := k.RemoveFactor(ctx, s, "totp:not-hex"); !errors.Is(err, ErrMethodUnavailable) {
		t.Errorf("a made-up ID: %v", err)
	}
	n := k.sentCount()
	if err := k.RemoveFactor(WithClient(ctx, Client{UserAgent: "test-agent"}), s, phone); err != nil {
		t.Fatal(err)
	}
	if k.sentCount() != n+1 || k.lastMessage(t, saraMail).Kind != MsgFactorRemoved {
		t.Error("no MsgFactorRemoved")
	}
	if m := k.lastMessage(t, saraMail); m.Label != "phone" || m.Client.UserAgent != "test-agent" {
		t.Errorf("MsgFactorRemoved's label %q, client %+v", m.Label, m.Client)
	}
	if fs, _ := k.Factors(k.ctx, "u1"); len(fs) != 1 || fs[0].Label != "tablet" {
		t.Errorf("after RemoveFactor: %+v", fs)
	}
	if fs, _ := k.Factors(k.ctx, "u2"); len(fs) != 2 {
		t.Errorf("omar's factors after sara's removal: %+v", fs)
	}
	if fs[0].Used.IsZero() == false {
		t.Errorf("an unused factor's Used: %v", fs[0].Used)
	}
	n = k.sentCount()
	if err := k.ResetFactors(k.ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if fs, _ := k.Factors(k.ctx, "u1"); len(fs) != 0 {
		t.Errorf("after ResetFactors: %+v", fs)
	}
	if k.sentCount() != n+1 || k.lastMessage(t, saraMail).Kind != MsgFactorRemoved {
		t.Error("ResetFactors sent no MsgFactorRemoved")
	}
	if fs, _ := k.Factors(k.ctx, "u2"); len(fs) != 2 || omarsPhone == "" {
		t.Errorf("omar's factors after sara's reset: %+v", fs)
	}
	// With no factor left, a fresh password and an emailed code are enough
	// again.
	k.clock.advance(time.Minute)
	fresh := twoFactorSignIn(t, k, nil)
	if _, err := k.Enroll(withSession(k.ctx, fresh.Session), fresh.Session, MethodPassword); err != nil {
		t.Errorf("Enroll after the reset: %v", err)
	}
}

// An Enroll flow is bound to its session: another session can't finish it.
func TestEnrollBound(t *testing.T) {
	k := newDeviceKit(t)
	a := twoFactorSignIn(t, k, nil)
	k.clock.advance(time.Minute)
	b := twoFactorSignIn(t, k, nil)
	f, err := k.Enroll(withSession(k.ctx, a.Session), a.Session, MethodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Finish(withSession(k.ctx, b.Session), f.Token, NewPassword(newPassword)); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish from another session: %v", err)
	}
	if _, err := k.Finish(k.ctx, f.Token, NewPassword(newPassword)); !errors.Is(err, ErrNoSession) {
		t.Errorf("Finish from no session: %v", err)
	}
	if _, err := k.Enroll(withSession(k.ctx, a.Session), a.Session, "telepathy"); !errors.Is(err, ErrMethodUnavailable) {
		t.Errorf("an unknown method: %v", err)
	}
}

// Review 0013, finding 1: a factor enrolled while a new password hashes
// is seen: the change is refused, judged on the state it would be made on.
func TestEnrollRecheckedInTransaction(t *testing.T) {
	k := newDeviceKit(t)
	res := twoFactorSignIn(t, k, nil)
	ctx := withSession(k.ctx, res.Session)
	f, err := k.Enroll(ctx, res.Session, MethodPassword)
	if err != nil {
		t.Fatal(err)
	}
	whileHashing = func() { k.addTOTP(t, "u1", "phone") }
	defer func() { whileHashing = nil }()
	if _, err := k.Finish(ctx, f.Token, NewPassword(newPassword)); !errors.Is(err, ErrStale) {
		t.Errorf("a password change past a factor enrolled meanwhile: %v", err)
	}
	if _, err := k.signIn(t, "sara", goodPassword); err != nil {
		t.Errorf("the password changed: %v", err)
	}
}

// A first password set through Enroll is a change too: the user's other
// sessions end and MsgPasswordChanged goes out.
func TestEnrollFirstPassword(t *testing.T) {
	k := newKit(t, WithFirst(MethodPassword, MethodEmailCode))
	k.addUser(t, "sara", User{ID: "u1", Name: "sara"}, "", saraMail, saraPhone)
	codes := func() Result {
		f, _ := k.SignIn(k.ctx, "sara", Cookie())
		k.clock.advance(time.Minute)
		k.Challenge(k.ctx, f.Token, MethodEmailCode)
		k.Prove(k.ctx, f.Token, EmailCode(k.lastCode(t, saraMail)))
		k.Challenge(k.ctx, f.Token, MethodSMSCode)
		f, _ = k.Prove(k.ctx, f.Token, SMSCode(k.lastCode(t, saraPhone)))
		r, err := k.Finish(k.ctx, f.Token)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	other, me := codes(), codes()
	ctx := withSession(k.ctx, me.Session)
	f, err := k.Enroll(ctx, me.Session, MethodPassword)
	if err != nil {
		t.Fatal(err)
	}
	n := k.sentCount()
	if _, err := k.Finish(ctx, f.Token, NewPassword(newPassword)); err != nil {
		t.Fatal(err)
	}
	if k.sentCount() != n+1 || k.lastMessage(t, saraMail).Kind != MsgPasswordChanged {
		t.Error("no MsgPasswordChanged for a first password")
	}
	if _, err := k.StepUp(k.ctx, other.Session); !errors.Is(err, ErrNoSession) {
		t.Errorf("another session survived a first password: %v", err)
	}
	if _, err := k.StepUp(k.ctx, me.Session); err != nil {
		t.Errorf("the session that set it ended: %v", err)
	}
}

// addRecoveryCode stores a recovery code credential, as M4.3 will.
func (k *kit) addRecoveryCode(t *testing.T, id UserID, code string) {
	t.Helper()
	key := credentialKey(id, MethodRecoveryCode, []byte(code))
	if err := k.db.Update(func(tx *bolt.Tx) error {
		return store.Put(tx, store.Credentials, key, &storepb.Credential{Method: MethodRecoveryCode})
	}); err != nil {
		t.Fatal(err)
	}
}

// Recovery codes: alone they are no factor; they aren't listed or removable
// as one; a fresh recovery code proof counts as a second proof; removing
// the last factor removes them, and so does ResetFactors.
func TestRecoveryCodesAndFactors(t *testing.T) {
	k := newDeviceKit(t)
	res := twoFactorSignIn(t, k, nil)
	k.addRecoveryCode(t, "u1", "ABCD")
	if f := passwordOnly(t, k, "sara"); strings.Join(f.Offers, ",") != "email_code" {
		t.Errorf("recovery codes alone made a factor: %v", f.Offers)
	}
	phone := k.addTOTP(t, "u1", "phone")
	fs, _ := k.Factors(k.ctx, "u1")
	if len(fs) != 1 || fs[0].Method != MethodTOTP {
		t.Errorf("Factors listed a recovery code: %+v", fs)
	}
	rc := factorID(MethodRecoveryCode, credentialKey("u1", MethodRecoveryCode, []byte("ABCD")))
	s := k.withFactor(t, res.Session, MethodRecoveryCode)
	ctx := withSession(k.ctx, s)
	if err := k.RemoveFactor(ctx, s, rc); !errors.Is(err, ErrMethodUnavailable) {
		t.Errorf("RemoveFactor of a recovery code: %v", err)
	}
	if _, err := k.Enroll(ctx, s, MethodPassword); err != nil {
		t.Errorf("a fresh recovery code as the second proof: %v", err)
	}
	if err := k.RemoveFactor(ctx, s, phone); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		n := 0
		k.db.View(func(tx *bolt.Tx) error {
			return store.Scan(tx, store.Credentials, store.Prefix([]byte("u1"), []byte(MethodRecoveryCode)), func(_, _ []byte) error { n++; return nil })
		})
		return n
	}
	if count() != 0 {
		t.Error("the last factor left its recovery codes")
	}
	k.addTOTP(t, "u1", "phone")
	k.addRecoveryCode(t, "u1", "EFGH")
	k.ResetFactors(k.ctx, "u1")
	if count() != 0 {
		t.Error("ResetFactors left recovery codes")
	}
}

// A50: ReplaceFactors makes the new factor the only one of its method in the
// transaction that stores it: another method's stay, and so do the recovery
// codes.
func TestReplaceFactors(t *testing.T) {
	k, _ := newPasskeyKit(t)
	k.addTOTP(t, "u1", "old phone")
	k.addTOTP(t, "u1", "older phone")
	k.addKey(t, "u1", MethodPasskey, "sara-1")
	k.addKey(t, "u2", MethodPasskey, "omar-1")
	k.addRecoveryCode(t, "u1", "ABCD")
	labels := func(user UserID) string {
		fs, err := k.Factors(k.ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range fs {
			out = append(out, f.Method+" "+f.Label)
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}

	ctx, sess := freshSession(t, k, "sara-1")
	f, err := k.Enroll(ctx, sess, MethodTOTP)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := k.Challenge(ctx, f.Token, MethodTOTP)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := b32.DecodeString(ch.TOTP.Secret)
	if _, err := k.Prove(ctx, f.Token, TOTP(k.code(secret, 0))); err != nil {
		t.Fatal(err)
	}
	n := k.sentCount()
	res, err := k.Finish(ctx, f.Token, FactorLabel("new phone"), ReplaceFactors())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RecoveryCodes) != 0 {
		t.Error("a replacement brought new recovery codes")
	}
	if got := labels("u1"); got != "passkey Passkey, totp new phone" {
		t.Errorf("factors: %s", got)
	}
	left := 0
	k.db.View(func(tx *bolt.Tx) (err error) { left, err = countMethodTx(tx, "u1", MethodRecoveryCode); return err })
	if left != 1 {
		t.Errorf("%d recovery codes left", left)
	}
	if got := k.reasons("factor.removed"); strings.Join(got, ",") != "replaced,replaced" {
		t.Errorf("events: %q", got)
	}
	var told []string
	k.out.mu.Lock()
	for _, m := range k.out.sent[n:] {
		if m.To == saraMail {
			told = append(told, fmt.Sprint(m.Kind, " ", m.Label))
		}
	}
	k.out.mu.Unlock()
	slices.Sort(told)
	want := []string{fmt.Sprint(MsgFactorAdded, " new phone"), fmt.Sprint(MsgFactorRemoved, " old phone"), fmt.Sprint(MsgFactorRemoved, " older phone")}
	slices.Sort(want)
	if !slices.Equal(told, want) {
		t.Errorf("messages: %q, want %q", told, want)
	}

	// A module's method: a refused one replaces nothing, an accepted one
	// takes the place of the user's own alone, and its key is free again.
	if _, err := enrollKeyVia(t, k, "sara-1", "omar-1", ReplaceFactors()); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("somebody else's passkey: %v", err)
	}
	if got := labels("u1"); got != "passkey Passkey, totp new phone" {
		t.Errorf("factors after a refusal: %s", got)
	}
	if _, err := enrollKeyVia(t, k, "sara-1", "sara-2", FactorLabel("laptop"), ReplaceFactors()); err != nil {
		t.Fatal(err)
	}
	if a, b := labels("u1"), labels("u2"); a != "passkey laptop, totp new phone" || b != "passkey Passkey" {
		t.Errorf("factors: %s; the other user's: %s", a, b)
	}
	if _, err := enrollKeyVia(t, k, "sara-2", "sara-1"); err != nil {
		t.Errorf("the replaced passkey, added again: %v", err)
	}
}

// Without a factor to replace, ReplaceFactors changes nothing: the first
// factor brings its recovery codes.
func TestReplaceFactorsFirst(t *testing.T) {
	k, _ := newPasskeyKit(t)
	res, err := enrollKey(t, k, "sara-1", ReplaceFactors())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RecoveryCodes) == 0 {
		t.Error("the first factor brought no recovery codes")
	}
	if got := k.reasons("factor.removed"); len(got) != 0 {
		t.Errorf("events: %q", got)
	}
}

// A50: a Finish that is refused removes nothing, says nothing of a removal and
// leaves the old factor signing in: here the new key became somebody else's
// after it was proved. The module's refusal commits its transaction, so only
// Finish itself keeps the old one.
func TestReplaceFactorsRefused(t *testing.T) {
	k, _ := newPasskeyKit(t)
	k.addKey(t, "u1", MethodPasskey, "sara-1")
	ctx, sess := freshSession(t, k, "sara-1")
	f, err := k.Enroll(ctx, sess, MethodPasskey)
	if err != nil {
		t.Fatal(err)
	}
	if f, err = k.proveKey(t, ctx, f.Token, MethodPasskey, "sara-2"); err != nil || !f.Ready {
		t.Fatalf("%+v %v", f, err)
	}
	k.addKey(t, "u2", MethodPasskey, "sara-2")
	n := k.sentCount()
	if _, err := k.Finish(ctx, f.Token, ReplaceFactors()); !errors.Is(err, ErrBadCredentials) || k.lastReason(t, "factor.refused") != "duplicate" {
		t.Fatalf("Finish: %v", err)
	}
	if got := k.reasons("factor.removed"); len(got) != 0 {
		t.Errorf("events: %q", got)
	}
	if got := k.sentCount(); got != n {
		t.Errorf("%d messages went out", got-n)
	}
	freshSession(t, k, "sara-1") // fails the test when the old one can't sign in

	// An authenticator app's Finish that is refused, here for an old proof.
	k.addTOTP(t, "u1", "old phone")
	ctx, sess = freshSession(t, k, "sara-1")
	if f, err = k.Enroll(ctx, sess, MethodTOTP); err != nil {
		t.Fatal(err)
	}
	ch, err := k.Challenge(ctx, f.Token, MethodTOTP)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := b32.DecodeString(ch.TOTP.Secret)
	if _, err := k.Prove(ctx, f.Token, TOTP(k.code(secret, 0))); err != nil {
		t.Fatal(err)
	}
	k.clock.advance(k.cfg.AuthFreshWindow() + time.Second)
	if _, err := k.Finish(ctx, f.Token, ReplaceFactors()); !errors.Is(err, ErrStale) {
		t.Fatalf("Finish with an old proof: %v", err)
	}
	fs, err := k.Factors(k.ctx, "u1")
	if err != nil || len(fs) != 2 || len(k.reasons("factor.removed")) != 0 {
		t.Errorf("factors: %+v %v", fs, err)
	}
}

// A50: of two replacements at once each removes what it finds, so one factor is
// left, never none and never both.
func TestReplaceFactorsAtOnce(t *testing.T) {
	k, _ := newPasskeyKit(t)
	k.addTOTP(t, "u1", "old phone")
	k.addKey(t, "u1", MethodPasskey, "sara-1")
	start := func() (context.Context, string) {
		ctx, sess := freshSession(t, k, "sara-1")
		f, err := k.Enroll(ctx, sess, MethodTOTP)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := k.Challenge(ctx, f.Token, MethodTOTP)
		if err != nil {
			t.Fatal(err)
		}
		secret, _ := b32.DecodeString(ch.TOTP.Secret)
		if _, err := k.Prove(ctx, f.Token, TOTP(k.code(secret, 0))); err != nil {
			t.Fatal(err)
		}
		return ctx, f.Token
	}
	c1, t1 := start()
	c2, t2 := start()
	done := make(chan error, 2)
	go func() { _, err := k.Finish(c1, t1, ReplaceFactors()); done <- err }()
	go func() { _, err := k.Finish(c2, t2, ReplaceFactors()); done <- err }()
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	fs, err := k.Factors(k.ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if fs = slices.DeleteFunc(fs, func(f FactorInfo) bool { return f.Method != MethodTOTP }); len(fs) != 1 || fs[0].Label == "old phone" {
		t.Errorf("authenticators: %+v", fs)
	}
}

// A50: a change of the password and a new set of recovery codes replace no
// factor.
func TestReplaceFactorsElsewhere(t *testing.T) {
	k, _ := newPasskeyKit(t)
	k.addKey(t, "u1", MethodPasskey, "sara-1")
	k.addTOTP(t, "u1", "phone")
	for method, opts := range map[string][]FinishOption{
		MethodPassword:     {ReplaceFactors(), NewPassword(newPassword)},
		MethodRecoveryCode: {ReplaceFactors()},
	} {
		ctx, sess := freshSession(t, k, "sara-1")
		f, err := k.Enroll(ctx, sess, method)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Finish(ctx, f.Token, opts...); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if fs, _ := k.Factors(k.ctx, "u1"); len(fs) != 2 || len(k.reasons("factor.removed")) != 0 {
			t.Errorf("%s: factors %+v", method, fs)
		}
	}
}
