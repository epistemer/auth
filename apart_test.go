package auth

import (
	"sync"
	"testing"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// usesOfALink are the two ways to hold one: a recovery's and an invitation's, for sara, who has
// an authenticator app.
var usesOfALink = map[string]func(t *testing.T, k *kit) func() (Flow, error){
	"a recovery": func(t *testing.T, k *kit) func() (Flow, error) {
		recoverLink(t, k, "sara")
		link := k.lastMessage(t, saraMail).Token
		return func() (Flow, error) { return k.Follow(k.ctx, link) }
	},
	"an invitation": func(t *testing.T, k *kit) func() (Flow, error) {
		link, err := k.Invite(k.ctx, "u1")
		if err != nil {
			t.Fatal(err)
		}
		return func() (Flow, error) { return k.Accept(k.ctx, link) }
	},
}

// §5.1.7, A59: each use of a link has a flow of its own, so a second factor is proved by whoever
// finishes, whichever of two uses came first.
func TestEachUseOfALinkProvesItsOwn(t *testing.T) {
	for name, start := range usesOfALink {
		t.Run(name, func(t *testing.T) {
			k := newDeviceKit(t)
			secret := enrollApp(t, k)
			k.clock.advance(time.Hour)
			use := start(t, k)
			follow := func() Flow {
				t.Helper()
				f, err := use()
				if err != nil {
					t.Fatal(err)
				}
				if f.Ready {
					t.Error("a use of the link is ready without a second factor")
				}
				return f
			}
			before := follow()
			own := follow()
			own, err := k.Prove(k.ctx, own.Token, TOTP(k.code(secret, 0)))
			if err != nil || !own.Ready {
				t.Fatalf("Prove: %+v %v", own, err)
			}
			if _, err := k.Finish(k.ctx, own.Token, NewPassword("short")); !errors.Is(err, ErrPasswordTooShort) {
				t.Fatalf("a short password: %v", err)
			}
			for when, f := range map[string]Flow{"before": before, "after": follow()} {
				if _, err := k.Finish(k.ctx, f.Token, NewPassword(newPassword)); !errors.Is(err, ErrNotReady) {
					t.Errorf("a use from %s the proof: %v", when, err)
				}
			}
			if _, err := k.Finish(k.ctx, own.Token, NewPassword(newPassword)); err != nil {
				t.Errorf("the use that proved it: %v", err)
			}
		})
	}
}

// Finish spends the link once, however many flows hold it.
func TestOneUseOfALinkFinishes(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "sara", User{ID: "u1", Name: "sara"}, goodPassword, saraMail)
	recoverLink(t, k, "sara")
	link := k.lastMessage(t, saraMail).Token
	k.clock.advance(time.Second) // a password is newer than the flows
	var flows []Flow
	for range 4 {
		f, err := k.Follow(k.ctx, link)
		if err != nil {
			t.Fatal(err)
		}
		flows = append(flows, f)
	}
	k.clock.advance(time.Second)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for _, f := range flows {
		wg.Go(func() {
			_, err := k.Finish(k.ctx, f.Token, NewPassword(newPassword))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				done++
			case !errors.Is(err, ErrNotReady) && !errors.Is(err, ErrFlowExpired):
				t.Errorf("Finish: %v", err)
			}
		})
	}
	wg.Wait()
	if done != 1 {
		t.Errorf("%d of four flows of one link set the password", done)
	}
}

// A flow that a link's holder had before A59 goes on, beside the link's new uses.
func TestAHoldersFlowFromBefore(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "sara", User{ID: "u1", Name: "sara"}, goodPassword, saraMail)
	recoverLink(t, k, "sara")
	link := k.lastMessage(t, saraMail).Token
	old, err := k.Follow(k.ctx, link)
	if err != nil {
		t.Fatal(err)
	}
	// The link's record as it was: it named the flow that its uses shared.
	if err := k.db.Update(func(tx *bolt.Tx) error {
		var l storepb.Link
		if err := store.Get(tx, store.Links, secrets.Hash(link), &l); err != nil {
			return err
		}
		l.FlowHash = secrets.Hash(old.Token)
		return store.Put(tx, store.Links, secrets.Hash(link), &l)
	}); err != nil {
		t.Fatal(err)
	}
	if again, err := k.Follow(k.ctx, link); err != nil || again.Token == old.Token {
		t.Fatalf("Follow: %+v %v", again, err)
	}
	if _, err := k.Finish(k.ctx, old.Token, NewPassword(newPassword)); err != nil {
		t.Errorf("the flow from before: %v", err)
	}
}

// §5.14.7, §5.16.26, A59: a recovery counts as under way for a new user only once its first proof
// is made. What it sent is stale once the user has a password.
func TestARecoveryCountsOnceItsFirstProofIsMade(t *testing.T) {
	const mail = "a7@toyshop.example"
	for name, c := range map[string]struct {
		start func(t *testing.T, k *kit)
		free  bool
	}{
		"none":              {func(*testing.T, *kit) {}, true},
		"without a proof":   {func(t *testing.T, k *kit) { k.Recover(k.ctx, string(applicantID)) }, true},
		"a link on its way": {func(t *testing.T, k *kit) { recoverLink(t, k, string(applicantID)) }, true},
		"a link, swept": {func(t *testing.T, k *kit) {
			recoverLink(t, k, string(applicantID))
			k.clock.advance(20 * time.Minute)
			if err := k.Sweep(k.ctx); err != nil {
				t.Fatal(err)
			}
		}, true},
		"a link that was used": {func(t *testing.T, k *kit) {
			recoverLink(t, k, string(applicantID))
			if _, err := k.Follow(k.ctx, k.lastMessage(t, mail).Token); err != nil {
				t.Fatal(err)
			}
		}, false},
		"a code that was proved": {func(t *testing.T, k *kit) {
			f, _ := k.Recover(k.ctx, string(applicantID))
			k.Challenge(k.ctx, f.Token, MethodEmailCode)
			if _, err := k.Prove(k.ctx, f.Token, EmailCode(k.lastCode(t, mail))); err != nil {
				t.Fatal(err)
			}
		}, false},
		"an invitation": {func(t *testing.T, k *kit) {
			if _, err := k.Invite(k.ctx, applicantID); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			k := newExtKit(t, nil)
			k.addUser(t, string(applicantID), User{ID: applicantID, Name: string(applicantID)}, "", mail, applicantPhone)
			c.start(t, k)
			sent := k.sentCount()
			k.clock.advance(time.Second)
			f := k.provedPhone(t, applicantPhone)
			_, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword))
			if c.free && err != nil || !c.free && !errors.Is(err, ErrNotNew) {
				t.Errorf("a sign-up: %v", err)
			}
			if c.free && sent > 0 {
				if _, err := k.Follow(k.ctx, k.lastMessage(t, mail).Token); !errors.Is(err, ErrBadCode) {
					t.Errorf("the link after the sign-up: %v", err)
				}
			}
		})
	}
}

// §5.1.9, A59: Finish refuses a proof by a recovery code whose set was replaced or removed since.
func TestAProofByAReplacedRecoveryCode(t *testing.T) {
	for name, c := range map[string]struct {
		between func(t *testing.T, k *kit, codes []string)
		stands  bool
	}{
		"nothing": {func(*testing.T, *kit, []string) {}, true},
		"another code used": {func(t *testing.T, k *kit, codes []string) {
			f := passwordOnly(t, k, "sara")
			if _, err := k.Prove(k.ctx, f.Token, RecoveryCode(codes[5])); err != nil {
				t.Fatal(err)
			}
		}, true},
		"the factors reset": {func(t *testing.T, k *kit, _ []string) {
			if err := k.ResetFactors(k.ctx, "u1"); err != nil {
				t.Fatal(err)
			}
		}, false},
		"a new set": {func(t *testing.T, k *kit, codes []string) {
			f := passwordOnly(t, k, "sara")
			f, err := k.Prove(k.ctx, f.Token, RecoveryCode(codes[5]))
			if err != nil {
				t.Fatal(err)
			}
			res, err := k.Finish(k.ctx, f.Token)
			if err != nil {
				t.Fatal(err)
			}
			ctx := withSession(k.ctx, res.Session)
			e, err := k.Enroll(ctx, res.Session, MethodRecoveryCode)
			if err != nil {
				t.Fatal(err)
			}
			if r, err := k.Finish(ctx, e.Token); err != nil || len(r.RecoveryCodes) != 10 {
				t.Fatalf("%+v %v", r, err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			k := newDeviceKit(t)
			_, codes := enrollAppCodes(t, k)
			k.clock.advance(time.Minute)
			f := passwordOnly(t, k, "sara")
			f, err := k.Prove(k.ctx, f.Token, RecoveryCode(codes[0]))
			if err != nil {
				t.Fatal(err)
			}
			c.between(t, k, codes)
			if _, err := k.Finish(k.ctx, f.Token); c.stands && err != nil || !c.stands && !errors.Is(err, ErrNotReady) {
				t.Errorf("Finish: %v", err)
			}
		})
	}
}

// The same with a PIN, at the same moment too.
func TestAProofByAReplacedPIN(t *testing.T) {
	for name, next := range map[string]string{"nothing": "", "another PIN": "805274", "the same PIN again": testPIN} {
		t.Run(name, func(t *testing.T) {
			k := newExtKit(t, nil)
			s := twoFactorSignIn(t, k, nil).Session
			if _, err := k.setPIN(t, s, testPIN); err != nil {
				t.Fatal(err)
			}
			f, err := k.Confirm(k.ctx, s, "pay")
			if err != nil {
				t.Fatal(err)
			}
			if f, err = k.Prove(k.ctx, f.Token, PIN(testPIN)); err != nil {
				t.Fatal(err)
			}
			if next != "" {
				if _, err := k.setPIN(t, s, next); err != nil {
					t.Fatal(err)
				}
			}
			_, err = k.Finish(withSession(k.ctx, s), f.Token)
			if next == "" && err != nil || next != "" && !errors.Is(err, ErrNotReady) {
				t.Errorf("Finish: %v", err)
			}
		})
	}
}

// And with an authenticator app that ReplaceFactors took the place of, where the user still has
// one: the proof names its own.
func TestAProofByAReplacedAuthenticator(t *testing.T) {
	k := newDeviceKit(t)
	secret, _ := enrollAppCodes(t, k)
	k.clock.advance(time.Hour)
	f := passwordOnly(t, k, "sara")
	f, err := k.Prove(k.ctx, f.Token, TOTP(k.code(secret, 0)))
	if err != nil {
		t.Fatal(err)
	}
	// The app's credential under another key, as another app's would be.
	if err := k.db.Update(func(tx *bolt.Tx) error {
		return store.Scan(tx, store.Credentials, store.Prefix([]byte("u1"), []byte(MethodTOTP)), func(key, v []byte) error {
			if err := store.Delete(tx, store.Credentials, key); err != nil {
				return err
			}
			return store.B(tx, store.Credentials).Put(credentialKey("u1", MethodTOTP, []byte("another")), v)
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Finish(k.ctx, f.Token); !errors.Is(err, ErrNotReady) {
		t.Errorf("Finish: %v", err)
	}
}

// A proof of a method that auth doesn't know, with no credential to show for it, stands for nothing.
func TestAProofWithNothingBehindIt(t *testing.T) {
	k := newDeviceKit(t)
	if err := k.db.View(func(tx *bolt.Tx) error {
		ok, err := proofStandsTx(tx, "u1", &storepb.Factor{Method: "tomorrows"})
		if ok {
			t.Error("it stands")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// §5.6.10, A59: RevokeUser also ends sign-ins that are under way, and no one else's; a recovery
// goes on, since it makes no session.
func TestRevokeUserEndsSignInsUnderWay(t *testing.T) {
	k := newDeviceKit(t)
	ready := func(login, mail string) Flow {
		t.Helper()
		f := passwordOnly(t, k, login)
		k.clock.advance(time.Minute)
		k.Challenge(k.ctx, f.Token, MethodEmailCode)
		f, err := k.Prove(k.ctx, f.Token, EmailCode(k.lastCode(t, mail)))
		if err != nil || !f.Ready {
			t.Fatalf("%+v %v", f, err)
		}
		return f
	}
	sara, omar := ready("sara", saraMail), ready("omar", "omar@toyshop.example")
	recoverLink(t, k, "sara")
	recovery, err := k.Follow(k.ctx, k.lastMessage(t, saraMail).Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.RevokeUser(k.ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Finish(k.ctx, sara.Token); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("a sign-in from before: %v", err)
	}
	if _, err := k.Finish(k.ctx, omar.Token); err != nil {
		t.Errorf("another user's: %v", err)
	}
	if _, err := k.Finish(k.ctx, recovery.Token, NewPassword(newPassword)); err != nil {
		t.Errorf("a recovery: %v", err)
	}
}

// Every PIN has an edition, also the one that a sign-up sets.
func TestASignUpsPINHasAnEdition(t *testing.T) {
	k := newExtKit(t, nil)
	k.addUser(t, string(applicantID), User{ID: applicantID, Name: string(applicantID)}, "", "a7@toyshop.example", applicantPhone)
	f := k.provedPhone(t, applicantPhone)
	if _, err := k.Finish(k.ctx, f.Token, SignUp(applicantID, Bearer()), NewPassword(goodPassword), NewPIN(testPIN)); err != nil {
		t.Fatal(err)
	}
	if err := k.db.View(func(tx *bolt.Tx) error {
		c, _, _, err := k.pinRecordTx(tx, applicantID)
		if err == nil && len(c.Edition) != 16 {
			t.Errorf("its edition is %x", c.Edition)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
