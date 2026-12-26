package auth

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

const (
	newMail  = "sara@newshop.example"
	newPhone = "+1 555 010 0099"
)

// moves changes a user's address in the directory, and nothing in auth.
func (k *kit) moves(id UserID, ch Channel, addr string) {
	k.dir.mu.Lock()
	defer k.dir.mu.Unlock()
	k.dir.addrs[id][ch] = addr
}

// newChangedKit has sara with both addresses, and omar.
func newChangedKit(t *testing.T, opts ...Option) *kit {
	t.Helper()
	k := newKit(t, opts...)
	k.addUser(t, "sara", User{ID: "u1", Name: "sara"}, goodPassword, saraMail, saraPhone)
	k.addUser(t, "omar", User{ID: "u2", Name: "omar"}, goodPassword, "omar@toyshop.example", "+1 555 010 0077")
	return k
}

// ask sends a code or a link in a flow and returns the message.
func (k *kit) ask(t *testing.T, f Flow, method, to string) Message {
	t.Helper()
	n := k.sentCount()
	if _, err := k.Challenge(k.ctx, f.Token, method); err != nil {
		t.Fatal(err)
	}
	if k.sentCount() != n+1 {
		t.Fatalf("%s: nothing sent", method)
	}
	return k.lastMessage(t, to)
}

// recovering starts a recovery of sara's.
func (k *kit) recovering(t *testing.T) Flow {
	t.Helper()
	f, err := k.Recover(k.ctx, "sara")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// §5.3.8: a code sent to an address the user has left is refused, in every
// flow that sends one, with the answer an expired code gets. The other
// channel's code still counts, and so does one to the same address written
// another way.
func TestCodeToAnOldAddress(t *testing.T) {
	type sent struct {
		flow  Flow
		email string
		sms   string
	}
	flows := map[string]func(t *testing.T, k *kit) Flow{
		"recovery": func(t *testing.T, k *kit) Flow { return k.recovering(t) },
		"second factor": func(t *testing.T, k *kit) Flow {
			return passwordOnly(t, k, "sara")
		},
		"step-up": func(t *testing.T, k *kit) Flow {
			f, err := k.StepUp(k.ctx, twoFactorSignIn(t, k, nil).Session)
			if err != nil {
				t.Fatal(err)
			}
			k.clock.advance(time.Minute)
			return f
		},
		"first factor": func(t *testing.T, k *kit) Flow {
			f, err := k.SignIn(k.ctx, "sara", Cookie())
			if err != nil {
				t.Fatal(err)
			}
			return f
		},
	}
	for name, start := range flows {
		t.Run(name, func(t *testing.T) {
			setup := func(t *testing.T) (*kit, sent) {
				var opts []Option
				if name == "first factor" {
					opts = []Option{WithFirst(MethodEmailCode, MethodSMSCode), WithPolicy(allowUnverified)}
				}
				k := newChangedKit(t, opts...)
				f := start(t, k)
				return k, sent{f, k.ask(t, f, MethodEmailCode, saraMail).Code, k.ask(t, f, MethodSMSCode, saraPhone).Code}
			}
			// What an expired code answers, to compare with.
			k, s := setup(t)
			k.clock.advance(6 * time.Minute)
			expired, expiredErr := k.Prove(k.ctx, s.flow.Token, EmailCode(s.email))
			if !errors.Is(expiredErr, ErrBadCode) {
				t.Fatalf("expired: %v", expiredErr)
			}

			for _, to := range []string{newMail, ""} {
				if to == "" && (name == "second factor" || name == "step-up") {
					// After a first proof the offers show which channels the
					// user has, so a code to none isn't offered at all.
					k, s = setup(t)
					k.moves("u1", ChannelEmail, to)
					if _, err := k.Prove(k.ctx, s.flow.Token, EmailCode(s.email)); !errors.Is(err, ErrMethodUnavailable) {
						t.Errorf("a code with no address: %v", err)
					}
					continue
				}
				k, s = setup(t)
				k.moves("u1", ChannelEmail, to)
				got, err := k.Prove(k.ctx, s.flow.Token, EmailCode(s.email))
				if err != expiredErr {
					t.Fatalf("moved to %q: %v, an expired code %v", to, err, expiredErr)
				}
				if name != "second factor" && fmt.Sprint(got.Offers, got.Ready, got.Verified) != fmt.Sprint(expired.Offers, expired.Ready, expired.Verified) {
					t.Errorf("moved to %q: %+v, an expired code %+v", to, got, expired)
				}
				if r := k.lastReason(t, "proof.refused"); r != addressChanged {
					t.Errorf("reason %q", r)
				}
				// The unchanged phone still proves.
				if _, err := k.Prove(k.ctx, s.flow.Token, SMSCode(s.sms)); err != nil {
					t.Errorf("the phone's code: %v", err)
				}
			}

			k, s = setup(t)
			k.moves("u1", ChannelSMS, newPhone)
			if _, err := k.Prove(k.ctx, s.flow.Token, SMSCode(s.sms)); !errors.Is(err, ErrBadCode) {
				t.Errorf("a code to the old phone: %v", err)
			}
			if _, err := k.Prove(k.ctx, s.flow.Token, EmailCode(s.email)); err != nil {
				t.Errorf("the unchanged email's code: %v", err)
			}

			k, s = setup(t)
			k.moves("u1", ChannelEmail, " SARA@toyshop.example")
			k.moves("u1", ChannelSMS, "+1 (555) 010-0042")
			if _, err := k.Prove(k.ctx, s.flow.Token, EmailCode(s.email)); err != nil {
				t.Errorf("the same email in capitals: %v", err)
			}
		})
	}
}

// asked counts the addresses asked of a directory.
type asked struct {
	Directory
	n int
}

func (d *asked) Address(ctx context.Context, id UserID, ch Channel) (string, error) {
	d.n++
	return d.Directory.Address(ctx, id, ch)
}

// §5.1.3, §5.3.8: before a first proof a wrong code asks the directory
// nothing, so a known login takes as long as an unknown one.
func TestWrongCodeAsksNoAddress(t *testing.T) {
	k := newChangedKit(t)
	d := &asked{Directory: k.dir}
	k.dir2(d)
	f := k.recovering(t)
	m := k.ask(t, f, MethodEmailCode, saraMail)
	wrong := "123456"
	if m.Code == wrong {
		wrong = "654321"
	}
	d.n = 0
	if _, err := k.Prove(k.ctx, f.Token, EmailCode(wrong)); !errors.Is(err, ErrBadCode) || d.n != 0 {
		t.Errorf("a wrong code: %v, %d addresses asked", err, d.n)
	}
	if _, err := k.Prove(k.ctx, f.Token, EmailCode(m.Code)); err != nil || d.n == 0 {
		t.Errorf("the code: %v, %d addresses asked", err, d.n)
	}
}

// A refused code counts toward throttling and is spent, as an expired one
// is (§5.8).
func TestCodeToAnOldAddressCounts(t *testing.T) {
	k := newChangedKit(t)
	f := k.recovering(t)
	m := k.ask(t, f, MethodEmailCode, saraMail)
	k.moves("u1", ChannelEmail, newMail)
	if _, err := k.Prove(k.from("192.0.2.1"), f.Token, EmailCode(m.Code)); !errors.Is(err, ErrBadCode) {
		t.Fatal(err)
	}
	sub := userSubject("u1", "192.0.2.1")
	sub.secret = secretCode
	c := k.counterOf(t, sub, counterPairCode)
	if c == nil || c.Failures != 1 {
		t.Errorf("counter %v", c)
	}
	// The code is spent, whatever becomes of the address.
	k.moves("u1", ChannelEmail, saraMail)
	if _, err := k.Prove(k.ctx, f.Token, EmailCode(m.Code)); !errors.Is(err, ErrBadCode) {
		t.Errorf("the refused code again: %v", err)
	}
}

// §5.3.8: a recovery link and an invitation sent to an address the user has
// left are refused, as expired ones are, before and after a first use.
func TestLinkToAnOldAddress(t *testing.T) {
	k := newChangedKit(t)
	k.addUser(t, "nour", User{ID: "u3", Name: "nour"}, "", "", "+1 555 010 0055")
	invite := func(id UserID) string {
		t.Helper()
		token, err := k.Invite(k.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	toMail, toPhone := invite("u1"), invite("u3")
	recoverLink(t, k, "sara")
	link := k.lastMessage(t, saraMail).Token

	// The other channel is another address: nothing changes.
	k.moves("u1", ChannelSMS, newPhone)
	k.moves("u3", ChannelEmail, "nour@toyshop.example")
	if _, err := k.Follow(k.ctx, link); err != nil {
		t.Errorf("the link after the phone changed: %v", err)
	}
	if _, err := k.Accept(k.ctx, toMail); err != nil {
		t.Errorf("the invitation after the phone changed: %v", err)
	}
	accepted, err := k.Accept(k.ctx, toPhone)
	if err != nil || !accepted.Ready {
		t.Errorf("an invitation to the phone after an email was added: %+v %v", accepted, err)
	}

	k.moves("u1", ChannelEmail, newMail)
	k.moves("u3", ChannelSMS, "")
	for name, use := range map[string]func() (Flow, error){
		"link":                func() (Flow, error) { return k.Follow(k.ctx, link) },
		"invitation":          func() (Flow, error) { return k.Accept(k.ctx, toMail) },
		"invitation by phone": func() (Flow, error) { return k.Accept(k.ctx, toPhone) },
	} {
		if f, err := use(); err != ErrBadCode || f.Token != "" {
			t.Errorf("%s: %+v %v", name, f, err)
		}
		if r := k.lastReason(t, "proof.refused"); r != addressChanged {
			t.Errorf("%s: reason %q", name, r)
		}
	}
	// Accepted before the change, and past the invitation: too late as well.
	if _, err := k.Finish(k.ctx, accepted.Token, NewPassword(newPassword)); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish of an accepted invitation: %v", err)
	}
	if has, _ := k.hasPassword("u3"); has {
		t.Error("it set a password")
	}
}

// An invitation for a user with no address was sent nowhere: the app handed it
// over, and it stands when the user gets one.
func TestInvitationHandedOver(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "nour", User{ID: "u3", Name: "nour"}, "")
	token, err := k.Invite(k.ctx, "u3")
	if err != nil {
		t.Fatal(err)
	}
	k.moves("u3", ChannelEmail, "nour@toyshop.example")
	f, err := k.Accept(k.ctx, token)
	if err != nil || !f.Ready {
		t.Fatalf("Accept: %+v %v", f, err)
	}
	if _, err := k.Finish(k.ctx, f.Token, NewPassword(newPassword)); err != nil {
		t.Errorf("Finish: %v", err)
	}
}

// §5.3.8: a flow already past its code is refused once the address changes, as
// one that expired: it sets no password and makes no session.
func TestPastTheCodeAndTheAddressChanges(t *testing.T) {
	for name, tc := range map[string]struct {
		prove func(t *testing.T, k *kit) Flow
		opts  []FinishOption
	}{
		"recovery by code": {func(t *testing.T, k *kit) Flow {
			f := k.recovering(t)
			f, err := k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code))
			if err != nil {
				t.Fatal(err)
			}
			return f
		}, []FinishOption{NewPassword(newPassword)}},
		"recovery by link": {func(t *testing.T, k *kit) Flow {
			f, err := k.Follow(k.ctx, k.ask(t, k.recovering(t), MethodEmailLink, saraMail).Token)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}, []FinishOption{NewPassword(newPassword)}},
		"sign-in": {func(t *testing.T, k *kit) Flow {
			f := passwordOnly(t, k, "sara")
			f, err := k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code))
			if err != nil {
				t.Fatal(err)
			}
			return f
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			k := newChangedKit(t)
			f := tc.prove(t, k)
			if !f.Ready {
				t.Fatalf("not ready: %+v", f)
			}
			// The other channel's change leaves it.
			k.moves("u1", ChannelSMS, newPhone)
			if _, err := k.Flow(k.ctx, f.Token); err != nil {
				t.Fatalf("after the phone changed: %v", err)
			}
			k.moves("u1", ChannelEmail, newMail)
			_, ferr := k.Flow(k.ctx, f.Token)
			res, err := k.Finish(k.ctx, f.Token, tc.opts...)
			_, gone := k.Finish(k.ctx, "made-up")
			if err != gone || ferr != gone || res.Session != nil {
				t.Errorf("Finish %v, Flow %v; an expired flow %v", err, ferr, gone)
			}
			if r := k.lastReason(t, "proof.refused"); r != addressChanged {
				t.Errorf("reason %q", r)
			}
			if f := passwordOnly(t, k, "sara"); f.Token == "" {
				t.Error("the old password is gone")
			}
			if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 0 {
				t.Errorf("%d sessions", len(ss))
			}
		})
	}
}

// The address changes while the new password is hashed: with the directory's
// change alone, and with AddressChanged too, the password isn't set.
func TestAddressChangesWhileHashing(t *testing.T) {
	for _, call := range []bool{false, true} {
		t.Run(fmt.Sprint(call), func(t *testing.T) {
			k := newChangedKit(t)
			f := k.recovering(t)
			f, err := k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code))
			if err != nil {
				t.Fatal(err)
			}
			whileHashing = func() {
				k.moves("u1", ChannelEmail, newMail)
				if call {
					if err := k.AddressChanged(k.ctx, "u1", ""); err != nil {
						t.Error(err)
					}
				}
			}
			defer func() { whileHashing = nil }()
			if _, err := k.Finish(k.ctx, f.Token, NewPassword(newPassword)); !errors.Is(err, ErrFlowExpired) {
				t.Errorf("Finish: %v", err)
			}
			if f := passwordOnly(t, k, "sara"); f.Token == "" {
				t.Error("the old password is gone")
			}
		})
	}
}

// AddressChanged alone, with the directory still giving the old address (a
// host's transaction not committed yet), cancels a flow past its code.
func TestAddressChangedWhileHashing(t *testing.T) {
	k := newChangedKit(t)
	f := k.recovering(t)
	f, err := k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code))
	if err != nil {
		t.Fatal(err)
	}
	whileHashing = func() {
		if err := k.AddressChanged(k.ctx, "u1", ""); err != nil {
			t.Error(err)
		}
	}
	defer func() { whileHashing = nil }()
	if _, err := k.Finish(k.ctx, f.Token, NewPassword(newPassword)); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("Finish: %v", err)
	}
}

// §5.3.9: AddressChanged ends every session but the one it keeps, forgets the
// devices, cancels every flow, link and invitation of the user's, and touches
// nobody else.
func TestAddressChanged(t *testing.T) {
	policy := WithPolicy(allowUnverified)
	for _, keeps := range []bool{true, false} {
		t.Run(fmt.Sprint(keeps), func(t *testing.T) {
			k := newChangedKit(t, policy)
			kept := bearerSignIn(t, k)
			other := bearerSignIn(t, k)
			web := twoFactorSignIn(t, k, nil, RememberDevice("laptop"))
			omars, err := k.signIn(t, "omar", goodPassword)
			if err != nil {
				t.Fatal(err)
			}
			omar, err := k.Finish(k.ctx, omars.Token)
			if err != nil {
				t.Fatal(err)
			}

			invitation, err := k.Invite(k.ctx, "u1")
			if err != nil {
				t.Fatal(err)
			}
			k.clock.advance(time.Minute)
			link := k.ask(t, k.recovering(t), MethodEmailLink, saraMail).Token
			followed, err := k.Follow(k.ctx, k.ask(t, k.recovering(t), MethodEmailLink, saraMail).Token)
			if err != nil {
				t.Fatal(err)
			}
			byPhone := k.recovering(t)
			phoneCode := k.ask(t, byPhone, MethodSMSCode, saraPhone).Code
			half := passwordOnly(t, k, "sara")
			up, err := k.StepUp(k.ctx, kept.Session)
			if err != nil {
				t.Fatal(err)
			}
			omarsLink := func() string {
				f, _ := k.Recover(k.ctx, "omar")
				return k.ask(t, f, MethodEmailLink, "omar@toyshop.example").Token
			}()
			omarsHalf := passwordOnly(t, k, "omar")

			n := k.sentCount()
			keep := SessionID("")
			if keeps {
				keep = kept.Session.ID
			}
			k.moves("u1", ChannelEmail, newMail)
			if err := k.AddressChanged(k.ctx, "u1", keep); err != nil {
				t.Fatal(err)
			}
			if k.sentCount() != n {
				t.Error("it sent something")
			}

			// The sessions.
			want := http.StatusUnauthorized
			if keeps {
				want = http.StatusOK
			}
			if code, _ := k.api(t, kept.Access); code != want {
				t.Errorf("the kept session's access token: %d", code)
			}
			if _, err := k.Refresh(k.ctx, kept.Refresh); keeps != (err == nil) {
				t.Errorf("the kept session's refresh token: %v", err)
			}
			if code, _ := k.api(t, other.Access); code != http.StatusUnauthorized {
				t.Errorf("another session's access token: %d", code)
			}
			if _, err := k.Refresh(k.ctx, other.Refresh); !errors.Is(err, ErrNoSession) {
				t.Errorf("another session's refresh token: %v", err)
			}
			if _, err := k.StepUp(k.ctx, web.Session); !errors.Is(err, ErrNoSession) {
				t.Errorf("a cookie session: %v", err)
			}
			// The device.
			if ds, _ := k.Devices(k.ctx, "u1"); len(ds) != 0 {
				t.Errorf("devices %v", ds)
			}
			if f := passwordOnly(t, k, "sara", Device(web.device)); f.Verified {
				t.Error("the device still stands for a second proof")
			}
			// What was under way, on both channels.
			for name, token := range map[string]string{"followed": followed.Token, "by phone": byPhone.Token, "half": half.Token, "step-up": up.Token} {
				if _, err := k.Flow(k.ctx, token); !errors.Is(err, ErrFlowExpired) {
					t.Errorf("%s: %v", name, err)
				}
			}
			if _, err := k.Prove(k.ctx, byPhone.Token, SMSCode(phoneCode)); !errors.Is(err, ErrFlowExpired) {
				t.Errorf("a code to the unchanged phone: %v", err)
			}
			if _, err := k.Finish(k.ctx, followed.Token, NewPassword(newPassword)); !errors.Is(err, ErrFlowExpired) {
				t.Errorf("Finish of a followed recovery: %v", err)
			}
			// Cancelled for good, also if the address comes back.
			k.moves("u1", ChannelEmail, saraMail)
			if _, err := k.Follow(k.ctx, link); !errors.Is(err, ErrBadCode) {
				t.Errorf("a link: %v", err)
			}
			if _, err := k.Accept(k.ctx, invitation); !errors.Is(err, ErrBadCode) {
				t.Errorf("an invitation: %v", err)
			}

			// Omar's are untouched.
			if ss, _ := k.Sessions(k.ctx, "u2"); len(ss) != 1 || ss[0].ID != omar.Session.ID {
				t.Errorf("omar's sessions %v", ss)
			}
			if _, err := k.Flow(k.ctx, omarsHalf.Token); err != nil {
				t.Errorf("omar's flow: %v", err)
			}
			if _, err := k.Follow(k.ctx, omarsLink); err != nil {
				t.Errorf("omar's link: %v", err)
			}

			// One event for each session ended and each device, and one for
			// the change.
			ended := map[SessionID]int{}
			k.events.mu.Lock()
			for _, e := range k.events.all {
				if e.Kind == "session.ended" && e.Reason == addressChanged && e.User == "u1" {
					ended[e.Session]++
				}
			}
			k.events.mu.Unlock()
			wantEnded := 2
			if !keeps {
				wantEnded = 3
			}
			if len(ended) != wantEnded || ended[other.Session.ID] != 1 || ended[web.Session.ID] != 1 {
				t.Errorf("session.ended %v", ended)
			}
			if r := k.reasons("device.removed"); !slices.Equal(r, []string{addressChanged}) {
				t.Errorf("device.removed %v", r)
			}
			if k.kinds("address.changed") != 1 {
				t.Errorf("address.changed %d", k.kinds("address.changed"))
			}

			// The password stays, and a second call does no harm.
			if err := k.AddressChanged(k.ctx, "u1", keep); err != nil {
				t.Errorf("again: %v", err)
			}
			if ss, _ := k.Sessions(k.ctx, "u1"); keeps != (len(ss) == 1) {
				t.Errorf("sessions after a second call %v", ss)
			}
			if f := passwordOnly(t, k, "sara"); !f.Ready {
				t.Error("the password went")
			}
		})
	}
}

// Another user's session, or a made-up one, keeps nothing, and stays what it
// is; an ID the directory couldn't have is refused.
func TestAddressChangedKeepsOnlyTheUsersOwn(t *testing.T) {
	k := newChangedKit(t, WithPolicy(allowUnverified))
	f, _ := k.signIn(t, "omar", goodPassword)
	omar, err := k.Finish(k.ctx, f.Token)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []SessionID{omar.Session.ID, "made-up"} {
		bearerSignIn(t, k)
		if err := k.AddressChanged(k.ctx, "u1", keep); err != nil {
			t.Fatal(err)
		}
		if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 0 {
			t.Errorf("keep %q: %d sessions left", keep, len(ss))
		}
	}
	if ss, _ := k.Sessions(k.ctx, "u2"); len(ss) != 1 {
		t.Errorf("omar's sessions %v", ss)
	}
	if err := k.AddressChanged(k.ctx, "", ""); err == nil {
		t.Error("an empty user ID")
	}
}

// §5.3.9: the session kept stays as it was: verified, and with the proof it
// made through the old address still fresh, so its user can set a PIN or a
// password next.
func TestKeptSessionStaysFresh(t *testing.T) {
	k := newChangedKit(t)
	s := twoFactorSignIn(t, k, nil).Session
	k.moves("u1", ChannelEmail, newMail)
	if err := k.AddressChanged(k.ctx, "u1", s.ID); err != nil {
		t.Fatal(err)
	}
	ctx := withSession(k.ctx, s)
	if err := k.Check(ctx, Verified, Within(5*time.Minute)); err != nil {
		t.Errorf("Check: %v", err)
	}
	if _, err := k.setPIN(t, s, testPIN); err != nil {
		t.Errorf("a PIN: %v", err)
	}
	k.clock.advance(11 * time.Minute)
	if _, err := k.Enroll(ctx, s, MethodPassword); !errors.Is(err, ErrStale) {
		t.Errorf("the old proof outlived fresh.window: %v", err)
	}
}

// §5.7.1: a session signed in by a code to the old address and stepped up by
// one to the new has proved one method, not two, and stays unverified.
func TestTwoAddressesOfOneMethodAreOneFactor(t *testing.T) {
	k := newChangedKit(t, WithFirst(MethodEmailCode), WithPolicy(allowUnverified))
	f, err := k.SignIn(k.ctx, "sara", Cookie())
	if err != nil {
		t.Fatal(err)
	}
	if f, err = k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code)); err != nil {
		t.Fatal(err)
	}
	res, err := k.Finish(k.ctx, f.Token)
	if err != nil || res.Session.Verified {
		t.Fatalf("%+v %v", res.Session, err)
	}
	k.moves("u1", ChannelEmail, newMail)
	if err := k.AddressChanged(k.ctx, "u1", res.Session.ID); err != nil {
		t.Fatal(err)
	}
	up, err := k.StepUp(k.ctx, res.Session)
	if err != nil {
		t.Fatal(err)
	}
	if up, err = k.Prove(k.ctx, up.Token, EmailCode(k.ask(t, up, MethodEmailCode, newMail).Code)); err != nil || up.Verified {
		t.Fatalf("Prove: %+v %v", up, err)
	}
	if res, err = k.Finish(withSession(k.ctx, res.Session), up.Token); err != nil || res.Session.Verified {
		t.Errorf("the step-up verified the session: %+v %v", res.Session, err)
	}
	// Another method through another address does.
	up, err = k.StepUp(k.ctx, res.Session)
	if err != nil {
		t.Fatal(err)
	}
	if up, err = k.Prove(k.ctx, up.Token, SMSCode(k.ask(t, up, MethodSMSCode, saraPhone).Code)); err != nil || !up.Verified {
		t.Errorf("a code to the phone: %+v %v", up, err)
	}
}

// Records with no address: a code or a link is refused, and an invitation is
// one the app handed over. Nobody is signed out (every release has written the
// address with each code, link and invitation it sent).
func TestRecordsWithNoAddress(t *testing.T) {
	k := newChangedKit(t)
	session := twoFactorSignIn(t, k, nil).Session
	k.clock.advance(time.Minute)
	f := k.recovering(t)
	code := k.ask(t, f, MethodEmailCode, saraMail).Code
	link := k.ask(t, k.recovering(t), MethodEmailLink, saraMail).Token
	proved := passwordOnly(t, k, "sara")
	k.clock.advance(time.Minute)
	if _, err := k.Prove(k.ctx, proved.Token, EmailCode(k.ask(t, proved, MethodEmailCode, saraMail).Code)); err != nil {
		t.Fatal(err)
	}
	err := k.db.Update(func(tx *bolt.Tx) error {
		if err := store.Scan(tx, store.Flows, nil, func(key, v []byte) error {
			var rec storepb.Flow
			if err := proto.Unmarshal(v, &rec); err != nil {
				return err
			}
			for _, c := range rec.Codes {
				c.Channel = nil
			}
			for _, p := range rec.Proofs {
				p.Channel = nil
			}
			return store.Put(tx, store.Flows, key, &rec)
		}); err != nil {
			return err
		}
		return store.Scan(tx, store.Links, nil, func(key, v []byte) error {
			var rec storepb.Link
			if err := proto.Unmarshal(v, &rec); err != nil {
				return err
			}
			rec.Channel = nil
			return store.Put(tx, store.Links, key, &rec)
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Prove(k.ctx, f.Token, EmailCode(code)); !errors.Is(err, ErrBadCode) {
		t.Errorf("a code: %v", err)
	}
	if _, err := k.Follow(k.ctx, link); !errors.Is(err, ErrBadCode) {
		t.Errorf("a link: %v", err)
	}
	if _, err := k.Finish(k.ctx, proved.Token); !errors.Is(err, ErrFlowExpired) {
		t.Errorf("a flow past its code: %v", err)
	}
	if err := k.Check(withSession(k.ctx, session), Verified); err != nil {
		t.Errorf("the session: %v", err)
	}
	if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 1 {
		t.Errorf("sessions %v", ss)
	}
	// Another code works.
	k.clock.advance(time.Minute)
	if _, err := k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code)); err != nil {
		t.Errorf("a new code: %v", err)
	}
}

// A module's proof names an address its provider vouches for: the directory's
// changing doesn't refuse it.
func TestIdentityProofOutlivesAnAddress(t *testing.T) {
	k := newIdPKit(t, &fakeIdP{email: saraMail}, WithPolicy(allowUnverified))
	k.addKey(t, "u1", "oidc_test", idpIssuer+"\x00sara")
	f, _ := k.SignInWithout(k.ctx, Cookie())
	f, err := k.proveIdP(t, k.ctx, f.Token, "oidc_test", "sara")
	if err != nil {
		t.Fatal(err)
	}
	k.moves("u1", ChannelEmail, newMail)
	if _, err := k.Finish(k.ctx, f.Token); err != nil {
		t.Errorf("Finish: %v", err)
	}
}

// A ProveAddress flow names no user: an address of somebody's that changes,
// and AddressChanged, leave it.
func TestAddressChangedLeavesProveAddress(t *testing.T) {
	k := newChangedKit(t)
	f, err := k.ProveAddress(k.ctx, ChannelEmail, newMail)
	if err != nil {
		t.Fatal(err)
	}
	code := k.ask(t, f, MethodEmailCode, newMail).Code
	if err := k.AddressChanged(k.ctx, "u1", ""); err != nil {
		t.Fatal(err)
	}
	if f, err = k.Prove(k.ctx, f.Token, EmailCode(code)); err != nil || !f.Ready {
		t.Fatalf("Prove: %+v %v", f, err)
	}
	if res, err := k.Finish(k.ctx, f.Token); err != nil || res.Address != newMail {
		t.Errorf("Finish: %+v %v", res, err)
	}
}

// Beside a code being entered, a sign-in and a recovery finishing, and another
// call: whatever the order, the old address leaves no session, and no flow it
// proved can go on. Under the race detector.
func TestAddressChangedRaces(t *testing.T) {
	k := newChangedKit(t, WithPolicy(allowUnverified))
	for i := range 20 {
		k.moves("u1", ChannelEmail, saraMail)
		k.clock.advance(2 * time.Hour) // past code.hourly
		keep := bearerSignIn(t, k).Session.ID
		entering := passwordOnly(t, k, "sara")
		code := k.ask(t, entering, MethodEmailCode, saraMail).Code
		k.clock.advance(time.Minute)
		ready := passwordOnly(t, k, "sara")
		ready, err := k.Prove(k.ctx, ready.Token, EmailCode(k.ask(t, ready, MethodEmailCode, saraMail).Code))
		if err != nil {
			t.Fatal(err)
		}
		resetting := k.recovering(t)
		if _, err := k.Prove(k.ctx, resetting.Token, EmailCode(k.ask(t, resetting, MethodEmailCode, saraMail).Code)); err != nil {
			t.Fatal(err)
		}

		// The app's change is committed first, as the doc says.
		k.moves("u1", ChannelEmail, newMail)
		var wg sync.WaitGroup
		start := make(chan struct{})
		run := func(name string, f func() error, ok ...error) {
			wg.Go(func() {
				<-start
				if err := f(); !slices.ContainsFunc(ok, func(e error) bool { return err == e || e != nil && errors.Is(err, e) }) {
					t.Errorf("round %d, %s: %v", i, name, err)
				}
			})
		}
		run("entering", func() error {
			_, err := k.Prove(k.ctx, entering.Token, EmailCode(code))
			return err
		}, ErrBadCode, ErrFlowExpired)
		run("finishing", func() error { _, err := k.Finish(k.ctx, ready.Token); return err }, ErrFlowExpired)
		run("resetting", func() error {
			_, err := k.Finish(k.ctx, resetting.Token, NewPassword(newPassword))
			return err
		}, ErrFlowExpired)
		for range 2 {
			run("changing", func() error { return k.AddressChanged(k.ctx, "u1", keep) }, nil)
		}
		close(start)
		wg.Wait()
		if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 1 || ss[0].ID != keep {
			t.Fatalf("round %d: sessions %v", i, ss)
		}
		for _, f := range []Flow{entering, ready, resetting} {
			if _, err := k.Flow(k.ctx, f.Token); !errors.Is(err, ErrFlowExpired) {
				t.Errorf("round %d: a flow lives on: %v", i, err)
			}
		}
	}
}

// The same with the change not committed yet, so that the old address still
// proves: a sign-in that finishes beside the call either ends with it or finds
// its flow gone, once the call has been made again after the commit.
func TestAddressChangedBeforeTheCommit(t *testing.T) {
	k := newChangedKit(t, WithPolicy(allowUnverified))
	for i := range 20 {
		k.moves("u1", ChannelEmail, saraMail)
		k.clock.advance(2 * time.Hour)
		f := passwordOnly(t, k, "sara")
		f, err := k.Prove(k.ctx, f.Token, EmailCode(k.ask(t, f, MethodEmailCode, saraMail).Code))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := k.Finish(k.ctx, f.Token); err != nil && !errors.Is(err, ErrFlowExpired) {
				t.Errorf("round %d: Finish: %v", i, err)
			}
		})
		wg.Go(func() {
			if err := k.AddressChanged(k.ctx, "u1", ""); err != nil {
				t.Errorf("round %d: %v", i, err)
			}
		})
		wg.Wait()
		if ss, _ := k.Sessions(k.ctx, "u1"); len(ss) != 0 {
			t.Fatalf("round %d: sessions %v", i, ss)
		}
	}
}
