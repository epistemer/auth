package auth

import (
	"fmt"
	"strings"
	"testing"

	"github.com/epistemer/errors"
)

// inTx is a transaction of an app's: a member that only it sees, and the
// messages that wait for its commit.
func (k *kit) inTx(t *testing.T, login string, u User, addrs ...string) (*Auth, *outbox) {
	t.Helper()
	other, held := &kit{dir: &directory{users: map[string]User{}, addrs: map[UserID]map[Channel]string{}}}, &outbox{}
	other.addUser(t, login, u, "", addrs...)
	return k.With(other.dir, held), held
}

// A password set in the app's transaction is that of a member whom only the
// transaction sees, and every message of the calls waits with it. The Auth that
// the rest of the app uses is as it was.
func TestWithAnAppsTransaction(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "sara@shop.example", User{ID: "u1", Name: "Sara"}, goodPassword, "sara@shop.example")
	tx, held := k.inTx(t, "omar@shop.example", User{ID: "u2", Name: "Omar"}, "omar@shop.example")

	if err := k.SetPassword(k.ctx, "u2", goodPassword); !errors.Is(err, ErrNoUser) {
		t.Errorf("a password of somebody whom the app doesn't have yet: %v, want ErrNoUser", err)
	}
	if err := tx.SetPassword(k.ctx, "u1", goodPassword); !errors.Is(err, ErrNoUser) {
		t.Errorf("the transaction's Directory wasn't asked: %v, want ErrNoUser", err)
	}
	for _, pw := range []string{goodPassword, "seven quiet lamps over 19 rivers"} {
		if err := tx.SetPassword(k.ctx, "u2", pw); err != nil {
			t.Fatal(err)
		}
	}
	if len(held.sent) != 1 || held.sent[0].Kind != MsgPasswordChanged || k.sentCount() != 0 {
		t.Errorf("held back %+v, sent %d; want the notice of the change held back alone", held.sent, k.sentCount())
	}
	flow, err := tx.Recover(k.ctx, "omar@shop.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Challenge(k.ctx, flow.Token, MethodEmailLink); err != nil {
		t.Fatal(err)
	}
	if n := len(held.sent); n != 2 || held.sent[1].Token == "" || k.sentCount() != 0 {
		t.Errorf("held back %d messages, sent %d; want the link held back too", n, k.sentCount())
	}

	// The transaction committed: what it stored is what the app's Auth reads.
	k.addUser(t, "omar@shop.example", User{ID: "u2", Name: "Omar"}, "", "omar@shop.example")
	if _, err := k.signIn(t, "omar@shop.example", "seven quiet lamps over 19 rivers"); err != nil {
		t.Errorf("signing in after the commit: %v", err)
	}
	if err := k.SetPassword(k.ctx, "u1", "seven quiet lamps over 19 rivers"); err != nil || k.sentCount() != 1 || len(held.sent) != 2 {
		t.Errorf("the app's own Auth: %v, sent %d, held back %d", err, k.sentCount(), len(held.sent))
	}
}

func TestWithNothingIsTheSame(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "sara@shop.example", User{ID: "u1", Name: "Sara"}, goodPassword, "sara@shop.example")
	if err := k.With(nil, nil).SetPassword(k.ctx, "u1", "seven quiet lamps over 19 rivers"); err != nil || k.sentCount() != 1 {
		t.Errorf("over the Directory and the Sender that it had: %v, sent %d", err, k.sentCount())
	}
}

// The limits on guessing are shared, so a transaction gives nobody new tries.
func TestWithSharesTheThrottle(t *testing.T) {
	k := newKit(t)
	k.addUser(t, "sara@shop.example", User{ID: "u1", Name: "Sara"}, goodPassword, "sara@shop.example")
	for range 20 {
		if _, err := k.signIn(t, "sara@shop.example", "wrong"); errors.Is(err, ErrTooManyAttempts) {
			break
		}
	}
	tx := &kit{Auth: k.With(k.dir, k.out), ctx: k.ctx}
	if _, err := tx.signIn(t, "sara@shop.example", goodPassword); !errors.Is(err, ErrTooManyAttempts) {
		t.Errorf("signing in through With after the tries were used up: %v, want ErrTooManyAttempts", err)
	}
}

func TestHashedPassword(t *testing.T) {
	const next = "seven quiet lamps over 19 rivers"
	sara := User{ID: "u1", Name: "Sara Fathy"}
	k := newKit(t, WithPolicy(allowUnverified))
	k.addUser(t, "sara@shop.example", sara, goodPassword, "sara@shop.example", "+20 100 000 0001")

	for name, c := range map[string]struct {
		pw    string
		hints []string
		want  error
	}{
		"too short":        {"lamps", nil, ErrPasswordTooShort},
		"holds the name":   {"fathy juggles 47 lamps at noon", []string{"Sara Fathy"}, ErrPasswordPersonal},
		"holds the issuer": {"toyshop juggles 47 lamps at noon", nil, ErrPasswordPersonal},
	} {
		if _, err := k.HashPassword(k.ctx, c.pw, c.hints...); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}

	h, err := k.HashPassword(k.ctx, next, "sara fathy ", "SARA@shop.example", "+201000000001")
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", h, h, h, h); strings.Contains(s, "$") || strings.Contains(s, "sara") {
		t.Errorf("it prints as %q", s)
	}
	flow, err := k.signIn(t, "sara@shop.example", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	res, err := k.Finish(k.ctx, flow.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.SetHashedPassword(k.ctx, "u1", h); err != nil {
		t.Fatal(err)
	}
	if left, err := k.Sessions(k.ctx, res.Session.User); err != nil || len(left) != 0 || k.sentCount() != 1 {
		t.Errorf("after a change: %d sessions, %d messages, %v; want none, and the notice", len(left), k.sentCount(), err)
	}
	if _, err := k.signIn(t, "sara@shop.example", next); err != nil {
		t.Errorf("signing in with it: %v", err)
	}
}

// A password that nobody judged against who the user is isn't set.
func TestAHashedPasswordIsJudgedAgainstItsUser(t *testing.T) {
	const next = "fathy juggles 47 lamps at noon"
	k := newKit(t)
	k.addUser(t, "sara@shop.example", User{ID: "u1", Name: "Sara Fathy"}, goodPassword, "sara@shop.example", "+20 100 000 0001")
	unjudged, err := k.HashPassword(k.ctx, next, "sara@shop.example", "+20 100 000 0001")
	if err != nil {
		t.Fatal(err)
	}
	noPhone, err := k.HashPassword(k.ctx, "seven quiet lamps over 19 rivers", "Sara Fathy", "sara@shop.example")
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]HashedPassword{"without the name": unjudged, "without the phone": noPhone, "from nowhere": {}} {
		if err := k.SetHashedPassword(k.ctx, "u1", h); err == nil || errors.Public(err) != errors.Unknown {
			t.Errorf("%s: %v, want an error that is no refusal", name, err)
		}
	}
	// Somebody without a name or an address has nothing to judge against, and
	// still can't have a password that is none.
	k.addUser(t, "till", User{ID: "u2"}, "")
	if err := k.SetHashedPassword(k.ctx, "u2", HashedPassword{}); err == nil {
		t.Error("a password that never was: no error")
	}
	if err := k.SetHashedPassword(k.ctx, "nobody", noPhone); !errors.Is(err, ErrNoUser) {
		t.Errorf("of somebody who isn't there: %v, want ErrNoUser", err)
	}
	if _, err := k.signIn(t, "sara@shop.example", goodPassword); err != nil {
		t.Errorf("the password that was there: %v", err)
	}
}
