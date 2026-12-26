package auth

import (
	"fmt"
	"strings"
	"testing"

	"github.com/epistemer/errors"
)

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
