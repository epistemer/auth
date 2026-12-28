package auth

import (
	"fmt"
	"log/slog"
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

	h, err := k.HashPassword(k.ctx, next, "sara fathy ", "SARA@shop.example", "+20 100 000 0001")
	if err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("set", "h", h)
	if s := fmt.Sprintf("%v %+v %#v %s %s", h, h, h, h, logged.String()); !strings.Contains(logged.String(), `"h":"hashed password"`) || strings.Contains(s, "$") || strings.Contains(s, "sara") {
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

// What SetPassword refuses, the two halves of it refuse too, in whatever form
// the app gave what the password was judged against.
func TestAHashedPasswordIsJudgedAsSetPasswordJudges(t *testing.T) {
	filler := strings.Repeat("a", 350)
	for name, c := range map[string]struct {
		user User
		addr []string
		pw   string
		told []string // what HashPassword gets
	}{
		"a short name with a space more":   {User{ID: "u1", Name: "Al Li"}, nil, "al li#k;v=m?", []string{"Al Li "}},
		"a name backwards, with a space":   {User{ID: "u1", Name: "Sara Fathy"}, nil, "yhtaf aras#k;v=m?", []string{"sara fathy "}},
		"a name after a thousand spaces":   {User{ID: "u1", Name: "Sara"}, nil, "sara juggles 47 lamps at noon", []string{strings.Repeat(" ", 1024) + "Sara"}},
		"a long name in wide letters":      {User{ID: "u1", Name: filler + " sara"}, nil, "sara juggles 47 lamps at noon", []string{wide(filler + " sara")}},
		"a name behind twenty other hints": {User{ID: "u1", Name: "Al Li"}, nil, "iL lA#k;v=2025", append(strings.Fields("ab1 cd2 ef3 gh4 ij5 kl6 mn7 op8 qr9 st0 uv1 wx2 yz3 ab4 cd5 ef6 gh7 ij8 kl9 mn0"), "Al Li")},
		"a phone given in groups":          {User{ID: "u1"}, []string{"", "+33612345678"}, "seven quiet lamps 33612345678 rivers", []string{"+33 6 12 34 56 78"}},
		"a phone given in one":             {User{ID: "u1"}, []string{"", "+20 100 000 0001"}, "seven quiet lamps 0001 rivers", []string{"+201000000001"}},
		"a name of digits":                 {User{ID: "u1", Name: "773322"}, nil, "seven quiet lamps 773322 rivers", []string{"773-322"}},
		"a name beside two others":         {User{ID: "u1", Name: "Sara Fathy"}, nil, "B4SEBALLmust4ng1/2/1729", []string{"Sara Fathy", "Baseball Mustang"}},
		"a name that is one numeral":       {User{ID: "u1", Name: "\u216b77"}, nil, "seven quiet lamps xii77 rivers", []string{"77"}},
	} {
		k := newKit(t)
		k.addUser(t, "till", c.user, "", c.addr...)
		if err := k.SetPassword(k.ctx, "u1", c.pw); !errors.Is(err, ErrPasswordPersonal) && !errors.Is(err, ErrPasswordCommon) {
			t.Fatalf("%s: SetPassword: %v, want a refusal of a weak one", name, err)
		}
		h, err := k.HashPassword(k.ctx, c.pw, c.told...)
		if err == nil {
			err = k.SetHashedPassword(k.ctx, "u1", h)
		}
		if err == nil {
			t.Errorf("%s: a password that holds it was set", name)
		}
	}
}

// wide is s in the letters of full width, which are the same ones to a judge
// and take three bytes each.
func wide(s string) string {
	return strings.Map(func(r rune) rune {
		if r > ' ' && r < 0x7f {
			return r + 0xfee0
		}
		return r
	}, s)
}

// A judged password is good for the settings that it was judged by, for the
// Auth that judged it, and for one user.
func TestAHashedPasswordIsForWhatItWasJudgedFor(t *testing.T) {
	const pw = "seven quiet lamps over 19 rivers"
	judged := func(k *kit) HashedPassword {
		t.Helper()
		h, err := k.HashPassword(k.ctx, pw, "Sara Fathy")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	refused := func(name string, k *kit, id UserID, h HashedPassword) {
		t.Helper()
		if err := k.SetHashedPassword(k.ctx, id, h); err == nil || errors.Public(err) != errors.Unknown {
			t.Errorf("%s: %v, want an error that is no refusal", name, err)
		}
		if has, err := k.hasPassword(id); has || err != nil {
			t.Errorf("%s: it has a password: %v, %v", name, has, err)
		}
	}
	for name, change := range map[string]func(*config){
		"longer passwords": func(c *config) { c.minLength = 40 },
		"better ones":      func(c *config) { c.minScore = 4 },
		"another issuer":   func(c *config) { c.issuer = "Rivers" },
	} {
		var cfg *config
		k := newKitWith(t, func(c *config) { cfg, c.minScore = c, 3 })
		k.addUser(t, "sara", User{ID: "u1", Name: "Sara Fathy"}, "")
		h := judged(k)
		change(cfg)
		refused(name, k, "u1", h)
	}

	k, other := newKit(t), newKit(t)
	for _, k := range []*kit{k, other} {
		k.addUser(t, "sara", User{ID: "u1", Name: "Sara Fathy"}, "")
		k.addUser(t, "sara2", User{ID: "u2", Name: "Sara Fathy"}, "")
	}
	h := judged(k)
	refused("another Auth", other, "u1", h)
	// The transaction around it may run again, for the same user.
	for range 2 {
		if err := k.SetHashedPassword(k.ctx, "u1", h); err != nil {
			t.Fatal(err)
		}
	}
	refused("a second user", k, "u2", h) // two hashes with one salt say that two passwords are one
}
