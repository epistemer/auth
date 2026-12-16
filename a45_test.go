package auth

import (
	"errors"
	"strings"
	"testing"
)

var (
	actTransfer = DeclareAct("a45.transfer")
	actPayout   = DeclareAct("a45.payout")
)

// A45: a confirmation of a declared act and detail is spent by the same
// act and detail only; an act DeclareAct didn't return is refused.
func TestConfirmActSpendAct(t *testing.T) {
	k := newExtKit(t, nil)
	s := twoFactorSignIn(t, k, nil).Session

	f, err := k.ConfirmAct(k.ctx, s, actTransfer, "42 100.00")
	if err != nil {
		t.Fatal(err)
	}
	if f.Confirms != "a45.transfer 42 100.00" {
		t.Fatalf("Confirms = %q", f.Confirms)
	}
	if f, err = k.Prove(k.ctx, f.Token, Password(goodPassword)); err != nil || !f.Ready {
		t.Fatalf("Prove: %+v %v", f, err)
	}
	res, err := k.Finish(withSession(k.ctx, s), f.Token)
	if err != nil {
		t.Fatal(err)
	}
	s = res.Session

	if err := k.SpendAct(k.ctx, s, actPayout, "42 100.00"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("another act: %v", err)
	}
	if err := k.SpendAct(k.ctx, s, actTransfer, "42 999.00"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("another detail: %v", err)
	}
	if err := k.SpendAct(k.ctx, s, actTransfer, "42 100.00"); err != nil {
		t.Fatalf("SpendAct: %v", err)
	}
	if err := k.SpendAct(k.ctx, s, actTransfer, "42 100.00"); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("spent twice: %v", err)
	}

	// A copy of a declared act isn't it, and nil is no act.
	stray := &Act{name: "a45.transfer"}
	if _, err := k.ConfirmAct(k.ctx, s, stray, ""); err == nil || !strings.Contains(err.Error(), "isn't declared") {
		t.Fatalf("ConfirmAct(stray) = %v", err)
	}
	if err := k.SpendAct(k.ctx, s, nil, ""); err == nil {
		t.Fatal("SpendAct(nil) = nil")
	}
	if _, err := k.ConfirmAct(k.ctx, s, actPayout, "a\nb"); err == nil {
		t.Fatal("ConfirmAct took a control character in the detail")
	}
}

func TestDeclareAct(t *testing.T) {
	for _, bad := range []string{"", "a b", "a\tb", "a\nb", "\xff", strings.Repeat("a", 129), "a45.transfer"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("DeclareAct(%q) didn't panic", bad)
				}
			}()
			DeclareAct(bad)
		}()
	}
	var names []string
	for _, act := range Acts() {
		if strings.HasPrefix(act.Name(), "a45.") {
			names = append(names, act.Name())
		}
	}
	if strings.Join(names, ",") != "a45.payout,a45.transfer" {
		t.Fatalf("Acts = %q", names)
	}
}
