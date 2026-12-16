package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/epistemer/errors"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// Confirmations (interface §4.14, §5.16.1–5, A34).

// Act is a kind of action a confirmation is for, declared once in code
// (A45), the way a permission is: a transfer, a payout release. ConfirmAct
// and SpendAct take the declared value, so an act's name is never retyped
// where it is confirmed or spent.
type Act struct{ name string }

var (
	actsMu sync.Mutex
	acts   = map[string]*Act{}
)

// DeclareAct declares an act. Its name is 1 to 128 bytes of UTF-8 with no
// space or control character, and permanent while confirmations of it may
// be pending. Declaring a name twice, or an invalid one, panics. Declare
// acts in package-level variables.
func DeclareAct(name string) *Act {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) ||
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		panic(fmt.Sprintf("auth: act %q: a name is 1 to 128 bytes of UTF-8 with no space or control character", name))
	}
	actsMu.Lock()
	defer actsMu.Unlock()
	if acts[name] != nil {
		panic(fmt.Sprintf("auth: act %q declared twice", name))
	}
	act := &Act{name: name}
	acts[name] = act
	return act
}

// Name returns the act's name.
func (act *Act) Name() string { return act.name }

// Acts returns every declared act, by name.
func Acts() []*Act {
	actsMu.Lock()
	defer actsMu.Unlock()
	out := make([]*Act, 0, len(acts))
	for _, act := range acts {
		out = append(out, act)
	}
	slices.SortFunc(out, func(x, y *Act) int { return strings.Compare(x.name, y.name) })
	return out
}

// purpose is the confirmation's purpose for act and detail: the act's name,
// then a space and detail when there is one.
func (act *Act) purpose(detail string) (string, error) {
	if act == nil {
		return "", fmt.Errorf("auth: no act")
	}
	actsMu.Lock()
	declared := acts[act.name] == act
	actsMu.Unlock()
	if !declared {
		return "", fmt.Errorf("auth: act %q isn't declared with DeclareAct", act.name)
	}
	if detail == "" {
		return act.name, nil
	}
	return act.name + " " + detail, nil
}

// ConfirmAct is Confirm for a declared act and the one instance of it that
// detail names, such as an amount, or "" (A45): Flow.Confirms is the act's
// name, then a space and detail. An act DeclareAct didn't return is
// refused.
func (a *Auth) ConfirmAct(ctx context.Context, s *Session, act *Act, detail string) (Flow, error) {
	purpose, err := act.purpose(detail)
	if err != nil {
		return Flow{}, err
	}
	return a.Confirm(ctx, s, purpose)
}

// SpendAct is Spend for a declared act and detail (A45): it uses up a
// confirmation ConfirmAct made with the same act and detail.
func (a *Auth) SpendAct(ctx context.Context, s *Session, act *Act, detail string) error {
	if s == nil {
		return ErrNoSession
	}
	purpose, err := act.purpose(detail)
	if err != nil {
		return err
	}
	return a.Spend(ctx, s, purpose)
}

// Confirm starts a StepUp bound to s that carries purpose: the app's name
// for the one action it confirms, such as an operation and its amount. Its
// Finish upgrades the session as a step-up's does, and leaves it holding
// one confirmation of purpose, which Spend uses up.
//
// Deprecated: use ConfirmAct with an act DeclareAct declared, so the act's
// name isn't a string retyped at each call (A45).
func (a *Auth) Confirm(ctx context.Context, s *Session, purpose string) (Flow, error) {
	if err := validPurpose(purpose); err != nil {
		return Flow{}, err
	}
	return a.stepUp(ctx, s, purpose)
}

// validPurpose checks a confirmation's purpose: 1 to 256 bytes of UTF-8
// without a control character (§5.16.1).
func validPurpose(p string) error {
	if p == "" || len(p) > 256 || !utf8.ValidString(p) || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return fmt.Errorf("auth: a confirmation's purpose must be 1 to 256 bytes of UTF-8 without a control character")
	}
	return nil
}

// Spend uses up s's confirmation of purpose, once (§5.16.4). It returns
// ErrNotConfirmed when the session holds none, holds one of another
// purpose, or holds one older than confirm.lifetime or already spent, and
// ErrNoSession when the session has ended or s was read before a later
// step-up. Call it before acting, in a transaction of its own: when the
// action then fails, the user confirms again (§5.16.5).
//
// Deprecated: use SpendAct with an act DeclareAct declared (A45).
func (a *Auth) Spend(ctx context.Context, s *Session, purpose string) error {
	if s == nil {
		return ErrNoSession
	}
	if err := validPurpose(purpose); err != nil {
		return err
	}
	want := sha256.Sum256([]byte(purpose))
	var refused string // why it was refused, for the event; "" when spent
	err := a.db.Update(func(tx *bolt.Tx) error {
		refused = ""
		var rec storepb.Session
		if err := store.Get(tx, store.Sessions, []byte(s.ID), &rec); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNoSession
			}
			return err
		}
		now := a.now().UnixNano()
		if rec.UserId != string(s.User) || !a.liveAt(&rec, now) || s.superseded(&rec) {
			return errNoSession
		}
		switch {
		case len(rec.ConfirmPurpose) == 0:
			refused = "none"
			return nil
		case !secrets.Equal(rec.ConfirmPurpose, want[:]):
			// Left as it is: it still waits for its own action.
			refused = "purpose"
			return nil
		case now-rec.ConfirmAt >= int64(a.confirmLifetime()) || now < rec.ConfirmAt:
			// Too old: it is dropped, and refused.
			refused = "expired"
		}
		rec.ConfirmPurpose, rec.ConfirmAt = nil, 0
		return store.Put(tx, store.Sessions, []byte(rec.Id), &rec)
	})
	switch {
	case errors.Is(err, errNoSession):
		return ErrNoSession
	case err != nil:
		return err
	case refused != "":
		a.record(ctx, Event{Kind: "confirmation.refused", User: s.User, Session: s.ID, Reason: refused})
		return ErrNotConfirmed
	}
	a.record(ctx, Event{Kind: "confirmation.spent", User: s.User, Session: s.ID})
	return nil
}
