package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/epistemer/errors"
	"strings"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// Confirmations (interface §4.14, §5.16.1–5, A34).

// Confirm starts a StepUp bound to s that carries purpose: the app's name
// for the one action it confirms, such as an operation and its amount. Its
// Finish upgrades the session as a step-up's does, and leaves it holding
// one confirmation of purpose, which Spend uses up.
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
