package auth

import (
	"bytes"
	"context"
	"fmt"

	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/storepb"
)

// A user's address that changes (interface §4.5, §5.3.8–9, A55).

// addressChanged is the Reason of the events an address that changed causes.
const addressChanged = "address_changed"

// AddressChanged ends what a user's old address may still open, in one
// transaction: every session but keep, with its refresh tokens; every
// registered device; and every flow, link and invitation under way, keep's
// own included. Call it whenever a user's email or phone changes, is added or
// is removed, whoever changed it.
//
// keep is the session that made the change, so its user stays signed in. It
// stays as it is: its tokens, its level and what it proved, also by a code to
// the old address, which was the user's then. "" keeps none, as when staff
// make the change; so does an ID that isn't a session of the user's.
//
// The password, factors, PIN and identities stay. It sends nothing: auth knows
// the new address alone, so telling the old one is the app's.
//
// Commit the new address first, then call it: auth's store never joins the
// app's transaction, and until the commit the Directory still gives the old
// address, so its holder could prove a code and finish before the commit, and
// keep that session. A second call does no harm. An app that can't risk
// stopping between the two calls it last in its transaction and again after
// the commit. A code or a link sent to the old address is refused as soon as
// the Directory gives another, with this call or without.
//
// It reads every flow and link, so it costs a scan of those.
func (a *Auth) AddressChanged(ctx context.Context, id UserID, keep SessionID) error {
	if err := validID(id); err != nil {
		return err
	}
	var ended []string
	var devices int
	err := a.db.Update(func(tx *bolt.Tx) error {
		var err error
		if ended, err = a.endSessions(tx, id, string(keep)); err != nil {
			return err
		}
		if devices, err = forgetDevices(tx, id); err != nil {
			return err
		}
		return dropPending(ctx, tx, id)
	})
	if err != nil {
		return err
	}
	for _, s := range ended {
		a.record(ctx, Event{Kind: "session.ended", User: id, Session: SessionID(s), Reason: addressChanged})
	}
	for range devices {
		a.record(ctx, Event{Kind: "device.removed", User: id, Reason: addressChanged})
	}
	a.record(ctx, Event{Kind: "address.changed", User: id})
	return nil
}

// reaches reports whether key, the channelKey a code, a link or an invitation
// was sent under, is still an address of the user's: for a code or a link, the
// one on its method's channel; for an invitation, which goes to either, any.
//
// An invitation with no key was sent nowhere, since the user had no address:
// the app handed it over, and it stands. A code or a link is always sent
// somewhere, so one with no key is refused: at worst its user asks for another.
func (a *Auth) reaches(ctx context.Context, id UserID, method string, key []byte) (bool, error) {
	channels := []Channel{ChannelEmail, ChannelSMS}
	if ch, ok := codeChannel(method); ok {
		channels = []Channel{ch}
	} else if len(key) == 0 {
		return true, nil
	}
	for _, ch := range channels {
		addr, err := a.address(ctx, id, ch)
		if err != nil {
			return false, fmt.Errorf("auth: an address: %w", err)
		}
		if k := channelKey(addr); k != nil && bytes.Equal(k, key) {
			return true, nil
		}
	}
	return false, nil
}

// stillReached refuses a flow holding a proof that came through an address the
// user has since left, as one that expired: it takes no more proofs and
// finishes nothing (§5.3.8). A flow with no such proof asks the directory
// nothing, so before the first proof every login answers alike (§5.1.3). A
// module's proof names an address of its provider's, not the directory's, and
// isn't judged.
func (a *Auth) stillReached(ctx context.Context, rec *storepb.Flow) error {
	if Purpose(rec.Purpose) == PurposeAddress {
		return nil
	}
	for _, p := range rec.Proofs {
		if _, code := codeChannel(p.Method); !code && p.Method != methodInvitation {
			continue
		}
		ok, err := a.reaches(ctx, UserID(rec.UserId), p.Method, p.Channel)
		if err != nil {
			return err
		}
		if !ok {
			a.record(ctx, Event{Kind: "proof.refused", User: UserID(rec.UserId), Session: SessionID(rec.SessionId), Method: p.Method, Reason: addressChanged})
			return ErrFlowExpired
		}
	}
	return nil
}
