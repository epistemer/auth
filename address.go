package auth

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// Proving an address (interface §4.14, §5.16.17–20, A38).

// addressMethod is the one code method a ProveAddress flow offers.
func addressMethod(ch Channel) string {
	if ch == ChannelSMS {
		return MethodSMSCode
	}
	return MethodEmailCode
}

// ProveAddress starts a flow that proves control of an address that no
// user need hold: an applicant's phone, or a new address before it
// replaces a user's own. It offers the channel's code and nothing else.
// Its Finish returns the address and makes nothing: the proof is the
// app's to keep.
func (a *Auth) ProveAddress(ctx context.Context, ch Channel, address string) (Flow, error) {
	if err := validAddress(ch, address); err != nil {
		return Flow{}, err
	}
	return a.start(ctx, &storepb.Flow{
		Purpose: int32(PurposeAddress), Address: address, AddressChannel: int32(ch),
		LoginKey: loginKey(normalizeAddr(address)),
	})
}

// validAddress refuses an address that folds to nothing (an SMS address to
// no digit), one over 320 bytes or holding a control character, an email
// without @ and an SMS address with one (§5.16.17).
func validAddress(ch Channel, address string) error {
	if ch != ChannelEmail && ch != ChannelSMS {
		return ErrBadAddress
	}
	n := normalizeAddr(address)
	switch {
	case n == "", len(address) > 320, !utf8.ValidString(address), strings.IndexFunc(address, unicode.IsControl) >= 0:
		return ErrBadAddress
	case ch == ChannelEmail && !strings.Contains(n, "@"):
		return ErrBadAddress
	case ch == ChannelSMS && (strings.Contains(n, "@") || strings.IndexFunc(n, unicode.IsDigit) < 0):
		return ErrBadAddress
	}
	return nil
}

// finishAddress spends a ready ProveAddress flow and returns its address.
func (a *Auth) finishAddress(ctx context.Context, hash []byte, rec *storepb.Flow) (Result, error) {
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Result{}, err
	}
	if !v.ready {
		return Result{}, ErrNotReady
	}
	err = a.db.Update(func(tx *bolt.Tx) error {
		_, err := a.spend(tx, hash)
		return err
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return Result{}, ErrFlowExpired
	case err != nil:
		return Result{}, err
	}
	a.record(ctx, Event{Kind: "address.proved", Method: addressMethod(Channel(rec.AddressChannel))})
	return Result{Address: rec.Address, Channel: Channel(rec.AddressChannel)}, nil
}
