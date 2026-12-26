package auth

import (
	"context"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// Signing a new user up from a proved address (interface §4.14,
// §5.16.24–30, A42).

type signUp struct {
	id      UserID
	carrier Carrier
}

// SignUp finishes a ProveAddress flow by signing in id, a user the
// Directory knows and auth has nothing for yet, whose own address on the
// flow's channel is the one the flow proved. With NewPassword, which it
// needs, the same Finish sets the user's first password and makes a
// verified session on carrier c: the account's first sign-in, on the
// device that proved the address. With NewPIN it sets the user's PIN in
// the same write, so a sign-up that also asks for a PIN doesn't need a
// fresh step-up to set it. RememberDevice and Remember apply as in a
// SignIn.
//
// The proof is a code read at that address, and nothing more: an app
// passes SignUp only for a user it made for that address, or one waiting
// for a first sign-in it was told to expect.
func SignUp(id UserID, c Carrier) FinishOption {
	return func(o *finishOptions) { o.signUp = &signUp{id: id, carrier: c} }
}

var errNotNew = errors.New("auth: the user already has credentials, devices, sessions, an invitation or a flow that sets a password")

// finishSignUp ends a ProveAddress flow with SignUp (§5.16.24–30).
func (a *Auth) finishSignUp(ctx context.Context, hash []byte, rec *storepb.Flow, o finishOptions) (Result, error) {
	switch o.signUp.carrier.c {
	case storepb.Carrier_CARRIER_COOKIE, storepb.Carrier_CARRIER_BEARER:
	default:
		return Result{}, errors.New("auth: SignUp needs auth.Cookie() or auth.Bearer()")
	}
	v, err := a.view(ctx, rec, nil)
	if err != nil {
		return Result{}, err
	}
	if !v.ready {
		return Result{}, ErrNotReady
	}
	if o.newPassword == nil {
		return Result{}, ErrPasswordRequired
	}
	id := o.signUp.id
	if err := validID(id); err != nil {
		return Result{}, err
	}
	u, err := a.user(ctx, id)
	if err != nil {
		return Result{}, err
	}
	// The user's own address on the channel, as the Directory gives it
	// now, folds to the one the flow proved (§5.16.25).
	ch := Channel(rec.AddressChannel)
	own, err := a.address(ctx, u.ID, ch)
	if err != nil {
		return Result{}, err
	}
	if own == "" || normalizeAddr(own) != normalizeAddr(rec.Address) {
		a.record(ctx, Event{Kind: "session.refused", User: u.ID, Reason: "address"})
		return Result{}, ErrBadAddress
	}
	// Only someone who proved the user's address learns that the user is
	// disabled (§5.16.25).
	if u.Disabled {
		a.record(ctx, Event{Kind: "session.refused", User: u.ID, Reason: "disabled"})
		return Result{}, ErrUserDisabled
	}
	var pinData []byte
	if o.newPIN != nil {
		p, err := a.checkPIN(*o.newPIN)
		if err != nil {
			return Result{}, err
		}
		keyID, _ := a.keys.KeyIDs(secrets.PINs)
		if pinData, err = proto.Marshal(&storepb.PINData{Mac: a.pinMAC(u.ID, p), KeyId: keyID}); err != nil {
			return Result{}, err
		}
	}
	hints, err := a.userHints(ctx, u)
	if err != nil {
		return Result{}, err
	}
	if err := a.CheckPassword(ctx, *o.newPassword, hints...); err != nil {
		return Result{}, err
	}
	// Read first, so a user who isn't new costs no hash (§5.16.26); judged
	// again under the write lock below.
	if err := a.db.View(func(tx *bolt.Tx) error { return a.isNew(tx, u.ID) }); err != nil {
		if errors.Is(err, errNotNew) {
			a.record(ctx, Event{Kind: "session.refused", User: u.ID, Reason: "not_new"})
			return Result{}, ErrNotNew
		}
		return Result{}, err
	}
	phc, err := a.hasher.Hash(ctx, *o.newPassword)
	if err != nil {
		return Result{}, err
	}
	claims, err := a.claims(ctx, u)
	if err != nil {
		return Result{}, err
	}
	now := a.now()
	token, tokenHash := secrets.NewToken()
	sess := &storepb.Session{
		Id: secrets.NewID(), UserId: string(u.ID), TokenHash: tokenHash, Carrier: o.signUp.carrier.c,
		Verified: true, Generation: 1, Remembered: o.remember,
		Created: now.UnixNano(), Seen: now.UnixNano(), Expires: now.Add(a.cfg.AuthSessionLifetime()).UnixNano(),
		Client: clientRecord(clientFrom(ctx)), Claims: claims,
	}
	var ended *Session
	var device, refresh, access string
	var deviceExpires int64
	err = a.db.Update(func(tx *bolt.Tx) error {
		// Judged under the write lock: of two sign-ups of one user, or a
		// sign-up and a SetPassword, only the first finds the user new.
		if err := a.isNew(tx, u.ID); err != nil {
			return err
		}
		proofs, err := a.spend(tx, hash)
		if err != nil {
			return err
		}
		sess.Factors = proofs
		if _, _, err := a.storePasswordTx(tx, u.ID, phc, "", ""); err != nil {
			return err
		}
		if pinData != nil {
			if err := store.Put(tx, store.Credentials, pinKey(u.ID), &storepb.Credential{
				Method: MethodPIN, Data: pinData, Added: now.UnixNano(), Edition: newEdition(),
			}); err != nil {
				return err
			}
		}
		device, deviceExpires = "", 0
		if o.device != nil {
			t, nd, err := a.registerDevice(tx, u.ID, *o.device)
			if err != nil {
				return err
			}
			device, sess.DeviceId, deviceExpires = t, nd.Id, nd.Expires
		}
		if sess.Carrier == storepb.Carrier_CARRIER_BEARER {
			if refresh, err = a.issueRefresh(tx, sess); err != nil {
				return err
			}
			if access, err = a.issueAccess(sess); err != nil {
				return err
			}
		}
		// As a sign-in, it never continues the session the request
		// carries (§5.6.3).
		ended = nil
		if cur, ok := carried(ctx); ok {
			ok, err := a.endSession(tx, string(cur.ID))
			if err != nil {
				return err
			}
			if ok {
				ended = cur
			}
		}
		return putSession(tx, sess)
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return Result{}, ErrFlowExpired
	case errors.Is(err, errNotNew):
		// Nothing was written: the flow can still end without SignUp.
		a.record(ctx, Event{Kind: "session.refused", User: u.ID, Reason: "not_new"})
		return Result{}, ErrNotNew
	case err != nil:
		return Result{}, err
	}
	a.record(ctx, Event{Kind: "address.proved", User: u.ID, Method: addressMethod(ch)})
	a.record(ctx, Event{Kind: "password.set", User: u.ID})
	if pinData != nil {
		// No MsgPINChanged: the user set it on this device a moment ago,
		// as with the password (§5.16.27).
		a.record(ctx, Event{Kind: "pin.set", User: u.ID, Session: SessionID(sess.Id)})
	}
	if ended != nil {
		a.record(ctx, Event{Kind: "session.ended", User: ended.User, Session: ended.ID, Reason: "signed_in_again"})
	}
	a.record(ctx, Event{Kind: "session.created", User: u.ID, Session: SessionID(sess.Id), Reason: "signed_up"})
	if device != "" {
		// The account's first device: no MsgNewDevice, which would reach
		// the address that just proved itself on it (§5.16.27).
		a.record(ctx, Event{Kind: "device.added", User: u.ID, Session: SessionID(sess.Id)})
	}
	r := a.result(sess, token)
	r.withDevice(device, deviceExpires)
	r.withBearer(access, refresh)
	r.Address, r.Channel = rec.Address, ch
	return r, nil
}

// isNew is errNotNew unless auth holds nothing for the user: no credential
// of any method, no device, no session (ended ones too), no unspent
// invitation or Accept flow under way, and no Recover whose first proof is
// made (§5.16.26, A59).
func (a *Auth) isNew(tx *bolt.Tx, id UserID) error {
	fresh, err := a.newToAuthTx(tx, id)
	if err != nil {
		return err
	}
	if !fresh {
		return errNotNew
	}
	return nil
}
