package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/text/unicode/norm"
	"google.golang.org/protobuf/proto"

	"github.com/epistemer/auth/internal/secrets"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// PINs (interface §4.14, §5.16.6–11, A35, ADR 0012).

// MethodPIN is a PIN: digits that confirm a step-up on a signed-in session.
// It is never a first or a second method and never an enrolled factor.
const MethodPIN = "pin"

// PIN is a proof of the user's PIN.
func PIN(pin string) Proof { return secret{MethodPIN, pin} }

// NewPIN sets the PIN an Enroll of MethodPIN stores.
func NewPIN(pin string) FinishOption { return func(o *finishOptions) { o.newPIN = &pin } }

// PINInfo is what PINState says of a user's PIN.
type PINInfo struct {
	Set     bool      // the user has a PIN auth can check
	Locked  bool      // pin.tries wrong PINs in a row; a new PIN unlocks it
	Changed time.Time // when it was set; zero when none is
}

// pinKey is where a user's PIN is stored: one per user, beside the
// password, with no entry in credential_keys.
func pinKey(id UserID) []byte {
	return store.Key([]byte(id), []byte(MethodPIN), store.CredKey(nil))
}

// newEdition is a new PIN's, or a new set of recovery codes' (A59).
func newEdition() []byte {
	b := make([]byte, 16)
	rand.Read(b)
	return b
}

// pinRecord is a user's PIN credential and its data, or nil for none, or
// for one made under a secret no longer configured (§5.16.8). stale says
// it was made under secret_previous.
func (a *Auth) pinRecordTx(tx *bolt.Tx, id UserID) (c *storepb.Credential, d *storepb.PINData, stale bool, err error) {
	c = new(storepb.Credential)
	if err := store.Get(tx, store.Credentials, pinKey(id), c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, false, nil
		}
		return nil, nil, false, err
	}
	d = new(storepb.PINData)
	if err := proto.Unmarshal(c.Data, d); err != nil {
		return nil, nil, false, err
	}
	cur, prev := a.keys.KeyIDs(secrets.PINs)
	switch {
	case bytes.Equal(d.KeyId, cur):
		return c, d, false, nil
	case prev != nil && bytes.Equal(d.KeyId, prev):
		return c, d, true, nil
	}
	return nil, nil, false, nil
}

// pinUsable reports whether a user has a PIN auth can check that isn't
// locked, and whether they have one that is.
func (a *Auth) pinUsable(id UserID) (usable, locked bool, err error) {
	err = a.db.View(func(tx *bolt.Tx) error {
		_, d, _, err := a.pinRecordTx(tx, id)
		if d != nil {
			locked = d.Failures >= uint32(a.pinTries())
			usable = !locked
		}
		return err
	})
	return usable, locked, err
}

// PINState says whether a user has a PIN, and whether it is locked.
func (a *Auth) PINState(ctx context.Context, id UserID) (PINInfo, error) {
	if err := validID(id); err != nil {
		return PINInfo{}, err
	}
	var out PINInfo
	err := a.db.View(func(tx *bolt.Tx) error {
		c, d, _, err := a.pinRecordTx(tx, id)
		if d != nil {
			out = PINInfo{Set: true, Locked: d.Failures >= uint32(a.pinTries()), Changed: unixOrZero(c.Added)}
		}
		return err
	})
	return out, err
}

// pinMAC is a PIN's HMAC, bound to the user, under the current key.
func (a *Auth) pinMAC(id UserID, pin string) []byte {
	return a.keys.MAC(secrets.PINs, []byte(id), []byte(pin))
}

// arabicDigits are the runs of ten digits in Unicode's Arabic block, each from
// its zero: the Arabic-Indic ones and the Extended ones. The block ends where
// Syriac's begins.
var arabicDigits = func() (runs []unicode.Range16) {
	for _, run := range unicode.Digit.R16 {
		if run.Lo >= unicode.Arabic.R16[0].Lo && run.Hi < unicode.Syriac.R16[0].Lo {
			runs = append(runs, run)
		}
	}
	return runs
}()

// normalizePIN folds a PIN to ASCII digits after NFKC (which folds
// full-width digits): ASCII digits, and the Arabic-Indic and Extended
// Arabic-Indic digits that Arabic and Persian keyboards type. It reports
// false for anything else.
func normalizePIN(pin string) (string, bool) {
	var b strings.Builder
	for _, r := range norm.NFKC.String(pin) {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			i := slices.IndexFunc(arabicDigits, func(run unicode.Range16) bool {
				return r >= rune(run.Lo) && r <= rune(run.Hi)
			})
			if i < 0 {
				return "", false
			}
			b.WriteByte(byte('0' + r - rune(arabicDigits[i].Lo)))
		}
	}
	return b.String(), b.Len() > 0
}

// CheckPIN judges a new PIN as Finish with NewPIN will (§5.16.6, A43), so
// an app can refuse one before it commits what the PIN goes with.
func (a *Auth) CheckPIN(pin string) error {
	_, err := a.checkPIN(pin)
	return err
}

// checkPIN judges a new PIN (§5.16.6): pin.length digits, not one digit
// repeated, not a run up or down by one.
func (a *Auth) checkPIN(pin string) (string, error) {
	n := a.pinLength()
	p, ok := normalizePIN(pin)
	if !ok || len(p) != n {
		return "", ErrPINWeak.With(n)
	}
	same, up, down := true, true, true
	for i := 1; i < len(p); i++ {
		d := int(p[i]) - int(p[i-1])
		same = same && d == 0
		up = up && d == 1
		down = down && d == -1
	}
	if same || up || down {
		return "", ErrPINWeak.With(n)
	}
	return p, nil
}

// setPIN stores the PIN an Enroll flow sets, checking §5.1.9 again in the
// same transaction. It replaces any PIN the user had and clears its count,
// ends no session, and sends MsgPINChanged (§5.16.7).
func (a *Auth) setPIN(ctx context.Context, hash []byte, sess *storepb.Session, u User, o finishOptions) (Result, error) {
	if o.newPIN == nil {
		return Result{}, ErrPINRequired
	}
	p, err := a.checkPIN(*o.newPIN)
	if err != nil {
		return Result{}, err
	}
	keyID, _ := a.keys.KeyIDs(secrets.PINs)
	data, err := proto.Marshal(&storepb.PINData{Mac: a.pinMAC(u.ID, p), KeyId: keyID})
	if err != nil {
		return Result{}, err
	}
	unverified := a.unverifiedChanges(ctx, u, MethodPIN)
	out := new(storepb.Session)
	err = a.db.Update(func(tx *bolt.Tx) error {
		if err := store.Get(tx, store.Sessions, []byte(sess.Id), out); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNoSession
			}
			return err
		}
		if !a.live(out) || out.Generation != sess.Generation {
			return errNoSession
		}
		if err := a.mayChangeTx(tx, out, u.ID, unverified); err != nil {
			return err
		}
		if _, err := a.spend(tx, hash); err != nil {
			return err
		}
		return store.Put(tx, store.Credentials, pinKey(u.ID), &storepb.Credential{
			Method: MethodPIN, Data: data, Added: a.now().UnixNano(), Edition: newEdition(),
		})
	})
	switch {
	case errors.Is(err, errNoSession):
		return Result{}, ErrNoSession
	case errors.Is(err, ErrNotVerified), errors.Is(err, ErrStale):
		return Result{}, err
	case errors.Is(err, store.ErrNotFound):
		return Result{}, ErrFlowExpired
	case errors.Is(err, errChanged):
		return Result{}, ErrNotReady
	case err != nil:
		return Result{}, err
	}
	a.record(ctx, Event{Kind: "pin.set", User: u.ID, Session: SessionID(sess.Id)})
	a.notify(ctx, u, MsgPINChanged, "")
	return Result{Session: toSession(out)}, nil
}

// provePIN checks a PIN in a step-up. The try is counted before the PIN
// is compared, in the same transaction, and pin.tries wrong ones in a row
// lock it (§5.16.10). A PIN's tries don't touch the throttle's counters.
func (a *Auth) provePIN(ctx context.Context, token string, hash []byte, rec *storepb.Flow, v view, pin string) (Flow, error) {
	before := a.flowOut(token, rec, v)
	user := UserID(rec.UserId)
	p, _ := normalizePIN(pin)
	reason := ""
	var edition []byte
	err := a.db.Update(func(tx *bolt.Tx) error {
		reason, edition = "", nil
		c, d, stale, err := a.pinRecordTx(tx, user)
		if err != nil {
			return err
		}
		switch {
		case d == nil:
			reason = "no_pin"
			return nil
		case d.Failures >= uint32(a.pinTries()):
			reason = "locked"
			return nil
		}
		// Counted first: the try is written whatever the PIN.
		d.Failures++
		var match bool
		if stale {
			prev, _ := a.keys.MACPrevious(secrets.PINs, []byte(user), []byte(p))
			match = secrets.Equal(d.Mac, prev)
		} else {
			match = secrets.Equal(d.Mac, a.pinMAC(user, p))
		}
		if match {
			d.Failures = 0
			if stale {
				// Rewritten under the current secret (§5.16.8).
				d.Mac = a.pinMAC(user, p)
				d.KeyId, _ = a.keys.KeyIDs(secrets.PINs)
			}
			c.Used, edition = a.now().UnixNano(), c.Edition
		} else if d.Failures >= uint32(a.pinTries()) {
			reason = "locked_now"
		} else {
			reason = "bad_pin"
		}
		data, err := proto.Marshal(d)
		if err != nil {
			return err
		}
		c.Data = data
		return store.Put(tx, store.Credentials, pinKey(user), c)
	})
	if err != nil {
		return before, err
	}
	switch reason {
	case "":
	case "locked", "locked_now":
		a.record(ctx, Event{Kind: "proof.refused", User: user, Session: SessionID(rec.SessionId), Method: MethodPIN, Reason: "locked"})
		if reason == "locked_now" {
			a.record(ctx, Event{Kind: "pin.locked", User: user, Session: SessionID(rec.SessionId)})
		}
		return before, ErrPINLocked
	default:
		a.record(ctx, Event{Kind: "proof.refused", User: user, Session: SessionID(rec.SessionId), Method: MethodPIN, Reason: reason})
		return before, ErrBadCredentials
	}
	u, err := a.user(ctx, user)
	if err != nil {
		return before, err
	}
	if u.Disabled {
		a.record(ctx, Event{Kind: "proof.refused", User: u.ID, Session: SessionID(rec.SessionId), Method: MethodPIN, Reason: "disabled"})
		return before, ErrUserDisabled
	}
	rec, err = a.addProof(hash, &storepb.Factor{Method: MethodPIN, At: a.now().UnixNano(), Credential: edition})
	if err != nil {
		return before, err
	}
	a.record(ctx, Event{Kind: "proof.accepted", User: u.ID, Session: SessionID(rec.SessionId), Method: MethodPIN})
	v, err = a.view(ctx, rec, nil)
	if err != nil {
		return before, err
	}
	out := a.flowOut(token, rec, v)
	if v.cannot {
		return out, ErrCannotVerify
	}
	return out, nil
}
