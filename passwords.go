package auth

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/text/unicode/norm"

	"github.com/epistemer/auth/internal/password"
	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// CheckPassword judges a new password (§5.2.4): its length, the hints
// (with the issuer), whole-password patterns and zxcvbn's estimate. Every
// path that sets a password calls it.
func (a *Auth) CheckPassword(ctx context.Context, pw string, hints ...string) error {
	return checkPassword(pw, a.passwordRules(), hints)
}

// passwordRules are what the settings ask of a new password now.
type passwordRules struct {
	password.Rules
	issuer string
}

func (a *Auth) passwordRules() passwordRules {
	return passwordRules{issuer: a.cfg.AuthIssuer(), Rules: password.Rules{
		MinLength: a.cfg.AuthPasswordMinLength(),
		MinScore:  a.cfg.AuthPasswordMinScore(),
		Year:      a.now().Year(),
	}}
}

func checkPassword(pw string, r passwordRules, hints []string) error {
	switch password.Check(pw, r.Rules, slices.Concat(hints, []string{r.issuer})...) {
	case password.OK:
		return nil
	case password.TooShort:
		return ErrPasswordTooShort.With(r.MinLength)
	case password.TooLong:
		return ErrPasswordTooLong
	case password.Common:
		return ErrPasswordCommon
	case password.Personal:
		return ErrPasswordPersonal
	default:
		return ErrPasswordSimple
	}
}

// userHints are the user's own words a password may not contain: the name
// and the addresses.
func (a *Auth) userHints(ctx context.Context, u User) ([]string, error) {
	hints := []string{u.Name}
	for _, ch := range []Channel{ChannelEmail, ChannelSMS} {
		addr, err := a.address(ctx, u.ID, ch)
		if err != nil {
			return nil, fmt.Errorf("auth: an address: %w", err)
		}
		if addr != "" {
			hints = append(hints, addr)
		}
	}
	return hints, nil
}

// SetPassword sets a user's password, for seeding and admin tools. It is
// judged like any new password. Replacing a password ends the user's
// sessions and sends MsgPasswordChanged (§5.1.10); setting the first one
// doesn't.
func (a *Auth) SetPassword(ctx context.Context, id UserID, pw string) error {
	if err := validID(id); err != nil {
		return err
	}
	u, err := a.user(ctx, id)
	if err != nil {
		return err
	}
	hints, err := a.userHints(ctx, u)
	if err != nil {
		return err
	}
	h, err := a.HashPassword(ctx, pw, hints...)
	if err != nil {
		return err
	}
	return a.setPassword(ctx, u, h.phc)
}

// HashedPassword is a new password that HashPassword judged and hashed, for
// SetHashedPassword and one user. It prints and logs as its name only.
type HashedPassword struct{ *judgedPassword }

type judgedPassword struct {
	phc   string
	by    *Auth
	rules passwordRules
	hints map[string]bool // what it was judged against, folded

	mu   sync.Mutex
	user UserID // whose it is, once it was set
}

func (h HashedPassword) String() string       { return "hashed password" }
func (h HashedPassword) GoString() string     { return h.String() }
func (h HashedPassword) LogValue() slog.Value { return slog.StringValue(h.String()) }

// HashPassword does the slow part of SetPassword before a user is there, or
// before the app takes a lock (A54): it judges pw as any new password, and
// hashes it. hints are the user's name and every address, written as the
// Directory will give them, and whatever else CheckPassword would get.
func (a *Auth) HashPassword(ctx context.Context, pw string, hints ...string) (HashedPassword, error) {
	rules := a.passwordRules()
	if err := checkPassword(pw, rules, hints); err != nil {
		return HashedPassword{}, err
	}
	phc, err := a.hasher.Hash(ctx, pw)
	if err != nil {
		return HashedPassword{}, err
	}
	h := &judgedPassword{phc: phc, by: a, rules: rules, hints: map[string]bool{}}
	for _, hint := range hints {
		h.hints[foldHint(hint)] = true
	}
	return HashedPassword{h}, nil
}

// foldHint is a hint as SetHashedPassword compares it: no more than what
// judging a password overlooks too, so two hints that fold to one refuse the
// same passwords. A phone number in groups doesn't: each group is a word.
func foldHint(s string) string {
	return strings.ToLower(strings.TrimSpace(norm.NFKC.String(s)))
}

// SetHashedPassword is SetPassword for a password that HashPassword judged. It
// hashes nothing, so it can be called under a lock. The Directory has to find
// the user, so one that a transaction makes is there once it commits. auth's
// store is no part of such a transaction: once this returns, the password is
// set and the notice sent, whatever becomes of the app's.
//
// A password that SetPassword might refuse now is an error of the app's and no
// refusal, and nothing is set: one that wasn't judged against the user's name
// and addresses, as the Directory gives them, one judged by another Auth, or
// before a setting asked for more; judge it again. So is one that another user
// has already: two with one hash would show that they have one password.
func (a *Auth) SetHashedPassword(ctx context.Context, id UserID, h HashedPassword) error {
	if err := validID(id); err != nil {
		return err
	}
	if h.judgedPassword == nil || h.by != a {
		return errors.New("auth: SetHashedPassword needs a password from this Auth's HashPassword")
	}
	u, err := a.user(ctx, id)
	if err != nil {
		return err
	}
	hints, err := a.userHints(ctx, u)
	if err != nil {
		return err
	}
	for _, hint := range hints {
		if hint = foldHint(hint); hint != "" && !h.hints[hint] {
			return errors.New("auth: SetHashedPassword: HashPassword wasn't given the user's name and every address, as the Directory gives them")
		}
	}
	if now := a.passwordRules(); now.MinLength > h.rules.MinLength || now.MinScore > h.rules.MinScore || now.issuer != h.rules.issuer {
		return errors.New("auth: SetHashedPassword: the settings for passwords changed after HashPassword")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.user != "" && h.user != id {
		return errors.New("auth: SetHashedPassword: another user has this password's hash; hash it for each")
	}
	if err := a.setPassword(ctx, u, h.phc); err != nil {
		return err
	}
	h.user = id
	return nil
}

// setPassword stores a judged password, and tells what that did.
func (a *Auth) setPassword(ctx context.Context, u User, phc string) error {
	id := u.ID
	replaced, ended, err := a.storePassword(id, phc, "")
	if err != nil {
		return err
	}
	a.record(ctx, Event{Kind: "password.set", User: id})
	for _, s := range ended {
		a.record(ctx, Event{Kind: "session.ended", User: id, Session: SessionID(s), Reason: "password_changed"})
	}
	if replaced {
		a.notify(ctx, u, MsgPasswordChanged, "")
	}
	return nil
}

func passwordKey(id UserID) []byte {
	return store.Key([]byte(id), []byte(MethodPassword), store.CredKey(nil))
}

// passwordHash returns a user's PHC string, or "" for a user with none.
func (a *Auth) passwordHash(id UserID) (string, error) {
	h, _, err := a.passwordRecord(id)
	return h, err
}

// passwordRecord returns a user's hash and when the password was set.
func (a *Auth) passwordRecord(id UserID) (string, int64, error) {
	var c storepb.Credential
	err := a.db.View(func(tx *bolt.Tx) error { return store.Get(tx, store.Credentials, passwordKey(id), &c) })
	if errors.Is(err, store.ErrNotFound) {
		return "", 0, nil
	}
	return string(c.Data), c.Added, err
}

func (a *Auth) hasPassword(id UserID) (bool, error) {
	h, err := a.passwordHash(id)
	return h != "", err
}

// passwordAdded is when the user's password was last set, in Unix
// nanoseconds; 0 for a user with none.
func passwordAdded(tx *bolt.Tx, id UserID) (int64, error) {
	if id == "" {
		return 0, nil
	}
	var c storepb.Credential
	err := store.Get(tx, store.Credentials, passwordKey(id), &c)
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil
	}
	return c.Added, err
}

// storePassword writes a user's hash, in one transaction with what it
// decides. With rehashOf set, it replaces only that hash, as a rehash at
// sign-in does: a password changed meanwhile stays. Without, it sets the
// password; replacing one is a change, which also ends the user's sessions
// and makes older password proofs in flows stale.
func (a *Auth) storePassword(id UserID, phc, rehashOf string) (replaced bool, ended []string, err error) {
	err = a.db.Update(func(tx *bolt.Tx) error {
		var err error
		replaced, ended, err = a.storePasswordTx(tx, id, phc, rehashOf, "")
		return err
	})
	return replaced, ended, err
}

// storePasswordTx is storePassword in a transaction of the caller's. A
// change ends the user's sessions but keep, the one that made it.
func (a *Auth) storePasswordTx(tx *bolt.Tx, id UserID, phc, rehashOf, keep string) (replaced bool, ended []string, err error) {
	now := a.now().UnixNano()
	c := &storepb.Credential{Method: MethodPassword, Added: now}
	err = store.Get(tx, store.Credentials, passwordKey(id), c)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, nil, err
	}
	exists := err == nil
	if rehashOf != "" {
		if !exists || string(c.Data) != rehashOf {
			return false, nil, nil
		}
		c.Data = []byte(phc)
		return false, nil, store.Put(tx, store.Credentials, passwordKey(id), c)
	}
	c.Data, c.Added = []byte(phc), now
	replaced = exists
	// A change ends the user's sessions but the one that made it; so does
	// a first password set from a session (keep), which is a change too.
	if exists || keep != "" {
		if ended, err = a.endSessions(tx, id, keep); err != nil {
			return false, nil, err
		}
	}
	// Any new password forgets the user's devices (§5.1.10), the first one
	// too: a device registered without a password goes with it.
	if _, err := forgetDevices(tx, id); err != nil {
		return false, nil, err
	}
	return replaced, ended, store.Put(tx, store.Credentials, passwordKey(id), c)
}

// notify sends a notice to the user's email, or their phone when they have
// no email. A failure is an event: the change it reports already happened.
func (a *Auth) notify(ctx context.Context, u User, kind MessageKind, label string) {
	for _, ch := range []Channel{ChannelEmail, ChannelSMS} {
		addr, err := a.address(ctx, u.ID, ch)
		if err != nil || addr == "" {
			continue
		}
		reason := ""
		if err := a.sender.Send(ctx, Message{Kind: kind, Channel: ch, To: addr, User: u.ID, Label: label, Client: clientFrom(ctx)}); err != nil {
			reason = "send_failed"
		}
		a.record(ctx, Event{Kind: "message.sent", User: u.ID, Reason: reason})
		return
	}
	a.record(ctx, Event{Kind: "message.sent", User: u.ID, Reason: "no_address"})
}
