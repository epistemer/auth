// Package apikey is auth's API keys for partners: a long random key a
// program sends in a header, instead of a person's session (interface §4.12,
// §5.15, amendment A33).
//
//	keys, err := apikey.New(db, apikey.WithPrefix("cfk"))
//	k, secret, err := keys.Create(ctx, "u1", "Acme's feed", []string{"talks.read"})
//	// show secret once: cfk_<id>_<secret>. The store can't give it back.
//	k, err := keys.Verify(ctx, r.Header.Get("X-API-Key")) // ErrInvalid, or an outage
//	err = k.Can(ctx, ac, talksRead)                       // the key and its owner both hold it
//
// A key names the permissions it may use (its scopes), and a request with it
// can do only what the key's scopes and its owner's permissions both allow:
// the least of the two, checked on every request, so a key never outlives
// its owner's rights. A key is a bearer secret, so it never reaches a
// route that takes a session: the app's guard (handlers' authguard) admits
// it on the routes that name an API, and nowhere else.
//
// The store keeps only a SHA-256 of the secret (it is 256 random bits, so a
// fast hash is the right one), in bbolt, as protobuf records. Verify writes
// nothing; Used records a use, at most once a minute per key.
package apikey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"github.com/epistemer/auth"
	"github.com/epistemer/auth/access"
	"github.com/epistemer/auth/apikey/internal/apikeypb"
)

// The errors people and programs see. A wrong, unknown, malformed and
// revoked key look alike: ErrInvalid. A store that couldn't answer is none of
// these: Verify returns it as an error that isn't ErrInvalid, for a 503.
var (
	ErrInvalid  = errors.Key("errors.auth.apikey_invalid", "the API key is wrong or was revoked", errors.Unauthenticated)
	ErrScope    = errors.Key("errors.auth.apikey_scope", "choose at least one permission", errors.Invalid)
	ErrName     = errors.Key("errors.auth.apikey_name", "give the key a name of up to 100 bytes", errors.Invalid)
	ErrNotFound = errors.Key("errors.auth.apikey_not_found", "there is no such API key, or it was already revoked", errors.NotFound)
)

const (
	topName    = "auth_apikey"
	keysName   = "keys"   // <id> -> apikeypb.Key
	ownersName = "owners" // <owner>\x00<id> -> empty
	recVersion = 1

	maxName   = 100
	maxScopes = 64
	maxScope  = 200
	idLen     = 8  // base32 characters
	secretLen = 43 // base64url characters of 32 bytes

	usedEvery = time.Minute
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Key is what the store knows of a key: never its secret.
type Key struct {
	ID       string // the public part; names the key to Revoke
	Owner    auth.UserID
	Name     string
	Scopes   []string // permission keys
	Created  time.Time
	LastUsed time.Time // zero when never; a hint, written at most once a minute
	Revoked  time.Time // zero while live
}

// Allows reports whether the key's scopes name a permission key. It is the
// scopes only: it says nothing of the owner's rights or a revocation (the
// Key a Verify returns is live; use Can to admit a request).
//
// Deprecated: use Grants with the declared permission (A46).
func (k Key) Allows(permission string) bool { return slices.Contains(k.Scopes, permission) }

// Grants reports whether the key's scopes name p, a permission code
// declares (A46). Like Allows, it is the scopes only: use Can to admit a
// request.
func (k Key) Grants(p *access.Perm) bool {
	return declared(p) && slices.Contains(k.Scopes, p.Key())
}

// Perms returns the permissions the key's scopes name that code still
// declares, by key (A46). A scope whose permission is no longer declared is
// left out: it grants nothing.
func (k Key) Perms() []*access.Perm {
	var out []*access.Perm
	for _, p := range access.Permissions() {
		if slices.Contains(k.Scopes, p.Key()) {
			out = append(out, p)
		}
	}
	return out
}

// declared reports whether p is the handle access declared for its key.
// (access.Permissions, not access.Lookup: this module still requires an
// auth without Lookup.)
func declared(p *access.Perm) bool {
	return p != nil && slices.Contains(access.Permissions(), p)
}

// Can admits the key for p: the key's scopes name p and the key's owner
// holds it now (ac.Check), so a key is never stronger than its owner. It
// returns auth.ErrForbidden when either fails, and for a permission that is
// scoped to a resource, which Can can't judge: use CanOn. A session's
// verification level is not asked: a key is not a session, and its scopes
// are what the owner chose to hand over.
func (k Key) Can(ctx context.Context, ac *access.Access, p *access.Perm) error {
	if p == nil || ac == nil {
		panic("apikey: Can with a nil Access or permission")
	}
	if !k.Revoked.IsZero() || !k.Allows(p.Key()) || p.Kind() != "" {
		return auth.ErrForbidden
	}
	return ac.Check(ctx, k.Owner, p)
}

// CanOn is Can for a thing: the key's scopes name p, and the owner holds p
// and owns res (ac.CheckOn), so a key reaches only what its owner could.
func (k Key) CanOn(ctx context.Context, ac *access.Access, p *access.Perm, res auth.Resource) error {
	if p == nil || ac == nil {
		panic("apikey: CanOn with a nil Access or permission")
	}
	if !k.Revoked.IsZero() || !k.Allows(p.Key()) {
		return auth.ErrForbidden
	}
	return ac.CheckOn(ctx, k.Owner, p, res)
}

// Store keeps API keys. It is safe for concurrent use.
type Store struct {
	db     *bolt.DB
	prefix string
	now    func() time.Time
	// tried is when Used last went to the database for a key, so a hot key
	// (or a caller holding an old Key) costs one write a minute, not one
	// queued write per request.
	tried sync.Map // id -> time.Time
}

// Option configures New.
type Option func(*Store)

// WithPrefix sets the word a key starts with, "<prefix>_<id>_<secret>", so
// a leaked key says whose it is and a secret scanner can find it: 2 to 8
// lower-case letters. The default is "key".
func WithPrefix(prefix string) Option {
	if len(prefix) < 2 || len(prefix) > 8 || strings.Trim(prefix, "abcdefghijklmnopqrstuvwxyz") != "" {
		panic("apikey: a prefix is 2 to 8 lower-case letters")
	}
	return func(s *Store) { s.prefix = prefix }
}

// WithClock replaces the wall clock, for tests.
func WithClock(now func() time.Time) Option {
	return func(s *Store) { s.now = now }
}

// New returns a Store over db, the file auth uses, and makes its buckets.
func New(db *bolt.DB, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, errors.New("apikey: New needs a database")
	}
	s := &Store{db: db, prefix: "key", now: time.Now}
	for _, o := range opts {
		o(s)
	}
	err := db.Update(func(tx *bolt.Tx) error {
		t, err := tx.CreateBucketIfNotExists([]byte(topName))
		if err != nil {
			return err
		}
		for _, n := range []string{keysName, ownersName} {
			if _, err := t.CreateBucketIfNotExists([]byte(n)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("apikey: %w", err)
	}
	return s, nil
}

func (s *Store) bucket(tx *bolt.Tx, name string) *bolt.Bucket {
	return tx.Bucket([]byte(topName)).Bucket([]byte(name))
}

func ownerKey(owner, id string) []byte { return append(append([]byte(owner), 0), id...) }

func toKey(r *apikeypb.Key) Key {
	k := Key{ID: r.GetId(), Owner: auth.UserID(r.GetOwner()), Name: r.GetName(), Scopes: slices.Clone(r.GetScopes())}
	k.Created = time.Unix(0, r.GetCreated())
	if n := r.GetLastUsed(); n != 0 {
		k.LastUsed = time.Unix(0, n)
	}
	if n := r.GetRevoked(); n != 0 {
		k.Revoked = time.Unix(0, n)
	}
	return k
}

func decode(v []byte) (*apikeypb.Key, error) {
	r := &apikeypb.Key{}
	if err := proto.Unmarshal(v, r); err != nil {
		return nil, fmt.Errorf("apikey: a record can't be read: %w", err)
	}
	return r, nil
}

func encode(r *apikeypb.Key) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(r)
}

// CreateFor makes a key for owner whose scopes are perms, permissions code
// declares, at least one (A46). A nil or undeclared permission is ErrScope.
// Otherwise it is Create.
func (s *Store) CreateFor(ctx context.Context, owner auth.UserID, name string, perms []*access.Perm) (Key, string, error) {
	scopes := make([]string, 0, len(perms))
	for _, p := range perms {
		if !declared(p) {
			return Key{}, "", ErrScope
		}
		scopes = append(scopes, p.Key())
	}
	return s.Create(ctx, owner, name, scopes)
}

// Create makes a key for owner and returns it with its secret, the whole
// string a program sends. The secret is shown here once: the store keeps no
// way to read it back. scopes are permission keys (access.Perm.Key), at
// least one.
//
// Deprecated: use CreateFor with the declared permissions (A46).
func (s *Store) Create(ctx context.Context, owner auth.UserID, name string, scopes []string) (Key, string, error) {
	if owner == "" || strings.ContainsRune(string(owner), 0) {
		return Key{}, "", errors.New("apikey: Create needs an owner")
	}
	if !utf8.ValidString(string(owner)) {
		return Key{}, "", errors.New("apikey: the owner is not UTF-8")
	}
	if name == "" || len(name) > maxName || !printable(name) {
		return Key{}, "", ErrName
	}
	scopes = slices.Compact(slices.Sorted(slices.Values(scopes)))
	if len(scopes) == 0 || len(scopes) > maxScopes {
		return Key{}, "", ErrScope
	}
	for _, sc := range scopes {
		if sc == "" || len(sc) > maxScope || !printable(sc) {
			return Key{}, "", ErrScope
		}
	}
	for range 5 {
		raw := make([]byte, 5+32)
		if _, err := rand.Read(raw); err != nil {
			return Key{}, "", fmt.Errorf("apikey: no randomness: %w", err)
		}
		id := b32.EncodeToString(raw[:5])
		secret := base64.RawURLEncoding.EncodeToString(raw[5:])
		sum := sha256.Sum256([]byte(secret))
		rec := &apikeypb.Key{
			Version: recVersion, Id: id, Owner: string(owner), Name: name, Scopes: scopes,
			SecretHash: sum[:], Created: s.now().UnixNano(),
		}
		v, err := encode(rec)
		if err != nil {
			return Key{}, "", err
		}
		taken := false
		err = s.db.Update(func(tx *bolt.Tx) error {
			if s.bucket(tx, keysName).Get([]byte(id)) != nil {
				taken = true
				return nil
			}
			if err := s.bucket(tx, keysName).Put([]byte(id), v); err != nil {
				return err
			}
			return s.bucket(tx, ownersName).Put(ownerKey(string(owner), id), nil)
		})
		if err != nil {
			return Key{}, "", fmt.Errorf("apikey: %w", err)
		}
		if taken {
			continue
		}
		return toKey(rec), s.prefix + "_" + id + "_" + secret, nil
	}
	return Key{}, "", errors.New("apikey: no free id after five tries")
}

// printable says a string is UTF-8 with no control character, so a name or
// scope can't carry a NUL or a line break into a log or an admin page.
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// wellFormed says a key's parts have the shape Create makes. Anything else
// is refused before the store is asked (and a NUL byte never reaches it).
func wellFormed(id, secret string) bool {
	if len(id) != idLen || len(secret) != secretLen {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	for _, c := range secret {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// zeroHash stands in for a missing key's hash so that an unknown id costs
// the same comparison as a wrong secret.
var zeroHash [sha256.Size]byte

// Verify answers the key a presented string stands for, or ErrInvalid for
// anything else: another prefix, malformed, unknown, a wrong secret,
// revoked; the five look alike to the caller. A store that couldn't answer
// returns its error, which is not ErrInvalid: answer it with a 503 a client
// retries, not a 401 that tells it to give up. Verify writes nothing; call
// Used once the request is admitted.
func (s *Store) Verify(ctx context.Context, presented string) (Key, error) {
	rest, ok := strings.CutPrefix(presented, s.prefix+"_")
	if !ok {
		return Key{}, ErrInvalid
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || !wellFormed(id, secret) {
		return Key{}, ErrInvalid
	}
	var rec *apikeypb.Key
	err := s.db.View(func(tx *bolt.Tx) error {
		v := s.bucket(tx, keysName).Get([]byte(id))
		if v == nil {
			return nil
		}
		var err error
		rec, err = decode(v)
		return err
	})
	if err != nil {
		return Key{}, fmt.Errorf("apikey: %w", err)
	}
	sum := sha256.Sum256([]byte(secret))
	want := zeroHash[:]
	if rec != nil && len(rec.GetSecretHash()) == sha256.Size {
		want = rec.GetSecretHash()
	} else {
		rec = nil // no record, or one that can't hold a secret: nothing matches
	}
	if subtle.ConstantTimeCompare(sum[:], want) != 1 || rec == nil || rec.GetRevoked() != 0 {
		return Key{}, ErrInvalid
	}
	return toKey(rec), nil
}

// Used records that an admitted request used k, at most once a minute per
// key: LastUsed is a hint, so a hot key doesn't serialise its requests on
// one write, and a failed write refuses nothing (it is returned for a log).
func (s *Store) Used(ctx context.Context, k Key) error {
	now := s.now()
	if recent(now, k.LastUsed) {
		return nil
	}
	if t, ok := s.tried.Load(k.ID); ok && recent(now, t.(time.Time)) {
		return nil
	}
	s.tried.Store(k.ID, now)
	return s.db.Batch(func(tx *bolt.Tx) error {
		v := s.bucket(tx, keysName).Get([]byte(k.ID))
		if v == nil {
			return nil
		}
		rec, err := decode(v)
		if err != nil {
			return err
		}
		if rec.GetRevoked() != 0 || (rec.GetLastUsed() != 0 && recent(now, time.Unix(0, rec.GetLastUsed()))) {
			return nil
		}
		rec.LastUsed = now.UnixNano()
		nv, err := encode(rec)
		if err != nil {
			return err
		}
		return s.bucket(tx, keysName).Put([]byte(k.ID), nv)
	})
}

// recent says t is within the last minute of now. A t in the future (the
// clock stepped back) isn't recent, so a use is written again and the hint
// can't freeze.
func recent(now, t time.Time) bool {
	if t.IsZero() {
		return false
	}
	d := now.Sub(t)
	return d >= 0 && d < usedEvery
}

// validID says an id has the shape Create makes.
func validID(id string) bool {
	if len(id) != idLen {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// Revoke ends a key, once: ErrNotFound for one that is gone or already
// ended. A revoked key stays listed, with its Revoked time, so a page can
// say when.
//
// Revoke takes no owner: it is for the code that has already decided the
// caller may end any key (an administrator). A user ending their own key
// uses RevokeOwned, so one user's request can't reach another's.
func (s *Store) Revoke(ctx context.Context, id string) error {
	return s.revoke("", id)
}

// RevokeOwned is Revoke for a key that must be owner's: ErrNotFound for a
// key that is someone else's, so it isn't told apart from one that isn't
// there.
func (s *Store) RevokeOwned(ctx context.Context, owner auth.UserID, id string) error {
	if owner == "" {
		return ErrNotFound
	}
	return s.revoke(owner, id)
}

func (s *Store) revoke(owner auth.UserID, id string) error {
	if !validID(id) {
		return ErrNotFound
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		v := s.bucket(tx, keysName).Get([]byte(id))
		if v == nil {
			return ErrNotFound
		}
		rec, err := decode(v)
		if err != nil {
			return err
		}
		if rec.GetRevoked() != 0 || (owner != "" && rec.GetOwner() != string(owner)) {
			return ErrNotFound
		}
		rec.Revoked = s.now().UnixNano()
		nv, err := encode(rec)
		if err != nil {
			return err
		}
		return s.bucket(tx, keysName).Put([]byte(id), nv)
	})
	if errors.Is(err, ErrNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("apikey: %w", err)
	}
	return nil
}

// RevokeOwner ends every live key of a user, for when the user is deleted or
// disabled, and returns how many it ended.
func (s *Store) RevokeOwner(ctx context.Context, owner auth.UserID) (int, error) {
	if owner == "" || strings.ContainsRune(string(owner), 0) {
		return 0, errors.New("apikey: RevokeOwner needs an owner")
	}
	n := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		prefix := ownerKey(string(owner), "")
		c := s.bucket(tx, ownersName).Cursor()
		var ids []string
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			ids = append(ids, string(k[len(prefix):]))
		}
		now := s.now().UnixNano()
		for _, id := range ids {
			v := s.bucket(tx, keysName).Get([]byte(id))
			if v == nil {
				continue
			}
			rec, err := decode(v)
			if err != nil {
				return err
			}
			if rec.GetRevoked() != 0 {
				continue
			}
			rec.Revoked = now
			nv, err := encode(rec)
			if err != nil {
				return err
			}
			if err := s.bucket(tx, keysName).Put([]byte(id), nv); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("apikey: %w", err)
	}
	return n, nil
}

// List returns an owner's keys, oldest first, revoked ones too. It refuses
// an empty owner (a request with no user must not list everyone's keys);
// ListAll is the administrator's.
func (s *Store) List(ctx context.Context, owner auth.UserID) ([]Key, error) {
	if owner == "" || strings.ContainsRune(string(owner), 0) {
		return nil, errors.New("apikey: List needs an owner")
	}
	return s.list(owner)
}

// ListAll returns every key, oldest first: for an administrator's page.
func (s *Store) ListAll(ctx context.Context) ([]Key, error) { return s.list("") }

func (s *Store) list(owner auth.UserID) ([]Key, error) {
	var out []Key
	err := s.db.View(func(tx *bolt.Tx) error {
		keys := s.bucket(tx, keysName)
		if owner == "" {
			return keys.ForEach(func(_, v []byte) error {
				rec, err := decode(v)
				if err != nil {
					return err
				}
				out = append(out, toKey(rec))
				return nil
			})
		}
		prefix := ownerKey(string(owner), "")
		c := s.bucket(tx, ownersName).Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			v := keys.Get(k[len(prefix):])
			if v == nil {
				continue
			}
			rec, err := decode(v)
			if err != nil {
				return err
			}
			out = append(out, toKey(rec))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("apikey: %w", err)
	}
	slices.SortStableFunc(out, func(a, b Key) int { return a.Created.Compare(b.Created) })
	return out, nil
}
