package apikey_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth"
	"github.com/epistemer/auth/access"
	"github.com/epistemer/auth/apikey"
	"github.com/epistemer/auth/apikey/apikeytest"
)

var ctx = context.Background()

func TestCreateVerify(t *testing.T) {
	keys, _ := apikeytest.New(t, apikey.WithPrefix("cfk"))
	k, secret, err := keys.Create(ctx, "u1", "Acme's feed", []string{"talks.read", "events.read", "talks.read"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "cfk_"+k.ID+"_") {
		t.Errorf("a key looks like cfk_<id>_<secret>: %q (id %q)", secret, k.ID)
	}
	if got := strings.Join(k.Scopes, ","); got != "events.read,talks.read" {
		t.Errorf("scopes are sorted and unique: %q", got)
	}
	got, err := keys.Verify(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != k.ID || got.Owner != "u1" || got.Name != "Acme's feed" || !got.Allows("talks.read") || got.Allows("talks.write") {
		t.Errorf("Verify = %+v", got)
	}
}

// The five ways a presented key is wrong look alike, and none is an outage.
func TestVerifyRefuses(t *testing.T) {
	keys, clock := apikeytest.New(t)
	k, secret, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	other, otherSecret, _ := keys.Create(ctx, "u1", "other", []string{"p"})
	idAndSecret := strings.TrimPrefix(secret, "key_")
	revoked, revokedSecret, _ := keys.Create(ctx, "u1", "gone", []string{"p"})
	if err := keys.Revoke(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	for name, presented := range map[string]string{
		"empty":            "",
		"no prefix":        idAndSecret,
		"another prefix":   "cfk_" + idAndSecret,
		"no secret":        "key_" + k.ID,
		"a short secret":   "key_" + k.ID + "_abc",
		"a long secret":    secret + "A",
		"a NUL byte":       secret[:len(secret)-1] + "\x00",
		"an unknown id":    "key_aaaaaaaa_" + idAndSecret[len(k.ID)+1:],
		"another's secret": "key_" + k.ID + "_" + strings.TrimPrefix(otherSecret, "key_"+other.ID+"_"),
		"revoked":          revokedSecret,
		"upper-case id":    "key_" + strings.ToUpper(k.ID) + "_" + idAndSecret[len(k.ID)+1:],
	} {
		_, err := keys.Verify(ctx, presented)
		if !errors.Is(err, apikey.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	// And the right one still works, so none of those spent anything.
	if _, err := keys.Verify(ctx, secret); err != nil {
		t.Errorf("after the refusals: %v", err)
	}
}

// A store that can't answer is not "the key is wrong": the caller must be
// able to answer 503 and not 401.
func TestVerifyOutage(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "k.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := apikey.New(db)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	db.Close()
	_, err = keys.Verify(ctx, secret)
	if err == nil || errors.Is(err, apikey.ErrInvalid) {
		t.Errorf("a closed store: %v", err)
	}
}

// The store never holds the secret: not in the record, not anywhere in the
// file, only a hash; and it is a protobuf record, not JSON.
func TestSecretIsNotStored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.db")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := apikey.New(db)
	k, token, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	secret := strings.TrimPrefix(token, "key_"+k.ID+"_")
	db.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Error("the secret is in the database file")
	}
	if bytes.Contains(raw, []byte(`"secret`)) || bytes.Contains(raw, []byte(`{"id"`)) {
		t.Error("a record is JSON")
	}
	// A new process reads the same file.
	db2, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	keys2, _ := apikey.New(db2)
	if _, err := keys2.Verify(ctx, token); err != nil {
		t.Errorf("after reopening: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	keys, clock := apikeytest.New(t)
	k, token, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	clock.Advance(time.Hour)
	if err := keys.Revoke(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Verify(ctx, token); !errors.Is(err, apikey.ErrInvalid) {
		t.Errorf("a revoked key: %v", err)
	}
	if err := keys.Revoke(ctx, k.ID); !errors.Is(err, apikey.ErrNotFound) {
		t.Errorf("revoking twice: %v", err)
	}
	if err := keys.Revoke(ctx, "nosuchid"); !errors.Is(err, apikey.ErrNotFound) {
		t.Errorf("revoking an unknown key: %v", err)
	}
	ls, _ := keys.List(ctx, "u1")
	if len(ls) != 1 || ls[0].Revoked.IsZero() || !ls[0].Revoked.After(ls[0].Created) {
		t.Errorf("a revoked key stays listed with its time: %+v", ls)
	}
}

func TestRevokeOwner(t *testing.T) {
	keys, _ := apikeytest.New(t)
	_, a, _ := keys.Create(ctx, "u1", "a", []string{"p"})
	_, b, _ := keys.Create(ctx, "u1", "b", []string{"p"})
	_, c, _ := keys.Create(ctx, "u2", "c", []string{"p"})
	n, err := keys.RevokeOwner(ctx, "u1")
	if err != nil || n != 2 {
		t.Fatalf("RevokeOwner = %d, %v", n, err)
	}
	for _, tok := range []string{a, b} {
		if _, err := keys.Verify(ctx, tok); !errors.Is(err, apikey.ErrInvalid) {
			t.Errorf("an ended key: %v", err)
		}
	}
	if _, err := keys.Verify(ctx, c); err != nil {
		t.Errorf("another owner's key: %v", err)
	}
	if n, _ := keys.RevokeOwner(ctx, "u1"); n != 0 {
		t.Errorf("the second time ended %d", n)
	}
}

func TestList(t *testing.T) {
	keys, clock := apikeytest.New(t)
	keys.Create(ctx, "u1", "first", []string{"p"})
	clock.Advance(time.Minute)
	keys.Create(ctx, "u2", "other", []string{"p"})
	clock.Advance(time.Minute)
	keys.Create(ctx, "u1", "second", []string{"p"})
	names := func(ks []apikey.Key) string {
		var out []string
		for _, k := range ks {
			out = append(out, k.Name)
		}
		return strings.Join(out, ",")
	}
	u1, _ := keys.List(ctx, "u1")
	all, _ := keys.ListAll(ctx)
	if names(u1) != "first,second" || names(all) != "first,other,second" {
		t.Errorf("List u1 = %s, all = %s", names(u1), names(all))
	}
	if none, _ := keys.List(ctx, "u9"); len(none) != 0 {
		t.Errorf("an owner with no keys: %v", none)
	}
	// A request with no user must not list everyone's keys.
	if ls, err := keys.List(ctx, ""); err == nil || len(ls) != 0 {
		t.Errorf("List with no owner: %v %v", ls, err)
	}
}

func TestCreateRefuses(t *testing.T) {
	keys, _ := apikeytest.New(t)
	for name, f := range map[string]func() error{
		"no scope":    func() error { _, _, err := keys.Create(ctx, "u1", "n", nil); return err },
		"empty scope": func() error { _, _, err := keys.Create(ctx, "u1", "n", []string{""}); return err },
		"NUL scope":   func() error { _, _, err := keys.Create(ctx, "u1", "n", []string{"a\x00b"}); return err },
		"no name":     func() error { _, _, err := keys.Create(ctx, "u1", "", []string{"p"}); return err },
		"long name":   func() error { _, _, err := keys.Create(ctx, "u1", strings.Repeat("n", 101), []string{"p"}); return err },
		"no owner":    func() error { _, _, err := keys.Create(ctx, "", "n", []string{"p"}); return err },
	} {
		if f() == nil {
			t.Errorf("%s: Create succeeded", name)
		}
	}
}

// Used writes at most once a minute per key, and Verify never writes.
func TestUsed(t *testing.T) {
	keys, clock := apikeytest.New(t)
	k, token, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	v, _ := keys.Verify(ctx, token)
	if !v.LastUsed.IsZero() {
		t.Fatalf("Verify wrote a use: %v", v.LastUsed)
	}
	if err := keys.Used(ctx, v); err != nil {
		t.Fatal(err)
	}
	first := clock.Now()
	clock.Advance(10 * time.Second)
	v, _ = keys.Verify(ctx, token)
	if !v.LastUsed.Equal(first) {
		t.Errorf("LastUsed = %v, want %v", v.LastUsed, first)
	}
	keys.Used(ctx, v) // within the minute: no write
	v, _ = keys.Verify(ctx, token)
	if !v.LastUsed.Equal(first) {
		t.Errorf("a use within a minute wrote: %v", v.LastUsed)
	}
	clock.Advance(time.Minute)
	keys.Used(ctx, v)
	v, _ = keys.Verify(ctx, token)
	if !v.LastUsed.After(first) {
		t.Errorf("a use after a minute didn't write: %v", v.LastUsed)
	}
	// A revoked key's use is not recorded (it can't be).
	keys.Revoke(ctx, k.ID)
	if err := keys.Used(ctx, v); err != nil {
		t.Errorf("Used on a revoked key: %v", err)
	}
}

// The review's cross-owner case: a user ends their own key, not another's,
// and a request with no user ends nothing.
func TestRevokeOwned(t *testing.T) {
	keys, _ := apikeytest.New(t)
	k1, t1, _ := keys.Create(ctx, "u1", "a", []string{"p"})
	if err := keys.RevokeOwned(ctx, "u2", k1.ID); !errors.Is(err, apikey.ErrNotFound) {
		t.Errorf("another user's key: %v", err)
	}
	if err := keys.RevokeOwned(ctx, "", k1.ID); !errors.Is(err, apikey.ErrNotFound) {
		t.Errorf("no user: %v", err)
	}
	if _, err := keys.Verify(ctx, t1); err != nil {
		t.Fatalf("the refusals ended the key: %v", err)
	}
	if err := keys.RevokeOwned(ctx, "u1", k1.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "x", "AAAAAAAA", "a\x00aaaaaa", strings.Repeat("a", 4096)} {
		if err := keys.Revoke(ctx, id); !errors.Is(err, apikey.ErrNotFound) {
			t.Errorf("Revoke(%q): %v", id, err)
		}
	}
	if _, err := keys.RevokeOwner(ctx, ""); err == nil {
		t.Error("RevokeOwner with no owner succeeded and ended nothing")
	}
}

// A wall clock that steps back must not freeze the last-use hint.
func TestUsedAfterClockStepsBack(t *testing.T) {
	keys, clock := apikeytest.New(t)
	_, token, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	clock.Advance(time.Hour)
	k, _ := keys.Verify(ctx, token)
	keys.Used(ctx, k)
	k, _ = keys.Verify(ctx, token)
	clock.Advance(-30 * time.Minute) // NTP stepped back
	keys.Used(ctx, k)
	k2, _ := keys.Verify(ctx, token)
	if !k2.LastUsed.Before(k.LastUsed) {
		t.Errorf("LastUsed stayed in the future: %v then %v", k.LastUsed, k2.LastUsed)
	}
}

func TestConcurrent(t *testing.T) {
	keys, _ := apikeytest.New(t)
	_, token, _ := keys.Create(ctx, "u1", "feed", []string{"p"})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				k, err := keys.Verify(ctx, token)
				if err != nil {
					t.Error(err)
					return
				}
				keys.Used(ctx, k)
				keys.Create(ctx, "u2", "n", []string{"p"})
			}
		}()
	}
	wg.Wait()
}

// §5.15: a key is never stronger than its owner. Can asks the key's scopes
// and, now, the owner's permissions.
func TestCan(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "a.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ac, err := access.New(db)
	if err != nil {
		t.Fatal(err)
	}
	talksRead := access.Permission("apikeytest.talks.read", "Read talks")
	talksWrite := access.Permission("apikeytest.talks.write", "Write talks")
	g, _ := ac.CreateGroup(ctx, "Partners")
	ac.Grant(ctx, g.ID, talksRead)
	ac.Grant(ctx, g.ID, talksWrite)
	ac.Join(ctx, "u1", g.ID)
	keys, err := apikey.New(db)
	if err != nil {
		t.Fatal(err)
	}
	k, _, _ := keys.Create(ctx, "u1", "feed", []string{talksRead.Key()})
	if err := k.Can(ctx, ac, talksRead); err != nil {
		t.Errorf("a scope the owner holds: %v", err)
	}
	if err := k.Can(ctx, ac, talksWrite); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("the owner holds it, the key's scopes don't: %v", err)
	}
	// The owner loses the permission: the key loses it with them.
	ac.Withdraw(ctx, g.ID, talksRead)
	if err := k.Can(ctx, ac, talksRead); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("the key outlived its owner's right: %v", err)
	}
	// A permission scoped to a resource can't be judged without one.
	talkEdit := access.ScopedPermission("apikeytest.talk.edit", "Edit a talk", "talk")
	ac2, err := access.New(db, access.WithOwner(func(_ context.Context, _, id string) (auth.UserID, error) {
		return map[string]auth.UserID{"3": "u1", "4": "u9"}[id], nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	ac2.Grant(ctx, g.ID, talkEdit)
	ks, _, _ := keys.Create(ctx, "u1", "portal", []string{talkEdit.Key()})
	if err := ks.Can(ctx, ac2, talkEdit); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("Can on a scoped permission: %v", err)
	}
	if err := ks.CanOn(ctx, ac2, talkEdit, auth.Resource{Kind: "talk", ID: "3"}); err != nil {
		t.Errorf("CanOn the owner's talk: %v", err)
	}
	if err := ks.CanOn(ctx, ac2, talkEdit, auth.Resource{Kind: "talk", ID: "4"}); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("CanOn another's talk: %v", err)
	}
	// A scope the owner never held.
	k2, _, _ := keys.Create(ctx, "u2", "feed", []string{talksRead.Key()})
	if err := k2.Can(ctx, ac, talksRead); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("a key of a user in no group: %v", err)
	}
}

var (
	a46Read  = access.Permission("a46.talks.read", "Read talks")
	a46Write = access.Permission("a46.talks.write", "Write talks")
)

// A46: a key's scopes are declared permissions; Grants and Perms read them
// back as the declared handles.
func TestCreateForGrantsPerms(t *testing.T) {
	keys, _ := apikeytest.New(t)
	k, secret, err := keys.CreateFor(ctx, "u1", "feed", []*access.Perm{a46Write, a46Read, a46Read})
	if err != nil || secret == "" {
		t.Fatalf("CreateFor: %v", err)
	}
	if strings.Join(k.Scopes, ",") != "a46.talks.read,a46.talks.write" {
		t.Fatalf("Scopes = %q", k.Scopes)
	}
	if !k.Grants(a46Read) || !k.Grants(a46Write) {
		t.Fatal("Grants refuses a scope")
	}
	if ps := k.Perms(); len(ps) != 2 || ps[0] != a46Read || ps[1] != a46Write {
		t.Fatalf("Perms = %v", ps)
	}
	// A handle that isn't the declared one grants nothing, even with its key.
	if k.Grants(&access.Perm{}) || k.Grants(nil) {
		t.Fatal("Grants took an undeclared permission")
	}
	for _, bad := range [][]*access.Perm{nil, {nil}, {a46Read, &access.Perm{}}} {
		if _, _, err := keys.CreateFor(ctx, "u1", "feed", bad); !errors.Is(err, apikey.ErrScope) {
			t.Errorf("CreateFor(%v) = %v, want ErrScope", bad, err)
		}
	}
	// A scope whose permission code no longer declares is left out of Perms.
	old, _, err := keys.Create(ctx, "u1", "old", []string{"a46.gone", "a46.talks.read"})
	if err != nil {
		t.Fatal(err)
	}
	if ps := old.Perms(); len(ps) != 1 || ps[0] != a46Read {
		t.Fatalf("Perms with a gone scope = %v", ps)
	}
}
