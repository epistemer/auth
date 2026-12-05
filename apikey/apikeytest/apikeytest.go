// Package apikeytest is a Store for an app's tests: a bbolt file in a
// temporary directory and a clock the test moves (interface §4.12).
//
//	keys, clock := apikeytest.New(t, apikey.WithPrefix("cfk"))
//	_, secret, _ := keys.Create(ctx, "u1", "feed", []string{"talks.read"})
//	clock.Advance(2 * time.Minute)
package apikeytest

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/apikey"
)

// Clock is a clock a test moves.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock on by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// New returns a Store over a database that goes with the test, and its
// clock, which starts at a fixed time. Options come after the clock option,
// so WithClock in opts wins.
func New(tb testing.TB, opts ...apikey.Option) (*apikey.Store, *Clock) {
	tb.Helper()
	db, err := bolt.Open(filepath.Join(tb.TempDir(), "apikey.db"), 0o600, nil)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	clock := &Clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	s, err := apikey.New(db, append([]apikey.Option{apikey.WithClock(clock.Now)}, opts...)...)
	if err != nil {
		tb.Fatal(err)
	}
	return s, clock
}
