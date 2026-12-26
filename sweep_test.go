package auth

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/epistemer/errors"
	bolt "go.etcd.io/bbolt"

	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// writes is the number of the store's last write transaction.
func (k *kit) writes(t *testing.T) (id int) {
	t.Helper()
	if err := k.db.View(func(tx *bolt.Tx) error { id = tx.ID(); return nil }); err != nil {
		t.Fatal(err)
	}
	return id
}

func (k *kit) flowRecords(t *testing.T) (n int) {
	t.Helper()
	if err := k.db.View(func(tx *bolt.Tx) error {
		return store.Scan(tx, store.Flows, nil, func(_, _ []byte) error { n++; return nil })
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// manyFlows puts n flows that have expired in the store.
func (k *kit) manyFlows(t *testing.T, n int) {
	t.Helper()
	if err := k.db.Update(func(tx *bolt.Tx) error {
		for i := range n {
			if err := store.Put(tx, store.Flows, fmt.Appendf(nil, "flow %06d", i), &storepb.Flow{Expires: 1}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A58: a sweep writes a few hundred records at a time, and nothing where nothing is over.
func TestSweepWritesALittleAtATime(t *testing.T) {
	k := newBearerKit(t)
	bearerSignIn(t, k)
	before := k.writes(t)
	if err := k.Sweep(k.ctx); err != nil {
		t.Fatal(err)
	}
	if n := k.writes(t) - before; n != 0 {
		t.Errorf("%d writes with nothing to remove", n)
	}
	k.manyFlows(t, 2*sweepAtOnce+1)
	before = k.writes(t)
	if err := k.Sweep(k.ctx); err != nil {
		t.Fatal(err)
	}
	if n := k.writes(t) - before; n != 3 {
		t.Errorf("%d writes for %d records, want 3", n, 2*sweepAtOnce+1)
	}
	if n := k.flowRecords(t); n != 0 {
		t.Errorf("%d flows left", n)
	}
}

// Stopped half way it keeps what it did, and the next sweep does the rest.
func TestSweepStopped(t *testing.T) {
	k := newBearerKit(t)
	k.manyFlows(t, sweepAtOnce)
	ctx, stop := context.WithCancel(k.ctx)
	betweenSweepLooks = func([]byte) { stop() }
	t.Cleanup(func() { betweenSweepLooks = nil })
	if err := k.Sweep(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("a sweep that was stopped: %v", err)
	}
	if n := k.flowRecords(t); n != sweepAtOnce {
		t.Errorf("%d flows left, want %d", n, sweepAtOnce)
	}
	betweenSweepLooks = nil
	if err := k.Sweep(k.ctx); err != nil {
		t.Fatal(err)
	}
	if n := k.flowRecords(t); n != 0 {
		t.Errorf("%d flows left after the next sweep", n)
	}
}

// What was used or removed between the sweep's two looks isn't touched.
func TestSweepJudgesAgain(t *testing.T) {
	k := newBearerKit(t)
	used, gone := bearerSignIn(t, k), bearerSignIn(t, k)
	k.clock.advance(25 * time.Hour) // both are idle
	betweenSweepLooks = func(bucket []byte) {
		if !bytes.Equal(bucket, store.Sessions) {
			return
		}
		if err := k.db.Update(func(tx *bolt.Tx) error {
			var s storepb.Session
			if err := store.Get(tx, store.Sessions, []byte(used.Session.ID), &s); err != nil {
				return err
			}
			s.Seen = k.clock.now().UnixNano()
			if err := store.Put(tx, store.Sessions, []byte(s.Id), &s); err != nil {
				return err
			}
			var g storepb.Session
			if err := store.Get(tx, store.Sessions, []byte(gone.Session.ID), &g); err != nil {
				return err
			}
			return deleteSession(tx, []byte(g.Id), &g)
		}); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { betweenSweepLooks = nil })
	if err := k.Sweep(k.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Refresh(k.ctx, used.Refresh); err != nil {
		t.Errorf("a session used during the sweep: %v", err)
	}
	if _, err := k.Refresh(k.ctx, gone.Refresh); !errors.Is(err, ErrNoSession) {
		t.Errorf("a session that ended during the sweep: %v", err)
	}
}
