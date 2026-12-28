package auth

import (
	"bytes"
	"context"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"github.com/epistemer/auth/internal/store"
	"github.com/epistemer/auth/internal/storepb"
)

// sweepAtOnce is how many records one write transaction of Sweep's removes.
const sweepAtOnce = 500

// betweenSweepLooks lets a test act between a sweep's reading of a bucket and
// its writing. It is nil outside tests.
var betweenSweepLooks func(bucket []byte)

// swept is one bucket's part of a sweep: which records are over, and what
// removing one takes. over may be asked of a record more than once.
type swept struct {
	bucket []byte
	over   func(k, v []byte) (bool, error)
	remove func(tx *bolt.Tx, k, v []byte) error
}

// Sweep removes what has expired: flows past their lifetime, links and
// invitations past theirs, sessions that ended or are no longer live, with
// their indexes, and throttle counters that would start again from zero
// (§8), and devices past theirs. A session's refresh tokens go with it. The app schedules it; hourly is enough.
//
// It looks for them in read transactions, which hold up nobody, and removes
// them a few hundred to a write transaction, so other writes wait for one of
// those at most (A58). Each record is judged again as it is removed. A sweep
// that stops half way, for ctx or an error, leaves the rest to the next.
func (a *Auth) Sweep(ctx context.Context) error {
	for _, s := range a.sweeps() {
		if err := a.sweep(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func (a *Auth) sweep(ctx context.Context, s swept) error {
	var over [][]byte
	if err := a.db.View(func(tx *bolt.Tx) error {
		return store.Scan(tx, s.bucket, nil, func(k, v []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			yes, err := s.over(k, v)
			if yes {
				over = append(over, k)
			}
			return err
		})
	}); err != nil {
		return err
	}
	if betweenSweepLooks != nil {
		betweenSweepLooks(s.bucket)
	}
	for keys := range slices.Chunk(over, sweepAtOnce) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.db.Update(func(tx *bolt.Tx) error {
			for _, k := range keys {
				// A copy: a value read in tx may move once tx writes.
				v := bytes.Clone(store.B(tx, s.bucket).Get(k))
				if v == nil {
					continue // removed since
				}
				yes, err := s.over(k, v)
				if err != nil {
					return err
				}
				if !yes {
					continue // used since
				}
				if err := s.remove(tx, k, v); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// sweeps are the parts of a sweep, in their order.
func (a *Auth) sweeps() []swept {
	drop := func(bucket []byte) func(*bolt.Tx, []byte, []byte) error {
		return func(tx *bolt.Tx, k, _ []byte) error { return store.Delete(tx, bucket, k) }
	}
	now := func() int64 { return a.now().UnixNano() }
	return []swept{
		{store.Flows, func(_, v []byte) (bool, error) {
			var r storepb.Flow
			err := proto.Unmarshal(v, &r)
			return err == nil && now() >= r.Expires, err
		}, drop(store.Flows)},

		// A replaced refresh token's sealed successor goes once its grace is
		// over (§5.6.8); the record stays, until its successor is replaced.
		{store.Refresh, func(_, v []byte) (bool, error) {
			var r storepb.Refresh
			err := proto.Unmarshal(v, &r)
			return err == nil && len(r.Successor) > 0 && now()-r.Replaced >= int64(a.cfg.AuthRefreshGrace()), err
		}, func(tx *bolt.Tx, k, v []byte) error {
			r := new(storepb.Refresh)
			if err := proto.Unmarshal(v, r); err != nil {
				return err
			}
			r.Successor = nil
			return store.Put(tx, store.Refresh, k, r)
		}},

		{store.Sessions, func(_, v []byte) (bool, error) {
			s := new(storepb.Session)
			err := proto.Unmarshal(v, s)
			return err == nil && !a.live(s), err
		}, func(tx *bolt.Tx, k, v []byte) error {
			s := new(storepb.Session)
			if err := proto.Unmarshal(v, s); err != nil {
				return err
			}
			return deleteSession(tx, k, s)
		}},

		{store.Devices, func(_, v []byte) (bool, error) {
			var d storepb.Device
			err := proto.Unmarshal(v, &d)
			return err == nil && now() >= d.Expires, err
		}, func(tx *bolt.Tx, _, v []byte) error {
			d := new(storepb.Device)
			if err := proto.Unmarshal(v, d); err != nil {
				return err
			}
			return deleteDevice(tx, d)
		}},

		{store.Links, func(_, v []byte) (bool, error) {
			var r storepb.Link
			err := proto.Unmarshal(v, &r)
			return err == nil && now() >= r.Expires, err
		}, drop(store.Links)},

		{store.Throttle, func(k, v []byte) (bool, error) {
			var r storepb.Counter
			if err := proto.Unmarshal(v, &r); err != nil {
				return false, err
			}
			// A send counter keeps its hour (§5.3.5); a throttle counter
			// goes once it would start again.
			kind, _, _ := bytes.Cut(k, []byte{0})
			keep := int64(a.cfg.AuthThrottleWindow())
			if string(kind) == sentUser || string(kind) == sentAddr || string(kind) == sentClient {
				keep = int64(time.Hour)
			}
			return now()-r.Last >= keep && now() >= r.Until, nil
		}, drop(store.Throttle)},
	}
}
